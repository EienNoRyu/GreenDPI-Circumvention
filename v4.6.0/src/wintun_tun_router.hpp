#pragma once
// wintun_tun_router.hpp — Pure Wintun L3 TUN-to-Winsock Transparent Global DPI Router (v3.3.0).
// Routes all OS IPv4 TCP/UDP traffic through real Winsock sockets bound to the physical NIC
// (via IP_UNICAST_IF + bind) with GreenTunnel v3 40B ClientHello fragmentation & RFC 8484 DoH.
// ZERO Windows System Proxy edits, ZERO OS DNS registry edits, ZERO WinDivert outbound injection.
// 100% ephemeral: closing/stopping/crashing destroys the Wintun adapter and reverts all routes instantly.

#ifdef _WIN32

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "config.hpp"
#include "dns_resolver.hpp"
#include "dpi_engine.hpp"
#include "trace_logger.hpp"
#include "windivert_global.hpp"  // Native RFC 1071/793/768 checksum helpers

#ifndef IP_UNICAST_IF
#define IP_UNICAST_IF 31
#endif

namespace sgr {

struct FlowKey {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    bool operator==(const FlowKey& o) const {
        return src_ip == o.src_ip && dst_ip == o.dst_ip &&
               src_port == o.src_port && dst_port == o.dst_port;
    }
};

struct FlowKeyHash {
    size_t operator()(const FlowKey& k) const noexcept {
        uint64_t a = (uint64_t(k.src_ip) << 32) | k.dst_ip;
        uint64_t b = (uint64_t(k.src_port) << 16) | k.dst_port;
        return std::hash<uint64_t>{}(a ^ (b * 0x9e3779b97f4a7c15ULL));
    }
};

class WintunTunRouter {
public:
    using SendPktFn = std::function<bool(const uint8_t*, size_t)>;

    ~WintunTunRouter() { stop(); }

    void start(const AppConfig& cfg, const std::string& phys_ip, uint32_t phys_ifidx, SendPktFn send_fn) {
        stop();
        cfg_ = cfg;
        phys_ip_ = phys_ip;
        phys_ifidx_ = phys_ifidx;
        send_fn_ = std::move(send_fn);
        dns_ = std::make_unique<EncryptedDnsResolver>(
            cfg.doh_primary, cfg.doh_fallback, cfg.strict_encrypted_dns,
            static_cast<size_t>(cfg.dns_cache_size));
        running_ = true;
        reaper_thread_ = std::thread(&WintunTunRouter::reaper_loop, this);
        log_info("TUN-DPI", "Global Wintun L3 TUN-to-Winsock DPI Router ACTIVE (phys_if=" +
                            std::to_string(phys_ifidx_) + ", phys_ip=" + phys_ip_ +
                            ", frag=" + std::to_string(cfg_.fragment_size) + "B, DoH=ON, QUIC_block=ON)");
    }

    void stop() {
        running_ = false;
        {
            std::lock_guard<std::mutex> lk(tcp_mu_);
            for (auto& [k, s] : tcp_sessions_) {
                close_tcp_session_locked(s);
            }
            tcp_sessions_.clear();
        }
        {
            std::lock_guard<std::mutex> lk(udp_mu_);
            for (auto& [k, u] : udp_sessions_) {
                u->alive = false;
                if (u->sock != INVALID_SOCKET) {
                    closesocket(u->sock);
                    u->sock = INVALID_SOCKET;
                }
            }
            udp_sessions_.clear();
        }
        if (reaper_thread_.joinable()) reaper_thread_.join();
        for (int i = 0; i < 40 && inflight_workers_.load() > 0; ++i) Sleep(20);
        dns_.reset();
    }

    void handle_ip_packet(const uint8_t* pkt, size_t len) {
        if (!running_.load() || len < 20) return;
        uint8_t ver = pkt[0] >> 4;
        if (ver != 4) return;  // IPv4 only
        size_t ihl = static_cast<size_t>(pkt[0] & 0x0Fu) * 4u;
        if (ihl < 20 || len < ihl) return;
        uint16_t tot_len = (uint16_t(pkt[2]) << 8) | pkt[3];
        if (tot_len < ihl || tot_len > len) tot_len = static_cast<uint16_t>(len);
        uint8_t proto = pkt[9];

        // Ignore broadcast / multicast
        uint8_t d0 = pkt[16];
        if (d0 >= 224 || (pkt[16] == 255 && pkt[17] == 255 && pkt[18] == 255 && pkt[19] == 255)) {
            return;
        }

        if (proto == 6 && tot_len >= ihl + 20) {
            handle_tcp(pkt, tot_len, ihl);
        } else if (proto == 17 && tot_len >= ihl + 8) {
            handle_udp(pkt, tot_len, ihl);
        }
    }

private:
    static constexpr uint8_t TCP_FIN = 0x01;
    static constexpr uint8_t TCP_SYN = 0x02;
    static constexpr uint8_t TCP_RST = 0x04;
    static constexpr uint8_t TCP_PSH = 0x08;
    static constexpr uint8_t TCP_ACK = 0x10;

    static constexpr size_t TUN_MSS = 1460;

    struct TcpSession {
        FlowKey key{};
        uint64_t cid = 0;
        SOCKET sock = INVALID_SOCKET;
        std::atomic<bool> alive{true};
        std::atomic<bool> connected{false};
        std::atomic<bool> client_fin{false};
        std::atomic<bool> server_fin{false};

        std::mutex mu;
        std::condition_variable cv;
        uint32_t client_next_seq = 0;
        uint32_t my_seq = 0;
        uint32_t peer_ack = 0;
        uint32_t peer_wnd = 65535;
        uint16_t ip_id = 1;

        bool first_tx_done = false;
        std::vector<uint8_t> pending_tx;        // Queued before connect() completes or while coalescing ClientHello
        std::map<uint32_t, std::vector<uint8_t>> ooo_buf;
        std::chrono::steady_clock::time_point last_active = std::chrono::steady_clock::now();
    };

    struct UdpSession {
        FlowKey key{};
        SOCKET sock = INVALID_SOCKET;
        std::atomic<bool> alive{true};
        std::chrono::steady_clock::time_point last_active = std::chrono::steady_clock::now();
    };

    static std::string ip_to_str(uint32_t ip_net) {
        char buf[32];
        const uint8_t* b = reinterpret_cast<const uint8_t*>(&ip_net);
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
        return buf;
    }

    static bool send_all_sock(SOCKET s, const uint8_t* data, size_t len) {
        size_t off = 0;
        while (off < len) {
            int n = send(s, reinterpret_cast<const char*>(data + off), static_cast<int>(len - off), 0);
            if (n <= 0) return false;
            off += static_cast<size_t>(n);
        }
        return true;
    }

    void bind_physical_socket(SOCKET s) const {
        if (phys_ifidx_ != 0) {
            DWORD if_net = htonl(phys_ifidx_);
            setsockopt(s, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<const char*>(&if_net), sizeof(if_net));
        }
        if (!phys_ip_.empty() && phys_ip_ != "auto") {
            sockaddr_in loc{};
            loc.sin_family = AF_INET;
            if (inet_pton(AF_INET, phys_ip_.c_str(), &loc.sin_addr) == 1) {
                bind(s, reinterpret_cast<sockaddr*>(&loc), sizeof(loc));
            }
        }
    }

    void inject_tcp_packet(const FlowKey& k, uint32_t seq, uint32_t ack, uint8_t flags,
                           uint16_t wnd, uint16_t ip_id, const uint8_t* payload, size_t plen,
                           bool include_mss = false) {
        size_t tcp_hlen = include_mss ? 24 : 20;
        size_t tot_len = 20 + tcp_hlen + plen;
        std::vector<uint8_t> pkt(tot_len, 0);

        // IPv4 header (swap src/dst because we are replying to Windows client)
        pkt[0] = 0x45;
        pkt[2] = static_cast<uint8_t>((tot_len >> 8) & 0xFF);
        pkt[3] = static_cast<uint8_t>(tot_len & 0xFF);
        pkt[4] = static_cast<uint8_t>((ip_id >> 8) & 0xFF);
        pkt[5] = static_cast<uint8_t>(ip_id & 0xFF);
        pkt[6] = 0x40;  // DF
        pkt[8] = 64;    // TTL
        pkt[9] = 6;     // TCP
        std::memcpy(pkt.data() + 12, &k.dst_ip, 4);  // Remote IP as Src
        std::memcpy(pkt.data() + 16, &k.src_ip, 4);  // Client IP as Dst

        // TCP header
        uint16_t sp = htons(k.dst_port);
        uint16_t dp = htons(k.src_port);
        uint32_t seq_n = htonl(seq);
        uint32_t ack_n = htonl(ack);
        uint16_t wnd_n = htons(wnd);
        std::memcpy(pkt.data() + 20, &sp, 2);
        std::memcpy(pkt.data() + 22, &dp, 2);
        std::memcpy(pkt.data() + 24, &seq_n, 4);
        std::memcpy(pkt.data() + 28, &ack_n, 4);
        pkt[32] = static_cast<uint8_t>((tcp_hlen / 4) << 4);
        pkt[33] = flags;
        std::memcpy(pkt.data() + 34, &wnd_n, 2);

        if (include_mss) {
            pkt[40] = 0x02; pkt[41] = 0x04;
            pkt[42] = static_cast<uint8_t>((TUN_MSS >> 8) & 0xFF);
            pkt[43] = static_cast<uint8_t>(TUN_MSS & 0xFF);
        }
        if (plen > 0 && payload) {
            std::memcpy(pkt.data() + 20 + tcp_hlen, payload, plen);
        }

        recalc_ipv4_tcp_checksums(pkt.data(), pkt.size());
        if (send_fn_) send_fn_(pkt.data(), pkt.size());
    }

    static void close_tcp_session_locked(const std::shared_ptr<TcpSession>& s) {
        if (!s) return;
        s->alive = false;
        if (s->sock != INVALID_SOCKET) {
            shutdown(s->sock, SD_BOTH);
            closesocket(s->sock);
            s->sock = INVALID_SOCKET;
        }
        s->cv.notify_all();
    }

    void flush_tx_to_upstream(const std::shared_ptr<TcpSession>& s, bool force_flush) {
        if (!s->connected.load() || !s->alive.load() || s->sock == INVALID_SOCKET) return;
        std::vector<uint8_t> to_send;
        bool is_first = false;
        {
            std::lock_guard<std::mutex> lk(s->mu);
            if (s->pending_tx.empty()) return;
            if (!s->first_tx_done) {
                // If this is a multi-segment TLS ClientHello (e.g., Chrome/Brave post-quantum ~1.8KB),
                // wait until the complete record arrives (up to 4096B) so SNI is cleanly found & split!
                if (!force_flush && DpiEngine::is_tls_client_hello(s->pending_tx.data(), s->pending_tx.size())) {
                    uint16_t rec_len = (uint16_t(s->pending_tx[3]) << 8) | s->pending_tx[4];
                    size_t full_len = 5 + size_t(rec_len);
                    if (full_len <= 4096 && s->pending_tx.size() < full_len) {
                        return;  // Wait for next segment (arrives in <0.1ms on local Wintun ring)
                    }
                }
                s->first_tx_done = true;
                is_first = true;
            }
            to_send.swap(s->pending_tx);
        }

        if (is_first && cfg_.dpi_enabled && (s->key.dst_port == 443 || s->key.dst_port == 80 ||
            DpiEngine::is_tls_client_hello(to_send.data(), to_send.size()) ||
            DpiEngine::is_http_request(to_send.data(), to_send.size()))) {
            auto frags = DpiEngine::build_fragments(
                to_send.data(), to_send.size(), cfg_.dpi_enabled,
                cfg_.fragment_size, cfg_.tls_records, cfg_.sni_midpoint_split);
            for (size_t i = 0; i < frags.size(); ++i) {
                if (!send_all_sock(s->sock, frags[i].data(), frags[i].size())) {
                    s->alive = false;
                    return;
                }
                if (i + 1 < frags.size() && cfg_.fragment_delay_ms > 0) {
                    Sleep(static_cast<DWORD>(cfg_.fragment_delay_ms));
                }
            }
            std::string meta = "dst=" + ip_to_str(s->key.dst_ip) + ":" + std::to_string(s->key.dst_port) +
                               " frags=" + std::to_string(frags.size());
            TraceLogger::instance().trace_io("TUN-DPI", s->cid, "DPI_TX", to_send.size(),
                                             meta, to_send.data(), to_send.size());
        } else {
            if (!send_all_sock(s->sock, to_send.data(), to_send.size())) {
                s->alive = false;
            }
        }
    }

    void run_tcp_upstream_worker(std::shared_ptr<TcpSession> s) {
        struct Guard { std::atomic<int>& c; ~Guard() { c.fetch_sub(1); } } g{inflight_workers_};

        SOCKET up = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (up == INVALID_SOCKET) {
            inject_tcp_packet(s->key, s->my_seq, s->client_next_seq, TCP_RST | TCP_ACK, 0, ++s->ip_id, nullptr, 0);
            remove_tcp_session(s->key);
            return;
        }
        int nodelay = 1;
        setsockopt(up, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
        DWORD tv = 15000;
        setsockopt(up, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
        bind_physical_socket(up);

        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(s->key.dst_port);
        std::memcpy(&dst.sin_addr, &s->key.dst_ip, 4);

        if (connect(up, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == SOCKET_ERROR || !running_.load() || !s->alive.load()) {
            closesocket(up);
            if (running_.load()) {
                inject_tcp_packet(s->key, s->my_seq, s->client_next_seq, TCP_RST | TCP_ACK, 0, ++s->ip_id, nullptr, 0);
            }
            remove_tcp_session(s->key);
            return;
        }

        // Disable receive timeout now that connect succeeded (reaper handles idle)
        DWORD zero_tv = 0;
        setsockopt(up, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&zero_tv), sizeof(zero_tv));

        {
            std::lock_guard<std::mutex> lk(s->mu);
            s->sock = up;
            s->connected = true;
            uint32_t syn_seq = s->my_seq;
            s->my_seq += 1;  // SYN consumes 1 seq
            s->peer_ack = syn_seq;
            inject_tcp_packet(s->key, syn_seq, s->client_next_seq, TCP_SYN | TCP_ACK, 65535, ++s->ip_id, nullptr, 0, true);
        }

        // Upstream -> Wintun read loop
        std::vector<uint8_t> buf(16384);
        bool logged_first_rx = false;
        while (running_.load() && s->alive.load()) {
            int n = recv(up, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
            if (n <= 0) break;

            if (!logged_first_rx && (s->key.dst_port == 443 || s->key.dst_port == 80)) {
                logged_first_rx = true;
                TraceLogger::instance().trace_io("TUN-DPI", s->cid, "UP_RX", static_cast<size_t>(n),
                                                 "dst=" + ip_to_str(s->key.dst_ip) + ":" + std::to_string(s->key.dst_port),
                                                 buf.data(), static_cast<size_t>(n));
            }

            size_t off = 0;
            while (off < static_cast<size_t>(n) && running_.load() && s->alive.load()) {
                size_t chunk = std::min(TUN_MSS, static_cast<size_t>(n) - off);
                uint32_t seg_seq = 0;
                uint32_t ack_val = 0;
                uint16_t id_val = 0;
                {
                    std::unique_lock<std::mutex> lk(s->mu);
                    s->last_active = std::chrono::steady_clock::now();
                    // Respect client receive window with bounded wait
                    for (int tries = 0; tries < 50 && s->alive.load() && running_.load(); ++tries) {
                        uint32_t inflight = s->my_seq - s->peer_ack;
                        uint32_t win = std::max<uint32_t>(s->peer_wnd, TUN_MSS);
                        if (inflight + chunk <= win) break;
                        s->cv.wait_for(lk, std::chrono::milliseconds(10));
                    }
                    if (!s->alive.load() || !running_.load()) break;
                    seg_seq = s->my_seq;
                    s->my_seq += static_cast<uint32_t>(chunk);
                    ack_val = s->client_next_seq;
                    id_val = ++s->ip_id;
                }
                uint8_t flg = TCP_ACK | ((off + chunk == static_cast<size_t>(n)) ? TCP_PSH : 0);
                inject_tcp_packet(s->key, seg_seq, ack_val, flg, 65535, id_val, buf.data() + off, chunk);
                off += chunk;
            }
        }

        // Send FIN+ACK to client if still alive
        if (running_.load() && s->alive.load()) {
            std::lock_guard<std::mutex> lk(s->mu);
            s->server_fin = true;
            uint32_t fin_seq = s->my_seq;
            s->my_seq += 1;
            inject_tcp_packet(s->key, fin_seq, s->client_next_seq, TCP_FIN | TCP_ACK, 65535, ++s->ip_id, nullptr, 0);
        }
        remove_tcp_session(s->key);
    }

    void remove_tcp_session(const FlowKey& k) {
        std::shared_ptr<TcpSession> s;
        {
            std::lock_guard<std::mutex> lk(tcp_mu_);
            auto it = tcp_sessions_.find(k);
            if (it != tcp_sessions_.end()) {
                s = it->second;
                tcp_sessions_.erase(it);
            }
        }
        if (s) {
            s->alive = false;
            if (s->sock != INVALID_SOCKET) {
                shutdown(s->sock, SD_BOTH);
                closesocket(s->sock);
                s->sock = INVALID_SOCKET;
            }
            s->cv.notify_all();
        }
    }

    void handle_tcp(const uint8_t* pkt, size_t len, size_t ihl) {
        const uint8_t* tcp = pkt + ihl;
        size_t tcp_hlen = static_cast<size_t>((tcp[12] >> 4) & 0x0Fu) * 4u;
        if (tcp_hlen < 20 || len < ihl + tcp_hlen) return;

        FlowKey key{};
        std::memcpy(&key.src_ip, pkt + 12, 4);
        std::memcpy(&key.dst_ip, pkt + 16, 4);
        key.src_port = (uint16_t(tcp[0]) << 8) | tcp[1];
        key.dst_port = (uint16_t(tcp[2]) << 8) | tcp[3];

        uint32_t seq = (uint32_t(tcp[4]) << 24) | (uint32_t(tcp[5]) << 16) | (uint32_t(tcp[6]) << 8) | tcp[7];
        uint32_t ack = (uint32_t(tcp[8]) << 24) | (uint32_t(tcp[9]) << 16) | (uint32_t(tcp[10]) << 8) | tcp[11];
        uint8_t flags = tcp[13];
        uint16_t wnd = (uint16_t(tcp[14]) << 8) | tcp[15];
        const uint8_t* payload = pkt + ihl + tcp_hlen;
        size_t plen = len - (ihl + tcp_hlen);

        if ((flags & TCP_SYN) && !(flags & TCP_ACK)) {
            std::shared_ptr<TcpSession> s;
            {
                std::lock_guard<std::mutex> lk(tcp_mu_);
                auto it = tcp_sessions_.find(key);
                if (it != tcp_sessions_.end()) {
                    // Duplicate SYN while connecting — ignore
                    return;
                }
                s = std::make_shared<TcpSession>();
                s->key = key;
                s->cid = ++conn_seq_;
                s->client_next_seq = seq + 1;
                s->my_seq = 0x10000000u + static_cast<uint32_t>(s->cid * 65537u);
                s->peer_wnd = std::max<uint16_t>(wnd, 16384);
                tcp_sessions_[key] = s;
            }
            inflight_workers_.fetch_add(1);
            std::thread(&WintunTunRouter::run_tcp_upstream_worker, this, s).detach();
            return;
        }

        std::shared_ptr<TcpSession> s;
        {
            std::lock_guard<std::mutex> lk(tcp_mu_);
            auto it = tcp_sessions_.find(key);
            if (it == tcp_sessions_.end()) {
                if (!(flags & TCP_RST)) {
                    inject_tcp_packet(key, ack, seq + static_cast<uint32_t>(plen), TCP_RST, 0, 1, nullptr, 0);
                }
                return;
            }
            s = it->second;
        }

        if (flags & TCP_RST) {
            remove_tcp_session(key);
            return;
        }

        bool need_flush = false;
        bool force_flush = false;
        bool send_ack = false;
        uint32_t my_seq_snap = 0;
        uint32_t ack_snap = 0;
        uint16_t id_snap = 0;
        bool got_fin = false;

        {
            std::lock_guard<std::mutex> lk(s->mu);
            s->last_active = std::chrono::steady_clock::now();
            if (flags & TCP_ACK) {
                if (static_cast<int32_t>(ack - s->peer_ack) > 0) {
                    s->peer_ack = ack;
                }
                s->peer_wnd = std::max<uint32_t>(wnd, 4096);
                s->cv.notify_all();
            }

            if (plen > 0) {
                int32_t diff = static_cast<int32_t>(seq - s->client_next_seq);
                if (diff == 0) {
                    s->pending_tx.insert(s->pending_tx.end(), payload, payload + plen);
                    s->client_next_seq += static_cast<uint32_t>(plen);
                    // Drain contiguous OOO segments
                    while (!s->ooo_buf.empty()) {
                        auto it = s->ooo_buf.find(s->client_next_seq);
                        if (it == s->ooo_buf.end()) break;
                        s->pending_tx.insert(s->pending_tx.end(), it->second.begin(), it->second.end());
                        s->client_next_seq += static_cast<uint32_t>(it->second.size());
                        s->ooo_buf.erase(it);
                    }
                    need_flush = true;
                    send_ack = true;
                } else if (diff < 0) {
                    uint32_t skip = static_cast<uint32_t>(-diff);
                    if (plen > skip) {
                        s->pending_tx.insert(s->pending_tx.end(), payload + skip, payload + plen);
                        s->client_next_seq += static_cast<uint32_t>(plen - skip);
                        need_flush = true;
                    }
                    send_ack = true;
                } else if (s->ooo_buf.size() < 64) {
                    s->ooo_buf[seq] = std::vector<uint8_t>(payload, payload + plen);
                    send_ack = true;
                }
            }

            if (flags & TCP_FIN) {
                int32_t fin_diff = static_cast<int32_t>((seq + static_cast<uint32_t>(plen)) - s->client_next_seq);
                if (fin_diff == 0) {
                    s->client_next_seq += 1;
                    s->client_fin = true;
                    got_fin = true;
                    force_flush = true;
                    need_flush = true;
                    send_ack = true;
                }
            }

            if (send_ack) {
                my_seq_snap = s->my_seq;
                ack_snap = s->client_next_seq;
                id_snap = ++s->ip_id;
            }
        }

        if (send_ack) {
            inject_tcp_packet(key, my_seq_snap, ack_snap, TCP_ACK, 65535, id_snap, nullptr, 0);
        }
        if (need_flush) {
            flush_tx_to_upstream(s, force_flush);
        }
        if (got_fin && s->sock != INVALID_SOCKET) {
            shutdown(s->sock, SD_SEND);
        }
    }

    void handle_udp(const uint8_t* pkt, size_t len, size_t ihl) {
        const uint8_t* udp = pkt + ihl;
        FlowKey key{};
        std::memcpy(&key.src_ip, pkt + 12, 4);
        std::memcpy(&key.dst_ip, pkt + 16, 4);
        key.src_port = (uint16_t(udp[0]) << 8) | udp[1];
        key.dst_port = (uint16_t(udp[2]) << 8) | udp[3];
        const uint8_t* payload = pkt + ihl + 8;
        size_t plen = len - (ihl + 8);
        if (plen == 0) return;

        // 1. Drop UDP/443 (QUIC / HTTP3) so browsers immediately use TCP/443 through our 40B DPI engine!
        if (key.dst_port == 443) {
            return;
        }

        // 2. Intercept UDP/53 -> RFC 8484 DoH transparently!
        if (key.dst_port == 53 && cfg_.dns_mode == "doh" && dns_ && plen >= 12) {
            std::vector<uint8_t> query(payload, payload + plen);
            uint64_t req_id = ++dns_seq_;
            inflight_workers_.fetch_add(1);
            std::thread([this, key, query = std::move(query), req_id]() {
                struct Guard { std::atomic<int>& c; ~Guard() { c.fetch_sub(1); } } g{inflight_workers_};
                if (!running_.load() || !dns_) return;
                auto resp = dns_->resolve_wire_doh(query, req_id);
                if (resp.size() >= 12 && (28 + resp.size()) <= 1472 && running_.load()) {
                    inject_udp_packet(key, resp.data(), resp.size(), static_cast<uint16_t>(req_id & 0xFFFF));
                }
            }).detach();
            return;
        }

        // 3. General UDP forwarding via physical NIC Winsock socket
        std::shared_ptr<UdpSession> u;
        bool is_new = false;
        {
            std::lock_guard<std::mutex> lk(udp_mu_);
            auto it = udp_sessions_.find(key);
            if (it != udp_sessions_.end()) {
                u = it->second;
                u->last_active = std::chrono::steady_clock::now();
            } else if (udp_sessions_.size() < 512) {
                SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
                if (s == INVALID_SOCKET) return;
                bind_physical_socket(s);
                u = std::make_shared<UdpSession>();
                u->key = key;
                u->sock = s;
                udp_sessions_[key] = u;
                is_new = true;
            }
        }
        if (!u || u->sock == INVALID_SOCKET) return;

        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(key.dst_port);
        std::memcpy(&dst.sin_addr, &key.dst_ip, 4);
        sendto(u->sock, reinterpret_cast<const char*>(payload), static_cast<int>(plen), 0,
               reinterpret_cast<sockaddr*>(&dst), sizeof(dst));

        if (is_new) {
            inflight_workers_.fetch_add(1);
            std::thread([this, u]() {
                struct Guard { std::atomic<int>& c; ~Guard() { c.fetch_sub(1); } } g{inflight_workers_};
                std::vector<uint8_t> rbuf(2048);
                uint16_t uid = 1;
                while (running_.load() && u->alive.load()) {
                    int n = recv(u->sock, reinterpret_cast<char*>(rbuf.data()), static_cast<int>(rbuf.size()), 0);
                    if (n <= 0) break;
                    u->last_active = std::chrono::steady_clock::now();
                    if (static_cast<size_t>(n) + 28 <= 1500) {
                        inject_udp_packet(u->key, rbuf.data(), static_cast<size_t>(n), ++uid);
                    }
                }
            }).detach();
        }
    }

    void inject_udp_packet(const FlowKey& k, const uint8_t* payload, size_t plen, uint16_t ip_id) {
        size_t tot_len = 28 + plen;
        std::vector<uint8_t> pkt(tot_len, 0);
        pkt[0] = 0x45;
        pkt[2] = static_cast<uint8_t>((tot_len >> 8) & 0xFF);
        pkt[3] = static_cast<uint8_t>(tot_len & 0xFF);
        pkt[4] = static_cast<uint8_t>((ip_id >> 8) & 0xFF);
        pkt[5] = static_cast<uint8_t>(ip_id & 0xFF);
        pkt[8] = 64;
        pkt[9] = 17;
        std::memcpy(pkt.data() + 12, &k.dst_ip, 4);
        std::memcpy(pkt.data() + 16, &k.src_ip, 4);
        uint16_t sp = htons(k.dst_port);
        uint16_t dp = htons(k.src_port);
        uint16_t ulen = htons(static_cast<uint16_t>(8 + plen));
        std::memcpy(pkt.data() + 20, &sp, 2);
        std::memcpy(pkt.data() + 22, &dp, 2);
        std::memcpy(pkt.data() + 24, &ulen, 2);
        std::memcpy(pkt.data() + 28, payload, plen);
        recalc_ipv4_udp_checksums(pkt.data(), pkt.size());
        if (send_fn_) send_fn_(pkt.data(), pkt.size());
    }

    void reaper_loop() {
        while (running_.load()) {
            for (int i = 0; i < 20 && running_.load(); ++i) Sleep(250);
            if (!running_.load()) break;
            auto now = std::chrono::steady_clock::now();
            {
                std::lock_guard<std::mutex> lk(tcp_mu_);
                for (auto it = tcp_sessions_.begin(); it != tcp_sessions_.end();) {
                    auto& s = it->second;
                    bool stale = false;
                    {
                        std::lock_guard<std::mutex> slk(s->mu);
                        stale = !s->alive.load() ||
                                std::chrono::duration_cast<std::chrono::seconds>(now - s->last_active).count() > 120;
                    }
                    if (stale) {
                        close_tcp_session_locked(s);
                        it = tcp_sessions_.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
            {
                std::lock_guard<std::mutex> lk(udp_mu_);
                for (auto it = udp_sessions_.begin(); it != udp_sessions_.end();) {
                    auto& u = it->second;
                    if (!u->alive.load() ||
                        std::chrono::duration_cast<std::chrono::seconds>(now - u->last_active).count() > 60) {
                        u->alive = false;
                        if (u->sock != INVALID_SOCKET) {
                            closesocket(u->sock);
                            u->sock = INVALID_SOCKET;
                        }
                        it = udp_sessions_.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
        }
    }

    AppConfig cfg_;
    std::string phys_ip_;
    uint32_t phys_ifidx_ = 0;
    SendPktFn send_fn_;
    std::unique_ptr<EncryptedDnsResolver> dns_;
    std::atomic<bool> running_{false};
    std::atomic<uint64_t> conn_seq_{0};
    std::atomic<uint64_t> dns_seq_{0};
    std::atomic<int> inflight_workers_{0};

    std::mutex tcp_mu_;
    std::unordered_map<FlowKey, std::shared_ptr<TcpSession>, FlowKeyHash> tcp_sessions_;
    std::mutex udp_mu_;
    std::unordered_map<FlowKey, std::shared_ptr<UdpSession>, FlowKeyHash> udp_sessions_;
    std::thread reaper_thread_;
};

}  // namespace sgr
#endif
