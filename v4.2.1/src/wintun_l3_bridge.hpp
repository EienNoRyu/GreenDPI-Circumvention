#pragma once
// wintun_l3_bridge.hpp — Pure Wintun L3 Ring -> 127.0.0.1:<port> (GreenTunnel Core) TCP Bridge (v4.1.0).
// Intercepts TCP connections to the Wintun virtual gateway IP (e.g. 10.77.0.2:8000) directly from the
// Wintun L3 ring and forwards every stream cleanly into GreenTunnel Core on 127.0.0.1:8000.
// Bypasses Windows Firewall inbound drops on local virtual IPs (wsa=10060) with ZERO inbound sockets!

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

#include "trace_logger.hpp"
#include "windivert_global.hpp"  // RFC 1071/793 IPv4/TCP checksum helpers

namespace sgr {

class WintunL3Bridge {
public:
    using SendPktFn = std::function<bool(const uint8_t*, size_t)>;

    ~WintunL3Bridge() { stop(); }

    void start(const std::string& tun_gw_ip, int proxy_port, SendPktFn send_fn) {
        stop();
        tun_gw_ip_ = tun_gw_ip;
        proxy_port_ = static_cast<uint16_t>(proxy_port);
        send_fn_ = std::move(send_fn);
        in_addr a{};
        if (inet_pton(AF_INET, tun_gw_ip.c_str(), &a) == 1) {
            tun_gw_net_ = a.s_addr;
        }
        running_ = true;
        reaper_thread_ = std::thread(&WintunL3Bridge::reaper_loop, this);
        log_info("L3-BRIDGE", "Wintun L3 Bridge ACTIVE: " + tun_gw_ip_ + ":" + std::to_string(proxy_port_) +
                              " (Wintun Ring) => 127.0.0.1:" + std::to_string(proxy_port_) + " (GreenTunnel)");

        // Automatic startup self-test verifying 10.77.0.2:8000 -> Wintun Ring -> GreenTunnel!
        std::thread([ip = tun_gw_ip_, p = proxy_port_]() {
            Sleep(200);
            SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s == INVALID_SOCKET) return;
            DWORD tv = 3000;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
            sockaddr_in sa{};
            sa.sin_family = AF_INET;
            sa.sin_port   = htons(p);
            inet_pton(AF_INET, ip.c_str(), &sa.sin_addr);
            if (connect(s, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0) {
                log_info("L3-BRIDGE", "[OK] Self-test TCP connect " + ip + ":" + std::to_string(p) +
                                      " -> REACHABLE via Wintun L3 Ring!");
            } else {
                log_err("L3-BRIDGE", "Self-test TCP connect " + ip + ":" + std::to_string(p) +
                                     " -> FAILED wsa=" + std::to_string(WSAGetLastError()));
            }
            closesocket(s);
        }).detach();
    }

    void stop() {
        running_ = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (auto& [k, s] : sessions_) {
                close_session_locked(s);
            }
            sessions_.clear();
        }
        if (reaper_thread_.joinable()) reaper_thread_.join();
        for (int i = 0; i < 40 && inflight_.load() > 0; ++i) Sleep(20);
    }

    void handle_ip_packet(const uint8_t* pkt, size_t len) {
        if (!running_.load() || len < 40) return;
        if ((pkt[0] >> 4) != 4) return;  // IPv4 only
        size_t ihl = static_cast<size_t>(pkt[0] & 0x0Fu) * 4u;
        if (ihl < 20 || len < ihl + 20) return;
        if (pkt[9] != 6) return;  // TCP only

        uint32_t dst_ip = 0;
        std::memcpy(&dst_ip, pkt + 16, 4);
        if (dst_ip != tun_gw_net_) return;

        uint16_t tot_len = (uint16_t(pkt[2]) << 8) | pkt[3];
        if (tot_len < ihl + 20 || tot_len > len) tot_len = static_cast<uint16_t>(len);

        const uint8_t* tcp = pkt + ihl;
        size_t tcp_hlen = static_cast<size_t>((tcp[12] >> 4) & 0x0Fu) * 4u;
        if (tcp_hlen < 20 || tot_len < ihl + tcp_hlen) return;

        FlowKey key{};
        std::memcpy(&key.src_ip, pkt + 12, 4);
        key.dst_ip   = dst_ip;
        key.src_port = (uint16_t(tcp[0]) << 8) | tcp[1];
        key.dst_port = (uint16_t(tcp[2]) << 8) | tcp[3];
        if (key.dst_port != proxy_port_) return;

        uint32_t seq   = (uint32_t(tcp[4]) << 24) | (uint32_t(tcp[5]) << 16) | (uint32_t(tcp[6]) << 8) | tcp[7];
        uint32_t ack   = (uint32_t(tcp[8]) << 24) | (uint32_t(tcp[9]) << 16) | (uint32_t(tcp[10]) << 8) | tcp[11];
        uint8_t flags  = tcp[13];
        uint16_t wnd   = (uint16_t(tcp[14]) << 8) | tcp[15];
        const uint8_t* payload = pkt + ihl + tcp_hlen;
        size_t plen = tot_len - (ihl + tcp_hlen);

        if ((flags & TCP_SYN) && !(flags & TCP_ACK)) {
            std::shared_ptr<Session> s;
            {
                std::lock_guard<std::mutex> lk(mu_);
                if (sessions_.find(key) != sessions_.end()) return;
                s = std::make_shared<Session>();
                s->key = key;
                s->bid = ++seq_;
                s->client_next_seq = seq + 1;
                s->my_seq = 0x20000000u + static_cast<uint32_t>(s->bid * 65537u);
                s->peer_wnd = std::max<uint16_t>(wnd, 16384);
                sessions_[key] = s;
            }
            inflight_.fetch_add(1);
            std::thread(&WintunL3Bridge::run_worker, this, s).detach();
            return;
        }

        std::shared_ptr<Session> s;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = sessions_.find(key);
            if (it == sessions_.end()) {
                if (!(flags & TCP_RST)) {
                    inject_tcp(key, ack, seq + static_cast<uint32_t>(plen), TCP_RST, 0, 1, nullptr, 0);
                }
                return;
            }
            s = it->second;
        }

        if (flags & TCP_RST) {
            remove_session(key);
            return;
        }

        bool need_flush = false, send_ack = false, got_fin = false;
        uint32_t my_seq_snap = 0, ack_snap = 0;
        uint16_t id_snap = 0;
        {
            std::lock_guard<std::mutex> lk(s->mu);
            s->last_active = std::chrono::steady_clock::now();
            if (flags & TCP_ACK) {
                if (static_cast<int32_t>(ack - s->peer_ack) > 0) s->peer_ack = ack;
                s->peer_wnd = std::max<uint32_t>(wnd, 4096);
                s->cv.notify_all();
            }
            if (plen > 0) {
                int32_t diff = static_cast<int32_t>(seq - s->client_next_seq);
                if (diff == 0) {
                    s->pending_tx.insert(s->pending_tx.end(), payload, payload + plen);
                    s->client_next_seq += static_cast<uint32_t>(plen);
                    while (!s->ooo.empty()) {
                        auto it = s->ooo.find(s->client_next_seq);
                        if (it == s->ooo.end()) break;
                        s->pending_tx.insert(s->pending_tx.end(), it->second.begin(), it->second.end());
                        s->client_next_seq += static_cast<uint32_t>(it->second.size());
                        s->ooo.erase(it);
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
                } else if (s->ooo.size() < 64) {
                    s->ooo[seq] = std::vector<uint8_t>(payload, payload + plen);
                    send_ack = true;
                }
            }
            if (flags & TCP_FIN) {
                if (static_cast<int32_t>((seq + static_cast<uint32_t>(plen)) - s->client_next_seq) == 0) {
                    s->client_next_seq += 1;
                    got_fin = true;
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

        if (send_ack) inject_tcp(key, my_seq_snap, ack_snap, TCP_ACK, 65535, id_snap, nullptr, 0);
        if (need_flush) flush_tx(s);
        if (got_fin && s->sock != INVALID_SOCKET) shutdown(s->sock, SD_SEND);
    }

private:
    static constexpr uint8_t TCP_FIN = 0x01;
    static constexpr uint8_t TCP_SYN = 0x02;
    static constexpr uint8_t TCP_RST = 0x04;
    static constexpr uint8_t TCP_PSH = 0x08;
    static constexpr uint8_t TCP_ACK = 0x10;
    static constexpr size_t  TUN_MSS = 1460;

    struct FlowKey {
        uint32_t src_ip, dst_ip;
        uint16_t src_port, dst_port;
        bool operator==(const FlowKey& o) const {
            return src_ip == o.src_ip && dst_ip == o.dst_ip && src_port == o.src_port && dst_port == o.dst_port;
        }
    };
    struct FlowHash {
        size_t operator()(const FlowKey& k) const noexcept {
            uint64_t a = (uint64_t(k.src_ip) << 32) | k.dst_ip;
            uint64_t b = (uint64_t(k.src_port) << 16) | k.dst_port;
            return std::hash<uint64_t>{}(a ^ (b * 0x9e3779b97f4a7c15ULL));
        }
    };
    struct Session {
        FlowKey key{};
        uint64_t bid = 0;
        SOCKET sock = INVALID_SOCKET;
        std::atomic<bool> alive{true};
        std::atomic<bool> connected{false};
        std::mutex mu;
        std::condition_variable cv;
        uint32_t client_next_seq = 0, my_seq = 0, peer_ack = 0, peer_wnd = 65535;
        uint16_t ip_id = 1;
        std::vector<uint8_t> pending_tx;
        std::map<uint32_t, std::vector<uint8_t>> ooo;
        std::chrono::steady_clock::time_point last_active = std::chrono::steady_clock::now();
    };

    static bool send_all_sock(SOCKET s, const uint8_t* data, size_t len) {
        size_t off = 0;
        while (off < len) {
            int n = send(s, reinterpret_cast<const char*>(data + off), static_cast<int>(len - off), 0);
            if (n <= 0) return false;
            off += static_cast<size_t>(n);
        }
        return true;
    }

    static void close_session_locked(const std::shared_ptr<Session>& s) {
        if (!s) return;
        s->alive = false;
        if (s->sock != INVALID_SOCKET) {
            shutdown(s->sock, SD_BOTH);
            closesocket(s->sock);
            s->sock = INVALID_SOCKET;
        }
        s->cv.notify_all();
    }

    void remove_session(const FlowKey& k) {
        std::shared_ptr<Session> s;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = sessions_.find(k);
            if (it != sessions_.end()) { s = it->second; sessions_.erase(it); }
        }
        close_session_locked(s);
    }

    void inject_tcp(const FlowKey& k, uint32_t seq, uint32_t ack, uint8_t flags,
                    uint16_t wnd, uint16_t ip_id, const uint8_t* payload, size_t plen, bool mss = false) {
        size_t th = mss ? 24 : 20;
        size_t tot = 20 + th + plen;
        std::vector<uint8_t> pkt(tot, 0);
        pkt[0] = 0x45;
        pkt[2] = static_cast<uint8_t>(tot >> 8); pkt[3] = static_cast<uint8_t>(tot & 0xFF);
        pkt[4] = static_cast<uint8_t>(ip_id >> 8); pkt[5] = static_cast<uint8_t>(ip_id & 0xFF);
        pkt[6] = 0x40; pkt[8] = 64; pkt[9] = 6;
        std::memcpy(pkt.data() + 12, &k.dst_ip, 4);
        std::memcpy(pkt.data() + 16, &k.src_ip, 4);
        uint16_t sp = htons(k.dst_port), dp = htons(k.src_port), wn = htons(wnd);
        uint32_t sn = htonl(seq), an = htonl(ack);
        std::memcpy(pkt.data() + 20, &sp, 2);
        std::memcpy(pkt.data() + 22, &dp, 2);
        std::memcpy(pkt.data() + 24, &sn, 4);
        std::memcpy(pkt.data() + 28, &an, 4);
        pkt[32] = static_cast<uint8_t>((th / 4) << 4);
        pkt[33] = flags;
        std::memcpy(pkt.data() + 34, &wn, 2);
        if (mss) {
            pkt[40] = 0x02; pkt[41] = 0x04;
            pkt[42] = static_cast<uint8_t>(TUN_MSS >> 8); pkt[43] = static_cast<uint8_t>(TUN_MSS & 0xFF);
        }
        if (plen > 0 && payload) std::memcpy(pkt.data() + 20 + th, payload, plen);
        recalc_ipv4_tcp_checksums(pkt.data(), pkt.size());
        if (send_fn_) send_fn_(pkt.data(), pkt.size());
    }

    void flush_tx(const std::shared_ptr<Session>& s) {
        if (!s->connected.load() || !s->alive.load() || s->sock == INVALID_SOCKET) return;
        std::vector<uint8_t> data;
        {
            std::lock_guard<std::mutex> lk(s->mu);
            if (s->pending_tx.empty()) return;
            data.swap(s->pending_tx);
        }
        if (!send_all_sock(s->sock, data.data(), data.size())) s->alive = false;
    }

    void run_worker(std::shared_ptr<Session> s) {
        struct Guard { std::atomic<int>& c; ~Guard() { c.fetch_sub(1); } } g{inflight_};

        SOCKET gt = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (gt == INVALID_SOCKET) {
            inject_tcp(s->key, s->my_seq, s->client_next_seq, TCP_RST | TCP_ACK, 0, ++s->ip_id, nullptr, 0);
            remove_session(s->key);
            return;
        }
        int nodelay = 1;
        setsockopt(gt, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port   = htons(proxy_port_);
        inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr);

        if (connect(gt, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == SOCKET_ERROR || !running_.load()) {
            closesocket(gt);
            if (running_.load()) {
                inject_tcp(s->key, s->my_seq, s->client_next_seq, TCP_RST | TCP_ACK, 0, ++s->ip_id, nullptr, 0);
            }
            remove_session(s->key);
            return;
        }

        log_trace("L3-BRIDGE", "[bridge=" + std::to_string(s->bid) + "] Wintun " + tun_gw_ip_ + ":" +
                               std::to_string(proxy_port_) + " => 127.0.0.1:" + std::to_string(proxy_port_));
        {
            std::lock_guard<std::mutex> lk(s->mu);
            s->sock = gt;
            s->connected = true;
            uint32_t syn_seq = s->my_seq;
            s->my_seq += 1;
            s->peer_ack = syn_seq;
            inject_tcp(s->key, syn_seq, s->client_next_seq, TCP_SYN | TCP_ACK, 65535, ++s->ip_id, nullptr, 0, true);
        }

        std::vector<uint8_t> buf(16384);
        while (running_.load() && s->alive.load()) {
            int n = recv(gt, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
            if (n <= 0) break;
            size_t off = 0;
            while (off < static_cast<size_t>(n) && running_.load() && s->alive.load()) {
                size_t chunk = std::min(TUN_MSS, static_cast<size_t>(n) - off);
                uint32_t seg_seq = 0, ack_val = 0;
                uint16_t id_val = 0;
                {
                    std::unique_lock<std::mutex> lk(s->mu);
                    s->last_active = std::chrono::steady_clock::now();
                    for (int tries = 0; tries < 50 && s->alive.load() && running_.load(); ++tries) {
                        uint32_t inflight_b = s->my_seq - s->peer_ack;
                        uint32_t win = std::max<uint32_t>(s->peer_wnd, TUN_MSS);
                        if (inflight_b + chunk <= win) break;
                        s->cv.wait_for(lk, std::chrono::milliseconds(10));
                    }
                    if (!s->alive.load() || !running_.load()) break;
                    seg_seq = s->my_seq;
                    s->my_seq += static_cast<uint32_t>(chunk);
                    ack_val = s->client_next_seq;
                    id_val = ++s->ip_id;
                }
                uint8_t flg = TCP_ACK | ((off + chunk == static_cast<size_t>(n)) ? TCP_PSH : 0);
                inject_tcp(s->key, seg_seq, ack_val, flg, 65535, id_val, buf.data() + off, chunk);
                off += chunk;
            }
        }

        if (running_.load() && s->alive.load()) {
            std::lock_guard<std::mutex> lk(s->mu);
            uint32_t fseq = s->my_seq;
            s->my_seq += 1;
            inject_tcp(s->key, fseq, s->client_next_seq, TCP_FIN | TCP_ACK, 65535, ++s->ip_id, nullptr, 0);
        }
        remove_session(s->key);
    }

    void reaper_loop() {
        while (running_.load()) {
            for (int i = 0; i < 20 && running_.load(); ++i) Sleep(250);
            if (!running_.load()) break;
            auto now = std::chrono::steady_clock::now();
            std::lock_guard<std::mutex> lk(mu_);
            for (auto it = sessions_.begin(); it != sessions_.end();) {
                auto& s = it->second;
                bool stale = false;
                {
                    std::lock_guard<std::mutex> slk(s->mu);
                    stale = !s->alive.load() ||
                            std::chrono::duration_cast<std::chrono::seconds>(now - s->last_active).count() > 120;
                }
                if (stale) { close_session_locked(s); it = sessions_.erase(it); }
                else ++it;
            }
        }
    }

    std::string tun_gw_ip_;
    uint32_t tun_gw_net_ = 0;
    uint16_t proxy_port_ = 8000;
    SendPktFn send_fn_;
    std::atomic<bool> running_{false};
    std::atomic<uint64_t> seq_{0};
    std::atomic<int> inflight_{0};
    std::mutex mu_;
    std::unordered_map<FlowKey, std::shared_ptr<Session>, FlowHash> sessions_;
    std::thread reaper_thread_;
};

}  // namespace sgr
#endif
