#pragma once
// wintun_tun_router.hpp — Unthrottled, Self-Healing Wintun L3 TUN-to-Winsock DPI Router (v4.8.0).
// - Full RFC 7323 TCP Window Scaling (parses client WScale + advertises WScale=7 -> ~8 MB window).
// - Zero-stall decoupled TX via WSAEventSelect + per-session tx_event (Wintun drain_loop NEVER blocks!).
// - Zero-allocation stack packet builder + 64 KB recv buffer + 512 KB SO_RCVBUF/SO_SNDBUF + SO_KEEPALIVE.
// - Live physical uplink failover (update_uplink) + auto-refresh & retry on WSA 10049/10051/10065.
// - Process exclusion support, concurrency caps, rate-limited error logging, and live TX/RX telemetry.

#ifdef _WIN32

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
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
#include "process_excluder.hpp"
#include "trace_logger.hpp"
#include "windivert_global.hpp"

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

struct TunStats {
    std::atomic<uint64_t> tx_bytes{0};
    std::atomic<uint64_t> rx_bytes{0};
    std::atomic<uint64_t> total_conns{0};
    void reset() { tx_bytes = 0; rx_bytes = 0; total_conns = 0; }
};

class WintunTunRouter {
public:
    using SendPktFn       = std::function<bool(const uint8_t*, size_t)>;
    using UplinkRefreshFn = std::function<void()>;

    static constexpr size_t MAX_TCP_SESSIONS = 2048;
    static constexpr int    MAX_DOH_INFLIGHT = 128;
    static constexpr size_t MAX_UDP_SESSIONS = 512;
    static constexpr size_t RECV_BUF_SIZE    = 65536;
    static constexpr int    SOCK_BUF_SIZE    = 524288;
    static constexpr uint8_t OUR_WSCALE      = 7;      // 128x scale -> ~8 MB receive window

    ~WintunTunRouter() { stop(); }

    void start(const AppConfig& cfg, const std::string& phys_ip, uint32_t phys_ifidx,
               SendPktFn send_fn, UplinkRefreshFn refresh_cb = nullptr) {
        stop();
        cfg_ = cfg;
        {
            std::lock_guard<std::mutex> lk(uplink_mu_);
            phys_ip_    = phys_ip;
            phys_ifidx_ = phys_ifidx;
        }
        send_fn_           = std::move(send_fn);
        uplink_refresh_cb_ = std::move(refresh_cb);
        stats_.reset();
        dns_ = std::make_unique<EncryptedDnsResolver>(
            cfg.doh_primary, cfg.doh_fallback, cfg.strict_encrypted_dns,
            static_cast<size_t>(std::max(cfg.dns_cache_size, 4096)));
        running_ = true;
        reaper_thread_ = std::thread(&WintunTunRouter::reaper_loop, this);
        log_info("TUN-DPI", "Global Wintun L3 TUN-to-Winsock DPI Router ACTIVE (phys_if=" +
                            std::to_string(phys_ifidx) + ", phys_ip=" + phys_ip +
                            ", frag=" + std::to_string(cfg_.fragment_size) +
                            "B, WScale=7, DoH=ON, QUIC_block=ON)");
    }

    void set_uplink_mtu(uint32_t uplink_mtu, bool is_mobile_tether) {
        // v4.8.1: Clamp MSS to 1240 (MTU=1280 safe 464XLAT/RNDIS floor) on mobile tethering or low-MTU links,
        // and to min(uplink_mtu - 40, 1420) on Wi-Fi/Ethernet to prevent PMTUD blackholes!
        size_t mss = 1240;
        if (!is_mobile_tether && uplink_mtu >= 1460) {
            mss = std::min<size_t>(static_cast<size_t>(uplink_mtu) - 40u, 1420u);
        } else if (uplink_mtu >= 1280) {
            mss = std::min<size_t>(static_cast<size_t>(uplink_mtu) - 40u, 1240u);
        }
        tun_mss_.store(mss, std::memory_order_relaxed);
    }

    // Live atomic physical uplink update called by UplinkMonitor on NIC/DHCP change
    void update_uplink(uint32_t new_phys_ifidx, const std::string& new_phys_ip,
                       uint32_t uplink_mtu = 1500, bool is_mobile_tether = false) {
        {
            std::lock_guard<std::mutex> lk(uplink_mu_);
            phys_ifidx_ = new_phys_ifidx;
            phys_ip_    = new_phys_ip;
        }
        set_uplink_mtu(uplink_mtu, is_mobile_tether);
        if (dns_) dns_->reset_connections();
        log_info("TUN-DPI", "Live uplink updated -> phys_if=" + std::to_string(new_phys_ifidx) +
                            " phys_ip=" + (new_phys_ip.empty() ? "auto" : new_phys_ip) +
                            " mss=" + std::to_string(tun_mss_.load()) +
                            (is_mobile_tether ? " (mobile/RNDIS)" : ""));
    }

    const TunStats& stats() const { return stats_; }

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
        if (!running_.load(std::memory_order_relaxed) || len < 20) return;
        if ((pkt[0] >> 4) != 4) return;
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
    static constexpr size_t  TUN_MSS_MAX = 1460;

    struct UnackedSeg {
        uint32_t seq = 0;
        uint8_t  flags = 0;
        std::vector<uint8_t> data;
        std::chrono::steady_clock::time_point sent_at;
        int retries = 0;
    };

    struct TcpSession {
        FlowKey key{};
        uint64_t cid = 0;
        SOCKET sock = INVALID_SOCKET;
        HANDLE tx_event = nullptr;
        std::atomic<bool> alive{true};
        std::atomic<bool> connected{false};
        std::atomic<bool> client_fin{false};
        std::atomic<bool> server_fin{false};
        bool bypass_dpi = false;

        std::mutex mu;
        std::condition_variable cv;
        uint32_t client_next_seq = 0;
        uint32_t my_seq = 0;
        uint32_t peer_ack = 0;
        uint32_t peer_wnd = 65535;
        uint8_t  client_wscale = 0;
        bool     wscale_enabled = false;
        uint16_t ip_id = 1;

        bool first_tx_done = false;
        bool client_fin_sent_to_up = false;
        std::vector<uint8_t> pending_tx;
        std::map<uint32_t, std::vector<uint8_t>> ooo_buf;
        std::deque<UnackedSeg> unacked;
        int dup_ack_count = 0;
        std::chrono::steady_clock::time_point last_active = std::chrono::steady_clock::now();

        ~TcpSession() {
            if (tx_event) { CloseHandle(tx_event); tx_event = nullptr; }
        }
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

    static bool is_stale_uplink_wsa(int wsa) {
        return wsa == WSAEADDRNOTAVAIL || wsa == WSAENETUNREACH || wsa == WSAEHOSTUNREACH || wsa == WSAENETDOWN;
    }

    static void tune_socket(SOCKET s) {
        int yes = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&yes), sizeof(yes));
        setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&yes), sizeof(yes));
        int buf_sz = SOCK_BUF_SIZE;
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&buf_sz), sizeof(buf_sz));
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&buf_sz), sizeof(buf_sz));
    }

    bool bind_physical_socket(SOCKET s, int& out_wsa) {
        uint32_t ifidx = 0;
        std::string pip;
        {
            std::lock_guard<std::mutex> lk(uplink_mu_);
            ifidx = phys_ifidx_;
            pip   = phys_ip_;
        }
        if (ifidx != 0) {
            DWORD if_net = htonl(ifidx);
            setsockopt(s, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<const char*>(&if_net), sizeof(if_net));
        }
        if (!pip.empty() && pip != "auto") {
            sockaddr_in loc{};
            loc.sin_family = AF_INET;
            if (inet_pton(AF_INET, pip.c_str(), &loc.sin_addr) == 1) {
                if (bind(s, reinterpret_cast<sockaddr*>(&loc), sizeof(loc)) == SOCKET_ERROR) {
                    out_wsa = WSAGetLastError();
                    return false;
                }
            }
        }
        return true;
    }

    void log_connect_warn_ratelimited(uint64_t cid, uint32_t dst_ip, uint16_t dst_port, int wsa) {
        auto now = std::chrono::steady_clock::now();
        bool emit = false;
        uint32_t suppressed = 0;
        {
            std::lock_guard<std::mutex> lk(warn_mu_);
            if (std::chrono::duration_cast<std::chrono::seconds>(now - warn_window_start_).count() >= 60) {
                suppressed = warn_suppressed_;
                warn_window_start_ = now;
                warn_count_in_window_ = 0;
                warn_suppressed_ = 0;
            }
            if (warn_count_in_window_ < 15) {
                ++warn_count_in_window_;
                emit = true;
            } else {
                ++warn_suppressed_;
            }
        }
        if (emit) {
            std::string extra = suppressed > 0 ? (" (suppressed " + std::to_string(suppressed) + " repeats)") : "";
            log_warn("TUN-DPI", "[conn=" + std::to_string(cid) + "] connect(" + ip_to_str(dst_ip) + ":" +
                                std::to_string(dst_port) + ") failed wsa=" + std::to_string(wsa) + extra);
        }
    }

    // Parse client WScale option (Kind=3, Len=3) from TCP SYN options
    static void parse_syn_options(const uint8_t* tcp, size_t tcp_hlen, uint8_t& out_wscale, bool& out_has_wscale) {
        out_wscale = 0;
        out_has_wscale = false;
        size_t pos = 20;
        while (pos < tcp_hlen) {
            uint8_t kind = tcp[pos];
            if (kind == 0) break;             // EOL
            if (kind == 1) { ++pos; continue; } // NOP
            if (pos + 1 >= tcp_hlen) break;
            uint8_t olen = tcp[pos + 1];
            if (olen < 2 || pos + olen > tcp_hlen) break;
            if (kind == 3 && olen == 3) {
                out_wscale = std::min<uint8_t>(tcp[pos + 2], 14);
                out_has_wscale = true;
            }
            pos += olen;
        }
    }

    // Zero-allocation stack packet injection (MSS + optional WScale=7 on SYN+ACK)
    void inject_tcp_packet(const FlowKey& k, uint32_t seq, uint32_t ack, uint8_t flags,
                           uint16_t wnd, uint16_t ip_id, const uint8_t* payload, size_t plen,
                           bool include_syn_opts = false, bool advertise_wscale = false) {
        size_t tcp_hlen = include_syn_opts ? (advertise_wscale ? 28 : 24) : 20;
        size_t tot_len = 20 + tcp_hlen + plen;
        if (tot_len > 1600) return;
        uint8_t pkt[1600];
        std::memset(pkt, 0, 20 + tcp_hlen);

        pkt[0] = 0x45;
        pkt[2] = static_cast<uint8_t>((tot_len >> 8) & 0xFF);
        pkt[3] = static_cast<uint8_t>(tot_len & 0xFF);
        pkt[4] = static_cast<uint8_t>((ip_id >> 8) & 0xFF);
        pkt[5] = static_cast<uint8_t>(ip_id & 0xFF);
        pkt[6] = 0x40;
        pkt[8] = 64;
        pkt[9] = 6;
        std::memcpy(pkt + 12, &k.dst_ip, 4);
        std::memcpy(pkt + 16, &k.src_ip, 4);

        uint16_t sp = htons(k.dst_port);
        uint16_t dp = htons(k.src_port);
        uint32_t seq_n = htonl(seq);
        uint32_t ack_n = htonl(ack);
        uint16_t wnd_n = htons(wnd);
        std::memcpy(pkt + 20, &sp, 2);
        std::memcpy(pkt + 22, &dp, 2);
        std::memcpy(pkt + 24, &seq_n, 4);
        std::memcpy(pkt + 28, &ack_n, 4);
        pkt[32] = static_cast<uint8_t>((tcp_hlen / 4) << 4);
        pkt[33] = flags;
        std::memcpy(pkt + 34, &wnd_n, 2);

        if (include_syn_opts) {
            size_t adv_mss = tun_mss_.load(std::memory_order_relaxed);
            pkt[40] = 0x02; pkt[41] = 0x04;
            pkt[42] = static_cast<uint8_t>((adv_mss >> 8) & 0xFF);
            pkt[43] = static_cast<uint8_t>(adv_mss & 0xFF);
            if (advertise_wscale) {
                pkt[44] = 0x01;              // NOP
                pkt[45] = 0x03;              // WScale option
                pkt[46] = 0x03;              // Len = 3
                pkt[47] = OUR_WSCALE;        // Shift = 7 (128x -> ~8 MB window)
            }
        }
        if (plen > 0 && payload) {
            std::memcpy(pkt + 20 + tcp_hlen, payload, plen);
        }

        recalc_ipv4_tcp_checksums(pkt, tot_len);
        if (send_fn_) send_fn_(pkt, tot_len);
    }

    static void close_tcp_session_locked(const std::shared_ptr<TcpSession>& s) {
        if (!s) return;
        s->alive = false;
        if (s->tx_event) SetEvent(s->tx_event);
        if (s->sock != INVALID_SOCKET) {
            shutdown(s->sock, SD_BOTH);
            closesocket(s->sock);
            s->sock = INVALID_SOCKET;
        }
        s->cv.notify_all();
    }

    bool send_all_nonblocking(SOCKET s, const uint8_t* data, size_t len, const std::shared_ptr<TcpSession>& sess) {
        size_t off = 0;
        while (off < len && running_.load(std::memory_order_relaxed) && sess->alive.load(std::memory_order_relaxed)) {
            int n = send(s, reinterpret_cast<const char*>(data + off), static_cast<int>(len - off), 0);
            if (n > 0) {
                off += static_cast<size_t>(n);
                stats_.tx_bytes.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
                continue;
            }
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK) {
                WSAPOLLFD pfd{};
                pfd.fd = s;
                pfd.events = POLLOUT;
                int pr = WSAPoll(&pfd, 1, 250);
                if (pr < 0) return false;
                continue;
            }
            return false;
        }
        return off == len;
    }

    bool drain_pending_tx_on_worker(const std::shared_ptr<TcpSession>& s, SOCKET up) {
        std::vector<uint8_t> to_send;
        bool is_first = false;
        bool send_fin = false;
        {
            std::lock_guard<std::mutex> lk(s->mu);
            if (!s->pending_tx.empty()) {
                if (!s->first_tx_done) {
                    // Brief coalesce if a post-quantum ClientHello spans 2 segments (<2ms on Wintun ring)
                    if (!s->client_fin.load() &&
                        DpiEngine::is_tls_client_hello(s->pending_tx.data(), s->pending_tx.size())) {
                        uint16_t rec_len = (uint16_t(s->pending_tx[3]) << 8) | s->pending_tx[4];
                        size_t full_len = 5 + size_t(rec_len);
                        if (full_len <= 4096 && s->pending_tx.size() < full_len) {
                            return true;  // Wait briefly for remaining ClientHello bytes
                        }
                    }
                    s->first_tx_done = true;
                    is_first = true;
                }
                to_send.swap(s->pending_tx);
            }
            if (s->client_fin.load() && s->pending_tx.empty() && !s->client_fin_sent_to_up) {
                s->client_fin_sent_to_up = true;
                send_fin = true;
            }
        }

        if (!to_send.empty()) {
            if (is_first && cfg_.dpi_enabled && !s->bypass_dpi &&
                (s->key.dst_port == 443 || s->key.dst_port == 80 ||
                 DpiEngine::is_tls_client_hello(to_send.data(), to_send.size()) ||
                 DpiEngine::is_http_request(to_send.data(), to_send.size()))) {
                auto frags = DpiEngine::build_fragments(
                    to_send.data(), to_send.size(), cfg_.dpi_enabled,
                    cfg_.fragment_size, cfg_.tls_records, cfg_.sni_midpoint_split);
                for (size_t i = 0; i < frags.size(); ++i) {
                    if (!send_all_nonblocking(up, frags[i].data(), frags[i].size(), s)) {
                        s->alive = false;
                        return false;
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
                if (!send_all_nonblocking(up, to_send.data(), to_send.size(), s)) {
                    s->alive = false;
                    return false;
                }
            }
        }
        if (send_fin) {
            shutdown(up, SD_SEND);
        }
        return true;
    }

    SOCKET connect_upstream_once(const FlowKey& k, bool bind_uplink, int& out_wsa) {
        out_wsa = 0;
        SOCKET up = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (up == INVALID_SOCKET) { out_wsa = WSAGetLastError(); return INVALID_SOCKET; }
        tune_socket(up);
        DWORD tv = 10000;
        setsockopt(up, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
        setsockopt(up, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
        if (bind_uplink && !bind_physical_socket(up, out_wsa)) {
            closesocket(up);
            return INVALID_SOCKET;
        }
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(k.dst_port);
        std::memcpy(&dst.sin_addr, &k.dst_ip, 4);
        if (connect(up, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == SOCKET_ERROR) {
            out_wsa = WSAGetLastError();
            closesocket(up);
            return INVALID_SOCKET;
        }
        DWORD zero_tv = 0;
        setsockopt(up, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&zero_tv), sizeof(zero_tv));
        setsockopt(up, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&zero_tv), sizeof(zero_tv));
        return up;
    }

    // v4.8.1: Handle Windows TCP/53 DNS fallback to virtual TUN DNS IP (e.g. 10.77.0.2:53) via DoH!
    void run_tcp_dns_doh_worker(std::shared_ptr<TcpSession> s) {
        {
            std::lock_guard<std::mutex> lk(s->mu);
            s->connected = true;
            uint32_t syn_seq = s->my_seq;
            s->my_seq += 1;
            s->peer_ack = syn_seq;
            inject_tcp_packet(s->key, syn_seq, s->client_next_seq, TCP_SYN | TCP_ACK, 65535,
                              ++s->ip_id, nullptr, 0, true, s->wscale_enabled);
        }
        std::vector<uint8_t> req_buf;
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(4000);
        while (running_.load(std::memory_order_relaxed) && s->alive.load(std::memory_order_relaxed)) {
            if (std::chrono::steady_clock::now() >= deadline) break;
            WaitForSingleObject(s->tx_event, 100);
            if (!running_.load(std::memory_order_relaxed) || !s->alive.load(std::memory_order_relaxed)) break;
            {
                std::lock_guard<std::mutex> lk(s->mu);
                ResetEvent(s->tx_event);
                if (!s->pending_tx.empty()) {
                    req_buf.insert(req_buf.end(), s->pending_tx.begin(), s->pending_tx.end());
                    s->pending_tx.clear();
                }
            }
            if (req_buf.size() >= 2) {
                uint16_t dns_len = (uint16_t(req_buf[0]) << 8) | req_buf[1];
                if (dns_len >= 12 && req_buf.size() >= static_cast<size_t>(dns_len) + 2u) {
                    std::vector<uint8_t> query(req_buf.begin() + 2, req_buf.begin() + 2 + dns_len);
                    std::vector<uint8_t> resp = dns_ ? dns_->resolve_wire_doh(query, s->cid) : std::vector<uint8_t>{};
                    if (!resp.empty()) {
                        std::vector<uint8_t> framed;
                        framed.reserve(2 + resp.size());
                        framed.push_back(static_cast<uint8_t>((resp.size() >> 8) & 0xFF));
                        framed.push_back(static_cast<uint8_t>(resp.size() & 0xFF));
                        framed.insert(framed.end(), resp.begin(), resp.end());
                        size_t mss = tun_mss_.load(std::memory_order_relaxed);
                        size_t off = 0;
                        while (off < framed.size()) {
                            size_t chunk = std::min(mss, framed.size() - off);
                            uint32_t seg_seq = 0, ack_val = 0;
                            uint16_t id_val = 0;
                            {
                                std::lock_guard<std::mutex> lk(s->mu);
                                seg_seq = s->my_seq;
                                s->my_seq += static_cast<uint32_t>(chunk);
                                ack_val = s->client_next_seq;
                                id_val = ++s->ip_id;
                            }
                            inject_tcp_packet(s->key, seg_seq, ack_val, TCP_ACK | TCP_PSH, 65535,
                                              id_val, framed.data() + off, chunk);
                            off += chunk;
                        }
                    }
                    break;
                }
            }
        }
        if (running_.load() && s->alive.load()) {
            std::lock_guard<std::mutex> lk(s->mu);
            s->server_fin = true;
            uint32_t fin_seq = s->my_seq;
            s->my_seq += 1;
            inject_tcp_packet(s->key, fin_seq, s->client_next_seq, TCP_FIN | TCP_ACK, 65535, ++s->ip_id, nullptr, 0);
        }
        remove_tcp_session(s->key);
    }

    void retransmit_oldest_if_expired(const std::shared_ptr<TcpSession>& s) {
        std::vector<uint8_t> payload_copy;
        uint32_t seg_seq = 0, ack_val = 0;
        uint16_t id_val = 0;
        uint8_t flg = 0;
        bool do_retx = false;
        {
            std::lock_guard<std::mutex> lk(s->mu);
            if (!s->unacked.empty()) {
                auto& front = s->unacked.front();
                auto now = std::chrono::steady_clock::now();
                int rto_ms = std::min(2000, 250 << std::min(front.retries, 3));
                if (now - front.sent_at >= std::chrono::milliseconds(rto_ms)) {
                    if (front.retries >= 8) {
                        s->alive = false;
                        return;
                    }
                    front.retries++;
                    front.sent_at = now;
                    seg_seq = front.seq;
                    flg = front.flags;
                    payload_copy = front.data;
                    ack_val = s->client_next_seq;
                    id_val = ++s->ip_id;
                    do_retx = true;
                }
            }
        }
        if (do_retx && !payload_copy.empty()) {
            inject_tcp_packet(s->key, seg_seq, ack_val, flg, 65535, id_val, payload_copy.data(), payload_copy.size());
        }
    }

    void run_tcp_upstream_worker(std::shared_ptr<TcpSession> s) {
        struct Guard { std::atomic<int>& c; ~Guard() { c.fetch_sub(1); } } g{inflight_workers_};

        // v4.8.1: Intercept TCP/53 DNS fallback (eliminates 10s wsa=10060 timeouts to 10.77.0.2:53!)
        if (s->key.dst_port == 53 && cfg_.dns_mode == "doh" && dns_) {
            run_tcp_dns_doh_worker(s);
            return;
        }

        // Check per-process exclusion if any exclusions exist
        if (ProcessExcluder::instance().excluded_count() > 0) {
            std::string proc = ProcessExcluder::resolve_client_process_name(
                s->key.src_ip, s->key.src_port, s->key.dst_port);
            if (!proc.empty() && ProcessExcluder::instance().is_excluded(proc)) {
                s->bypass_dpi = true;
                log_info("EXCLUDE", "[TUN conn=" + std::to_string(s->cid) + "] Excluded process '" + proc + "' -> bypassing DPI");
            }
        }

        int wsa = 0;
        SOCKET up = connect_upstream_once(s->key, true, wsa);
        if (up == INVALID_SOCKET && is_stale_uplink_wsa(wsa) && running_.load() && s->alive.load()) {
            if (uplink_refresh_cb_) uplink_refresh_cb_();
            up = connect_upstream_once(s->key, true, wsa);
            if (up == INVALID_SOCKET && wsa == WSAEADDRNOTAVAIL) {
                up = connect_upstream_once(s->key, false, wsa);
            }
        }

        if (up == INVALID_SOCKET || !running_.load() || !s->alive.load()) {
            if (up != INVALID_SOCKET) closesocket(up);
            if (running_.load() && s->alive.load()) {
                log_connect_warn_ratelimited(s->cid, s->key.dst_ip, s->key.dst_port, wsa);
                inject_tcp_packet(s->key, s->my_seq, s->client_next_seq, TCP_RST | TCP_ACK, 0, ++s->ip_id, nullptr, 0);
            }
            remove_tcp_session(s->key);
            return;
        }

        // Switch socket to non-blocking + WSAEventSelect for full-duplex zero-stall event-driven I/O!
        WSAEVENT sock_ev = WSACreateEvent();
        if (sock_ev == WSA_INVALID_EVENT || WSAEventSelect(up, sock_ev, FD_READ | FD_CLOSE) == SOCKET_ERROR) {
            if (sock_ev != WSA_INVALID_EVENT) WSACloseEvent(sock_ev);
            closesocket(up);
            inject_tcp_packet(s->key, s->my_seq, s->client_next_seq, TCP_RST | TCP_ACK, 0, ++s->ip_id, nullptr, 0);
            remove_tcp_session(s->key);
            return;
        }

        {
            std::lock_guard<std::mutex> lk(s->mu);
            s->sock = up;
            s->connected = true;
            uint32_t syn_seq = s->my_seq;
            s->my_seq += 1;
            s->peer_ack = syn_seq;
            inject_tcp_packet(s->key, syn_seq, s->client_next_seq, TCP_SYN | TCP_ACK, 65535,
                              ++s->ip_id, nullptr, 0, true, s->wscale_enabled);
        }

        std::vector<uint8_t> buf(RECV_BUF_SIZE);
        bool logged_first_rx = false;
        HANDLE events[2] = {sock_ev, s->tx_event};

        while (running_.load(std::memory_order_relaxed) && s->alive.load(std::memory_order_relaxed)) {
            DWORD wr = WSAWaitForMultipleEvents(2, events, FALSE, 500, FALSE);
            if (!running_.load(std::memory_order_relaxed) || !s->alive.load(std::memory_order_relaxed)) break;

            // 1. Drain any pending Client -> Upstream TX (decoupled from Wintun drain_loop!)
            if (wr == WSA_WAIT_EVENT_0 + 1) {
                ResetEvent(s->tx_event);
                if (!drain_pending_tx_on_worker(s, up)) break;
            }

            // 2. Drain any ready Upstream -> Client RX
            if (wr == WSA_WAIT_EVENT_0) {
                WSANETWORKEVENTS ne{};
                if (WSAEnumNetworkEvents(up, sock_ev, &ne) == SOCKET_ERROR) break;
                if (ne.lNetworkEvents & FD_READ) {
                    bool closed = false;
                    while (running_.load(std::memory_order_relaxed) && s->alive.load(std::memory_order_relaxed)) {
                        int n = recv(up, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
                        if (n > 0) {
                            stats_.rx_bytes.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
                            if (!logged_first_rx && (s->key.dst_port == 443 || s->key.dst_port == 80)) {
                                logged_first_rx = true;
                                TraceLogger::instance().trace_io("TUN-DPI", s->cid, "UP_RX", static_cast<size_t>(n),
                                                                 "dst=" + ip_to_str(s->key.dst_ip) + ":" + std::to_string(s->key.dst_port),
                                                                 buf.data(), static_cast<size_t>(n));
                            }
                            size_t mss = tun_mss_.load(std::memory_order_relaxed);
                            size_t off = 0;
                            while (off < static_cast<size_t>(n) && running_.load(std::memory_order_relaxed) && s->alive.load(std::memory_order_relaxed)) {
                                size_t chunk = std::min(mss, static_cast<size_t>(n) - off);
                                uint32_t seg_seq = 0, ack_val = 0;
                                uint16_t id_val = 0;
                                uint8_t flg = TCP_ACK | ((off + chunk == static_cast<size_t>(n)) ? TCP_PSH : 0);
                                bool window_ready = false;
                                {
                                    std::unique_lock<std::mutex> lk(s->mu);
                                    s->last_active = std::chrono::steady_clock::now();
                                    window_ready = s->cv.wait_for(lk, std::chrono::milliseconds(200), [&]() {
                                        if (!s->alive.load(std::memory_order_relaxed) || !running_.load(std::memory_order_relaxed)) return true;
                                        uint32_t inflight = s->my_seq - s->peer_ack;
                                        uint32_t win = std::max<uint32_t>(s->peer_wnd, static_cast<uint32_t>(mss * 4));
                                        return (inflight + chunk <= win);
                                    });
                                    if (!s->alive.load(std::memory_order_relaxed) || !running_.load(std::memory_order_relaxed)) break;
                                    if (window_ready) {
                                        seg_seq = s->my_seq;
                                        s->my_seq += static_cast<uint32_t>(chunk);
                                        ack_val = s->client_next_seq;
                                        id_val = ++s->ip_id;
                                        if (s->unacked.size() < 512) {
                                            s->unacked.push_back(UnackedSeg{
                                                seg_seq, flg,
                                                std::vector<uint8_t>(buf.data() + off, buf.data() + off + chunk),
                                                std::chrono::steady_clock::now(), 0
                                            });
                                        }
                                    }
                                }
                                if (!window_ready) {
                                    retransmit_oldest_if_expired(s);
                                    continue;
                                }
                                inject_tcp_packet(s->key, seg_seq, ack_val, flg, 65535, id_val, buf.data() + off, chunk);
                                off += chunk;
                            }
                        } else if (n == 0) {
                            closed = true;
                            break;
                        } else {
                            int err = WSAGetLastError();
                            if (err == WSAEWOULDBLOCK) break;
                            closed = true;
                            break;
                        }
                    }
                    if (closed) break;
                }
                if (ne.lNetworkEvents & FD_CLOSE) break;
            }

            // Also drain any TX that arrived while we were injecting RX
            if (WaitForSingleObject(s->tx_event, 0) == WAIT_OBJECT_0) {
                ResetEvent(s->tx_event);
                if (!drain_pending_tx_on_worker(s, up)) break;
            }

            // v4.8.1: Check RTO for any unacked segment dropped on the Wintun ring
            if (wr == WSA_WAIT_TIMEOUT) {
                retransmit_oldest_if_expired(s);
            }
        }

        WSACloseEvent(sock_ev);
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
            close_tcp_session_locked(s);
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
                if (tcp_sessions_.find(key) != tcp_sessions_.end()) return;
                if (tcp_sessions_.size() >= MAX_TCP_SESSIONS) return;
                s = std::make_shared<TcpSession>();
                s->key = key;
                s->cid = ++conn_seq_;
                s->tx_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
                s->client_next_seq = seq + 1;
                s->my_seq = 0x10000000u + static_cast<uint32_t>(s->cid * 65537u);
                parse_syn_options(tcp, tcp_hlen, s->client_wscale, s->wscale_enabled);
                s->peer_wnd = std::max<uint32_t>(wnd, 16384);
                tcp_sessions_[key] = s;
            }
            stats_.total_conns.fetch_add(1, std::memory_order_relaxed);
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

        bool signal_tx = false;
        bool send_ack = false;
        uint32_t my_seq_snap = 0, ack_snap = 0;
        uint16_t id_snap = 0;
        bool fast_retx = false;
        uint32_t retx_seq = 0, retx_ack = 0;
        uint16_t retx_id = 0;
        uint8_t  retx_flg = 0;
        std::vector<uint8_t> retx_data;

        {
            std::lock_guard<std::mutex> lk(s->mu);
            s->last_active = std::chrono::steady_clock::now();
            if (flags & TCP_ACK) {
                int32_t ack_adv = static_cast<int32_t>(ack - s->peer_ack);
                if (ack_adv > 0) {
                    s->peer_ack = ack;
                    s->dup_ack_count = 0;
                    while (!s->unacked.empty()) {
                        const auto& front = s->unacked.front();
                        uint32_t seg_end = front.seq + static_cast<uint32_t>(front.data.size());
                        if (static_cast<int32_t>(ack - seg_end) >= 0) {
                            s->unacked.pop_front();
                        } else {
                            break;
                        }
                    }
                } else if (ack_adv == 0 && plen == 0 && !(flags & TCP_FIN) && !s->unacked.empty()) {
                    s->dup_ack_count++;
                    if (s->dup_ack_count == 3) {
                        auto& front = s->unacked.front();
                        front.sent_at = std::chrono::steady_clock::now();
                        retx_seq = front.seq;
                        retx_flg = front.flags;
                        retx_data = front.data;
                        retx_ack = s->client_next_seq;
                        retx_id = ++s->ip_id;
                        fast_retx = true;
                    }
                }
                uint32_t scaled_wnd = s->wscale_enabled
                    ? (static_cast<uint32_t>(wnd) << s->client_wscale)
                    : static_cast<uint32_t>(wnd);
                s->peer_wnd = std::max<uint32_t>(scaled_wnd, 16384);
                s->cv.notify_all();
            }

            if (plen > 0) {
                int32_t diff = static_cast<int32_t>(seq - s->client_next_seq);
                if (diff == 0) {
                    s->pending_tx.insert(s->pending_tx.end(), payload, payload + plen);
                    s->client_next_seq += static_cast<uint32_t>(plen);
                    while (!s->ooo_buf.empty()) {
                        auto it = s->ooo_buf.find(s->client_next_seq);
                        if (it == s->ooo_buf.end()) break;
                        s->pending_tx.insert(s->pending_tx.end(), it->second.begin(), it->second.end());
                        s->client_next_seq += static_cast<uint32_t>(it->second.size());
                        s->ooo_buf.erase(it);
                    }
                    signal_tx = true;
                    send_ack = true;
                } else if (diff < 0) {
                    uint32_t skip = static_cast<uint32_t>(-diff);
                    if (plen > skip) {
                        s->pending_tx.insert(s->pending_tx.end(), payload + skip, payload + plen);
                        s->client_next_seq += static_cast<uint32_t>(plen - skip);
                        signal_tx = true;
                    }
                    send_ack = true;
                } else if (s->ooo_buf.size() < 128) {
                    s->ooo_buf[seq] = std::vector<uint8_t>(payload, payload + plen);
                    send_ack = true;
                }
            }

            if (flags & TCP_FIN) {
                int32_t fin_diff = static_cast<int32_t>((seq + static_cast<uint32_t>(plen)) - s->client_next_seq);
                if (fin_diff == 0) {
                    s->client_next_seq += 1;
                    s->client_fin = true;
                    signal_tx = true;
                    send_ack = true;
                }
            }

            if (send_ack) {
                my_seq_snap = s->my_seq;
                ack_snap = s->client_next_seq;
                id_snap = ++s->ip_id;
            }
        }

        if (fast_retx && !retx_data.empty()) {
            inject_tcp_packet(key, retx_seq, retx_ack, retx_flg, 65535, retx_id, retx_data.data(), retx_data.size());
        }
        if (send_ack) {
            inject_tcp_packet(key, my_seq_snap, ack_snap, TCP_ACK, 65535, id_snap, nullptr, 0);
        }
        // NEVER block drain_loop! Just signal the session's TX event in <1 microsecond!
        if (signal_tx && s->tx_event) {
            SetEvent(s->tx_event);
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

        // 1. Drop UDP/443 (QUIC / HTTP3) so browsers use TCP/443 through DPI engine
        if (key.dst_port == 443) return;

        // 2. Intercept UDP/53 -> Pooled HTTP/2 DoH with in-flight coalescing + concurrency cap
        if (key.dst_port == 53 && cfg_.dns_mode == "doh" && dns_ && plen >= 12) {
            if (inflight_doh_.load(std::memory_order_relaxed) >= MAX_DOH_INFLIGHT) return;
            std::vector<uint8_t> query(payload, payload + plen);
            uint64_t req_id = ++dns_seq_;
            inflight_doh_.fetch_add(1, std::memory_order_relaxed);
            inflight_workers_.fetch_add(1, std::memory_order_relaxed);
            std::thread([this, key, query = std::move(query), req_id]() {
                struct Guard {
                    std::atomic<int>& w;
                    std::atomic<int>& d;
                    ~Guard() { d.fetch_sub(1, std::memory_order_relaxed); w.fetch_sub(1, std::memory_order_relaxed); }
                } g{inflight_workers_, inflight_doh_};
                if (!running_.load() || !dns_) return;
                auto resp = dns_->resolve_wire_doh(query, req_id);
                if (resp.size() >= 12 && (28 + resp.size()) <= 1472 && running_.load()) {
                    inject_udp_packet(key, resp.data(), resp.size(), static_cast<uint16_t>(req_id & 0xFFFF));
                }
            }).detach();
            return;
        }

        // 3. General UDP forwarding via live physical NIC
        std::shared_ptr<UdpSession> u;
        bool is_new = false;
        {
            std::lock_guard<std::mutex> lk(udp_mu_);
            auto it = udp_sessions_.find(key);
            if (it != udp_sessions_.end()) {
                u = it->second;
                u->last_active = std::chrono::steady_clock::now();
            } else if (udp_sessions_.size() < MAX_UDP_SESSIONS) {
                SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
                if (s == INVALID_SOCKET) return;
                int wsa = 0;
                if (!bind_physical_socket(s, wsa) && is_stale_uplink_wsa(wsa)) {
                    if (uplink_refresh_cb_) uplink_refresh_cb_();
                    bind_physical_socket(s, wsa);
                }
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
                uint8_t rbuf[2048];
                uint16_t uid = 1;
                while (running_.load() && u->alive.load()) {
                    int n = recv(u->sock, reinterpret_cast<char*>(rbuf), sizeof(rbuf), 0);
                    if (n <= 0) break;
                    u->last_active = std::chrono::steady_clock::now();
                    if (static_cast<size_t>(n) + 28 <= 1500) {
                        inject_udp_packet(u->key, rbuf, static_cast<size_t>(n), ++uid);
                    }
                }
            }).detach();
        }
    }

    void inject_udp_packet(const FlowKey& k, const uint8_t* payload, size_t plen, uint16_t ip_id) {
        size_t tot_len = 28 + plen;
        if (tot_len > 1600) return;
        uint8_t pkt[1600];
        std::memset(pkt, 0, 28);
        pkt[0] = 0x45;
        pkt[2] = static_cast<uint8_t>((tot_len >> 8) & 0xFF);
        pkt[3] = static_cast<uint8_t>(tot_len & 0xFF);
        pkt[4] = static_cast<uint8_t>((ip_id >> 8) & 0xFF);
        pkt[5] = static_cast<uint8_t>(ip_id & 0xFF);
        pkt[8] = 64;
        pkt[9] = 17;
        std::memcpy(pkt + 12, &k.dst_ip, 4);
        std::memcpy(pkt + 16, &k.src_ip, 4);
        uint16_t sp = htons(k.dst_port);
        uint16_t dp = htons(k.src_port);
        uint16_t ulen = htons(static_cast<uint16_t>(8 + plen));
        std::memcpy(pkt + 20, &sp, 2);
        std::memcpy(pkt + 22, &dp, 2);
        std::memcpy(pkt + 24, &ulen, 2);
        std::memcpy(pkt + 28, payload, plen);
        recalc_ipv4_udp_checksums(pkt, tot_len);
        if (send_fn_) send_fn_(pkt, tot_len);
    }

    void reaper_loop() {
        int udp_to = std::clamp(cfg_.adapter_udp_timeout, 15, 300);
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
                        std::chrono::duration_cast<std::chrono::seconds>(now - u->last_active).count() > udp_to) {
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
    std::mutex uplink_mu_;
    std::string phys_ip_;
    uint32_t phys_ifidx_ = 0;
    SendPktFn send_fn_;
    UplinkRefreshFn uplink_refresh_cb_;
    std::unique_ptr<EncryptedDnsResolver> dns_;
    TunStats stats_;

    std::mutex warn_mu_;
    std::chrono::steady_clock::time_point warn_window_start_ = std::chrono::steady_clock::now();
    uint32_t warn_count_in_window_ = 0;
    uint32_t warn_suppressed_ = 0;

    std::atomic<bool> running_{false};
    std::atomic<uint64_t> conn_seq_{0};
    std::atomic<uint64_t> dns_seq_{0};
    std::atomic<size_t> tun_mss_{1240};
    std::atomic<int> inflight_workers_{0};
    std::atomic<int> inflight_doh_{0};

    std::mutex tcp_mu_;
    std::unordered_map<FlowKey, std::shared_ptr<TcpSession>, FlowKeyHash> tcp_sessions_;
    std::mutex udp_mu_;
    std::unordered_map<FlowKey, std::shared_ptr<UdpSession>, FlowKeyHash> udp_sessions_;
    std::thread reaper_thread_;
};

}  // namespace sgr
#endif
