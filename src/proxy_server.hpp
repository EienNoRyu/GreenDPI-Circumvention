#pragma once
// proxy_server.hpp — High-Speed Self-Healing GreenTunnel v3 Engine (HTTP/HTTPS + SOCKS5 + SOCKS4a, v4.8.0).
// - Dynamic physical uplink updates (update_uplink) + automatic refresh & retry on WSA 10049/10051/10065.
// - 64 KB relay buffers + 512 KB SO_RCVBUF/SO_SNDBUF + TCP_NODELAY + SO_KEEPALIVE (unthrottled throughput).
// - Active socket tracking for <500ms clean shutdown (zero NSSM force-kills / stranded system proxy).
// - Concurrency cap (1024 active connections), localhost fast-path, and rate-limited error logging.

#ifdef _WIN32

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "config.hpp"
#include "dns_resolver.hpp"
#include "dpi_engine.hpp"
#include "process_excluder.hpp"
#include "trace_logger.hpp"

#ifndef IP_UNICAST_IF
#define IP_UNICAST_IF 31
#endif

namespace sgr {

struct ProxyStats {
    std::atomic<uint64_t> tx_bytes{0};
    std::atomic<uint64_t> rx_bytes{0};
    std::atomic<uint64_t> active_conns{0};
    std::atomic<uint64_t> total_conns{0};
    void reset() { tx_bytes = 0; rx_bytes = 0; active_conns = 0; total_conns = 0; }
};

class MixedProxyServer {
public:
    using UplinkRefreshFn = std::function<void()>;
    static constexpr uint64_t MAX_ACTIVE_CONNS = 1024;
    static constexpr size_t RELAY_BUF_SIZE = 65536;
    static constexpr int SOCK_BUF_SIZE = 524288;

    ~MixedProxyServer() { stop(); }

    bool start(const AppConfig& cfg, const std::string& bind_ip, const std::string& outbound_ip,
               uint32_t phys_ifidx = 0, UplinkRefreshFn refresh_cb = nullptr) {
        stop();
        cfg_ = cfg;
        {
            std::lock_guard<std::mutex> lk(uplink_mu_);
            outbound_ip_ = outbound_ip;
            phys_ifidx_  = phys_ifidx;
        }
        uplink_refresh_cb_ = std::move(refresh_cb);
        stats_.reset();
        dns_ = std::make_unique<EncryptedDnsResolver>(
            cfg.doh_primary, cfg.doh_fallback, cfg.strict_encrypted_dns,
            static_cast<size_t>(std::max(cfg.dns_cache_size, 4096)));

        listen_sock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listen_sock_ == INVALID_SOCKET) {
            log_err("INBOUND", "socket() failed err=" + std::to_string(WSAGetLastError()));
            return false;
        }
        int yes = 1;
        setsockopt(listen_sock_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof(yes));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(static_cast<uint16_t>(cfg.proxy_port));
        std::string listen_addr = (!cfg.adapter_enabled && (cfg.allow_lan || bind_ip == "0.0.0.0"))
            ? "0.0.0.0" : (bind_ip.empty() || bind_ip == "0.0.0.0" ? "127.0.0.1" : bind_ip);
        if (inet_pton(AF_INET, listen_addr.c_str(), &addr.sin_addr) != 1) {
            addr.sin_addr.s_addr = htonl(INADDR_ANY);
        }

        if (bind(listen_sock_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR ||
            listen(listen_sock_, SOMAXCONN) == SOCKET_ERROR) {
            log_err("INBOUND", "bind/listen failed on " + listen_addr + ":" + std::to_string(cfg.proxy_port) +
                               " err=" + std::to_string(WSAGetLastError()));
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
            return false;
        }

        running_ = true;
        accept_thread_ = std::thread(&MixedProxyServer::accept_loop, this);
        log_info("GREENTUNNEL", "GreenTunnel v3 Engine listening on " + listen_addr + ":" +
                                std::to_string(cfg.proxy_port) + " (HTTP/HTTPS + SOCKS5 + SOCKS4a, frag=" +
                                std::to_string(cfg.fragment_size) + "B, tls_records=" +
                                std::string(cfg.tls_records ? "ON" : "OFF") + ", dns=" + cfg.dns_mode + ")");
        return true;
    }

    // Live atomic uplink update called by UplinkMonitor on Wi-Fi <-> USB Tethering switch or DHCP renewal!
    void update_uplink(uint32_t new_phys_ifidx, const std::string& new_outbound_ip) {
        {
            std::lock_guard<std::mutex> lk(uplink_mu_);
            phys_ifidx_  = new_phys_ifidx;
            outbound_ip_ = new_outbound_ip;
        }
        if (dns_) dns_->reset_connections();
        log_info("PROXY", "Live uplink updated -> ifIndex=" + std::to_string(new_phys_ifidx) +
                          " local=" + (new_outbound_ip.empty() ? "auto" : new_outbound_ip));
    }

    void stop() {
        running_ = false;
        if (listen_sock_ != INVALID_SOCKET) {
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
        }
        // Force-close all active client/upstream sockets so detached workers exit immediately
        {
            std::lock_guard<std::mutex> lk(sock_mu_);
            for (SOCKET s : active_sockets_) {
                shutdown(s, SD_BOTH);
                closesocket(s);
            }
            active_sockets_.clear();
        }
        if (accept_thread_.joinable()) accept_thread_.join();
        for (int i = 0; i < 25 && stats_.active_conns.load() > 0; ++i) Sleep(20);
        dns_.reset();
    }

    bool is_running() const { return running_.load(); }
    const ProxyStats& stats() const { return stats_; }

private:
    static void tune_socket(SOCKET s) {
        int yes = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&yes), sizeof(yes));
        setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&yes), sizeof(yes));
        int buf_sz = SOCK_BUF_SIZE;
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&buf_sz), sizeof(buf_sz));
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&buf_sz), sizeof(buf_sz));
    }

    void track_socket(SOCKET s) {
        if (s == INVALID_SOCKET) return;
        std::lock_guard<std::mutex> lk(sock_mu_);
        active_sockets_.insert(s);
    }

    void untrack_and_close(SOCKET s) {
        if (s == INVALID_SOCKET) return;
        {
            std::lock_guard<std::mutex> lk(sock_mu_);
            active_sockets_.erase(s);
        }
        closesocket(s);
    }

    static bool send_all(SOCKET s, const uint8_t* data, size_t len) {
        size_t off = 0;
        while (off < len) {
            int n = send(s, reinterpret_cast<const char*>(data + off), static_cast<int>(len - off), 0);
            if (n <= 0) return false;
            off += static_cast<size_t>(n);
        }
        return true;
    }

    static bool recv_exact(SOCKET s, uint8_t* buf, size_t len) {
        size_t off = 0;
        while (off < len) {
            int n = recv(s, reinterpret_cast<char*>(buf + off), static_cast<int>(len - off), 0);
            if (n <= 0) return false;
            off += static_cast<size_t>(n);
        }
        return true;
    }

    static bool recv_cstr(SOCKET s, std::string& out, size_t max_len = 512) {
        out.clear();
        char ch = 0;
        while (out.size() < max_len) {
            if (recv(s, &ch, 1, 0) != 1) return false;
            if (ch == '\0') return true;
            out.push_back(ch);
        }
        return false;
    }

    static std::string sock_endpoint(SOCKET s, bool local) {
        sockaddr_in sa{};
        int len = sizeof(sa);
        int rc = local ? getsockname(s, reinterpret_cast<sockaddr*>(&sa), &len)
                       : getpeername(s, reinterpret_cast<sockaddr*>(&sa), &len);
        if (rc != 0) return "?";
        char buf[64]{};
        inet_ntop(AF_INET, &sa.sin_addr, buf, sizeof(buf));
        return std::string(buf) + ":" + std::to_string(ntohs(sa.sin_port));
    }

    static bool is_stale_uplink_wsa(int wsa) {
        return wsa == WSAEADDRNOTAVAIL || wsa == WSAENETUNREACH || wsa == WSAEHOSTUNREACH || wsa == WSAENETDOWN;
    }

    void log_connect_warn_ratelimited(uint64_t cid, const std::string& host, const std::string& ip, uint16_t port, int wsa) {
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
            std::string extra = suppressed > 0 ? (" (suppressed " + std::to_string(suppressed) + " repeats in prior min)") : "";
            log_warn("PROXY", "[conn=" + std::to_string(cid) + "] connect(" + host + " [" + ip + "]:" +
                              std::to_string(port) + ") failed wsa=" + std::to_string(wsa) + extra);
        }
    }

    SOCKET try_connect_once(const std::string& ip, uint16_t port, bool bind_to_uplink, int& out_wsa) {
        out_wsa = 0;
        SOCKET up = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (up == INVALID_SOCKET) { out_wsa = WSAGetLastError(); return INVALID_SOCKET; }
        tune_socket(up);
        DWORD tv = 10000;
        setsockopt(up, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
        setsockopt(up, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));

        // Never bind loopback destinations to physical NIC!
        bool is_loopback = (ip.rfind("127.", 0) == 0);
        if (bind_to_uplink && !is_loopback) {
            uint32_t ifidx = 0;
            std::string oip;
            {
                std::lock_guard<std::mutex> lk(uplink_mu_);
                ifidx = phys_ifidx_;
                oip   = outbound_ip_;
            }
            if (ifidx != 0) {
                DWORD if_net = htonl(ifidx);
                setsockopt(up, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<const char*>(&if_net), sizeof(if_net));
            }
            if (!oip.empty() && oip != "auto") {
                sockaddr_in local{};
                local.sin_family = AF_INET;
                if (inet_pton(AF_INET, oip.c_str(), &local.sin_addr) == 1) {
                    if (bind(up, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == SOCKET_ERROR) {
                        out_wsa = WSAGetLastError();
                        closesocket(up);
                        return INVALID_SOCKET;
                    }
                }
            }
        }

        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(port);
        if (inet_pton(AF_INET, ip.c_str(), &dst.sin_addr) != 1 ||
            connect(up, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == SOCKET_ERROR) {
            out_wsa = WSAGetLastError();
            closesocket(up);
            return INVALID_SOCKET;
        }
        DWORD zero_tv = 0;
        setsockopt(up, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&zero_tv), sizeof(zero_tv));
        setsockopt(up, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&zero_tv), sizeof(zero_tv));
        return up;
    }

    SOCKET connect_upstream(const std::string& raw_host, uint16_t port, uint64_t cid, bool bypass_dpi = false) {
        std::string host = raw_host;
        if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
            host = host.substr(1, host.size() - 2);
        }
        std::string ip = host;
        if (DnsWireCodec::is_localhost_name(host)) {
            ip = "127.0.0.1";
        } else {
            in_addr tmp{};
            if (inet_pton(AF_INET, host.c_str(), &tmp) != 1) {
                if (!bypass_dpi && (cfg_.dns_mode == "doh" || cfg_.dns_mode == "dot") && dns_) {
                    ip = dns_->resolve_ipv4(host, cid);
                }
                if ((ip.empty() || inet_pton(AF_INET, ip.c_str(), &tmp) != 1) &&
                    (bypass_dpi || !cfg_.strict_encrypted_dns || cfg_.dns_mode == "plain")) {
                    addrinfo hints{}, *res = nullptr;
                    hints.ai_family = AF_INET;
                    hints.ai_socktype = SOCK_STREAM;
                    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) == 0 && res) {
                        char buf[64]{};
                        inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(res->ai_addr)->sin_addr, buf, sizeof(buf));
                        ip = buf;
                        freeaddrinfo(res);
                    }
                }
            }
        }
        if (ip.empty()) {
            // Suppress noisy warnings for IPv6-only Windows NCSI probes
            std::string lo = DnsWireCodec::to_lower_copy(host);
            if (lo.rfind("ipv6.", 0) != 0) {
                log_warn("PROXY", "[conn=" + std::to_string(cid) + "] DNS resolution failed for " + host);
            }
            return INVALID_SOCKET;
        }

        int wsa = 0;
        SOCKET up = try_connect_once(ip, port, true, wsa);
        // Self-healing: if stale uplink error (10049/10051/10065), immediately refresh physical uplink and retry!
        if (up == INVALID_SOCKET && is_stale_uplink_wsa(wsa) && running_.load()) {
            if (uplink_refresh_cb_) uplink_refresh_cb_();
            up = try_connect_once(ip, port, true, wsa);
            if (up == INVALID_SOCKET && wsa == WSAEADDRNOTAVAIL) {
                // Final fallback: let Windows pick the live source IP/NIC unbound
                up = try_connect_once(ip, port, false, wsa);
            }
        }
        if (up == INVALID_SOCKET) {
            log_connect_warn_ratelimited(cid, host, ip, port, wsa);
            return INVALID_SOCKET;
        }

        track_socket(up);
        log_trace("PROXY", "[conn=" + std::to_string(cid) + "] Connected upstream " + host +
                           " (" + ip + "):" + std::to_string(port));
        return up;
    }

    void relay_bidirectional(SOCKET client, SOCKET upstream, uint64_t cid, const std::vector<uint8_t>& first_tx, bool bypass_dpi = false) {
        auto send_first = [&](const uint8_t* data, size_t len) -> bool {
            auto frags = DpiEngine::build_fragments(data, len, cfg_.dpi_enabled && !bypass_dpi,
                                                    cfg_.fragment_size, cfg_.tls_records, cfg_.sni_midpoint_split);
            for (size_t i = 0; i < frags.size(); ++i) {
                if (!send_all(upstream, frags[i].data(), frags[i].size())) return false;
                stats_.tx_bytes.fetch_add(frags[i].size(), std::memory_order_relaxed);
                if (i + 1 < frags.size() && cfg_.fragment_delay_ms > 0) {
                    Sleep(static_cast<DWORD>(cfg_.fragment_delay_ms));
                }
            }
            std::string szs;
            for (size_t i = 0; i < frags.size() && i < 8; ++i) {
                if (i) szs += ",";
                szs += std::to_string(frags[i].size());
            }
            if (frags.size() > 8) szs += ",...";
            TraceLogger::instance().trace_io("PROXY", cid, "DPI_TX", len,
                                             "frags=" + std::to_string(frags.size()) + " sizes=" + szs, data, len);
            return true;
        };

        bool first_done = false;
        if (!first_tx.empty()) {
            if (!send_first(first_tx.data(), first_tx.size())) return;
            first_done = true;
        }

        std::thread t_down([this, client, upstream, cid]() {
            std::vector<uint8_t> buf(RELAY_BUF_SIZE);
            bool logged_first = false;
            while (running_.load(std::memory_order_relaxed)) {
                int n = recv(upstream, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
                if (n <= 0) break;
                stats_.rx_bytes.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
                if (!logged_first) {
                    logged_first = true;
                    TraceLogger::instance().trace_io("PROXY", cid, "UP_RX", static_cast<size_t>(n),
                                                     "first_rx", buf.data(), static_cast<size_t>(n));
                }
                if (!send_all(client, buf.data(), static_cast<size_t>(n))) break;
            }
            shutdown(client, SD_SEND);
        });

        std::vector<uint8_t> buf(RELAY_BUF_SIZE);
        while (running_.load(std::memory_order_relaxed)) {
            int n = recv(client, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
            if (n <= 0) break;
            if (!first_done) {
                first_done = true;
                if (!send_first(buf.data(), static_cast<size_t>(n))) break;
            } else {
                if (!send_all(upstream, buf.data(), static_cast<size_t>(n))) break;
                stats_.tx_bytes.fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
            }
        }
        shutdown(upstream, SD_SEND);
        if (t_down.joinable()) t_down.join();
    }

    static std::string rewrite_plain_http_request(const std::string& req) {
        size_t eol = req.find("\r\n");
        if (eol == std::string::npos) return req;
        std::string line = req.substr(0, eol);
        size_t sp1 = line.find(' ');
        size_t sp2 = (sp1 != std::string::npos) ? line.find(' ', sp1 + 1) : std::string::npos;
        if (sp1 == std::string::npos || sp2 == std::string::npos) return req;
        std::string target = line.substr(sp1 + 1, sp2 - sp1 - 1);
        if (target.rfind("http://", 0) == 0) {
            size_t slash = target.find('/', 7);
            std::string path = (slash == std::string::npos) ? "/" : target.substr(slash);
            std::string rebuilt = line.substr(0, sp1 + 1) + path + line.substr(sp2) + req.substr(eol);
            return rebuilt;
        }
        return req;
    }

    void handle_client(SOCKET c, uint64_t cid) {
        track_socket(c);
        tune_socket(c);
        struct ConnGuard {
            MixedProxyServer* self;
            SOCKET sock;
            ConnGuard(MixedProxyServer* p, SOCKET s) : self(p), sock(s) {
                self->stats_.active_conns.fetch_add(1, std::memory_order_relaxed);
                self->stats_.total_conns.fetch_add(1, std::memory_order_relaxed);
            }
            ~ConnGuard() {
                self->untrack_and_close(sock);
                self->stats_.active_conns.fetch_sub(1, std::memory_order_relaxed);
            }
        } guard{this, c};

        std::string peer = sock_endpoint(c, false);
        std::string loc  = sock_endpoint(c, true);
        bool bypass_dpi = false;
        std::string client_proc;
        if (ProcessExcluder::instance().excluded_count() > 0) {
            sockaddr_in psa{}, lsa{};
            int plen = sizeof(psa), llen = sizeof(lsa);
            if (getpeername(c, reinterpret_cast<sockaddr*>(&psa), &plen) == 0 &&
                getsockname(c, reinterpret_cast<sockaddr*>(&lsa), &llen) == 0) {
                client_proc = ProcessExcluder::resolve_client_process_name(
                    psa.sin_addr.s_addr, ntohs(psa.sin_port), ntohs(lsa.sin_port));
                if (!client_proc.empty() && ProcessExcluder::instance().is_excluded(client_proc)) {
                    bypass_dpi = true;
                    log_info("EXCLUDE", "[conn=" + std::to_string(cid) + "] Excluded process '" +
                                        client_proc + "' -> bypassing DPI & DoH (direct passthrough)");
                }
            }
        }
        uint8_t b0 = 0;
        if (recv(c, reinterpret_cast<char*>(&b0), 1, 0) != 1) return;

        if (b0 == 0x05) {
            uint8_t nmethods = 0;
            if (!recv_exact(c, &nmethods, 1)) return;
            std::vector<uint8_t> methods(nmethods);
            if (nmethods > 0 && !recv_exact(c, methods.data(), nmethods)) return;
            uint8_t rep_auth[2] = {0x05, 0x00};
            if (!send_all(c, rep_auth, 2)) return;

            uint8_t hdr[4]{};
            if (!recv_exact(c, hdr, 4) || hdr[1] != 0x01) return;
            std::string host;
            if (hdr[3] == 0x01) {
                uint8_t ip4[4]{};
                if (!recv_exact(c, ip4, 4)) return;
                char buf[32];
                std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", ip4[0], ip4[1], ip4[2], ip4[3]);
                host = buf;
            } else if (hdr[3] == 0x03) {
                uint8_t dlen = 0;
                if (!recv_exact(c, &dlen, 1)) return;
                host.resize(dlen);
                if (!recv_exact(c, reinterpret_cast<uint8_t*>(host.data()), dlen)) return;
            } else if (hdr[3] == 0x04) {
                uint8_t ip6[16]{};
                if (!recv_exact(c, ip6, 16)) return;
                char buf[64]{};
                inet_ntop(AF_INET6, ip6, buf, sizeof(buf));
                host = buf;
            } else {
                return;
            }
            uint8_t pbuf[2]{};
            if (!recv_exact(c, pbuf, 2)) return;
            uint16_t port = (uint16_t(pbuf[0]) << 8) | pbuf[1];
            log_trace("PROXY", "[conn=" + std::to_string(cid) + "] SOCKS5 " + peer + " -> " + loc + " target=" + host + ":" + std::to_string(port));

            SOCKET up = connect_upstream(host, port, cid, bypass_dpi);
            if (up == INVALID_SOCKET) {
                uint8_t fail[10] = {0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
                send_all(c, fail, 10);
                return;
            }
            uint8_t ok[10] = {0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
            if (send_all(c, ok, 10)) relay_bidirectional(c, up, cid, {}, bypass_dpi);
            untrack_and_close(up);
            return;
        }

        if (b0 == 0x04) {
            uint8_t hdr[7]{};
            if (!recv_exact(c, hdr, 7) || hdr[0] != 0x01) return;
            uint16_t port = (uint16_t(hdr[1]) << 8) | hdr[2];
            std::string userid, host;
            if (!recv_cstr(c, userid)) return;
            if (hdr[3] == 0 && hdr[4] == 0 && hdr[5] == 0 && hdr[6] != 0) {
                if (!recv_cstr(c, host)) return;
            } else {
                char buf[32];
                std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", hdr[3], hdr[4], hdr[5], hdr[6]);
                host = buf;
            }
            log_trace("PROXY", "[conn=" + std::to_string(cid) + "] SOCKS4a " + peer + " -> " + loc + " target=" + host + ":" + std::to_string(port));
            SOCKET up = connect_upstream(host, port, cid, bypass_dpi);
            if (up == INVALID_SOCKET) {
                uint8_t fail[8] = {0x00, 0x5B, 0, 0, 0, 0, 0, 0};
                send_all(c, fail, 8);
                return;
            }
            uint8_t ok[8] = {0x00, 0x5A, hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6]};
            if (send_all(c, ok, 8)) relay_bidirectional(c, up, cid, {}, bypass_dpi);
            untrack_and_close(up);
            return;
        }

        std::string req(1, static_cast<char>(b0));
        char ch = 0;
        while (req.size() < 8192 && req.find("\r\n\r\n") == std::string::npos) {
            if (recv(c, &ch, 1, 0) != 1) break;
            req.push_back(ch);
        }
        size_t eol = req.find("\r\n");
        if (eol == std::string::npos) return;
        std::istringstream iss(req.substr(0, eol));
        std::string method, target;
        iss >> method >> target;

        if (method == "CONNECT") {
            std::string host = target;
            uint16_t port = 443;
            size_t col = target.rfind(':');
            if (col != std::string::npos) {
                host = target.substr(0, col);
                try { port = static_cast<uint16_t>(std::stoi(target.substr(col + 1))); } catch (...) {}
            }
            log_trace("PROXY", "[conn=" + std::to_string(cid) + "] HTTP CONNECT " + peer + " -> " + loc + " target=" + host + ":" + std::to_string(port));
            SOCKET up = connect_upstream(host, port, cid, bypass_dpi);
            if (up == INVALID_SOCKET) {
                const char* err = "HTTP/1.1 502 Bad Gateway\r\n\r\n";
                send_all(c, reinterpret_cast<const uint8_t*>(err), std::strlen(err));
                return;
            }
            const char* ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
            if (send_all(c, reinterpret_cast<const uint8_t*>(ok), std::strlen(ok))) {
                relay_bidirectional(c, up, cid, {}, bypass_dpi);
            }
            untrack_and_close(up);
            return;
        }

        if (cfg_.https_only) {
            const char* rej = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
            send_all(c, reinterpret_cast<const uint8_t*>(rej), std::strlen(rej));
            return;
        }

        std::string host;
        uint16_t port = 80;
        size_t hpos = req.find("\r\nHost:");
        if (hpos == std::string::npos) hpos = req.find("\r\nhost:");
        if (hpos != std::string::npos) {
            size_t hend = req.find("\r\n", hpos + 2);
            host = trim_str(req.substr(hpos + 7, hend - (hpos + 7)));
            size_t col = host.rfind(':');
            if (col != std::string::npos) {
                try { port = static_cast<uint16_t>(std::stoi(host.substr(col + 1))); } catch (...) {}
                host = host.substr(0, col);
            }
        }
        if (!host.empty()) {
            log_trace("PROXY", "[conn=" + std::to_string(cid) + "] HTTP " + method + " " + peer + " -> " + loc + " host=" + host + ":" + std::to_string(port));
            SOCKET up = connect_upstream(host, port, cid, bypass_dpi);
            if (up != INVALID_SOCKET) {
                std::string rewritten = rewrite_plain_http_request(req);
                std::vector<uint8_t> first(rewritten.begin(), rewritten.end());
                relay_bidirectional(c, up, cid, first, bypass_dpi);
                untrack_and_close(up);
            }
        }
    }

    void accept_loop() {
        while (running_) {
            SOCKET c = accept(listen_sock_, nullptr, nullptr);
            if (c == INVALID_SOCKET) {
                if (!running_) break;
                Sleep(5);
                continue;
            }
            if (stats_.active_conns.load(std::memory_order_relaxed) >= MAX_ACTIVE_CONNS) {
                closesocket(c);
                continue;
            }
            uint64_t cid = ++conn_seq_;
            std::thread(&MixedProxyServer::handle_client, this, c, cid).detach();
        }
    }

    AppConfig cfg_;
    std::mutex uplink_mu_;
    std::string outbound_ip_;
    uint32_t phys_ifidx_ = 0;
    UplinkRefreshFn uplink_refresh_cb_;

    std::unique_ptr<EncryptedDnsResolver> dns_;
    SOCKET listen_sock_ = INVALID_SOCKET;
    std::mutex sock_mu_;
    std::unordered_set<SOCKET> active_sockets_;

    std::mutex warn_mu_;
    std::chrono::steady_clock::time_point warn_window_start_ = std::chrono::steady_clock::now();
    uint32_t warn_count_in_window_ = 0;
    uint32_t warn_suppressed_ = 0;

    std::atomic<bool> running_{false};
    std::atomic<uint64_t> conn_seq_{0};
    ProxyStats stats_;
    std::thread accept_thread_;
};

}  // namespace sgr
#endif
