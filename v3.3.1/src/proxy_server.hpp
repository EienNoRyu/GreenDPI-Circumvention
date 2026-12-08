#pragma once
// proxy_server.hpp — Mixed SOCKS5 / SOCKS4a / HTTP CONNECT Proxy Server bound to 0.0.0.0:10808
// with GreenTunnel v3 DPI splitting + RFC 8484 DoH resolution and physical-NIC IP_UNICAST_IF binding.

#ifdef _WIN32

#include <atomic>
#include <cstring>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "config.hpp"
#include "dns_resolver.hpp"
#include "dpi_engine.hpp"
#include "trace_logger.hpp"

#ifndef IP_UNICAST_IF
#define IP_UNICAST_IF 31
#endif

namespace sgr {

class MixedProxyServer {
public:
    ~MixedProxyServer() { stop(); }

    bool start(const AppConfig& cfg, const std::string& bind_ip, const std::string& outbound_ip,
               uint32_t phys_ifidx = 0) {
        (void)bind_ip;
        stop();
        cfg_ = cfg;
        outbound_ip_ = outbound_ip;
        phys_ifidx_ = phys_ifidx;
        dns_ = std::make_unique<EncryptedDnsResolver>(
            cfg.doh_primary, cfg.doh_fallback, cfg.strict_encrypted_dns,
            static_cast<size_t>(cfg.dns_cache_size));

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
        std::string listen_addr = "0.0.0.0";  // Bind all local interfaces (127.0.0.1 + Wintun IP)
        if (inet_pton(AF_INET, listen_addr.c_str(), &addr.sin_addr) != 1) {
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        }

        if (bind(listen_sock_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR ||
            listen(listen_sock_, 128) == SOCKET_ERROR) {
            log_err("INBOUND", "bind/listen failed on " + listen_addr + ":" + std::to_string(cfg.proxy_port) +
                               " err=" + std::to_string(WSAGetLastError()));
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
            return false;
        }

        running_ = true;
        accept_thread_ = std::thread(&MixedProxyServer::accept_loop, this);
        log_info("INBOUND", "Mixed Inbound (SOCKS5 + SOCKS4a + HTTP/HTTPS) listening on " +
                            listen_addr + ":" + std::to_string(cfg.proxy_port) +
                            " (phys_if=" + std::to_string(phys_ifidx_) + ")");
        return true;
    }

    void stop() {
        running_ = false;
        if (listen_sock_ != INVALID_SOCKET) {
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
        }
        if (accept_thread_.joinable()) accept_thread_.join();
        dns_.reset();
    }

    bool is_running() const { return running_.load(); }

private:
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

    SOCKET connect_upstream(const std::string& host, uint16_t port, uint64_t cid) {
        std::string ip = host;
        in_addr tmp{};
        if (inet_pton(AF_INET, host.c_str(), &tmp) != 1) {
            if (cfg_.dns_mode == "doh" && dns_) {
                ip = dns_->resolve_ipv4(host, cid);
            }
            if (ip.empty() || inet_pton(AF_INET, ip.c_str(), &tmp) != 1) {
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
        if (ip.empty()) return INVALID_SOCKET;

        SOCKET up = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (up == INVALID_SOCKET) return INVALID_SOCKET;
        int nodelay = 1;
        setsockopt(up, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

        if (phys_ifidx_ != 0) {
            DWORD if_net = htonl(phys_ifidx_);
            setsockopt(up, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<const char*>(&if_net), sizeof(if_net));
        }
        if (!outbound_ip_.empty() && outbound_ip_ != "auto") {
            sockaddr_in local{};
            local.sin_family = AF_INET;
            if (inet_pton(AF_INET, outbound_ip_.c_str(), &local.sin_addr) == 1) {
                bind(up, reinterpret_cast<sockaddr*>(&local), sizeof(local));
            }
        }

        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(port);
        if (inet_pton(AF_INET, ip.c_str(), &dst.sin_addr) != 1 ||
            connect(up, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == SOCKET_ERROR) {
            closesocket(up);
            return INVALID_SOCKET;
        }
        log_trace("PROXY", "[conn=" + std::to_string(cid) + "] Connected upstream " + host +
                           " (" + ip + "):" + std::to_string(port));
        return up;
    }

    void relay_bidirectional(SOCKET client, SOCKET upstream, uint64_t cid, const std::vector<uint8_t>& first_tx) {
        auto send_first = [&](const uint8_t* data, size_t len) -> bool {
            auto frags = DpiEngine::build_fragments(data, len, cfg_.dpi_enabled,
                                                    cfg_.fragment_size, cfg_.tls_records, cfg_.sni_midpoint_split);
            for (size_t i = 0; i < frags.size(); ++i) {
                if (!send_all(upstream, frags[i].data(), frags[i].size())) return false;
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

        std::thread t_down([client, upstream, cid]() {
            std::vector<uint8_t> buf(16384);
            bool logged_first = false;
            while (true) {
                int n = recv(upstream, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
                if (n <= 0) {
                    if (!logged_first) {
                        log_trace("PROXY", "[conn=" + std::to_string(cid) + "] Upstream closed/reset before RX (n=" +
                                           std::to_string(n) + " wsa=" + std::to_string(WSAGetLastError()) + ")");
                    }
                    break;
                }
                if (!logged_first) {
                    logged_first = true;
                    TraceLogger::instance().trace_io("PROXY", cid, "UP_RX", static_cast<size_t>(n),
                                                     "first_rx", buf.data(), static_cast<size_t>(n));
                }
                if (!send_all(client, buf.data(), static_cast<size_t>(n))) break;
            }
            shutdown(client, SD_SEND);
        });

        std::vector<uint8_t> buf(16384);
        while (true) {
            int n = recv(client, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
            if (n <= 0) break;
            if (!first_done) {
                first_done = true;
                if (!send_first(buf.data(), static_cast<size_t>(n))) break;
            } else {
                if (!send_all(upstream, buf.data(), static_cast<size_t>(n))) break;
            }
        }
        shutdown(upstream, SD_SEND);
        if (t_down.joinable()) t_down.join();
    }

    void handle_client(SOCKET c, uint64_t cid) {
        log_trace("PROXY", "[conn=" + std::to_string(cid) + "] Accepted inbound proxy connection");
        uint8_t b0 = 0;
        if (recv(c, reinterpret_cast<char*>(&b0), 1, 0) != 1) { closesocket(c); return; }

        if (b0 == 0x05) {
            // SOCKS5
            uint8_t nmethods = 0;
            if (!recv_exact(c, &nmethods, 1)) { closesocket(c); return; }
            std::vector<uint8_t> methods(nmethods);
            if (nmethods > 0 && !recv_exact(c, methods.data(), nmethods)) { closesocket(c); return; }
            uint8_t rep_auth[2] = {0x05, 0x00};
            if (!send_all(c, rep_auth, 2)) { closesocket(c); return; }

            uint8_t hdr[4]{};
            if (!recv_exact(c, hdr, 4) || hdr[1] != 0x01) { closesocket(c); return; }
            std::string host;
            if (hdr[3] == 0x01) {
                uint8_t ip4[4]{};
                if (!recv_exact(c, ip4, 4)) { closesocket(c); return; }
                char buf[32];
                std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", ip4[0], ip4[1], ip4[2], ip4[3]);
                host = buf;
            } else if (hdr[3] == 0x03) {
                uint8_t dlen = 0;
                if (!recv_exact(c, &dlen, 1)) { closesocket(c); return; }
                host.resize(dlen);
                if (!recv_exact(c, reinterpret_cast<uint8_t*>(host.data()), dlen)) { closesocket(c); return; }
            } else {
                closesocket(c); return;
            }
            uint8_t pbuf[2]{};
            if (!recv_exact(c, pbuf, 2)) { closesocket(c); return; }
            uint16_t port = (uint16_t(pbuf[0]) << 8) | pbuf[1];

            SOCKET up = connect_upstream(host, port, cid);
            if (up == INVALID_SOCKET) {
                uint8_t fail[10] = {0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
                send_all(c, fail, 10);
                closesocket(c);
                return;
            }
            uint8_t ok[10] = {0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
            if (send_all(c, ok, 10)) relay_bidirectional(c, up, cid, {});
            closesocket(up);
            closesocket(c);
            return;
        }

        // HTTP CONNECT or plain HTTP
        std::string req(1, static_cast<char>(b0));
        char ch = 0;
        while (req.size() < 8192 && req.find("\r\n\r\n") == std::string::npos) {
            if (recv(c, &ch, 1, 0) != 1) break;
            req.push_back(ch);
        }
        size_t eol = req.find("\r\n");
        if (eol == std::string::npos) { closesocket(c); return; }
        std::istringstream iss(req.substr(0, eol));
        std::string method, target;
        iss >> method >> target;

        if (method == "CONNECT") {
            std::string host = target;
            uint16_t port = 443;
            size_t col = target.rfind(':');
            if (col != std::string::npos) {
                host = target.substr(0, col);
                port = static_cast<uint16_t>(std::stoi(target.substr(col + 1)));
            }
            SOCKET up = connect_upstream(host, port, cid);
            if (up == INVALID_SOCKET) {
                const char* err = "HTTP/1.1 502 Bad Gateway\r\n\r\n";
                send_all(c, reinterpret_cast<const uint8_t*>(err), std::strlen(err));
                closesocket(c);
                return;
            }
            const char* ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
            if (send_all(c, reinterpret_cast<const uint8_t*>(ok), std::strlen(ok))) {
                relay_bidirectional(c, up, cid, {});
            }
            closesocket(up);
            closesocket(c);
            return;
        }

        // Plain HTTP proxy request
        std::string host;
        uint16_t port = 80;
        size_t hpos = req.find("\r\nHost:");
        if (hpos == std::string::npos) hpos = req.find("\r\nhost:");
        if (hpos != std::string::npos) {
            size_t hend = req.find("\r\n", hpos + 2);
            host = trim_str(req.substr(hpos + 7, hend - (hpos + 7)));
            size_t col = host.rfind(':');
            if (col != std::string::npos) {
                port = static_cast<uint16_t>(std::stoi(host.substr(col + 1)));
                host = host.substr(0, col);
            }
        }
        if (!host.empty()) {
            SOCKET up = connect_upstream(host, port, cid);
            if (up != INVALID_SOCKET) {
                std::vector<uint8_t> first(req.begin(), req.end());
                relay_bidirectional(c, up, cid, first);
                closesocket(up);
            }
        }
        closesocket(c);
    }

    void accept_loop() {
        while (running_) {
            SOCKET c = accept(listen_sock_, nullptr, nullptr);
            if (c == INVALID_SOCKET) {
                if (!running_) break;
                continue;
            }
            uint64_t cid = ++conn_seq_;
            std::thread(&MixedProxyServer::handle_client, this, c, cid).detach();
        }
    }

    AppConfig cfg_;
    std::string outbound_ip_;
    uint32_t phys_ifidx_ = 0;
    std::unique_ptr<EncryptedDnsResolver> dns_;
    SOCKET listen_sock_ = INVALID_SOCKET;
    std::atomic<bool> running_{false};
    std::atomic<uint64_t> conn_seq_{0};
    std::thread accept_thread_;
};

}  // namespace sgr
#endif
