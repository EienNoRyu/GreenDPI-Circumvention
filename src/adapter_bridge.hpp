#pragma once
// adapter_bridge.hpp — High-Speed Wintun Adapter IP:Port -> 127.0.0.1:Port (GreenTunnel Core) TCP Bridge (v4.8.0).
// - 64 KB relay buffers + 512 KB SO_RCVBUF/SO_SNDBUF + TCP_NODELAY + SO_KEEPALIVE.
// - Active socket tracking for instant clean shutdown.

#ifdef _WIN32

#include <atomic>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "trace_logger.hpp"

namespace sgr {

class AdapterBridge {
public:
    static constexpr size_t RELAY_BUF_SIZE = 65536;
    static constexpr int SOCK_BUF_SIZE = 524288;

    ~AdapterBridge() { stop(); }

    bool start(const std::string& adapter_ip, int port, const std::string& target_ip = "127.0.0.1") {
        stop();
        adapter_ip_ = adapter_ip;
        target_ip_  = target_ip;
        port_       = port;

        listen_sock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listen_sock_ == INVALID_SOCKET) {
            log_err("BRIDGE", "socket() failed err=" + std::to_string(WSAGetLastError()));
            return false;
        }
        int yes = 1;
        setsockopt(listen_sock_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof(yes));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port   = htons(static_cast<uint16_t>(port));
        if (inet_pton(AF_INET, adapter_ip.c_str(), &addr.sin_addr) != 1) {
            log_err("BRIDGE", "Invalid adapter IP: " + adapter_ip);
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
            return false;
        }

        bool bound = false;
        int last_err = 0;
        for (int attempt = 0; attempt < 10; ++attempt) {
            if (bind(listen_sock_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
                bound = true;
                break;
            }
            last_err = WSAGetLastError();
            Sleep(100);
        }
        if (!bound || listen(listen_sock_, SOMAXCONN) == SOCKET_ERROR) {
            log_err("BRIDGE", "bind/listen on " + adapter_ip + ":" + std::to_string(port) +
                              " failed err=" + std::to_string(bound ? WSAGetLastError() : last_err));
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
            return false;
        }

        running_ = true;
        accept_thread_ = std::thread(&AdapterBridge::accept_loop, this);
        log_info("BRIDGE", "Adapter Bridge ACTIVE: " + adapter_ip + ":" + std::to_string(port) +
                           " -> " + target_ip + ":" + std::to_string(port) + " (GreenTunnel)");

        std::thread([ip = adapter_ip, p = port]() {
            Sleep(150);
            SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s == INVALID_SOCKET) return;
            DWORD tv = 2500;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
            sockaddr_in sa{};
            sa.sin_family = AF_INET;
            sa.sin_port   = htons(static_cast<uint16_t>(p));
            inet_pton(AF_INET, ip.c_str(), &sa.sin_addr);
            if (connect(s, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0) {
                log_info("BRIDGE", "[OK] Self-test TCP connect " + ip + ":" + std::to_string(p) + " -> REACHABLE");
            } else {
                log_err("BRIDGE", "Self-test TCP connect " + ip + ":" + std::to_string(p) +
                                  " -> BLOCKED/FAILED wsa=" + std::to_string(WSAGetLastError()));
            }
            closesocket(s);
        }).detach();
        return true;
    }

    void stop() {
        running_ = false;
        if (listen_sock_ != INVALID_SOCKET) {
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
        }
        {
            std::lock_guard<std::mutex> lk(sock_mu_);
            for (SOCKET s : active_sockets_) {
                shutdown(s, SD_BOTH);
                closesocket(s);
            }
            active_sockets_.clear();
        }
        if (accept_thread_.joinable()) accept_thread_.join();
    }

    bool is_running() const { return running_.load(); }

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
        std::lock_guard<std::mutex> lk(sock_mu_);
        active_sockets_.insert(s);
    }

    void untrack_and_close(SOCKET s) {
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

    void bridge_client(SOCKET client, uint64_t bid) {
        track_socket(client);
        tune_socket(client);

        sockaddr_in peer{};
        int plen = sizeof(peer);
        char pbuf[64] = "?";
        uint16_t pport = 0;
        if (getpeername(client, reinterpret_cast<sockaddr*>(&peer), &plen) == 0) {
            inet_ntop(AF_INET, &peer.sin_addr, pbuf, sizeof(pbuf));
            pport = ntohs(peer.sin_port);
        }

        SOCKET gt = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (gt == INVALID_SOCKET) { untrack_and_close(client); return; }
        tune_socket(gt);

        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port   = htons(static_cast<uint16_t>(port_));
        inet_pton(AF_INET, target_ip_.c_str(), &dst.sin_addr);
        if (connect(gt, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == SOCKET_ERROR) {
            log_err("BRIDGE", "[bridge=" + std::to_string(bid) + "] Failed to forward to GreenTunnel " +
                              target_ip_ + ":" + std::to_string(port_) + " wsa=" + std::to_string(WSAGetLastError()));
            closesocket(gt);
            untrack_and_close(client);
            return;
        }
        track_socket(gt);

        log_trace("BRIDGE", "[bridge=" + std::to_string(bid) + "] " + std::string(pbuf) + ":" + std::to_string(pport) +
                            " -> " + adapter_ip_ + ":" + std::to_string(port_) +
                            " => " + target_ip_ + ":" + std::to_string(port_));

        std::thread t_back([this, client, gt]() {
            std::vector<uint8_t> buf(RELAY_BUF_SIZE);
            while (running_.load(std::memory_order_relaxed)) {
                int n = recv(gt, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
                if (n <= 0) break;
                if (!send_all(client, buf.data(), static_cast<size_t>(n))) break;
            }
            shutdown(client, SD_SEND);
        });

        std::vector<uint8_t> buf(RELAY_BUF_SIZE);
        while (running_.load(std::memory_order_relaxed)) {
            int n = recv(client, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
            if (n <= 0) break;
            if (!send_all(gt, buf.data(), static_cast<size_t>(n))) break;
        }
        shutdown(gt, SD_SEND);
        if (t_back.joinable()) t_back.join();
        untrack_and_close(gt);
        untrack_and_close(client);
    }

    void accept_loop() {
        while (running_) {
            SOCKET c = accept(listen_sock_, nullptr, nullptr);
            if (c == INVALID_SOCKET) {
                if (!running_) break;
                Sleep(5);
                continue;
            }
            uint64_t bid = ++seq_;
            std::thread(&AdapterBridge::bridge_client, this, c, bid).detach();
        }
    }

    std::string adapter_ip_;
    std::string target_ip_;
    int port_ = 8000;
    SOCKET listen_sock_ = INVALID_SOCKET;
    std::mutex sock_mu_;
    std::unordered_set<SOCKET> active_sockets_;
    std::atomic<bool> running_{false};
    std::atomic<uint64_t> seq_{0};
    std::thread accept_thread_;
};

}  // namespace sgr
#endif
