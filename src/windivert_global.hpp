#pragma once
// windivert_global.hpp — TRUE ZERO-SYSTEM-PROXY Global DPI Circumvention + Transparent DoH via WinDivert 2.2!
// Computes exact RFC 1071 IPv4 + RFC 793 TCP + RFC 768 UDP checksums natively in C++.

#include <cstdint>
#include <utility>
#include <vector>

namespace sgr {

// Exact WinDivert 2.2 ABI-compatible WINDIVERT_ADDRESS struct (80 bytes on x86/x64)
struct alignas(8) WinDivertAddress {
    int64_t Timestamp;          // bytes 0..7
    uint32_t Layer_Event_Flags; // bytes 8..11: Layer:8, Event:8, Sniffed:1, Outbound:1, Loopback:1,
                                //              Impostor:1, IPv6:1, IPChecksum:1, TCPChecksum:1, UDPChecksum:1, Reserved1:8
    uint32_t Reserved2;         // bytes 12..15
    uint8_t UnionData[64];      // bytes 16..79 (Network/Flow/Socket/Reflect union)

    static constexpr uint32_t BIT_OUTBOUND     = (1u << 17);
    static constexpr uint32_t BIT_IMPOSTOR     = (1u << 19);
    static constexpr uint32_t BIT_IP_CHECKSUM  = (1u << 21);
    static constexpr uint32_t BIT_TCP_CHECKSUM = (1u << 22);
    static constexpr uint32_t BIT_UDP_CHECKSUM = (1u << 23);
    static constexpr uint32_t MASK_CHECKSUMS   = BIT_IP_CHECKSUM | BIT_TCP_CHECKSUM | BIT_UDP_CHECKSUM;
};
static_assert(sizeof(WinDivertAddress) == 80, "WinDivert 2.2 WINDIVERT_ADDRESS must be exactly 80 bytes");

struct TcpChunkSpan {
    size_t offset;
    size_t length;
};

inline uint16_t fold_checksum(uint32_t sum) {
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

inline uint16_t recalc_ipv4_checksum(uint8_t* pkt, size_t pkt_len) {
    if (!pkt || pkt_len < 20) return 0;
    size_t ihl = static_cast<size_t>(pkt[0] & 0x0Fu) * 4u;
    if (ihl < 20 || ihl > pkt_len) return 0;
    pkt[10] = 0;
    pkt[11] = 0;
    uint32_t sum = 0;
    for (size_t i = 0; i < ihl; i += 2) {
        sum += (static_cast<uint32_t>(pkt[i]) << 8) | static_cast<uint32_t>(pkt[i + 1]);
    }
    uint16_t cksum = fold_checksum(sum);
    pkt[10] = static_cast<uint8_t>((cksum >> 8) & 0xFFu);
    pkt[11] = static_cast<uint8_t>(cksum & 0xFFu);
    return cksum;
}

inline std::pair<uint16_t, uint16_t> recalc_ipv4_tcp_checksums(uint8_t* pkt, size_t pkt_len) {
    if (!pkt || pkt_len < 40) return {0, 0};
    size_t ihl = static_cast<size_t>(pkt[0] & 0x0Fu) * 4u;
    if (ihl < 20 || pkt[9] != 6 || pkt_len < ihl + 20) return {0, 0};

    uint16_t ip_cksum = recalc_ipv4_checksum(pkt, pkt_len);

    size_t tcp_off = ihl;
    size_t tcp_len = pkt_len - tcp_off;
    pkt[tcp_off + 16] = 0;
    pkt[tcp_off + 17] = 0;

    uint32_t sum = 0;
    sum += (static_cast<uint32_t>(pkt[12]) << 8) | static_cast<uint32_t>(pkt[13]);
    sum += (static_cast<uint32_t>(pkt[14]) << 8) | static_cast<uint32_t>(pkt[15]);
    sum += (static_cast<uint32_t>(pkt[16]) << 8) | static_cast<uint32_t>(pkt[17]);
    sum += (static_cast<uint32_t>(pkt[18]) << 8) | static_cast<uint32_t>(pkt[19]);
    sum += 6u;
    sum += static_cast<uint32_t>(tcp_len);

    for (size_t i = 0; i + 1 < tcp_len; i += 2) {
        sum += (static_cast<uint32_t>(pkt[tcp_off + i]) << 8) | static_cast<uint32_t>(pkt[tcp_off + i + 1]);
    }
    if (tcp_len & 1u) {
        sum += static_cast<uint32_t>(pkt[tcp_off + tcp_len - 1]) << 8;
    }

    uint16_t tcp_cksum = fold_checksum(sum);
    pkt[tcp_off + 16] = static_cast<uint8_t>((tcp_cksum >> 8) & 0xFFu);
    pkt[tcp_off + 17] = static_cast<uint8_t>(tcp_cksum & 0xFFu);
    return {ip_cksum, tcp_cksum};
}

inline std::pair<uint16_t, uint16_t> recalc_ipv4_udp_checksums(uint8_t* pkt, size_t pkt_len) {
    if (!pkt || pkt_len < 28) return {0, 0};
    size_t ihl = static_cast<size_t>(pkt[0] & 0x0Fu) * 4u;
    if (ihl < 20 || pkt[9] != 17 || pkt_len < ihl + 8) return {0, 0};

    uint16_t ip_cksum = recalc_ipv4_checksum(pkt, pkt_len);

    size_t udp_off = ihl;
    size_t udp_len = pkt_len - udp_off;
    pkt[udp_off + 6] = 0;
    pkt[udp_off + 7] = 0;

    uint32_t sum = 0;
    sum += (static_cast<uint32_t>(pkt[12]) << 8) | static_cast<uint32_t>(pkt[13]);
    sum += (static_cast<uint32_t>(pkt[14]) << 8) | static_cast<uint32_t>(pkt[15]);
    sum += (static_cast<uint32_t>(pkt[16]) << 8) | static_cast<uint32_t>(pkt[17]);
    sum += (static_cast<uint32_t>(pkt[18]) << 8) | static_cast<uint32_t>(pkt[19]);
    sum += 17u;
    sum += static_cast<uint32_t>(udp_len);

    for (size_t i = 0; i + 1 < udp_len; i += 2) {
        sum += (static_cast<uint32_t>(pkt[udp_off + i]) << 8) | static_cast<uint32_t>(pkt[udp_off + i + 1]);
    }
    if (udp_len & 1u) {
        sum += static_cast<uint32_t>(pkt[udp_off + udp_len - 1]) << 8;
    }

    uint16_t udp_cksum = fold_checksum(sum);
    if (udp_cksum == 0) udp_cksum = 0xFFFFu;
    pkt[udp_off + 6] = static_cast<uint8_t>((udp_cksum >> 8) & 0xFFu);
    pkt[udp_off + 7] = static_cast<uint8_t>(udp_cksum & 0xFFu);
    return {ip_cksum, udp_cksum};
}

inline std::vector<TcpChunkSpan> plan_tcp_split_spans(size_t payload_len, size_t sni_cut, size_t frag_size) {
    std::vector<TcpChunkSpan> spans;
    if (sni_cut == 0 || sni_cut >= payload_len) return spans;
    if (frag_size < 2) frag_size = 40;

    if (frag_size < sni_cut) {
        spans.push_back({0, frag_size});
        spans.push_back({frag_size, sni_cut - frag_size});
        spans.push_back({sni_cut, payload_len - sni_cut});
    } else {
        spans.push_back({0, sni_cut});
        spans.push_back({sni_cut, payload_len - sni_cut});
    }
    return spans;
}

}  // namespace sgr

#ifdef _WIN32

#include <atomic>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include <winsock2.h>
#include <windows.h>

#include "config.hpp"
#include "dns_resolver.hpp"
#include "dpi_engine.hpp"
#include "trace_logger.hpp"

namespace sgr {

class WinDivertGlobalEngine {
public:
    using FnOpen = HANDLE(WINAPI*)(const char*, int, int16_t, uint64_t);
    using FnRecv = BOOL(WINAPI*)(HANDLE, void*, UINT, UINT*, WinDivertAddress*);
    using FnSend = BOOL(WINAPI*)(HANDLE, const void*, UINT, UINT*, const WinDivertAddress*);
    using FnClose = BOOL(WINAPI*)(HANDLE);
    using FnShutdown = BOOL(WINAPI*)(HANDLE, int);

    ~WinDivertGlobalEngine() { stop(); }

    bool start(const std::filesystem::path& app_dir, const AppConfig& cfg) {
        stop();
        cfg_ = cfg;

        std::vector<std::filesystem::path> cands = {
            app_dir / "bin" / "WinDivert.dll",
            app_dir / "WinDivert.dll",
            app_dir / "bin" / "zapret2" / "WinDivert.dll",
            std::filesystem::current_path() / "bin" / "WinDivert.dll",
        };
        std::filesystem::path dll_path;
        for (const auto& c : cands) {
            if (std::filesystem::is_regular_file(c)) { dll_path = c; break; }
        }
        if (dll_path.empty()) {
            log_warn("WINDIVERT", "WinDivert.dll not found in ./bin/ — Global kernel DPI bypass skipped (run setup_deps.ps1).");
            return false;
        }

        mod_ = LoadLibraryW(dll_path.c_str());
        if (!mod_) {
            log_err("WINDIVERT", "LoadLibraryW(WinDivert.dll) failed, err=" + std::to_string(GetLastError()));
            return false;
        }

        auto fnOpen   = reinterpret_cast<FnOpen>(GetProcAddress(mod_, "WinDivertOpen"));
        fnRecv_       = reinterpret_cast<FnRecv>(GetProcAddress(mod_, "WinDivertRecv"));
        fnSend_       = reinterpret_cast<FnSend>(GetProcAddress(mod_, "WinDivertSend"));
        fnClose_      = reinterpret_cast<FnClose>(GetProcAddress(mod_, "WinDivertClose"));
        fnShutdown_   = reinterpret_cast<FnShutdown>(GetProcAddress(mod_, "WinDivertShutdown"));

        if (!fnOpen || !fnRecv_ || !fnSend_ || !fnClose_) {
            log_err("WINDIVERT", "Failed to resolve WinDivert exports.");
            stop();
            return false;
        }

        std::string port_expr;
        if (cfg.windivert_https && cfg.windivert_http) {
            port_expr = "(tcp.DstPort == 443 or tcp.DstPort == 80)";
        } else if (cfg.windivert_https) {
            port_expr = "(tcp.DstPort == 443)";
        } else if (cfg.windivert_http) {
            port_expr = "(tcp.DstPort == 80)";
        }

        if (!port_expr.empty()) {
            std::string filter =
                "outbound and !loopback and ip and " + port_expr +
                " and tcp.PayloadLength > 6"
                " and ip.DstAddr != 1.1.1.1 and ip.DstAddr != 8.8.8.8 and ip.DstAddr != 9.9.9.9";
            handle_ = fnOpen(filter.c_str(), 0, 0, 0);
            if (handle_ == INVALID_HANDLE_VALUE || handle_ == nullptr) {
                log_err("WINDIVERT", "WinDivertOpen (TCP DPI) failed (err=" + std::to_string(GetLastError()) +
                                     "). Ensure Administrator privileges & WinDivert64.sys beside WinDivert.dll.");
                handle_ = INVALID_HANDLE_VALUE;
            } else {
                log_info("WINDIVERT", "Global TCP DPI Bypass ACTIVE (80B ABI + native RFC 1071/793 checksums, filter: " + filter + ")");
            }
        }

        if (cfg.windivert_dns_doh && cfg.dns_mode == "doh") {
            dns_resolver_ = std::make_unique<EncryptedDnsResolver>(
                cfg.doh_primary, cfg.doh_fallback, cfg.strict_encrypted_dns,
                static_cast<size_t>(cfg.dns_cache_size));
            const char* dns_filter = "outbound and !loopback and ip and udp.DstPort == 53 and udp.PayloadLength > 12";
            dns_handle_ = fnOpen(dns_filter, 0, 1, 0);
            if (dns_handle_ == INVALID_HANDLE_VALUE || dns_handle_ == nullptr) {
                log_warn("WINDIVERT", "WinDivertOpen (UDP/53 Transparent DoH) failed, err=" + std::to_string(GetLastError()));
                dns_handle_ = INVALID_HANDLE_VALUE;
            } else {
                log_info("WINDIVERT", "Global Transparent UDP/53 -> DoH Interceptor ACTIVE (primary=" + cfg.doh_primary + ")");
                flush_windows_dns_cache();
            }
        }

        if (handle_ == INVALID_HANDLE_VALUE && dns_handle_ == INVALID_HANDLE_VALUE) {
            stop();
            return false;
        }

        running_ = true;
        if (handle_ != INVALID_HANDLE_VALUE) {
            worker_ = std::thread(&WinDivertGlobalEngine::tcp_packet_loop, this);
        }
        if (dns_handle_ != INVALID_HANDLE_VALUE) {
            dns_worker_ = std::thread(&WinDivertGlobalEngine::dns_packet_loop, this);
        }
        return true;
    }

    void stop() {
        running_ = false;
        if (handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr) {
            if (fnShutdown_) fnShutdown_(handle_, 3);
            if (fnClose_) fnClose_(handle_);
            handle_ = INVALID_HANDLE_VALUE;
            log_info("WINDIVERT", "Global TCP WinDivert handle closed — OS traffic reverted to direct.");
        }
        if (dns_handle_ != INVALID_HANDLE_VALUE && dns_handle_ != nullptr) {
            if (fnShutdown_) fnShutdown_(dns_handle_, 3);
            if (fnClose_) fnClose_(dns_handle_);
            dns_handle_ = INVALID_HANDLE_VALUE;
            log_info("WINDIVERT", "Global UDP/53 DoH WinDivert handle closed — OS DNS reverted to direct.");
        }
        if (worker_.joinable()) worker_.join();
        if (dns_worker_.joinable()) dns_worker_.join();
        for (int i = 0; i < 30 && inflight_doh_.load() > 0; ++i) Sleep(25);
        dns_resolver_.reset();
        if (mod_) { FreeLibrary(mod_); mod_ = nullptr; }
    }

    bool is_active() const {
        return running_.load() && (handle_ != INVALID_HANDLE_VALUE || dns_handle_ != INVALID_HANDLE_VALUE);
    }

private:
    static std::string format_dst(const uint8_t* pkt, size_t tcp_off) {
        char buf[64];
        uint16_t dport = (static_cast<uint16_t>(pkt[tcp_off + 2]) << 8) | pkt[tcp_off + 3];
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u:%u",
                      pkt[16], pkt[17], pkt[18], pkt[19], static_cast<unsigned>(dport));
        return buf;
    }

    static void flush_windows_dns_cache() {
        using FnFlushDns = BOOL(WINAPI*)();
        HMODULE hDns = LoadLibraryW(L"dnsapi.dll");
        if (hDns) {
            auto fn = reinterpret_cast<FnFlushDns>(GetProcAddress(hDns, "DnsFlushResolverCache"));
            if (fn && fn()) {
                log_info("DNS-DOH", "Flushed stale Windows DNS cache so blocked domains resolve fresh via DoH.");
            }
            FreeLibrary(hDns);
        }
    }

    void tcp_packet_loop() {
        std::vector<uint8_t> pkt(65536);
        WinDivertAddress addr{};
        uint64_t split_count = 0;

        while (running_) {
            UINT recv_len = 0;
            std::memset(&addr, 0, sizeof(addr));
            if (!fnRecv_(handle_, pkt.data(), static_cast<UINT>(pkt.size()), &recv_len, &addr)) {
                if (!running_) break;
                continue;
            }
            if (!try_split_and_inject(pkt.data(), recv_len, addr, split_count)) {
                if (!fnSend_(handle_, pkt.data(), recv_len, nullptr, &addr) && running_) {
                    log_trace("WINDIVERT", "Passthrough WinDivertSend failed err=" + std::to_string(GetLastError()));
                }
            }
        }
    }

    bool send_tcp_fragment(const uint8_t* orig_pkt, size_t hdr_len, size_t tcp_off,
                           const uint8_t* payload, size_t frag_off, size_t frag_len,
                           uint16_t ip_id_delta, bool keep_psh, const WinDivertAddress& base_addr,
                           uint16_t* out_ip_cksum = nullptr, uint16_t* out_tcp_cksum = nullptr) {
        std::vector<uint8_t> seg(hdr_len + frag_len);
        std::memcpy(seg.data(), orig_pkt, hdr_len);
        std::memcpy(seg.data() + hdr_len, payload + frag_off, frag_len);

        uint16_t tot = htons(static_cast<uint16_t>(seg.size()));
        std::memcpy(seg.data() + 2, &tot, 2);

        uint16_t ip_id = 0;
        std::memcpy(&ip_id, seg.data() + 4, 2);
        ip_id = htons(static_cast<uint16_t>(ntohs(ip_id) + ip_id_delta));
        std::memcpy(seg.data() + 4, &ip_id, 2);

        uint32_t seq = 0;
        std::memcpy(&seq, seg.data() + tcp_off + 4, 4);
        seq = htonl(ntohl(seq) + static_cast<uint32_t>(frag_off));
        std::memcpy(seg.data() + tcp_off + 4, &seq, 4);

        if (!keep_psh) seg[tcp_off + 13] &= ~0x08;

        auto [ip_ck, tcp_ck] = recalc_ipv4_tcp_checksums(seg.data(), seg.size());
        if (out_ip_cksum) *out_ip_cksum = ip_ck;
        if (out_tcp_cksum) *out_tcp_cksum = tcp_ck;

        WinDivertAddress send_addr = base_addr;
        send_addr.Layer_Event_Flags |= (WinDivertAddress::BIT_OUTBOUND |
                                        WinDivertAddress::BIT_IP_CHECKSUM |
                                        WinDivertAddress::BIT_TCP_CHECKSUM);
        send_addr.Layer_Event_Flags &= ~WinDivertAddress::BIT_IMPOSTOR;

        if (!fnSend_(handle_, seg.data(), static_cast<UINT>(seg.size()), nullptr, &send_addr)) {
            log_warn("WINDIVERT", "WinDivertSend(TCP frag) failed err=" + std::to_string(GetLastError()) +
                                  " len=" + std::to_string(seg.size()));
            return false;
        }
        return true;
    }

    bool try_split_and_inject(uint8_t* pkt, UINT pkt_len, const WinDivertAddress& addr, uint64_t& split_count) {
        if (!cfg_.dpi_enabled || pkt_len < 40) return false;
        if ((pkt[0] >> 4) != 4) return false;
        size_t ihl = (pkt[0] & 0x0F) * 4;
        if (ihl < 20 || pkt[9] != 6 || pkt_len < ihl + 20) return false;

        size_t tcp_off = ihl;
        size_t tcp_hlen = ((pkt[tcp_off + 12] >> 4) & 0x0F) * 4;
        if (tcp_hlen < 20 || pkt_len <= tcp_off + tcp_hlen) return false;

        size_t hdr_len = tcp_off + tcp_hlen;
        uint8_t* payload = pkt + hdr_len;
        size_t payload_len = pkt_len - hdr_len;

        size_t cut = DpiEngine::find_raw_tcp_split_offset(
            payload, payload_len, cfg_.sni_midpoint_split, static_cast<size_t>(cfg_.fragment_size));
        auto spans = plan_tcp_split_spans(payload_len, cut, static_cast<size_t>(cfg_.fragment_size));
        if (spans.size() < 2) return false;

        if (cfg_.windivert_fake_ttl > 0 && cfg_.windivert_fake_ttl < 64) {
            std::vector<uint8_t> fake(hdr_len + spans[0].length);
            std::memcpy(fake.data(), pkt, hdr_len);
            std::memcpy(fake.data() + hdr_len, payload, spans[0].length);
            uint16_t tot = htons(static_cast<uint16_t>(fake.size()));
            std::memcpy(fake.data() + 2, &tot, 2);
            fake[8] = static_cast<uint8_t>(cfg_.windivert_fake_ttl);
            if (fake.size() > hdr_len + 2) fake[hdr_len + 1] ^= 0xFF;
            recalc_ipv4_tcp_checksums(fake.data(), fake.size());
            WinDivertAddress fake_addr = addr;
            fake_addr.Layer_Event_Flags |= (WinDivertAddress::BIT_OUTBOUND |
                                            WinDivertAddress::BIT_IP_CHECKSUM |
                                            WinDivertAddress::BIT_TCP_CHECKSUM);
            fake_addr.Layer_Event_Flags &= ~WinDivertAddress::BIT_IMPOSTOR;
            fnSend_(handle_, fake.data(), static_cast<UINT>(fake.size()), nullptr, &fake_addr);
        }

        uint16_t last_ip_ck = 0, last_tcp_ck = 0;
        if (cfg_.windivert_disorder) {
            for (size_t idx = spans.size(); idx-- > 0;) {
                bool keep_psh = (idx + 1 == spans.size());
                send_tcp_fragment(pkt, hdr_len, tcp_off, payload, spans[idx].offset, spans[idx].length,
                                  static_cast<uint16_t>(idx), keep_psh, addr, &last_ip_ck, &last_tcp_ck);
                if (idx > 0 && cfg_.fragment_delay_ms > 0) Sleep(static_cast<DWORD>(cfg_.fragment_delay_ms));
            }
        } else {
            for (size_t idx = 0; idx < spans.size(); ++idx) {
                bool keep_psh = (idx + 1 == spans.size());
                send_tcp_fragment(pkt, hdr_len, tcp_off, payload, spans[idx].offset, spans[idx].length,
                                  static_cast<uint16_t>(idx), keep_psh, addr, &last_ip_ck, &last_tcp_ck);
                if (idx + 1 < spans.size() && cfg_.fragment_delay_ms > 0) Sleep(static_cast<DWORD>(cfg_.fragment_delay_ms));
            }
        }

        ++split_count;
        char meta[192];
        std::snprintf(meta, sizeof(meta),
                      "dst=%s chunks=%zu cut=%zu/%zu hdr=%zu+%zu ck=%04x/%04x flg=0x%06x%s",
                      format_dst(pkt, tcp_off).c_str(), spans.size(), cut, payload_len,
                      ihl, tcp_hlen, static_cast<unsigned>(last_ip_ck), static_cast<unsigned>(last_tcp_ck),
                      static_cast<unsigned>(addr.Layer_Event_Flags),
                      cfg_.windivert_disorder ? " disorder" : "");
        TraceLogger::instance().trace_io("WINDIVERT", split_count, "L3_SPLIT", payload_len, meta, payload, payload_len);
        return true;
    }

    void dns_packet_loop() {
        std::vector<uint8_t> pkt(4096);
        WinDivertAddress addr{};
        uint64_t dns_seq = 0;

        while (running_) {
            UINT recv_len = 0;
            std::memset(&addr, 0, sizeof(addr));
            if (!fnRecv_(dns_handle_, pkt.data(), static_cast<UINT>(pkt.size()), &recv_len, &addr)) {
                if (!running_) break;
                continue;
            }
            if (recv_len < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 17) {
                std::lock_guard<std::mutex> lk(dns_send_mu_);
                fnSend_(dns_handle_, pkt.data(), recv_len, nullptr, &addr);
                continue;
            }
            size_t ihl = (pkt[0] & 0x0F) * 4;
            if (ihl < 20 || recv_len <= ihl + 8 + 12 || inflight_doh_.load() >= 64) {
                std::lock_guard<std::mutex> lk(dns_send_mu_);
                fnSend_(dns_handle_, pkt.data(), recv_len, nullptr, &addr);
                continue;
            }

            std::vector<uint8_t> req_pkt(pkt.begin(), pkt.begin() + recv_len);
            WinDivertAddress req_addr = addr;
            uint64_t req_id = ++dns_seq;
            inflight_doh_.fetch_add(1);

            std::thread([this, req_pkt = std::move(req_pkt), req_addr, ihl, req_id]() {
                struct Guard { std::atomic<int>& c; ~Guard() { c.fetch_sub(1); } } g{inflight_doh_};
                if (!running_ || !dns_resolver_) return;

                std::vector<uint8_t> dns_query(req_pkt.begin() + static_cast<ptrdiff_t>(ihl + 8), req_pkt.end());
                auto dns_resp = dns_resolver_->resolve_wire_doh(dns_query, req_id);

                if (dns_resp.size() >= 12 && (20 + 8 + dns_resp.size()) <= 1472 && running_) {
                    size_t tot_len = 20 + 8 + dns_resp.size();
                    std::vector<uint8_t> rep(tot_len, 0);
                    rep[0] = 0x45;
                    uint16_t ip_tot = htons(static_cast<uint16_t>(tot_len));
                    std::memcpy(rep.data() + 2, &ip_tot, 2);
                    uint16_t id_net = htons(static_cast<uint16_t>(req_id & 0xFFFF));
                    std::memcpy(rep.data() + 4, &id_net, 2);
                    rep[8] = 64;
                    rep[9] = 17;
                    std::memcpy(rep.data() + 12, req_pkt.data() + 16, 4);
                    std::memcpy(rep.data() + 16, req_pkt.data() + 12, 4);
                    std::memcpy(rep.data() + 20, req_pkt.data() + ihl + 2, 2);
                    std::memcpy(rep.data() + 22, req_pkt.data() + ihl, 2);
                    uint16_t udp_len = htons(static_cast<uint16_t>(8 + dns_resp.size()));
                    std::memcpy(rep.data() + 24, &udp_len, 2);
                    std::memcpy(rep.data() + 28, dns_resp.data(), dns_resp.size());

                    recalc_ipv4_udp_checksums(rep.data(), rep.size());

                    WinDivertAddress rep_addr = req_addr;
                    rep_addr.Layer_Event_Flags &= ~(WinDivertAddress::BIT_OUTBOUND | WinDivertAddress::BIT_IMPOSTOR);
                    rep_addr.Layer_Event_Flags |= (WinDivertAddress::BIT_IP_CHECKSUM | WinDivertAddress::BIT_UDP_CHECKSUM);

                    std::lock_guard<std::mutex> lk(dns_send_mu_);
                    if (running_ && dns_handle_ != INVALID_HANDLE_VALUE) {
                        if (!fnSend_(dns_handle_, rep.data(), static_cast<UINT>(rep.size()), nullptr, &rep_addr)) {
                            log_warn("DNS-DOH", "WinDivertSend(UDP/53 reply) failed err=" + std::to_string(GetLastError()));
                        }
                    }
                } else if (running_ && dns_handle_ != INVALID_HANDLE_VALUE) {
                    std::lock_guard<std::mutex> lk(dns_send_mu_);
                    fnSend_(dns_handle_, req_pkt.data(), static_cast<UINT>(req_pkt.size()), nullptr, &req_addr);
                }
            }).detach();
        }
    }

    AppConfig cfg_;
    HMODULE mod_ = nullptr;
    HANDLE handle_ = INVALID_HANDLE_VALUE;
    HANDLE dns_handle_ = INVALID_HANDLE_VALUE;
    FnRecv fnRecv_ = nullptr;
    FnSend fnSend_ = nullptr;
    FnClose fnClose_ = nullptr;
    FnShutdown fnShutdown_ = nullptr;
    std::unique_ptr<EncryptedDnsResolver> dns_resolver_;
    std::mutex dns_send_mu_;
    std::atomic<int> inflight_doh_{0};
    std::atomic<bool> running_{false};
    std::thread worker_;
    std::thread dns_worker_;
};

}  // namespace sgr
#endif
