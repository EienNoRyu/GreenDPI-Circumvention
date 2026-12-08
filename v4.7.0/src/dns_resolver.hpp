#pragma once
// dns_resolver.hpp — RFC 8484 DNS-over-HTTPS (DoH) Wire Codec + WinHTTP Direct Resolver.
// Supports both hostname lookup (MixedProxy) and raw wire DNS forwarding (Transparent UDP/53 DoH).

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <random>
#include <sstream>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace sgr {

class DnsWireCodec {
public:
    static constexpr uint16_t TYPE_A    = 1;
    static constexpr uint16_t TYPE_AAAA = 28;

    static std::vector<uint8_t> build_query(const std::string& host, uint16_t qtype = TYPE_A) {
        static thread_local std::mt19937 rng{std::random_device{}()};
        uint16_t txid = static_cast<uint16_t>(rng() & 0xFFFF);
        std::vector<uint8_t> q;
        q.reserve(64);
        q.push_back(static_cast<uint8_t>(txid >> 8));
        q.push_back(static_cast<uint8_t>(txid & 0xFF));
        q.push_back(0x01); q.push_back(0x00);  // RD=1
        q.push_back(0x00); q.push_back(0x01);  // QDCOUNT=1
        q.push_back(0x00); q.push_back(0x00);  // ANCOUNT=0
        q.push_back(0x00); q.push_back(0x00);  // NSCOUNT=0
        q.push_back(0x00); q.push_back(0x00);  // ARCOUNT=0

        size_t start = 0;
        while (start < host.size()) {
            size_t dot = host.find('.', start);
            if (dot == std::string::npos) dot = host.size();
            size_t len = dot - start;
            if (len > 0 && len <= 63) {
                q.push_back(static_cast<uint8_t>(len));
                for (size_t i = start; i < dot; ++i) q.push_back(static_cast<uint8_t>(host[i]));
            }
            start = dot + 1;
        }
        q.push_back(0x00);
        q.push_back(static_cast<uint8_t>(qtype >> 8));
        q.push_back(static_cast<uint8_t>(qtype & 0xFF));
        q.push_back(0x00); q.push_back(0x01);  // CLASS IN
        return q;
    }

    static std::pair<std::string, uint16_t> extract_question(const uint8_t* pkt, size_t len) {
        if (!pkt || len < 17) return {"", 0};
        size_t pos = 12;
        std::string name;
        while (pos < len) {
            uint8_t l = pkt[pos++];
            if (l == 0) break;
            if ((l & 0xC0) != 0 || pos + l > len) return {"", 0};
            if (!name.empty()) name.push_back('.');
            name.append(reinterpret_cast<const char*>(pkt + pos), l);
            pos += l;
        }
        if (pos + 4 > len) return {name, 0};
        uint16_t qtype = (uint16_t(pkt[pos]) << 8) | pkt[pos + 1];
        return {name, qtype};
    }

    static void patch_txid(std::vector<uint8_t>& resp, uint8_t hi, uint8_t lo) {
        if (resp.size() >= 2) {
            resp[0] = hi;
            resp[1] = lo;
        }
    }

    static std::pair<std::vector<std::string>, uint32_t> parse_response(const uint8_t* pkt, size_t len) {
        std::vector<std::string> ips;
        uint32_t min_ttl = 300;
        if (!pkt || len < 12) return {ips, min_ttl};
        uint16_t qd = (uint16_t(pkt[4]) << 8) | pkt[5];
        uint16_t an = (uint16_t(pkt[6]) << 8) | pkt[7];
        size_t pos = 12;

        auto skip_name = [&](size_t& p) -> bool {
            int hops = 0;
            while (p < len && hops++ < 64) {
                uint8_t l = pkt[p];
                if (l == 0) { ++p; return true; }
                if ((l & 0xC0) == 0xC0) {
                    if (p + 2 > len) return false;
                    p += 2;
                    return true;
                }
                p += 1 + l;
            }
            return false;
        };

        for (uint16_t i = 0; i < qd; ++i) {
            if (!skip_name(pos) || pos + 4 > len) return {ips, min_ttl};
            pos += 4;
        }
        for (uint16_t i = 0; i < an; ++i) {
            if (!skip_name(pos) || pos + 10 > len) break;
            uint16_t rtype  = (uint16_t(pkt[pos]) << 8) | pkt[pos + 1];
            uint32_t ttl    = (uint32_t(pkt[pos + 4]) << 24) | (uint32_t(pkt[pos + 5]) << 16) |
                              (uint32_t(pkt[pos + 6]) << 8) | pkt[pos + 7];
            uint16_t rdlen  = (uint16_t(pkt[pos + 8]) << 8) | pkt[pos + 9];
            pos += 10;
            if (pos + rdlen > len) break;
            if (rtype == TYPE_A && rdlen == 4) {
                char buf[32];
                std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                              pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]);
                ips.emplace_back(buf);
                if (ttl < min_ttl) min_ttl = ttl;
            }
            pos += rdlen;
        }
        if (min_ttl < 30) min_ttl = 30;
        return {ips, min_ttl};
    }
};

}  // namespace sgr

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>
#include "trace_logger.hpp"

namespace sgr {

class EncryptedDnsResolver {
public:
    EncryptedDnsResolver(std::string primary, std::string fallback, bool strict, size_t max_cache = 2048)
        : primary_(std::move(primary)), fallback_(std::move(fallback)), strict_(strict), max_cache_(max_cache) {}

    std::vector<uint8_t> resolve_wire_doh(const std::vector<uint8_t>& query, uint64_t conn_id = 0) {
        auto [qname, qtype] = DnsWireCodec::extract_question(query.data(), query.size());
        std::string key = qname + "#" + std::to_string(qtype);
        auto now = std::chrono::steady_clock::now();

        if (!qname.empty()) {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = wire_cache_.find(key);
            if (it != wire_cache_.end() && it->second.expiry > now) {
                auto cached = it->second.resp;
                DnsWireCodec::patch_txid(cached, query[0], query[1]);
                return cached;
            }
        }

        std::vector<std::string> endpoints = {primary_, fallback_, "https://9.9.9.9/dns-query"};
        for (const auto& ep : endpoints) {
            if (ep.empty()) continue;
            auto resp = doh_post(ep, query, conn_id);
            if (resp.size() >= 12) {
                auto [ips, ttl] = DnsWireCodec::parse_response(resp.data(), resp.size());
                if (!qname.empty()) {
                    std::lock_guard<std::mutex> lk(mu_);
                    if (wire_cache_.size() >= max_cache_) wire_cache_.clear();
                    wire_cache_[key] = {resp, now + std::chrono::seconds(ttl)};
                    if (!ips.empty()) {
                        log_trace("DNS-DOH", "[conn=" + std::to_string(conn_id) + "] Transparent UDP/53 DoH " +
                                             qname + " (type=" + std::to_string(qtype) + ") -> " + ips[0]);
                    } else {
                        log_trace("DNS-DOH", "[conn=" + std::to_string(conn_id) + "] Transparent UDP/53 DoH " +
                                             qname + " (type=" + std::to_string(qtype) + ") -> " +
                                             std::to_string(resp.size()) + "B");
                    }
                }
                DnsWireCodec::patch_txid(resp, query[0], query[1]);
                return resp;
            }
        }
        return {};
    }

    std::string resolve_ipv4(const std::string& host, uint64_t conn_id = 0) {
        auto q = DnsWireCodec::build_query(host, DnsWireCodec::TYPE_A);
        auto resp = resolve_wire_doh(q, conn_id);
        if (!resp.empty()) {
            auto [ips, ttl] = DnsWireCodec::parse_response(resp.data(), resp.size());
            if (!ips.empty()) return ips[0];
        }
        return "";
    }

private:
    static std::vector<uint8_t> doh_post(const std::string& url, const std::vector<uint8_t>& body, uint64_t conn_id) {
        std::wstring wurl(url.begin(), url.end());
        URL_COMPONENTS uc{};
        uc.dwStructSize = sizeof(uc);
        wchar_t host[256]{};
        wchar_t path[512]{};
        uc.lpszHostName = host; uc.dwHostNameLength = 255;
        uc.lpszUrlPath  = path; uc.dwUrlPathLength  = 511;
        if (!WinHttpCrackUrl(wurl.c_str(), 0, 0, &uc)) return {};

        HINTERNET hS = WinHttpOpen(L"SingGreenDoH/3.2", WINHTTP_ACCESS_TYPE_NO_PROXY, nullptr, nullptr, 0);
        if (!hS) return {};
        WinHttpSetTimeouts(hS, 4000, 4000, 4000, 4000);
        HINTERNET hC = WinHttpConnect(hS, host, uc.nPort, 0);
        HINTERNET hR = hC ? WinHttpOpenRequest(hC, L"POST", path, nullptr, WINHTTP_NO_REFERER,
                                               WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) : nullptr;
        std::vector<uint8_t> out;
        if (hR) {
            const wchar_t* hdrs = L"Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n";
            if (WinHttpSendRequest(hR, hdrs, static_cast<DWORD>(-1L),
                                   const_cast<uint8_t*>(body.data()), static_cast<DWORD>(body.size()),
                                   static_cast<DWORD>(body.size()), 0) &&
                WinHttpReceiveResponse(hR, nullptr)) {
                DWORD avail = 0;
                while (WinHttpQueryDataAvailable(hR, &avail) && avail > 0) {
                    size_t off = out.size();
                    out.resize(off + avail);
                    DWORD got = 0;
                    if (WinHttpReadData(hR, out.data() + off, avail, &got)) {
                        out.resize(off + got);
                    } else {
                        out.resize(off);
                        break;
                    }
                }
                if (!out.empty()) {
                    TraceLogger::instance().trace_io("DNS", conn_id, "RX_DOH", out.size(),
                                                     "url=" + url, out.data(), out.size());
                }
            }
            WinHttpCloseHandle(hR);
        }
        if (hC) WinHttpCloseHandle(hC);
        WinHttpCloseHandle(hS);
        return out;
    }

    struct WireEntry {
        std::vector<uint8_t> resp;
        std::chrono::steady_clock::time_point expiry;
    };

    std::string primary_;
    std::string fallback_;
    bool strict_;
    size_t max_cache_;
    std::mutex mu_;
    std::unordered_map<std::string, WireEntry> wire_cache_;
};

}  // namespace sgr
#endif
