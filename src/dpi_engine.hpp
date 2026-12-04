#pragma once
// dpi_engine.hpp — GreenTunnel v3 exact TLS ClientHello & HTTP DPI circumvention in C++20.

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace sgr {

struct SniSpan {
    size_t start;
    size_t end;
    std::string host;
};

class DpiEngine {
public:
    static bool is_tls_client_hello(const uint8_t* data, size_t len) {
        return len >= 6 && data[0] == 0x16 && data[1] == 0x03 && data[5] == 0x01;
    }

    static bool is_http_request(const uint8_t* data, size_t len) {
        if (len < 4) return false;
        static const char* methods[] = {"GET ", "POST", "HEAD", "PUT ", "DELE", "OPTI", "PATC"};
        for (const char* m : methods) {
            if (std::equal(m, m + 4, reinterpret_cast<const char*>(data))) return true;
        }
        return false;
    }

    static std::optional<SniSpan> find_sni_in_handshake(const uint8_t* body, size_t len) {
        if (len < 42 || body[0] != 0x01) return std::nullopt;
        size_t pos = 4 + 2 + 32;
        if (pos >= len) return std::nullopt;
        pos += 1 + body[pos];
        if (pos + 2 > len) return std::nullopt;
        uint16_t cs_len = (uint16_t(body[pos]) << 8) | body[pos + 1];
        pos += 2 + cs_len;
        if (pos + 1 > len) return std::nullopt;
        pos += 1 + body[pos];
        if (pos + 2 > len) return std::nullopt;
        uint16_t ext_total = (uint16_t(body[pos]) << 8) | body[pos + 1];
        pos += 2;
        size_t ext_end = std::min(len, pos + size_t(ext_total));
        while (pos + 4 <= ext_end) {
            uint16_t ext_type = (uint16_t(body[pos]) << 8) | body[pos + 1];
            uint16_t ext_len  = (uint16_t(body[pos + 2]) << 8) | body[pos + 3];
            pos += 4;
            if (ext_type == 0x0000 && pos + 5 <= ext_end) {
                uint16_t name_len = (uint16_t(body[pos + 3]) << 8) | body[pos + 4];
                size_t start = pos + 5;
                size_t end = start + name_len;
                if (end <= ext_end) {
                    std::string host(reinterpret_cast<const char*>(body + start), name_len);
                    return SniSpan{start, end, host};
                }
            }
            pos += ext_len;
        }
        return std::nullopt;
    }

    static size_t find_raw_tcp_split_offset(const uint8_t* payload, size_t len, bool sni_mid, size_t fallback_chunk) {
        if (len < 6) return 0;
        if (is_tls_client_hello(payload, len)) {
            uint16_t rec_len = (uint16_t(payload[3]) << 8) | payload[4];
            size_t body_len = std::min(len - 5, size_t(rec_len));
            if (sni_mid) {
                if (auto span = find_sni_in_handshake(payload + 5, body_len)) {
                    size_t mid = 5 + span->start + std::max<size_t>(1, (span->end - span->start) / 2);
                    if (mid > 0 && mid < len) return mid;
                }
            }
            return std::min(len - 1, std::max<size_t>(2, fallback_chunk));
        }
        if (is_http_request(payload, len)) {
            std::string lower(reinterpret_cast<const char*>(payload), len);
            std::transform(lower.begin(), lower.end(), lower.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            size_t idx = lower.find("\r\nhost:");
            if (idx != std::string::npos) {
                size_t eol = lower.find("\r\n", idx + 2);
                if (eol != std::string::npos && eol > idx + 10) {
                    return (idx + 7 + eol) / 2;
                }
            }
            return std::min(len - 1, std::max<size_t>(2, fallback_chunk));
        }
        return 0;
    }

    static std::vector<std::vector<uint8_t>> build_fragments(
        const uint8_t* data, size_t len,
        bool enabled, int chunk_size, bool tls_records, bool sni_mid) {
        std::vector<std::vector<uint8_t>> out;
        if (!enabled || len == 0) {
            out.emplace_back(data, data + len);
            return out;
        }
        size_t cs = chunk_size > 0 ? static_cast<size_t>(chunk_size) : 40;

        if (is_tls_client_hello(data, len)) {
            uint16_t rec_len = (uint16_t(data[3]) << 8) | data[4];
            size_t end = 5 + size_t(rec_len);
            if (tls_records && end <= len) {
                const uint8_t* body = data + 5;
                size_t blen = size_t(rec_len);
                std::vector<std::pair<size_t, size_t>> segs;
                if (sni_mid) {
                    if (auto span = find_sni_in_handshake(body, blen)) {
                        size_t mid = span->start + std::max<size_t>(1, (span->end - span->start) / 2);
                        segs.push_back({0, mid});
                        segs.push_back({mid, blen});
                    }
                }
                if (segs.empty()) segs.push_back({0, blen});

                for (auto [a, b] : segs) {
                    for (size_t i = a; i < b; i += cs) {
                        size_t n = std::min(cs, b - i);
                        std::vector<uint8_t> rec;
                        rec.reserve(5 + n);
                        rec.push_back(data[0]);
                        rec.push_back(data[1]);
                        rec.push_back(data[2]);
                        rec.push_back(static_cast<uint8_t>((n >> 8) & 0xFF));
                        rec.push_back(static_cast<uint8_t>(n & 0xFF));
                        rec.insert(rec.end(), body + i, body + i + n);
                        out.push_back(std::move(rec));
                    }
                }
                if (end < len) {
                    out.emplace_back(data + end, data + len);
                }
                return out;
            }
            auto push_sliced = [&](size_t a, size_t b) {
                for (size_t i = a; i < b; i += cs) {
                    size_t n = std::min(cs, b - i);
                    out.emplace_back(data + i, data + i + n);
                }
            };
            size_t cut = find_raw_tcp_split_offset(data, len, sni_mid, cs);
            if (sni_mid && cut > 0 && cut < len) {
                // v4.8.1 Surgical SNI-Midpoint Split: 2-3 TCP segments instead of 45-58 tiny
                // packets on 2 KB post-quantum ML-KEM ClientHellos (eliminates carrier NAT pacing).
                // Leading chunk honors cs if cut > cs, second chunk ends at exact SNI midpoint,
                // final chunk carries the rest of the ClientHello in one full segment.
                if (cut > cs) {
                    out.emplace_back(data, data + cs);
                    out.emplace_back(data + cs, data + cut);
                } else {
                    out.emplace_back(data, data + cut);
                }
                out.emplace_back(data + cut, data + len);
                return out;
            }
            push_sliced(0, len);
            return out;
        }

        if (is_http_request(data, len)) {
            auto push_sliced = [&](size_t a, size_t b) {
                for (size_t i = a; i < b; i += cs) {
                    size_t n = std::min(cs, b - i);
                    out.emplace_back(data + i, data + i + n);
                }
            };
            size_t cut = find_raw_tcp_split_offset(data, len, true, cs);
            if (cut > 0 && cut < len) {
                if (cut > cs) {
                    out.emplace_back(data, data + cs);
                    out.emplace_back(data + cs, data + cut);
                } else {
                    out.emplace_back(data, data + cut);
                }
                out.emplace_back(data + cut, data + len);
                return out;
            }
            push_sliced(0, len);
            return out;
        }

        out.emplace_back(data, data + len);
        return out;
    }
};

}  // namespace sgr
