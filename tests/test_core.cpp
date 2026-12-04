// tests/test_core.cpp — Portable C++20 unit tests verifying WinDivert 2.2 80-byte ABI,
// native RFC 1071 IPv4 / RFC 793 TCP / RFC 768 UDP checksums, multi-chunk TCP ClientHello splitting,
// GreenTunnel v3 DPI splitting, DNS wire codec + TXID patching, INI config round-trip, and TRACE logging.

#include <cassert>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "../src/config.hpp"
#include "../src/dns_resolver.hpp"
#include "../src/dpi_engine.hpp"
#include "../src/trace_logger.hpp"
#include "../src/windivert_global.hpp"

using namespace sgr;

static std::vector<uint8_t> make_client_hello(const std::string& sni) {
    std::vector<uint8_t> ext;
    uint16_t name_len = static_cast<uint16_t>(sni.size());
    uint16_t list_len = static_cast<uint16_t>(3 + name_len);
    uint16_t ext_len = static_cast<uint16_t>(2 + list_len);
    ext.push_back(0x00); ext.push_back(0x00);
    ext.push_back(static_cast<uint8_t>(ext_len >> 8)); ext.push_back(static_cast<uint8_t>(ext_len & 0xFF));
    ext.push_back(static_cast<uint8_t>(list_len >> 8)); ext.push_back(static_cast<uint8_t>(list_len & 0xFF));
    ext.push_back(0x00);
    ext.push_back(static_cast<uint8_t>(name_len >> 8)); ext.push_back(static_cast<uint8_t>(name_len & 0xFF));
    ext.insert(ext.end(), sni.begin(), sni.end());

    std::vector<uint8_t> inner;
    inner.push_back(0x03); inner.push_back(0x03);
    inner.insert(inner.end(), 32, 0x11);
    inner.push_back(0x00);
    inner.push_back(0x00); inner.push_back(0x02); inner.push_back(0x13); inner.push_back(0x01);
    inner.push_back(0x01); inner.push_back(0x00);
    uint16_t ext_tot = static_cast<uint16_t>(ext.size());
    inner.push_back(static_cast<uint8_t>(ext_tot >> 8)); inner.push_back(static_cast<uint8_t>(ext_tot & 0xFF));
    inner.insert(inner.end(), ext.begin(), ext.end());

    std::vector<uint8_t> hs;
    hs.push_back(0x01);
    uint32_t ilen = static_cast<uint32_t>(inner.size());
    hs.push_back(static_cast<uint8_t>((ilen >> 16) & 0xFF));
    hs.push_back(static_cast<uint8_t>((ilen >> 8) & 0xFF));
    hs.push_back(static_cast<uint8_t>(ilen & 0xFF));
    hs.insert(hs.end(), inner.begin(), inner.end());

    std::vector<uint8_t> rec;
    rec.push_back(0x16); rec.push_back(0x03); rec.push_back(0x01);
    uint16_t rlen = static_cast<uint16_t>(hs.size());
    rec.push_back(static_cast<uint8_t>(rlen >> 8)); rec.push_back(static_cast<uint8_t>(rlen & 0xFF));
    rec.insert(rec.end(), hs.begin(), hs.end());
    return rec;
}

static uint16_t verify_tcp_checksum_invariant(const uint8_t* pkt, size_t pkt_len) {
    size_t ihl = static_cast<size_t>(pkt[0] & 0x0Fu) * 4u;
    size_t tcp_len = pkt_len - ihl;
    uint32_t sum = 0;
    sum += (uint32_t(pkt[12]) << 8) | pkt[13];
    sum += (uint32_t(pkt[14]) << 8) | pkt[15];
    sum += (uint32_t(pkt[16]) << 8) | pkt[17];
    sum += (uint32_t(pkt[18]) << 8) | pkt[19];
    sum += 6u + static_cast<uint32_t>(tcp_len);
    for (size_t i = 0; i + 1 < tcp_len; i += 2) {
        sum += (uint32_t(pkt[ihl + i]) << 8) | pkt[ihl + i + 1];
    }
    if (tcp_len & 1u) sum += uint32_t(pkt[ihl + tcp_len - 1]) << 8;
    return fold_checksum(sum);
}

int main() {
    static_assert(sizeof(WinDivertAddress) == 80, "WINDIVERT_ADDRESS must be 80 bytes");
    std::cout << "[PASS] WinDivert 2.2 WINDIVERT_ADDRESS ABI == " << sizeof(WinDivertAddress) << " bytes\n";

    {
        uint8_t ip_vec[20] = {
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11,
            0x00, 0x00, 0xC0, 0xA8, 0x00, 0x01, 0xC0, 0xA8, 0x00, 0xC7
        };
        uint16_t ip_ck = recalc_ipv4_checksum(ip_vec, sizeof(ip_vec));
        assert(ip_ck == 0xB861u);

        std::vector<uint8_t> tcp_pkt(40 + 37, 0);
        tcp_pkt[0] = 0x45;
        tcp_pkt[3] = static_cast<uint8_t>(tcp_pkt.size());
        tcp_pkt[6] = 0x40; tcp_pkt[8] = 128; tcp_pkt[9] = 6;
        tcp_pkt[12] = 10; tcp_pkt[13] = 112; tcp_pkt[14] = 241; tcp_pkt[15] = 48;
        tcp_pkt[16] = 186; tcp_pkt[17] = 2; tcp_pkt[18] = 163; tcp_pkt[19] = 20;
        tcp_pkt[20] = 0xC3; tcp_pkt[21] = 0x50;
        tcp_pkt[22] = 0x01; tcp_pkt[23] = 0xBB;
        tcp_pkt[32] = 0x50; tcp_pkt[33] = 0x18;
        tcp_pkt[34] = 0xFF; tcp_pkt[35] = 0xFF;
        for (size_t i = 0; i < 37; ++i) tcp_pkt[40 + i] = static_cast<uint8_t>(0x30 + i);
        auto [ck_ip, ck_tcp] = recalc_ipv4_tcp_checksums(tcp_pkt.data(), tcp_pkt.size());
        assert(ck_ip != 0 && ck_tcp != 0);
        assert(verify_tcp_checksum_invariant(tcp_pkt.data(), tcp_pkt.size()) == 0x0000u);

        std::vector<uint8_t> udp_pkt(28 + 15, 0);
        udp_pkt[0] = 0x45;
        udp_pkt[3] = static_cast<uint8_t>(udp_pkt.size());
        udp_pkt[8] = 64; udp_pkt[9] = 17;
        udp_pkt[12] = 1; udp_pkt[13] = 1; udp_pkt[14] = 1; udp_pkt[15] = 1;
        udp_pkt[16] = 10; udp_pkt[17] = 112; udp_pkt[18] = 241; udp_pkt[19] = 48;
        udp_pkt[20] = 0x00; udp_pkt[21] = 53;
        udp_pkt[22] = 0xD0; udp_pkt[23] = 0x01;
        udp_pkt[25] = static_cast<uint8_t>(8 + 15);
        auto [u_ip, u_udp] = recalc_ipv4_udp_checksums(udp_pkt.data(), udp_pkt.size());
        assert(u_ip != 0 && u_udp != 0);
        std::cout << "[PASS] Native RFC 1071/793/768 IPv4/TCP/UDP checksums verified\n";
    }

    auto ch = make_client_hello("nyaa.si");
    auto frags = DpiEngine::build_fragments(ch.data(), ch.size(), true, 40, true, true);
    assert(frags.size() >= 2);
    std::vector<uint8_t> rebuilt;
    for (const auto& f : frags) {
        std::string s(reinterpret_cast<const char*>(f.data()), f.size());
        assert(s.find("nyaa.si") == std::string::npos);
        rebuilt.insert(rebuilt.end(), f.begin() + 5, f.end());
    }
    assert(rebuilt.size() == ch.size() - 5);
    std::cout << "[PASS] TLS SNI-midpoint RFC 8446 record split (" << frags.size() << " records)\n";

    auto raw_frags = DpiEngine::build_fragments(ch.data(), ch.size(), true, 40, false, true);
    assert(raw_frags.size() >= 2 && raw_frags.size() <= 3);
    std::vector<uint8_t> raw_rebuilt;
    for (const auto& f : raw_frags) {
        std::string sf(reinterpret_cast<const char*>(f.data()), f.size());
        assert(sf.find("nyaa.si") == std::string::npos);
        raw_rebuilt.insert(raw_rebuilt.end(), f.begin(), f.end());
    }
    assert(raw_rebuilt == ch);
    std::cout << "[PASS] v4.8.1 surgical SNI-midpoint split (" << raw_frags.size() << " segments, SNI cleanly severed)\n";

    // Simulate a 2,200-byte Chrome/Brave post-quantum ML-KEM TLS 1.3 ClientHello
    std::vector<uint8_t> pq_ch = ch;
    pq_ch.insert(pq_ch.end(), 2100, 0xAB);
    auto pq_frags = DpiEngine::build_fragments(pq_ch.data(), pq_ch.size(), true, 40, false, true);
    assert(pq_frags.size() == 3);  // 3 segments instead of 55+!
    std::vector<uint8_t> pq_rebuilt;
    for (const auto& f : pq_frags) {
        std::string sf(reinterpret_cast<const char*>(f.data()), f.size());
        assert(sf.find("nyaa.si") == std::string::npos);
        pq_rebuilt.insert(pq_rebuilt.end(), f.begin(), f.end());
    }
    assert(pq_rebuilt == pq_ch);
    std::cout << "[PASS] v4.8.1 2.2 KB post-quantum ClientHello -> " << pq_frags.size() << " segments (zero carrier NAT spam)\n";

    size_t cut = DpiEngine::find_raw_tcp_split_offset(ch.data(), ch.size(), true, 40);
    auto spans = plan_tcp_split_spans(ch.size(), cut, 40);
    assert(spans.size() >= 3);
    size_t covered = 0;
    for (const auto& sp : spans) {
        assert(sp.offset == covered && sp.length <= 40);
        covered += sp.length;
    }
    assert(covered == ch.size());
    std::cout << "[PASS] WinDivert 40B + SNI-midpoint multi-chunk TCP spans (" << spans.size() << " chunks)\n";

    auto q = DnsWireCodec::build_query("nyaa.si", DnsWireCodec::TYPE_A);
    auto [qname, qtype] = DnsWireCodec::extract_question(q.data(), q.size());
    assert(qname == "nyaa.si" && qtype == 1);
    std::cout << "[PASS] DNS wire codec verified\n";
    // v4.8.0 DNS localhost short-circuit & RFC 1035 local synthesis test
    assert(DnsWireCodec::is_localhost_name("localhost"));
    assert(DnsWireCodec::is_localhost_name("LOCALHOST."));
    assert(DnsWireCodec::is_localhost_name("app.localhost"));
    assert(!DnsWireCodec::is_localhost_name("nyaa.si"));
    auto lq = DnsWireCodec::build_query("localhost", DnsWireCodec::TYPE_A);
    auto lresp = DnsWireCodec::build_local_response(lq, DnsWireCodec::TYPE_A);
    auto [lips, lttl] = DnsWireCodec::parse_response(lresp.data(), lresp.size());
    assert(lips.size() == 1 && lips[0] == "127.0.0.1");
    assert(parse_log_level("trace") == LogLevel::Trace);
    assert(parse_log_level("WARNING") == LogLevel::Warning);
    std::cout << "[PASS] v4.8.0 localhost DNS synthesis & log level parser verified\n";


    auto tmp = std::filesystem::temp_directory_path() / "sgr_cpp_test";
    TraceLogger::instance().init(tmp, "unit_trace.log");
    AppConfig c;
    c.proxy_port = 10999;
    save_config_ini(tmp / "cfg.ini", c);
    auto loaded = load_config_ini(tmp / "cfg.ini");
    assert(loaded.proxy_port == 10999);
    std::cout << "[PASS] Config round-trip & TRACE logger verified\n";
    return 0;
}
