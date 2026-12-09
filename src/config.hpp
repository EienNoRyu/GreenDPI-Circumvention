#pragma once
// config.hpp — Complete zero-system-proxy configuration for SingGreenRouter C++ v3.2.1.

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

namespace sgr {

struct AppConfig {
    // Operation Mode: "hybrid" | "global-windivert" | "proxifier-wintun"
    // NOTE: System Proxy (WinINET / WinHTTP) and OS DNS settings are NEVER touched in ANY mode!
    std::string routing_mode = "hybrid";

    // Virtual Adapter (Wintun) & Mixed Proxy (for Proxifier)
    bool adapter_enabled = true;
    std::string adapter_name = "SingGreenRouter";
    std::string adapter_ip = "10.77.0.1";
    std::string adapter_mask = "255.255.255.252";
    int proxy_port = 10808;
    std::string outbound_ip = "";  // Auto-detect Wi-Fi/Ethernet IP if blank
    bool allow_lan = false;
    bool auto_firewall = true;

    // GreenTunnel v3 DPI Bypass Engine (defaults match verified working GreenTunnel settings)
    bool dpi_enabled = true;
    int fragment_size = 40;
    int fragment_delay_ms = 2;
    bool tls_records = false;         // Matches working GreenTunnel v3 (OFF by default)
    bool sni_midpoint_split = true;   // Guarantees short SNIs like nyaa.si are always split
    bool https_only = false;

    // WinDivert Global Kernel Packet Desync & Transparent DoH (Zero System Proxy / Zero OS DNS edits!)
    bool windivert_https = true;      // Intercept & split outbound TCP/443 ClientHello
    bool windivert_http = true;       // Intercept & split outbound TCP/80 HTTP Host
    bool windivert_dns_doh = true;    // Intercept outbound UDP/53 & answer via DoH transparently
    bool windivert_disorder = false;  // Send later segment before earlier segment (disorder)
    int windivert_fake_ttl = 0;       // Optional decoy packet TTL (0 = disabled, e.g. 3-5)

    // Encrypted DNS (DoH RFC 8484)
    std::string dns_mode = "doh";     // "doh" | "plain"
    std::string doh_primary = "https://1.1.1.1/dns-query";
    std::string doh_fallback = "https://8.8.8.8/dns-query";
    bool strict_encrypted_dns = true;
    int dns_cache_size = 2048;

    // NSSM Service & Logging
    std::string service_name = "SingGreenRouterCpp";
    std::string service_display = "SingGreenRouter C++ DPI Engine";
    std::string service_startup = "SERVICE_AUTO_START";
    std::string log_dir = "logs";
};

inline std::string trim_str(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

inline bool save_config_ini(const std::filesystem::path& path, const AppConfig& c) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f << "routing_mode=" << c.routing_mode << "\n"
      << "adapter_enabled=" << (c.adapter_enabled ? "1" : "0") << "\n"
      << "adapter_name=" << c.adapter_name << "\n"
      << "adapter_ip=" << c.adapter_ip << "\n"
      << "adapter_mask=" << c.adapter_mask << "\n"
      << "proxy_port=" << c.proxy_port << "\n"
      << "outbound_ip=" << c.outbound_ip << "\n"
      << "allow_lan=" << (c.allow_lan ? "1" : "0") << "\n"
      << "auto_firewall=" << (c.auto_firewall ? "1" : "0") << "\n"
      << "dpi_enabled=" << (c.dpi_enabled ? "1" : "0") << "\n"
      << "fragment_size=" << c.fragment_size << "\n"
      << "fragment_delay_ms=" << c.fragment_delay_ms << "\n"
      << "tls_records=" << (c.tls_records ? "1" : "0") << "\n"
      << "sni_midpoint_split=" << (c.sni_midpoint_split ? "1" : "0") << "\n"
      << "https_only=" << (c.https_only ? "1" : "0") << "\n"
      << "windivert_https=" << (c.windivert_https ? "1" : "0") << "\n"
      << "windivert_http=" << (c.windivert_http ? "1" : "0") << "\n"
      << "windivert_dns_doh=" << (c.windivert_dns_doh ? "1" : "0") << "\n"
      << "windivert_disorder=" << (c.windivert_disorder ? "1" : "0") << "\n"
      << "windivert_fake_ttl=" << c.windivert_fake_ttl << "\n"
      << "dns_mode=" << c.dns_mode << "\n"
      << "doh_primary=" << c.doh_primary << "\n"
      << "doh_fallback=" << c.doh_fallback << "\n"
      << "strict_encrypted_dns=" << (c.strict_encrypted_dns ? "1" : "0") << "\n"
      << "dns_cache_size=" << c.dns_cache_size << "\n"
      << "service_name=" << c.service_name << "\n"
      << "service_display=" << c.service_display << "\n"
      << "service_startup=" << c.service_startup << "\n"
      << "log_dir=" << c.log_dir << "\n";
    return true;
}

inline AppConfig load_config_ini(const std::filesystem::path& path) {
    AppConfig c;
    std::ifstream f(path);
    if (!f) return c;
    std::string line;
    while (std::getline(f, line)) {
        line = trim_str(line);
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = trim_str(line.substr(0, eq));
        std::string v = trim_str(line.substr(eq + 1));
        auto to_bool = [](const std::string& s) { return s == "1" || s == "true" || s == "yes"; };
        auto to_int = [](const std::string& s, int def) {
            try { return std::stoi(s); } catch (...) { return def; }
        };
        if (k == "routing_mode") c.routing_mode = v;
        else if (k == "adapter_enabled") c.adapter_enabled = to_bool(v);
        else if (k == "adapter_name") c.adapter_name = v;
        else if (k == "adapter_ip") c.adapter_ip = v;
        else if (k == "adapter_mask") c.adapter_mask = v;
        else if (k == "proxy_port") c.proxy_port = to_int(v, 10808);
        else if (k == "outbound_ip") c.outbound_ip = v;
        else if (k == "allow_lan") c.allow_lan = to_bool(v);
        else if (k == "auto_firewall") c.auto_firewall = to_bool(v);
        else if (k == "dpi_enabled") c.dpi_enabled = to_bool(v);
        else if (k == "fragment_size") c.fragment_size = to_int(v, 40);
        else if (k == "fragment_delay_ms") c.fragment_delay_ms = to_int(v, 2);
        else if (k == "tls_records") c.tls_records = to_bool(v);
        else if (k == "sni_midpoint_split") c.sni_midpoint_split = to_bool(v);
        else if (k == "https_only") c.https_only = to_bool(v);
        else if (k == "windivert_https") c.windivert_https = to_bool(v);
        else if (k == "windivert_http") c.windivert_http = to_bool(v);
        else if (k == "windivert_dns_doh") c.windivert_dns_doh = to_bool(v);
        else if (k == "windivert_disorder") c.windivert_disorder = to_bool(v);
        else if (k == "windivert_fake_ttl") c.windivert_fake_ttl = to_int(v, 0);
        else if (k == "dns_mode") c.dns_mode = v;
        else if (k == "doh_primary") c.doh_primary = v;
        else if (k == "doh_fallback") c.doh_fallback = v;
        else if (k == "strict_encrypted_dns") c.strict_encrypted_dns = to_bool(v);
        else if (k == "dns_cache_size") c.dns_cache_size = to_int(v, 2048);
        else if (k == "service_name") c.service_name = v;
        else if (k == "service_display") c.service_display = v;
        else if (k == "service_startup") c.service_startup = v;
        else if (k == "log_dir") c.log_dir = v;
    }
    return c;
}

inline std::string export_singbox_json(const AppConfig& c) {
    std::ostringstream o;
    o << "{\n"
      << "  \"log\": { \"level\": \"trace\", \"timestamp\": true },\n"
      << "  \"inbounds\": [\n"
      << "    { \"type\": \"mixed\", \"tag\": \"mixed-in\", \"listen\": \"" << c.adapter_ip
      << "\", \"listen_port\": " << c.proxy_port << " }\n"
      << "  ],\n"
      << "  \"outbounds\": [\n"
      << "    { \"type\": \"direct\", \"tag\": \"direct-dpi\" }\n"
      << "  ]\n"
      << "}\n";
    return o.str();
}

}  // namespace sgr
