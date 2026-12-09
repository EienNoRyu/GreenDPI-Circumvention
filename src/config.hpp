#pragma once
// config.hpp — Full GreenTunnel v3 + Wintun Adapter + NSSM Service configuration with INI persistence.

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <unordered_map>

namespace sgr {

struct AppConfig {
    // --- GreenTunnel v3 Server ---
    std::string host            = "127.0.0.1";
    int proxy_port              = 8000;
    bool https_only             = false;
    bool system_proxy           = true;   // GreenTunnel v3 ephemeral System Proxy (snapshot + auto-restore)

    // --- GreenTunnel v3 Fragmentation ---
    bool dpi_enabled            = true;
    int fragment_size           = 40;
    bool tls_records            = false;
    int fragment_delay_ms       = 0;
    bool sni_midpoint_split     = true;

    // --- GreenTunnel v3 DNS ---
    std::string dns_mode        = "doh";  // "doh" | "dot" | "plain"
    std::string doh_primary     = "https://1.1.1.1/dns-query";
    std::string doh_fallback    = "https://8.8.8.8/dns-query";
    std::string dot_host        = "1.1.1.1";
    int dot_port                = 853;
    std::string plain_dns       = "1.1.1.1";
    std::string ip_family       = "ipv4"; // "ipv4" | "ipv6" | "ipv4-first" | "ipv6-first"
    bool strict_encrypted_dns   = true;
    int dns_cache_size          = 2048;

    // --- GreenTunnel v3 Startup & Diagnostics ---
    bool turn_on_at_launch      = false;
    bool launch_at_login        = false;
    std::string log_level       = "info";
    std::string log_dir         = "logs";

    // --- Wintun Virtual Adapter (Proxifier Routing) ---
    bool adapter_enabled        = true;
    std::string adapter_name    = "SingGreenRouter";
    std::string adapter_ip      = "10.77.0.1";
    std::string adapter_mask    = "255.255.255.252";
    std::string outbound_ip     = "";
    bool allow_lan              = false;
    bool auto_firewall          = true;

    // --- Legacy compatibility fields (for unit tests) ---
    std::string routing_mode    = "hybrid";
    bool windivert_https        = true;
    bool windivert_http         = true;
    bool windivert_dns_doh      = true;
    bool windivert_disorder     = false;
    int windivert_fake_ttl      = 0;

    // --- Optional Windows Service (NSSM) ---
    std::string service_name    = "SingGreenRouterSvc";
    std::string service_display = "GreenTunnel Studio C++ DPI Router";
    std::string service_startup = "SERVICE_AUTO_START";
};

inline std::string trim_str(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

inline bool parse_bool(const std::string& v, bool def) {
    std::string l = trim_str(v);
    std::transform(l.begin(), l.end(), l.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (l == "1" || l == "true" || l == "yes" || l == "on") return true;
    if (l == "0" || l == "false" || l == "no" || l == "off") return false;
    return def;
}

inline int parse_int(const std::string& v, int def) {
    try { return std::stoi(trim_str(v)); } catch (...) { return def; }
}

inline AppConfig load_config_ini(const std::filesystem::path& path) {
    AppConfig c;
    std::ifstream f(path);
    if (!f) return c;
    std::unordered_map<std::string, std::string> kv;
    std::string line;
    while (std::getline(f, line)) {
        line = trim_str(line);
        if (line.empty() || line[0] == '#' || line[0] == ';' || line[0] == '[') continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        kv[trim_str(line.substr(0, eq))] = trim_str(line.substr(eq + 1));
    }
    auto get = [&](const char* k, const std::string& d) {
        auto it = kv.find(k); return it == kv.end() ? d : it->second;
    };
    c.host               = get("host", c.host);
    c.proxy_port         = parse_int(get("proxy_port", std::to_string(c.proxy_port)), c.proxy_port);
    c.https_only         = parse_bool(get("https_only", "0"), c.https_only);
    c.system_proxy       = parse_bool(get("system_proxy", "1"), c.system_proxy);

    c.dpi_enabled        = parse_bool(get("dpi_enabled", "1"), c.dpi_enabled);
    c.fragment_size      = parse_int(get("fragment_size", "40"), c.fragment_size);
    c.tls_records        = parse_bool(get("tls_records", "0"), c.tls_records);
    c.fragment_delay_ms  = parse_int(get("fragment_delay_ms", "0"), c.fragment_delay_ms);
    c.sni_midpoint_split = parse_bool(get("sni_midpoint_split", "1"), c.sni_midpoint_split);

    c.dns_mode           = get("dns_mode", c.dns_mode);
    c.doh_primary        = get("doh_primary", c.doh_primary);
    c.doh_fallback       = get("doh_fallback", c.doh_fallback);
    c.dot_host           = get("dot_host", c.dot_host);
    c.dot_port           = parse_int(get("dot_port", "853"), c.dot_port);
    c.plain_dns          = get("plain_dns", c.plain_dns);
    c.ip_family          = get("ip_family", c.ip_family);
    c.strict_encrypted_dns = parse_bool(get("strict_encrypted_dns", "1"), c.strict_encrypted_dns);
    c.dns_cache_size     = parse_int(get("dns_cache_size", "2048"), c.dns_cache_size);

    c.turn_on_at_launch  = parse_bool(get("turn_on_at_launch", "0"), c.turn_on_at_launch);
    c.launch_at_login    = parse_bool(get("launch_at_login", "0"), c.launch_at_login);
    c.log_level          = get("log_level", c.log_level);
    c.log_dir            = get("log_dir", c.log_dir);

    c.adapter_enabled    = parse_bool(get("adapter_enabled", "1"), c.adapter_enabled);
    c.adapter_name       = get("adapter_name", c.adapter_name);
    c.adapter_ip         = get("adapter_ip", c.adapter_ip);
    c.adapter_mask       = get("adapter_mask", c.adapter_mask);
    c.outbound_ip        = get("outbound_ip", c.outbound_ip);
    c.allow_lan          = parse_bool(get("allow_lan", "0"), c.allow_lan);
    c.auto_firewall      = parse_bool(get("auto_firewall", "1"), c.auto_firewall);

    c.service_name       = get("service_name", c.service_name);
    c.service_display    = get("service_display", c.service_display);
    c.service_startup    = get("service_startup", c.service_startup);
    return c;
}

inline bool save_config_ini(const std::filesystem::path& path, const AppConfig& c) {
    std::ofstream f(path, std::ios::trunc);
    if (!f) return false;
    f << "[GreenTunnel]\n";
    f << "host=" << c.host << "\n";
    f << "proxy_port=" << c.proxy_port << "\n";
    f << "https_only=" << (c.https_only ? 1 : 0) << "\n";
    f << "system_proxy=" << (c.system_proxy ? 1 : 0) << "\n";
    f << "dpi_enabled=" << (c.dpi_enabled ? 1 : 0) << "\n";
    f << "fragment_size=" << c.fragment_size << "\n";
    f << "tls_records=" << (c.tls_records ? 1 : 0) << "\n";
    f << "fragment_delay_ms=" << c.fragment_delay_ms << "\n";
    f << "sni_midpoint_split=" << (c.sni_midpoint_split ? 1 : 0) << "\n";
    f << "dns_mode=" << c.dns_mode << "\n";
    f << "doh_primary=" << c.doh_primary << "\n";
    f << "doh_fallback=" << c.doh_fallback << "\n";
    f << "dot_host=" << c.dot_host << "\n";
    f << "dot_port=" << c.dot_port << "\n";
    f << "plain_dns=" << c.plain_dns << "\n";
    f << "ip_family=" << c.ip_family << "\n";
    f << "strict_encrypted_dns=" << (c.strict_encrypted_dns ? 1 : 0) << "\n";
    f << "dns_cache_size=" << c.dns_cache_size << "\n";
    f << "turn_on_at_launch=" << (c.turn_on_at_launch ? 1 : 0) << "\n";
    f << "launch_at_login=" << (c.launch_at_login ? 1 : 0) << "\n";
    f << "log_level=" << c.log_level << "\n";
    f << "log_dir=" << c.log_dir << "\n\n";
    f << "[Adapter]\n";
    f << "adapter_enabled=" << (c.adapter_enabled ? 1 : 0) << "\n";
    f << "adapter_name=" << c.adapter_name << "\n";
    f << "adapter_ip=" << c.adapter_ip << "\n";
    f << "adapter_mask=" << c.adapter_mask << "\n";
    f << "outbound_ip=" << c.outbound_ip << "\n";
    f << "allow_lan=" << (c.allow_lan ? 1 : 0) << "\n";
    f << "auto_firewall=" << (c.auto_firewall ? 1 : 0) << "\n\n";
    f << "[Service]\n";
    f << "service_name=" << c.service_name << "\n";
    f << "service_display=" << c.service_display << "\n";
    f << "service_startup=" << c.service_startup << "\n";
    return true;
}

}  // namespace sgr
