// main_gui.cpp — GreenTunnel Studio C++ v4.8.1
// Glossy GDI+ Glassmorphic GUI + GreenTunnel v3 Engine + sing-box-style Persistent Wintun Adapter + NSSM Service.
// Statically linked 64-bit Windows executable — zero non-system DLL dependencies.

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <winhttp.h>
#include <gdiplus.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <deque>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "adapter_bridge.hpp"
#include "wintun_l3_bridge.hpp"
#include "wintun_tun_router.hpp"
#include "config.hpp"
#include "dns_resolver.hpp"
#include "dpi_engine.hpp"
#include "gui_renderer.hpp"
#include "keeper_state.hpp"
#include "nssm_manager.hpp"
#include "process_excluder.hpp"
#include "proxy_server.hpp"
#include "tray_popup.hpp"
#include "system_proxy.hpp"
#include "trace_logger.hpp"
#include "uplink_monitor.hpp"
#include "wintun_adapter.hpp"

using namespace sgr;
using namespace sgr::ui;

namespace {

constexpr int WIN_W = 980;
constexpr int WIN_H = 670;
constexpr int SIDEBAR_W = 250;

enum {
    WM_APP_LOG = WM_APP + 1,
    WM_APP_TRAY = WM_APP + 2,
    TIMER_STATS = 1,

    // Tab 0 (GreenTunnel) native inputs
    ID_ED_HOST = 2001, ID_ED_PORT, ID_CMB_FAMILY,
    ID_ED_FRAG_SIZE, ID_ED_FRAG_DELAY,
    ID_CMB_DNS_MODE, ID_ED_DOH_PRIMARY, ID_ED_DOH_FALLBACK,
    ID_ED_DOT_HOST, ID_ED_DOT_PORT, ID_ED_PLAIN_DNS,

    // Tab 1 (sing-box-style Adapter Profile) native inputs
    ID_ED_ADAPTER_NAME = 2100, ID_ED_ADAPTER_IP, ID_ED_ADAPTER_MASK, ID_ED_ADAPTER_MTU,
    ID_CMB_ADAPTER_STACK, ID_ED_ADAPTER_METRIC, ID_ED_ADAPTER_UDP_TO, ID_ED_OUTBOUND_IP,
    ID_ED_ADAPTER_EXCL, ID_ED_ADAPTER_TTYPE, ID_ED_ADAPTER_INET6, ID_CMB_ADAPTER_DNSMODE, ID_ED_ADAPTER_RADDR,

    // Tab 2 (Service)
    ID_ED_SVC_NAME = 2200, ID_ED_SVC_DISPLAY, ID_ED_KSVC_NAME, ID_ED_KSVC_DISPLAY,

    // Tab 3 (Console)
    ID_CMB_LOG_FILTER = 2300, ID_ED_CONSOLE,
};

struct HitRegion {
    int id = 0;
    RECT rc{};
    bool is_orb = false;
};

enum HitId {
    HIT_NONE = 0,
    HIT_ORB = 100,
    HIT_NAV_GT = 101, HIT_NAV_ADAPTER, HIT_NAV_SERVICE, HIT_NAV_CONSOLE,
    HIT_BTN_TEST = 110, HIT_BTN_SAVE,

    // Tab 0 (GreenTunnel) pill toggles
    HIT_TGL_SYSPROXY = 200, HIT_TGL_HTTPS_ONLY, HIT_TGL_DPI, HIT_TGL_TLS_REC,
    HIT_TGL_SNI_MID, HIT_TGL_STRICT_DNS, HIT_TGL_AUTO_ON, HIT_TGL_LOGIN,

    // Tab 1 (sing-box-style Adapter) pill toggles & manual lifecycle buttons
    HIT_TGL_ADAPTER = 300, HIT_TGL_PERSIST, HIT_TGL_AUTO_ROUTE, HIT_TGL_STRICT_ROUTE,
    HIT_TGL_SNIFF, HIT_TGL_EP_NAT, HIT_TGL_FIREWALL, HIT_TGL_ALLOW_LAN,
    HIT_BTN_ADAP_CREATE = 320, HIT_BTN_ADAP_DELETE,

    // Tab 2 (Service & Deps) glossy buttons
    HIT_BTN_FETCH_DEPS = 400, HIT_BTN_RESCAN, HIT_BTN_OPEN_LOGS,
    HIT_BTN_NSSM_INSTALL, HIT_BTN_NSSM_START, HIT_BTN_NSSM_STOP,
    HIT_BTN_NSSM_RESTART, HIT_BTN_NSSM_STATUS, HIT_BTN_NSSM_REMOVE,
    HIT_BTN_KSVC_INSTALL, HIT_BTN_KSVC_START, HIT_BTN_KSVC_STOP,
    HIT_BTN_KSVC_RESTART, HIT_BTN_KSVC_STATUS, HIT_BTN_KSVC_REMOVE,

    // Tab 3 (Console) glossy buttons
    HIT_BTN_CLEAR = 500, HIT_BTN_CON_LOGS,
};

struct LogEntry { LogLevel level; std::string text; };


struct AppState {
    std::filesystem::path exe_path;
    std::filesystem::path app_dir;
    std::filesystem::path cfg_path;
    AppConfig cfg;

    WintunAdapter wintun;  // Persistent lifetime so adapter stays present when engine is stopped
    std::unique_ptr<AdapterBridge> bridge;
    std::unique_ptr<WintunL3Bridge> l3_bridge;
    std::unique_ptr<WintunTunRouter> tun_router;
    std::unique_ptr<MixedProxyServer> proxy;
    SystemProxyManager sys_proxy;
    UplinkMonitor uplink_monitor;
    TrayControlPopup tray_popup;
    bool tray_added = false;
    HICON tray_icon = nullptr;
    HANDLE engine_mutex = nullptr;
    std::atomic<bool> running{false};

    HWND hwnd = nullptr;
    int active_tab = 0;
    int hover_id = HIT_NONE;
    std::vector<HitRegion> hits;
    bool bin_wintun_ok = false;
    bool bin_nssm_ok = false;

    HFONT font_ui = nullptr;
    HFONT font_mono = nullptr;
    HBRUSH br_input = nullptr;
    HBRUSH br_console = nullptr;

    std::mutex log_mu;
    std::deque<LogEntry> log_ring;
    std::string console_filter = "ALL";
} G;

std::wstring to_w(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string from_w(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

std::string get_ed(int id) {
    HWND hw = GetDlgItem(G.hwnd, id);
    if (!hw) return "";
    int len = GetWindowTextLengthW(hw);
    if (len <= 0) return "";
    std::wstring w(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(hw, w.data(), len + 1);
    w.resize(static_cast<size_t>(len));
    return trim_str(from_w(w));
}

void set_ed(int id, const std::string& s) {
    HWND hw = GetDlgItem(G.hwnd, id);
    if (hw) SetWindowTextW(hw, to_w(s).c_str());
}

void set_launch_at_login(bool enable) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                      0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS) return;
    if (enable) {
        std::wstring cmd = L"\"" + G.exe_path.wstring() + L"\"";
        RegSetValueExW(hKey, L"GreenTunnelStudioCpp", 0, REG_SZ,
                       reinterpret_cast<const BYTE*>(cmd.c_str()),
                       static_cast<DWORD>((cmd.size() + 1) * sizeof(wchar_t)));
    } else {
        RegDeleteValueW(hKey, L"GreenTunnelStudioCpp");
    }
    RegCloseKey(hKey);
}

bool is_another_engine_running() {
    HANDLE h = OpenMutexW(SYNCHRONIZE, FALSE, L"Global\\GreenTunnelStudioEngineMutex");
    if (h) { CloseHandle(h); return true; }
    return false;
}


void scan_binaries() {
    G.bin_wintun_ok = std::filesystem::is_regular_file(G.app_dir / "bin" / "wintun.dll");
    G.bin_nssm_ok   = std::filesystem::is_regular_file(G.app_dir / "bin" / "nssm.exe");
}

void collect_inputs_to_cfg() {
    G.cfg.host              = get_ed(ID_ED_HOST);
    G.cfg.proxy_port        = parse_int(get_ed(ID_ED_PORT), G.cfg.proxy_port);
    G.cfg.fragment_size     = std::max(4, parse_int(get_ed(ID_ED_FRAG_SIZE), G.cfg.fragment_size));
    G.cfg.fragment_delay_ms = std::max(0, parse_int(get_ed(ID_ED_FRAG_DELAY), G.cfg.fragment_delay_ms));

    static const char* fams[] = {"ipv4", "ipv6", "ipv4-first", "ipv6-first"};
    int fi = static_cast<int>(SendMessageW(GetDlgItem(G.hwnd, ID_CMB_FAMILY), CB_GETCURSEL, 0, 0));
    if (fi >= 0 && fi < 4) G.cfg.ip_family = fams[fi];

    static const char* dmodes[] = {"doh", "dot", "plain"};
    int di = static_cast<int>(SendMessageW(GetDlgItem(G.hwnd, ID_CMB_DNS_MODE), CB_GETCURSEL, 0, 0));
    if (di >= 0 && di < 3) G.cfg.dns_mode = dmodes[di];

    G.cfg.doh_primary   = get_ed(ID_ED_DOH_PRIMARY);
    G.cfg.doh_fallback  = get_ed(ID_ED_DOH_FALLBACK);
    G.cfg.dot_host      = get_ed(ID_ED_DOT_HOST);
    G.cfg.dot_port      = parse_int(get_ed(ID_ED_DOT_PORT), 853);
    G.cfg.plain_dns     = get_ed(ID_ED_PLAIN_DNS);

    G.cfg.adapter_name         = get_ed(ID_ED_ADAPTER_NAME);
    G.cfg.adapter_ip           = get_ed(ID_ED_ADAPTER_IP);
    G.cfg.adapter_mask         = get_ed(ID_ED_ADAPTER_MASK);
    G.cfg.adapter_mtu          = std::clamp(parse_int(get_ed(ID_ED_ADAPTER_MTU), 1500), 1280, 9000);
    static const char* stacks[] = {"mixed", "system", "gvisor"};
    int si = static_cast<int>(SendMessageW(GetDlgItem(G.hwnd, ID_CMB_ADAPTER_STACK), CB_GETCURSEL, 0, 0));
    if (si >= 0 && si < 3) G.cfg.adapter_stack = stacks[si];
    G.cfg.adapter_route_metric = std::clamp(parse_int(get_ed(ID_ED_ADAPTER_METRIC), 9999), 1, 9999);
    G.cfg.adapter_udp_timeout  = std::clamp(parse_int(get_ed(ID_ED_ADAPTER_UDP_TO), 60), 10, 600);
    G.cfg.outbound_ip          = get_ed(ID_ED_OUTBOUND_IP);
    G.cfg.adapter_exclude_cidrs= get_ed(ID_ED_ADAPTER_EXCL);
    G.cfg.adapter_tunnel_type  = get_ed(ID_ED_ADAPTER_TTYPE);
    G.cfg.adapter_inet6        = get_ed(ID_ED_ADAPTER_INET6);
    G.cfg.adapter_route_address= get_ed(ID_ED_ADAPTER_RADDR);
    static const char* adns[] = {"disabled", "native", "hijack"};
    int adi = static_cast<int>(SendMessageW(GetDlgItem(G.hwnd, ID_CMB_ADAPTER_DNSMODE), CB_GETCURSEL, 0, 0));
    if (adi >= 0 && adi < 3) G.cfg.adapter_dns_mode = adns[adi];

    G.cfg.service_name    = get_ed(ID_ED_SVC_NAME);
    G.cfg.service_display = get_ed(ID_ED_SVC_DISPLAY);
    G.cfg.keeper_service_name    = get_ed(ID_ED_KSVC_NAME);
    G.cfg.keeper_service_display = get_ed(ID_ED_KSVC_DISPLAY);
}

void apply_cfg_to_inputs() {
    set_ed(ID_ED_HOST, G.cfg.host);
    set_ed(ID_ED_PORT, std::to_string(G.cfg.proxy_port));
    set_ed(ID_ED_FRAG_SIZE, std::to_string(G.cfg.fragment_size));
    set_ed(ID_ED_FRAG_DELAY, std::to_string(G.cfg.fragment_delay_ms));

    int fi = (G.cfg.ip_family == "ipv6") ? 1 : (G.cfg.ip_family == "ipv4-first" ? 2 : (G.cfg.ip_family == "ipv6-first" ? 3 : 0));
    SendMessageW(GetDlgItem(G.hwnd, ID_CMB_FAMILY), CB_SETCURSEL, fi, 0);

    int di = (G.cfg.dns_mode == "dot") ? 1 : (G.cfg.dns_mode == "plain" ? 2 : 0);
    SendMessageW(GetDlgItem(G.hwnd, ID_CMB_DNS_MODE), CB_SETCURSEL, di, 0);

    set_ed(ID_ED_DOH_PRIMARY, G.cfg.doh_primary);
    set_ed(ID_ED_DOH_FALLBACK, G.cfg.doh_fallback);
    set_ed(ID_ED_DOT_HOST, G.cfg.dot_host);
    set_ed(ID_ED_DOT_PORT, std::to_string(G.cfg.dot_port));
    set_ed(ID_ED_PLAIN_DNS, G.cfg.plain_dns);

    set_ed(ID_ED_ADAPTER_NAME, G.cfg.adapter_name);
    set_ed(ID_ED_ADAPTER_IP, G.cfg.adapter_ip);
    set_ed(ID_ED_ADAPTER_MASK, G.cfg.adapter_mask);
    set_ed(ID_ED_ADAPTER_MTU, std::to_string(G.cfg.adapter_mtu));
    int si = (G.cfg.adapter_stack == "system") ? 1 : (G.cfg.adapter_stack == "gvisor" ? 2 : 0);
    SendMessageW(GetDlgItem(G.hwnd, ID_CMB_ADAPTER_STACK), CB_SETCURSEL, si, 0);
    set_ed(ID_ED_ADAPTER_METRIC, std::to_string(G.cfg.adapter_route_metric));
    set_ed(ID_ED_ADAPTER_UDP_TO, std::to_string(G.cfg.adapter_udp_timeout));
    set_ed(ID_ED_OUTBOUND_IP, G.cfg.outbound_ip);
    set_ed(ID_ED_ADAPTER_EXCL, G.cfg.adapter_exclude_cidrs);
    set_ed(ID_ED_ADAPTER_TTYPE, G.cfg.adapter_tunnel_type);
    set_ed(ID_ED_ADAPTER_INET6, G.cfg.adapter_inet6);
    set_ed(ID_ED_ADAPTER_RADDR, G.cfg.adapter_route_address);
    int adi = (G.cfg.adapter_dns_mode == "native") ? 1 : (G.cfg.adapter_dns_mode == "hijack" ? 2 : 0);
    SendMessageW(GetDlgItem(G.hwnd, ID_CMB_ADAPTER_DNSMODE), CB_SETCURSEL, adi, 0);

    set_ed(ID_ED_SVC_NAME, G.cfg.service_name);
    set_ed(ID_ED_SVC_DISPLAY, G.cfg.service_display);
    set_ed(ID_ED_KSVC_NAME, G.cfg.keeper_service_name);
    set_ed(ID_ED_KSVC_DISPLAY, G.cfg.keeper_service_display);
}

bool start_engine() {
    if (G.running.load()) return true;
    G.engine_mutex = CreateMutexW(nullptr, TRUE, L"Global\\GreenTunnelStudioEngineMutex");
    if (G.engine_mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        log_err("ENGINE", "Another GreenTunnel Studio instance (or Service) is already running!");
        CloseHandle(G.engine_mutex);
        G.engine_mutex = nullptr;
        return false;
    }

    log_info("ENGINE", "[START] Starting GreenTunnel Studio C++ v4.8.1 (port=" + std::to_string(G.cfg.proxy_port) +
                       ", frag=" + std::to_string(G.cfg.fragment_size) + "B, stack=" + G.cfg.adapter_stack +
                       ", mtu=" + std::to_string(G.cfg.adapter_mtu) + ", persist_adapter=" +
                       std::string(G.cfg.adapter_persist ? "ON" : "OFF") + ")...");

    PhysicalUplinkInfo up = UplinkMonitor::detect_best(G.wintun.if_index(), G.cfg.adapter_ip, G.cfg.outbound_ip);
    std::string phys_ip = (G.cfg.outbound_ip.empty() || G.cfg.outbound_ip == "auto") ? up.local_ip : G.cfg.outbound_ip;
    log_info("ENGINE", "Physical uplink: ifIndex=" + std::to_string(up.if_index) +
                       " local=" + (phys_ip.empty() ? "auto" : phys_ip) +
                       " gw=" + (up.gw_ip.empty() ? "none" : up.gw_ip));

    // 1. Service 1 -> Service 2 coordination: check evidence file, auto-create/start Service 2 if absent!
    std::string active_adapter_name = G.cfg.adapter_name;
    std::string active_tunnel_type  = G.cfg.adapter_tunnel_type;
    std::string tun_gw = WintunAdapter::compute_tun_gateway(G.cfg.adapter_ip);
    if (G.cfg.adapter_enabled) {
        if (G.cfg.adapter_persist) {
            KeeperEvidence ev = KeeperCoordinator::ensure_keeper_running(G.app_dir, G.exe_path, G.cfg);
            if (ev.valid) {
                active_adapter_name = ev.adapter_name;
                if (!ev.tunnel_type.empty()) active_tunnel_type = ev.tunnel_type;
            }
        }
        G.l3_bridge = std::make_unique<WintunL3Bridge>();
        G.tun_router = std::make_unique<WintunTunRouter>();
        in_addr gwa{}; inet_pton(AF_INET, tun_gw.c_str(), &gwa);
        uint32_t gw_net = gwa.s_addr;
        uint16_t pport = static_cast<uint16_t>(G.cfg.proxy_port);
        G.wintun.start(G.app_dir, active_adapter_name, G.cfg.adapter_ip, G.cfg.adapter_mask,
                       G.cfg.proxy_port, G.cfg.auto_firewall,
                       G.cfg.adapter_auto_route, up.if_index, up.gw_ip,
                       [gw_net, pport](const uint8_t* p, size_t n) {
                           if (n >= 40 && (p[0] >> 4) == 4 && p[9] == 6) {
                               uint32_t dst_ip = 0; std::memcpy(&dst_ip, p + 16, 4);
                               size_t ihl = static_cast<size_t>(p[0] & 0x0Fu) * 4u;
                               if (dst_ip == gw_net && n >= ihl + 4) {
                                   uint16_t dp = (uint16_t(p[ihl + 2]) << 8) | p[ihl + 3];
                                   if (dp == pport) {
                                       if (G.l3_bridge) G.l3_bridge->handle_ip_packet(p, n);
                                       return;
                                   }
                               }
                           }
                           if (G.tun_router) G.tun_router->handle_ip_packet(p, n);
                       },
                       G.cfg.adapter_mtu, G.cfg.adapter_route_metric, active_tunnel_type, G.cfg.adapter_inet6,
                       G.cfg.adapter_exclude_cidrs);
    }

    auto refresh_cb = []() {
        G.uplink_monitor.refresh_now("wsa-failover");
    };

    // 2. Start GreenTunnel v3 Core Engine on 127.0.0.1:<port>
    G.proxy = std::make_unique<MixedProxyServer>();
    if (!G.proxy->start(G.cfg, G.cfg.host, phys_ip, up.if_index, refresh_cb)) {
        G.wintun.stop(G.cfg.adapter_persist);
        if (G.engine_mutex) { ReleaseMutex(G.engine_mutex); CloseHandle(G.engine_mutex); G.engine_mutex = nullptr; }
        return false;
    }

    // 2b. Start Wintun L3 Router + L3 Bridge + Adapter Bridge
    if (G.cfg.adapter_enabled && G.wintun.is_up()) {
        auto send_fn = [](const uint8_t* p, size_t n) { return G.wintun.send_packet(p, n); };
        if (G.tun_router) {
            G.tun_router->set_uplink_mtu(up.mtu, up.is_mobile_tether);
            G.tun_router->start(G.cfg, phys_ip, up.if_index, send_fn, refresh_cb);
        }
        if (G.l3_bridge)  G.l3_bridge->start(tun_gw, G.cfg.proxy_port, send_fn);
        G.bridge = std::make_unique<AdapterBridge>();
        G.bridge->start(G.cfg.adapter_ip, G.cfg.proxy_port, "127.0.0.1");
    }

    // 2c. Start Real-Time Dynamic Physical Uplink Monitor (zero-restart Wi-Fi <-> USB Tethering & DHCP failover!)
    G.uplink_monitor.start(
        G.wintun.if_index(), G.cfg.adapter_ip, G.cfg.outbound_ip,
        [](const PhysicalUplinkInfo& fresh) {
            if (!G.running.load()) return;
            std::string new_ip = (G.cfg.outbound_ip.empty() || G.cfg.outbound_ip == "auto")
                ? fresh.local_ip : G.cfg.outbound_ip;
            if (G.proxy)      G.proxy->update_uplink(fresh.if_index, new_ip);
            if (G.tun_router) G.tun_router->update_uplink(fresh.if_index, new_ip, fresh.mtu, fresh.is_mobile_tether);
            if (G.cfg.adapter_enabled && G.cfg.adapter_auto_route && G.wintun.is_up()) {
                G.wintun.update_physical_bypass_routes(fresh.if_index, fresh.gw_ip);
            }
        });

    // 3. GreenTunnel v3 Crash-Safe Ephemeral System Proxy
    if (G.cfg.system_proxy) {
        G.sys_proxy.enable(G.cfg.host, G.cfg.proxy_port, ProcessExcluder::instance().build_known_game_bypass_suffix());
    }

    G.running = true;
    log_info("ENGINE", "[START] GreenTunnel Studio READY | Proxy=127.0.0.1:" + std::to_string(G.cfg.proxy_port) +
                       " | Adapter=" + G.cfg.adapter_name + " (" + G.cfg.adapter_ip + ")");
    if (G.hwnd) InvalidateRect(G.hwnd, nullptr, FALSE);
    return true;
}

void stop_engine(bool force_delete_adapter = false) {
    if (!G.running.load() && !G.proxy && !G.sys_proxy.is_active() && !force_delete_adapter) return;
    log_info("ENGINE", "[STOP] Stopping GreenTunnel Studio (keep_adapter=" +
                       std::string((!force_delete_adapter && G.cfg.adapter_persist) ? "YES" : "NO") + ")...");
    G.running = false;
    G.uplink_monitor.stop();
    G.sys_proxy.restore();
    if (G.tun_router) { G.tun_router->stop(); G.tun_router.reset(); }
    if (G.l3_bridge)  { G.l3_bridge->stop();  G.l3_bridge.reset(); }
    if (G.bridge)     { G.bridge->stop();     G.bridge.reset(); }
    if (G.proxy)      { G.proxy->stop();      G.proxy.reset(); }
    G.wintun.stop(!force_delete_adapter && G.cfg.adapter_persist);
    if (G.engine_mutex) { ReleaseMutex(G.engine_mutex); CloseHandle(G.engine_mutex); G.engine_mutex = nullptr; }
    log_info("ENGINE", "[STOP] Engine stopped cleanly.");
    TraceLogger::instance().flush();
    if (G.hwnd) InvalidateRect(G.hwnd, nullptr, FALSE);
}

void run_nyaa_test() {
    std::string loop_ep = "127.0.0.1:" + std::to_string(G.cfg.proxy_port);
    std::string adap_ep = WintunAdapter::compute_tun_gateway(G.cfg.adapter_ip) + ":" + std::to_string(G.cfg.proxy_port);
    bool adap_on = G.wintun.is_up();
    log_info("DIAG", "[START] Testing https://nyaa.si via Loopback (" + loop_ep + ") AND Wintun Adapter (" + adap_ep + ")...");
    std::thread([loop_ep, adap_ep, adap_on]() {
        auto probe = [](const std::string& label, const std::string& ep) {
            std::wstring pw(ep.begin(), ep.end());
            HINTERNET hS = WinHttpOpen(L"GreenTunnelStudio/4.8.0", WINHTTP_ACCESS_TYPE_NAMED_PROXY,
                                       pw.c_str(), WINHTTP_NO_PROXY_BYPASS, 0);
            if (!hS) { log_err("DIAG", label + ": WinHttpOpen failed err=" + std::to_string(GetLastError())); return; }
            WinHttpSetTimeouts(hS, 8000, 8000, 8000, 8000);
            HINTERNET hC = WinHttpConnect(hS, L"nyaa.si", INTERNET_DEFAULT_HTTPS_PORT, 0);
            HINTERNET hR = hC ? WinHttpOpenRequest(hC, L"HEAD", L"/", nullptr, WINHTTP_NO_REFERER,
                                                   WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) : nullptr;
            if (hR && WinHttpSendRequest(hR, WINHTTP_NO_ADDITIONAL_HEADERS, 0, nullptr, 0, 0, 0) &&
                WinHttpReceiveResponse(hR, nullptr)) {
                DWORD status = 0, sz = sizeof(status);
                WinHttpQueryHeaders(hR, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX);
                log_info("DIAG", "[OK] " + label + " -> https://nyaa.si returned HTTP " + std::to_string(status));
            } else {
                log_err("DIAG", label + " -> https://nyaa.si failed, WinHTTP err=" + std::to_string(GetLastError()));
            }
            if (hR) WinHttpCloseHandle(hR);
            if (hC) WinHttpCloseHandle(hC);
            WinHttpCloseHandle(hS);
        };
        probe("Loopback Proxy (" + loop_ep + ")", loop_ep);
        if (adap_on) probe("Wintun Adapter Proxy (" + adap_ep + ")", adap_ep);
    }).detach();
}

void update_child_visibility() {
    auto show_ids = [&](std::initializer_list<int> ids, bool vis) {
        for (int id : ids) {
            HWND hw = GetDlgItem(G.hwnd, id);
            if (hw) ShowWindow(hw, vis ? SW_SHOW : SW_HIDE);
        }
    };
    show_ids({ID_ED_HOST, ID_ED_PORT, ID_CMB_FAMILY, ID_ED_FRAG_SIZE, ID_ED_FRAG_DELAY,
              ID_CMB_DNS_MODE, ID_ED_DOH_PRIMARY, ID_ED_DOH_FALLBACK,
              ID_ED_DOT_HOST, ID_ED_DOT_PORT, ID_ED_PLAIN_DNS}, G.active_tab == 0);
    show_ids({ID_ED_ADAPTER_NAME, ID_ED_ADAPTER_IP, ID_ED_ADAPTER_MASK, ID_ED_ADAPTER_MTU,
              ID_CMB_ADAPTER_STACK, ID_ED_ADAPTER_METRIC, ID_ED_ADAPTER_UDP_TO, ID_ED_OUTBOUND_IP,
              ID_ED_ADAPTER_EXCL, ID_ED_ADAPTER_TTYPE, ID_ED_ADAPTER_INET6, ID_CMB_ADAPTER_DNSMODE, ID_ED_ADAPTER_RADDR}, G.active_tab == 1);
    show_ids({ID_ED_SVC_NAME, ID_ED_SVC_DISPLAY, ID_ED_KSVC_NAME, ID_ED_KSVC_DISPLAY}, G.active_tab == 2);
    show_ids({ID_CMB_LOG_FILTER, ID_ED_CONSOLE}, G.active_tab == 3);
}

void switch_tab(int idx) {
    G.active_tab = idx;
    update_child_visibility();
    InvalidateRect(G.hwnd, nullptr, FALSE);
}

bool passes_filter(LogLevel lv) {
    if (G.console_filter == "ALL") return true;
    return G.console_filter == level_name(lv);
}

void rerender_console() {
    HWND ed = GetDlgItem(G.hwnd, ID_ED_CONSOLE);
    if (!ed) return;
    std::ostringstream oss;
    {
        std::lock_guard<std::mutex> lk(G.log_mu);
        for (const auto& e : G.log_ring) {
            if (passes_filter(e.level)) oss << e.text << "\r\n";
        }
    }
    SetWindowTextW(ed, to_w(oss.str()).c_str());
    int len = GetWindowTextLengthW(ed);
    SendMessageW(ed, EM_SETSEL, len, len);
    SendMessageW(ed, EM_SCROLLCARET, 0, 0);
}

void add_hit(int id, int x, int y, int w, int h, bool is_orb = false) {
    G.hits.push_back({id, RECT{x, y, x + w, y + h}, is_orb});
}

void draw_label(Graphics& g, float x, float y, const wchar_t* text, bool muted = true) {
    FontFamily ff(L"Segoe UI");
    Font f(&ff, 8.6f, muted ? FontStyleRegular : FontStyleBold, UnitPoint);
    SolidBrush br(muted ? rgba(148, 163, 184, 235) : rgba(226, 232, 240, 250));
    g.DrawString(text, -1, &f, PointF(x, y), &br);
}

void render_window(HDC hdc, int w, int h) {
    HDC memDC = CreateCompatibleDC(hdc);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, w, h);
    HGDIOBJ oldBmp = SelectObject(memDC, bmp);

    Graphics g(memDC);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);

    G.hits.clear();
    bool on = G.running.load();

    // 1. Main Obsidian Background
    SolidBrush canvas_br(rgba(10, 14, 21, 255));
    g.FillRectangle(&canvas_br, 0, 0, w, h);

    // 2. Left Glossy Sidebar
    LinearGradientBrush sb_bg(PointF(0, 0), PointF(0, static_cast<float>(h)),
                              rgba(16, 22, 33, 255), rgba(11, 15, 23, 255));
    g.FillRectangle(&sb_bg, 0, 0, SIDEBAR_W, h);
    Pen sb_div(rgba(36, 48, 68, 180), 1.0f);
    g.DrawLine(&sb_div, SIDEBAR_W, 0, SIDEBAR_W, h);

    // Brand Header
    {
        FontFamily ff(L"Segoe UI");
        Font fbrand(&ff, 13.5f, FontStyleBold, UnitPoint);
        SolidBrush wb(rgba(241, 245, 249, 255));
        g.DrawString(L"GreenTunnel", -1, &fbrand, PointF(22.0f, 18.0f), &wb);

        GraphicsPath bp;
        add_round_rect(bp, 144.0f, 20.0f, 84.0f, 22.0f, 11.0f);
        SolidBrush bbg(rgba(16, 185, 129, 38));
        g.FillPath(&bbg, &bp);
        Pen brim(rgba(52, 211, 153, 150), 1.0f);
        g.DrawPath(&brim, &bp);
        Font fb(&ff, 7.6f, FontStyleBold, UnitPoint);
        SolidBrush ftb(rgba(110, 231, 183, 255));
        g.DrawString(L"STUDIO v4.8", -1, &fb, PointF(152.0f, 24.0f), &ftb);
    }

    // 3. Glowing Power Orb
    draw_power_orb(g, 125.0f, 134.0f, 52.0f, on, G.hover_id == HIT_ORB);
    add_hit(HIT_ORB, 125 - 56, 134 - 56, 112, 112, true);

    {
        FontFamily ff(L"Segoe UI");
        StringFormat sf;
        sf.SetAlignment(StringAlignmentCenter);

        Font fst(&ff, 11.5f, FontStyleBold, UnitPoint);
        SolidBrush stb(on ? rgba(52, 211, 153, 255) : rgba(148, 163, 184, 220));
        g.DrawString(on ? L"IS ON" : L"IS OFF", -1, &fst, RectF(0, 198, SIDEBAR_W, 24), &sf, &stb);

        Font fep(&ff, 8.8f, FontStyleRegular, UnitPoint);
        SolidBrush epb(rgba(186, 200, 220, 220));
        std::wstring ep_str = to_w("127.0.0.1:" + std::to_string(G.cfg.proxy_port));
        g.DrawString(ep_str.c_str(), -1, &fep, RectF(0, 222, SIDEBAR_W, 20), &sf, &epb);

        uint64_t tx = (G.proxy ? G.proxy->stats().tx_bytes.load() : 0) +
                      (G.tun_router ? G.tun_router->stats().tx_bytes.load() : 0);
        uint64_t rx = (G.proxy ? G.proxy->stats().rx_bytes.load() : 0) +
                      (G.tun_router ? G.tun_router->stats().rx_bytes.load() : 0);
        uint64_t cc = (G.proxy ? G.proxy->stats().total_conns.load() : 0) +
                      (G.tun_router ? G.tun_router->stats().total_conns.load() : 0);
        std::wstring tel = L"\u2191 " + format_bytes_w(tx) + L"   \u2193 " + format_bytes_w(rx) +
                           L"   \u21C5 " + std::to_wstring(cc);
        Font ftel(&ff, 8.2f, FontStyleRegular, UnitPoint);
        SolidBrush telb(rgba(138, 152, 174, 230));
        g.DrawString(tel.c_str(), -1, &ftel, RectF(0, 244, SIDEBAR_W, 20), &sf, &telb);
    }

    // Status Pills
    draw_status_pill(g, 18, 274, 214, 24,
                     G.sys_proxy.is_active() ? L"System Proxy: ACTIVE" : L"System Proxy: OFF",
                     G.sys_proxy.is_active(), false);
    const wchar_t* adap_pill = G.wintun.is_up()
        ? L"Adapter: ACTIVE (Routing)"
        : (G.wintun.exists() ? L"Adapter: PRESENT (Idle)" : L"Adapter: NOT CREATED");
    draw_status_pill(g, 18, 304, 214, 24, adap_pill, G.wintun.exists(), true);

    // Navigation Pills
    const wchar_t* nav_labels[] = {L"GreenTunnel", L"Adapter Profile", L"Service & Deps", L"Live Console"};
    for (int i = 0; i < 4; ++i) {
        int ny = 350 + i * 44;
        int nid = HIT_NAV_GT + i;
        draw_pill_button(g, 18, static_cast<float>(ny), 214, 36, nav_labels[i],
                         false, G.hover_id == nid, G.active_tab == i);
        add_hit(nid, 18, ny, 214, 36);
    }

    draw_pill_button(g, 18, 558, 214, 38, L"Test nyaa.si", true, G.hover_id == HIT_BTN_TEST);
    add_hit(HIT_BTN_TEST, 18, 558, 214, 38);
    draw_pill_button(g, 18, 606, 214, 34, L"Save & Apply", false, G.hover_id == HIT_BTN_SAVE);
    add_hit(HIT_BTN_SAVE, 18, 606, 214, 34);

    // 4. Right Content Area
    if (G.active_tab == 0) {
        draw_glass_card(g, 272, 18, 686, 188, L"NETWORK & SYSTEM PROXY");
        draw_label(g, 290, 58, L"Bind Host (--host)");
        draw_label(g, 472, 58, L"Port (--port)");
        draw_label(g, 588, 58, L"IP Family (--family)");

        draw_toggle_switch(g, 290, 114, G.cfg.system_proxy, G.hover_id == HIT_TGL_SYSPROXY,
                           L"System Proxy (Point OS at GreenTunnel)",
                           L"Snapshots current Windows proxy and auto-restores on stop, close, or crash");
        add_hit(HIT_TGL_SYSPROXY, 290, 110, 620, 36);

        draw_toggle_switch(g, 290, 158, G.cfg.https_only, G.hover_id == HIT_TGL_HTTPS_ONLY,
                           L"HTTPS Only (--https-only)",
                           L"Reject plain unencrypted HTTP proxy requests");
        add_hit(HIT_TGL_HTTPS_ONLY, 290, 154, 520, 36);

        draw_glass_card(g, 272, 220, 686, 166, L"DPI FRAGMENTATION (GREENTUNNEL v3 ENGINE)");
        draw_toggle_switch(g, 290, 268, G.cfg.dpi_enabled, G.hover_id == HIT_TGL_DPI,
                           L"ClientHello Fragmentation", L"Split TLS ClientHello to hide SNI");
        add_hit(HIT_TGL_DPI, 290, 264, 275, 36);

        draw_label(g, 588, 258, L"Fragment Size (B)");
        draw_label(g, 738, 258, L"Delay (ms)");

        draw_toggle_switch(g, 290, 314, G.cfg.tls_records, G.hover_id == HIT_TGL_TLS_REC,
                           L"TLS Records (--tls-records)", L"Re-frame each piece as its own TLS record (OFF = GreenTunnel default)");
        add_hit(HIT_TGL_TLS_REC, 290, 310, 620, 32);

        draw_toggle_switch(g, 290, 350, G.cfg.sni_midpoint_split, G.hover_id == HIT_TGL_SNI_MID,
                           L"SNI Midpoint Split", L"Guarantee a TCP segment cut directly through the blocked domain");
        add_hit(HIT_TGL_SNI_MID, 290, 346, 620, 32);

        draw_glass_card(g, 272, 400, 686, 248, L"ENCRYPTED DNS & STARTUP");
        draw_label(g, 290, 440, L"DNS Mode (--dns)");
        draw_label(g, 478, 440, L"Primary DoH URL (--doh-url)");
        draw_label(g, 290, 492, L"Fallback DoH URL");
        draw_label(g, 608, 492, L"DoT Host / Port (--dot-host)");
        draw_label(g, 290, 544, L"Plain DNS (--dns-server)");

        draw_toggle_switch(g, 500, 558, G.cfg.strict_encrypted_dns, G.hover_id == HIT_TGL_STRICT_DNS,
                           L"Strict Encrypted DNS", L"Never leak to system plain DNS");
        add_hit(HIT_TGL_STRICT_DNS, 500, 554, 300, 36);

        draw_toggle_switch(g, 290, 604, G.cfg.turn_on_at_launch, G.hover_id == HIT_TGL_AUTO_ON,
                           L"Turn on at launch");
        add_hit(HIT_TGL_AUTO_ON, 290, 600, 220, 30);

        draw_toggle_switch(g, 550, 604, G.cfg.launch_at_login, G.hover_id == HIT_TGL_LOGIN,
                           L"Launch at Windows login");
        add_hit(HIT_TGL_LOGIN, 550, 600, 260, 30);

    } else if (G.active_tab == 1) {
        draw_glass_card(g, 272, 14, 686, 514, L"SING-BOX STYLE TUN ADAPTER PROFILE (NATIVE WINTUN)");

        // Row 1: Enable + Persist + Close-to-Tray toggles
        draw_toggle_switch(g, 290, 52, G.cfg.adapter_enabled, G.hover_id == HIT_TGL_ADAPTER, L"Enable Adapter");
        add_hit(HIT_TGL_ADAPTER, 290, 48, 175, 30);

        draw_toggle_switch(g, 490, 52, G.cfg.adapter_persist, G.hover_id == HIT_TGL_PERSIST, L"Auto-Manage Permanent Adapter via Service 2");
        add_hit(HIT_TGL_PERSIST, 490, 48, 430, 30);

        // Row 2: Live Service-2 Evidence Status Pill + Create/Attach & Delete Buttons
        KeeperEvidence kev = KeeperCoordinator::read_evidence(G.app_dir);
        std::wstring st_txt = kev.valid
            ? to_w("Service 2 Evidence: ACTIVE '" + kev.adapter_name + "' (PID " + std::to_string(kev.pid) + ")")
            : (G.wintun.exists()
                ? to_w("Adapter: LOCAL '" + G.wintun.adapter_name() + "' (ifIndex=" + std::to_string(G.wintun.if_index()) + ")")
                : L"Service 2 Evidence: NOT RUNNING");
        draw_status_pill(g, 290, 88, 336, 28, st_txt.c_str(), kev.valid || G.wintun.exists(), true);

        draw_pill_button(g, 640, 86, 150, 32, L"Create / Attach", true, G.hover_id == HIT_BTN_ADAP_CREATE);
        add_hit(HIT_BTN_ADAP_CREATE, 640, 86, 150, 32);
        draw_pill_button(g, 800, 86, 140, 32, L"Delete Adapter", false, G.hover_id == HIT_BTN_ADAP_DELETE);
        add_hit(HIT_BTN_ADAP_DELETE, 800, 86, 140, 32);

        // Row 3: interface_name, tunnel_type (Device Description!), address, subnet_mask
        draw_label(g, 290, 128, L"interface_name");
        draw_label(g, 466, 128, L"tunnel_type (Device Name)");
        draw_label(g, 650, 128, L"inet4_address");
        draw_label(g, 790, 128, L"subnet_mask");

        // Row 4: inet6_address, mtu, stack, dns_mode
        draw_label(g, 290, 182, L"inet6_address (optional)");
        draw_label(g, 504, 182, L"mtu");
        draw_label(g, 594, 182, L"stack");
        draw_label(g, 718, 182, L"dns_mode");
        draw_label(g, 842, 182, L"metric");

        // Row 5: udp_timeout, outbound_nic, route_address
        draw_label(g, 290, 236, L"udp_timeout (s)");
        draw_label(g, 412, 236, L"outbound_nic (auto)");
        draw_label(g, 578, 236, L"route_address (include CIDRs)");

        // Row 6: route_exclude_address
        draw_label(g, 290, 290, L"route_exclude_address (excluded CIDRs)");

        // Row 7: auto_route + strict_route
        draw_toggle_switch(g, 290, 348, G.cfg.adapter_auto_route, G.hover_id == HIT_TGL_AUTO_ROUTE,
                           L"auto_route (Global Split-Default)", L"OFF = Proxifier-only (recommended)");
        add_hit(HIT_TGL_AUTO_ROUTE, 290, 344, 310, 36);

        draw_toggle_switch(g, 620, 348, G.cfg.adapter_strict_route, G.hover_id == HIT_TGL_STRICT_ROUTE,
                           L"strict_route", L"Isolate non-excluded routes");
        add_hit(HIT_TGL_STRICT_ROUTE, 620, 344, 300, 36);

        // Row 8: sniff + endpoint_independent_nat
        draw_toggle_switch(g, 290, 398, G.cfg.adapter_sniff, G.hover_id == HIT_TGL_SNIFF,
                           L"sniff (TLS SNI / HTTP Host)", L"Inspect ClientHello SNI for DPI split");
        add_hit(HIT_TGL_SNIFF, 290, 394, 310, 36);

        draw_toggle_switch(g, 620, 398, G.cfg.adapter_endpoint_nat, G.hover_id == HIT_TGL_EP_NAT,
                           L"endpoint_independent_nat", L"Full-cone UDP NAT mapping");
        add_hit(HIT_TGL_EP_NAT, 620, 394, 300, 36);

        // Row 9: auto_firewall + allow_lan
        draw_toggle_switch(g, 290, 448, G.cfg.auto_firewall, G.hover_id == HIT_TGL_FIREWALL, L"Auto-Firewall Rules");
        add_hit(HIT_TGL_FIREWALL, 290, 444, 240, 30);

        draw_toggle_switch(g, 620, 448, G.cfg.allow_lan, G.hover_id == HIT_TGL_ALLOW_LAN, L"Allow LAN (0.0.0.0)");
        add_hit(HIT_TGL_ALLOW_LAN, 620, 444, 240, 30);

        // Card 2: Compact Persistence & Proxifier Status
        draw_glass_card(g, 272, 540, 686, 110, L"PROXIFIER & GREYED-OUT PERSISTENCE");
        FontFamily ff(L"Segoe UI");
        Font fb(&ff, 8.8f, FontStyleRegular, UnitPoint);
        SolidBrush tb(rgba(203, 213, 225, 240));
        std::wstring guide =
            L"\u2022 Service 1 automatically checks adapter_keeper_state.ini; if Service 2 is absent, Service 1 installs & starts it.\n"
            L"\u2022 Service 2 holds '" + to_w(G.cfg.adapter_name) + L"' (" + to_w(G.cfg.adapter_tunnel_type) +
            L" Tunnel) permanently (greyed-out when OFF). No tray icon required.";
        g.DrawString(guide.c_str(), -1, &fb, RectF(290, 580, 646, 62), nullptr, &tb);

    } else if (G.active_tab == 2) {
        draw_glass_card(g, 272, 14, 686, 152, L"BINARY DEPENDENCIES (./bin/)");
        draw_status_pill(g, 290, 56, 295, 26,
                         G.bin_wintun_ok ? L"wintun.dll (Virtual Adapter): READY" : L"wintun.dll (Virtual Adapter): MISSING",
                         G.bin_wintun_ok, true);
        draw_status_pill(g, 600, 56, 336, 26,
                         G.bin_nssm_ok ? L"nssm.exe (Windows Service): READY" : L"nssm.exe (Windows Service): MISSING",
                         G.bin_nssm_ok, false);

        draw_pill_button(g, 290, 108, 220, 34, L"Fetch Binaries (setup_deps.ps1)", true, G.hover_id == HIT_BTN_FETCH_DEPS);
        add_hit(HIT_BTN_FETCH_DEPS, 290, 108, 220, 34);
        draw_pill_button(g, 524, 108, 140, 34, L"Re-scan bin/", false, G.hover_id == HIT_BTN_RESCAN);
        add_hit(HIT_BTN_RESCAN, 524, 108, 140, 34);
        draw_pill_button(g, 678, 108, 160, 34, L"Open Logs Folder", false, G.hover_id == HIT_BTN_OPEN_LOGS);
        add_hit(HIT_BTN_OPEN_LOGS, 678, 108, 160, 34);

        const wchar_t* slbls[] = {L"Install", L"Start", L"Stop", L"Restart", L"Status", L"Remove"};

        // Service 1: GreenTunnel DPI Engine + Routing (--headless)
        draw_glass_card(g, 272, 180, 686, 222, L"SERVICE 1 — GREENTUNNEL DPI ENGINE + ADAPTER ROUTING (--headless)");
        draw_label(g, 290, 222, L"Engine Service Name");
        draw_label(g, 550, 222, L"Display Name");
        draw_label(g, 290, 280, L"Runs GreenTunnel DPI Proxy (127.0.0.1:8000) + System Proxy + active Wintun L3 routing in background.");
        for (int i = 0; i < 6; ++i) {
            int bx = 290 + i * 108;
            int bid = HIT_BTN_NSSM_INSTALL + i;
            draw_pill_button(g, static_cast<float>(bx), 320, 98, 34, slbls[i], i == 0, G.hover_id == bid);
            add_hit(bid, bx, 320, 98, 34);
        }

        // Service 2: Permanent Adapter Keeper (--adapter-keeper)
        draw_glass_card(g, 272, 416, 686, 232, L"SERVICE 2 — PERMANENT ADAPTER KEEPER (--adapter-keeper)");
        draw_label(g, 290, 458, L"Keeper Service Name");
        draw_label(g, 550, 458, L"Display Name");
        draw_label(g, 290, 516, L"Holds the Wintun adapter permanently in place (greyed-out / red-X when Engine is OFF) with 0% CPU.");
        for (int i = 0; i < 6; ++i) {
            int bx = 290 + i * 108;
            int bid = HIT_BTN_KSVC_INSTALL + i;
            draw_pill_button(g, static_cast<float>(bx), 556, 98, 34, slbls[i], i == 0, G.hover_id == bid);
            add_hit(bid, bx, 556, 98, 34);
        }

    } else if (G.active_tab == 3) {
        draw_glass_card(g, 272, 18, 686, 630, L"LIVE DIAGNOSTIC CONSOLE (MICROSECOND TRACE)");
        draw_label(g, 290, 64, L"Filter Level:", false);
        draw_pill_button(g, 530, 58, 130, 30, L"Clear Console", false, G.hover_id == HIT_BTN_CLEAR);
        add_hit(HIT_BTN_CLEAR, 530, 58, 130, 30);
        draw_pill_button(g, 674, 58, 150, 30, L"Open Logs Folder", false, G.hover_id == HIT_BTN_CON_LOGS);
        add_hit(HIT_BTN_CON_LOGS, 674, 58, 150, 30);
    }

    BitBlt(hdc, 0, 0, w, h, memDC, 0, 0, SRCCOPY);
    SelectObject(memDC, oldBmp);
    DeleteObject(bmp);
    DeleteDC(memDC);
}

int hit_test(int mx, int my) {
    for (const auto& h : G.hits) {
        if (h.is_orb) {
            double dx = mx - (h.rc.left + h.rc.right) / 2.0;
            double dy = my - (h.rc.top + h.rc.bottom) / 2.0;
            if (dx * dx + dy * dy <= 56.0 * 56.0) return h.id;
        } else if (mx >= h.rc.left && mx <= h.rc.right && my >= h.rc.top && my <= h.rc.bottom) {
            return h.id;
        }
    }
    return HIT_NONE;
}

void handle_click(int id) {
    if (id == HIT_ORB) {
        collect_inputs_to_cfg();
        save_config_ini(G.cfg_path, G.cfg);
        if (G.running.load()) stop_engine(false);
        else start_engine();
        return;
    }
    if (id >= HIT_NAV_GT && id <= HIT_NAV_CONSOLE) { switch_tab(id - HIT_NAV_GT); return; }
    if (id == HIT_BTN_TEST) { switch_tab(3); run_nyaa_test(); return; }
    if (id == HIT_BTN_SAVE) {
        collect_inputs_to_cfg();
        save_config_ini(G.cfg_path, G.cfg);
        set_launch_at_login(G.cfg.launch_at_login);
        log_info("CONFIG", "[SAVE] Saved configuration -> " + G.cfg_path.string());
        if (G.running.load()) {
            log_info("ENGINE", "[RESTART] Applying updated settings...");
            stop_engine(false);
            start_engine();
        }
        return;
    }
    if (id == HIT_BTN_ADAP_CREATE) {
        collect_inputs_to_cfg();
        save_config_ini(G.cfg_path, G.cfg);
        G.wintun.ensure_adapter(G.app_dir, G.cfg.adapter_name, G.cfg.adapter_ip, G.cfg.adapter_mask,
                                G.cfg.adapter_mtu, G.cfg.adapter_route_metric, G.cfg.adapter_tunnel_type, G.cfg.adapter_inet6);
        InvalidateRect(G.hwnd, nullptr, FALSE);
        return;
    }
    if (id == HIT_BTN_ADAP_DELETE) {
        auto nssm = NssmManager::find_nssm(G.app_dir);
        if (!nssm.empty() && !G.cfg.keeper_service_name.empty()) {
            NssmManager::run_nssm(nssm, "stop \"" + G.cfg.keeper_service_name + "\"");
            KeeperCoordinator::remove_evidence(G.app_dir);
        }
        if (G.running.load()) stop_engine(true);
        else G.wintun.delete_adapter();
        InvalidateRect(G.hwnd, nullptr, FALSE);
        return;
    }

    auto toggle_and_save = [&](bool& field, const char* name) {
        field = !field;
        collect_inputs_to_cfg();
        save_config_ini(G.cfg_path, G.cfg);
        log_info("CONFIG", std::string("[MODIFY] ") + name + " -> " + (field ? "ON" : "OFF"));
        InvalidateRect(G.hwnd, nullptr, FALSE);
    };

    switch (id) {
        case HIT_TGL_SYSPROXY:
            toggle_and_save(G.cfg.system_proxy, "system_proxy");
            if (G.running.load()) {
                if (G.cfg.system_proxy) G.sys_proxy.enable(G.cfg.host, G.cfg.proxy_port, ProcessExcluder::instance().build_known_game_bypass_suffix());
                else G.sys_proxy.restore();
                InvalidateRect(G.hwnd, nullptr, FALSE);
            }
            return;
        case HIT_TGL_HTTPS_ONLY:   toggle_and_save(G.cfg.https_only, "https_only"); return;
        case HIT_TGL_DPI:          toggle_and_save(G.cfg.dpi_enabled, "dpi_enabled"); return;
        case HIT_TGL_TLS_REC:      toggle_and_save(G.cfg.tls_records, "tls_records"); return;
        case HIT_TGL_SNI_MID:      toggle_and_save(G.cfg.sni_midpoint_split, "sni_midpoint_split"); return;
        case HIT_TGL_STRICT_DNS:   toggle_and_save(G.cfg.strict_encrypted_dns, "strict_encrypted_dns"); return;
        case HIT_TGL_AUTO_ON:      toggle_and_save(G.cfg.turn_on_at_launch, "turn_on_at_launch"); return;
        case HIT_TGL_LOGIN:
            toggle_and_save(G.cfg.launch_at_login, "launch_at_login");
            set_launch_at_login(G.cfg.launch_at_login);
            return;
        case HIT_TGL_ADAPTER:      toggle_and_save(G.cfg.adapter_enabled, "adapter_enabled"); return;
        case HIT_TGL_PERSIST:      toggle_and_save(G.cfg.adapter_persist, "adapter_persist"); return;
        case HIT_TGL_AUTO_ROUTE:   toggle_and_save(G.cfg.adapter_auto_route, "adapter_auto_route"); return;
        case HIT_TGL_STRICT_ROUTE: toggle_and_save(G.cfg.adapter_strict_route, "adapter_strict_route"); return;
        case HIT_TGL_SNIFF:        toggle_and_save(G.cfg.adapter_sniff, "adapter_sniff"); return;
        case HIT_TGL_EP_NAT:       toggle_and_save(G.cfg.adapter_endpoint_nat, "adapter_endpoint_nat"); return;
        case HIT_TGL_FIREWALL:     toggle_and_save(G.cfg.auto_firewall, "auto_firewall"); return;
        case HIT_TGL_ALLOW_LAN:    toggle_and_save(G.cfg.allow_lan, "allow_lan"); return;
        case HIT_BTN_CLEAR:
            { std::lock_guard<std::mutex> lk(G.log_mu); G.log_ring.clear(); }
            SetWindowTextW(GetDlgItem(G.hwnd, ID_ED_CONSOLE), L"");
            return;
        case HIT_BTN_OPEN_LOGS:
        case HIT_BTN_CON_LOGS:
            ShellExecuteW(nullptr, L"open", (G.app_dir / G.cfg.log_dir).c_str(), nullptr, nullptr, SW_SHOW);
            return;
        case HIT_BTN_RESCAN:
            scan_binaries();
            InvalidateRect(G.hwnd, nullptr, FALSE);
            return;
        case HIT_BTN_FETCH_DEPS: {
            auto ps1 = G.app_dir / "setup_deps.ps1";
            std::wstring params = L"-ExecutionPolicy Bypass -File \"" + ps1.wstring() + L"\"";
            ShellExecuteW(nullptr, L"open", L"powershell.exe", params.c_str(), G.app_dir.c_str(), SW_SHOW);
            log_info("SETTINGS", "[START] Launched setup_deps.ps1 in PowerShell.");
            return;
        }
        default: break;
    }

    if (id >= HIT_BTN_NSSM_INSTALL && id <= HIT_BTN_KSVC_REMOVE) {
        collect_inputs_to_cfg();
        save_config_ini(G.cfg_path, G.cfg);
        auto nssm = NssmManager::find_nssm(G.app_dir);
        if (nssm.empty()) {
            log_err("NSSM", "nssm.exe not found in bin\\. Click 'Fetch Binaries' first.");
            return;
        }
        bool is_keeper = (id >= HIT_BTN_KSVC_INSTALL);
        const std::string& sname = is_keeper ? G.cfg.keeper_service_name : G.cfg.service_name;
        const std::string& sdisp = is_keeper ? G.cfg.keeper_service_display : G.cfg.service_display;
        const std::string args   = is_keeper ? "--adapter-keeper" : "--headless";
        int op = is_keeper ? (id - HIT_BTN_KSVC_INSTALL) : (id - HIT_BTN_NSSM_INSTALL);

        if (!is_keeper && (op == 1 || op == 3)) {
            if (G.running.load()) {
                log_info("NSSM", "Stopping local GUI engine so Engine Service can take over cleanly...");
                stop_engine(false);
            }
        }
        if (op == 0)      NssmManager::install(G.app_dir, G.exe_path, sname, sdisp, G.cfg.service_startup, args);
        else if (op == 1) NssmManager::run_nssm(nssm, "start \"" + sname + "\"");
        else if (op == 2) NssmManager::run_nssm(nssm, "stop \"" + sname + "\"");
        else if (op == 3) NssmManager::run_nssm(nssm, "restart \"" + sname + "\"");
        else if (op == 4) NssmManager::run_nssm(nssm, "status \"" + sname + "\"");
        else if (op == 5) {
            NssmManager::run_nssm(nssm, "stop \"" + sname + "\"");
            NssmManager::run_nssm(nssm, "remove \"" + sname + "\" confirm");
        }
    }
}

HWND make_edit(int x, int y, int w, int h, int id) {
    HWND hw = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_BORDER | ES_AUTOHSCROLL,
                              x, y, w, h, G.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), nullptr, nullptr);
    SendMessageW(hw, WM_SETFONT, reinterpret_cast<WPARAM>(G.font_ui), TRUE);
    return hw;
}

HWND make_cmb(int x, int y, int w, int h, int id) {
    HWND hw = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWNLIST | WS_VSCROLL,
                              x, y, w, h, G.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), nullptr, nullptr);
    SendMessageW(hw, WM_SETFONT, reinterpret_cast<WPARAM>(G.font_ui), TRUE);
    return hw;
}

void create_inputs() {
    // Tab 0: GreenTunnel
    make_edit(290, 78, 165, 24, ID_ED_HOST);
    make_edit(472, 78, 95, 24, ID_ED_PORT);
    HWND cf = make_cmb(588, 78, 150, 120, ID_CMB_FAMILY);
    for (const wchar_t* s : {L"ipv4", L"ipv6", L"ipv4-first", L"ipv6-first"})
        SendMessageW(cf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s));

    make_edit(588, 278, 120, 24, ID_ED_FRAG_SIZE);
    make_edit(738, 278, 120, 24, ID_ED_FRAG_DELAY);

    HWND cd = make_cmb(290, 460, 170, 100, ID_CMB_DNS_MODE);
    for (const wchar_t* s : {L"Over HTTPS (DoH)", L"Over TLS (DoT)", L"Plain DNS"})
        SendMessageW(cd, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s));
    make_edit(478, 460, 456, 24, ID_ED_DOH_PRIMARY);
    make_edit(290, 512, 300, 24, ID_ED_DOH_FALLBACK);
    make_edit(608, 512, 230, 24, ID_ED_DOT_HOST);
    make_edit(848, 512, 86, 24, ID_ED_DOT_PORT);
    make_edit(290, 564, 185, 24, ID_ED_PLAIN_DNS);

    // Tab 1: Complete sing-box-style Adapter Profile
    make_edit(290, 148, 164, 24, ID_ED_ADAPTER_NAME);
    make_edit(466, 148, 172, 24, ID_ED_ADAPTER_TTYPE);
    make_edit(650, 148, 128, 24, ID_ED_ADAPTER_IP);
    make_edit(790, 148, 150, 24, ID_ED_ADAPTER_MASK);

    make_edit(290, 202, 202, 24, ID_ED_ADAPTER_INET6);
    make_edit(504, 202, 78, 24, ID_ED_ADAPTER_MTU);
    HWND cs = make_cmb(594, 202, 112, 100, ID_CMB_ADAPTER_STACK);
    for (const wchar_t* s : {L"mixed", L"system", L"gvisor"})
        SendMessageW(cs, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s));
    HWND cdm = make_cmb(718, 202, 112, 100, ID_CMB_ADAPTER_DNSMODE);
    for (const wchar_t* s : {L"disabled", L"native", L"hijack"})
        SendMessageW(cdm, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(s));
    make_edit(842, 202, 98, 24, ID_ED_ADAPTER_METRIC);

    make_edit(290, 256, 110, 24, ID_ED_ADAPTER_UDP_TO);
    make_edit(412, 256, 154, 24, ID_ED_OUTBOUND_IP);
    make_edit(578, 256, 362, 24, ID_ED_ADAPTER_RADDR);

    make_edit(290, 310, 650, 24, ID_ED_ADAPTER_EXCL);

    // Tab 2: Dual Services
    make_edit(290, 242, 240, 24, ID_ED_SVC_NAME);
    make_edit(550, 242, 380, 24, ID_ED_SVC_DISPLAY);
    make_edit(290, 478, 240, 24, ID_ED_KSVC_NAME);
    make_edit(550, 478, 380, 24, ID_ED_KSVC_DISPLAY);

    // Tab 3: Console
    HWND clf = make_cmb(380, 60, 132, 140, ID_CMB_LOG_FILTER);
    for (const wchar_t* lv : {L"ALL", L"TRACE", L"INFO", L"WARNING", L"ERROR"})
        SendMessageW(clf, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(lv));
    SendMessageW(clf, CB_SETCURSEL, 0, 0);

    HWND con = CreateWindowExW(
        0, L"EDIT", L"",
        WS_CHILD | WS_BORDER | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
        290, 102, 650, 528, G.hwnd, reinterpret_cast<HMENU>(ID_ED_CONSOLE), nullptr, nullptr);
    SendMessageW(con, WM_SETFONT, reinterpret_cast<WPARAM>(G.font_mono), TRUE);
    SendMessageW(con, EM_SETLIMITTEXT, 2000000, 0);
}



HICON create_colored_tray_icon() {
    Gdiplus::Bitmap bmp(32, 32, PixelFormat32bppARGB);
    Gdiplus::Graphics g(&bmp);
    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    g.Clear(Gdiplus::Color(0, 0, 0, 0));
    Gdiplus::LinearGradientBrush bg(Gdiplus::PointF(0, 0), Gdiplus::PointF(32, 32),
                                    Gdiplus::Color(255, 16, 185, 129), Gdiplus::Color(255, 6, 95, 70));
    g.FillEllipse(&bg, 1, 1, 30, 30);
    Gdiplus::Pen rim(Gdiplus::Color(255, 110, 231, 183), 2.0f);
    g.DrawEllipse(&rim, 2, 2, 28, 28);
    Gdiplus::Pen arch(Gdiplus::Color(255, 240, 253, 244), 3.0f);
    g.DrawArc(&arch, 9, 8, 14, 14, 180.0f, 180.0f);
    g.DrawLine(&arch, 9, 15, 9, 23);
    g.DrawLine(&arch, 23, 15, 23, 23);
    HICON hIcon = nullptr;
    bmp.GetHICON(&hIcon);
    return hIcon;
}

void add_control_tray_icon(HWND hw) {
    if (G.tray_added) return;
    G.tray_icon = create_colored_tray_icon();
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = hw;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_APP_TRAY;
    nid.hIcon = G.tray_icon ? G.tray_icon : LoadIconW(nullptr, IDI_SHIELD);
    wcsncpy(nid.szTip, L"GreenTunnel Engine Control & Process Exclusions (Click to open)", 127);
    if (Shell_NotifyIconW(NIM_ADD, &nid)) G.tray_added = true;
}

void remove_control_tray_icon(HWND hw) {
    if (G.tray_added) {
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = hw;
        nid.uID = 1;
        Shell_NotifyIconW(NIM_DELETE, &nid);
        G.tray_added = false;
    }
    if (G.tray_icon) { DestroyIcon(G.tray_icon); G.tray_icon = nullptr; }
}

void enable_win11_dark_chrome(HWND hw) {
    HMODULE hDwm = LoadLibraryW(L"dwmapi.dll");
    if (!hDwm) return;
    using FnDwmSetAttr = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
    auto fn = reinterpret_cast<FnDwmSetAttr>(GetProcAddress(hDwm, "DwmSetWindowAttribute"));
    if (fn) {
        BOOL dark = TRUE;
        fn(hw, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dark, sizeof(dark));
        DWORD corner = 2 /*DWMWCP_ROUND*/;
        fn(hw, 33 /*DWMWA_WINDOW_CORNER_PREFERENCE*/, &corner, sizeof(corner));
    }
    FreeLibrary(hDwm);
}

LRESULT CALLBACK WndProc(HWND hw, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_ERASEBKGND: return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hw, &ps);
            RECT rc{}; GetClientRect(hw, &rc);
            render_window(hdc, rc.right - rc.left, rc.bottom - rc.top);
            EndPaint(hw, &ps);
            return 0;
        }
        case WM_MOUSEMOVE: {
            int mx = static_cast<int>(static_cast<short>(LOWORD(lp)));
            int my = static_cast<int>(static_cast<short>(HIWORD(lp)));
            int h = hit_test(mx, my);
            if (h != G.hover_id) { G.hover_id = h; InvalidateRect(hw, nullptr, FALSE); }
            SetCursor(LoadCursorW(nullptr, h != HIT_NONE ? IDC_HAND : IDC_ARROW));
            return 0;
        }
        case WM_LBUTTONUP: {
            int mx = static_cast<int>(static_cast<short>(LOWORD(lp)));
            int my = static_cast<int>(static_cast<short>(HIWORD(lp)));
            int h = hit_test(mx, my);
            if (h != HIT_NONE) handle_click(h);
            return 0;
        }
        case WM_TIMER: {
            if (wp == TIMER_STATS && G.running.load()) {
                RECT sb{0, 195, SIDEBAR_W, 335};
                InvalidateRect(hw, &sb, FALSE);
            }
            return 0;
        }
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX: {
            HDC hdc = reinterpret_cast<HDC>(wp);
            HWND ctrl = reinterpret_cast<HWND>(lp);
            bool is_con = (GetDlgCtrlID(ctrl) == ID_ED_CONSOLE);
            SetTextColor(hdc, is_con ? RGB(203, 213, 225) : REF_TEXT);
            SetBkColor(hdc, is_con ? RGB(9, 13, 20) : REF_INPUT);
            return reinterpret_cast<LRESULT>(is_con ? G.br_console : G.br_input);
        }
        case WM_CTLCOLORSTATIC: {
            HDC hdc = reinterpret_cast<HDC>(wp);
            SetTextColor(hdc, RGB(203, 213, 225));
            SetBkColor(hdc, RGB(9, 13, 20));
            return reinterpret_cast<LRESULT>(G.br_console);
        }
        case WM_COMMAND: {
            int id = LOWORD(wp), notif = HIWORD(wp);
            if (id == ID_CMB_LOG_FILTER && notif == CBN_SELCHANGE) {
                static const char* flts[] = {"ALL", "TRACE", "INFO", "WARNING", "ERROR"};
                int sel = static_cast<int>(SendMessageW(GetDlgItem(hw, ID_CMB_LOG_FILTER), CB_GETCURSEL, 0, 0));
                if (sel >= 0 && sel < 5) { G.console_filter = flts[sel]; rerender_console(); }
            }
            return 0;
        }
        case WM_APP_LOG: rerender_console(); return 0;
        case WM_APP_TRAY:
            if (lp == WM_LBUTTONUP || lp == WM_RBUTTONUP) {
                G.tray_popup.toggle_visible();
            } else if (lp == WM_LBUTTONDBLCLK) {
                G.tray_popup.hide();
                ShowWindow(hw, SW_SHOW);
                ShowWindow(hw, SW_RESTORE);
                SetForegroundWindow(hw);
            }
            return 0;
        case WM_POWERBROADCAST:
            if (wp == PBT_APMRESUMEAUTOMATIC || wp == PBT_APMRESUMESUSPEND) {
                if (G.running.load()) G.uplink_monitor.refresh_now("power-resume");
            }
            return TRUE;
        case WM_QUERYENDSESSION:
        case WM_ENDSESSION:
            stop_engine(false);
            return 1;
        case WM_CLOSE:
            // Honor persist_adapter=ON so Service 2 keeps the adapter permanently in place!
            stop_engine(false);
            DestroyWindow(hw);
            return 0;
        case WM_DESTROY:
            KillTimer(hw, TIMER_STATS);
            G.tray_popup.destroy();
            remove_control_tray_icon(hw);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

}  // namespace

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR lpCmdLine, int nCmdShow) {
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    ULONG_PTR gdip_token = 0;
    GdiplusStartupInput gdip_in{};
    GdiplusStartup(&gdip_token, &gdip_in, nullptr);

    wchar_t mod_buf[MAX_PATH]{};
    GetModuleFileNameW(nullptr, mod_buf, MAX_PATH);
    G.exe_path = mod_buf;
    G.app_dir  = G.exe_path.parent_path();
    G.cfg_path = G.app_dir / "router_config.ini";
    G.cfg      = load_config_ini(G.cfg_path);

    TraceLogger::instance().init(G.app_dir / G.cfg.log_dir);
    ProcessExcluder::instance().init(G.app_dir);
    G.sys_proxy.set_snapshot_path(G.app_dir / "system_proxy_snapshot.ini");

    // Permanent Adapter Keeper Windows Service mode (Service #2)
    // Holds the Wintun adapter handle open forever with 0% CPU so it stays visible (greyed-out when Engine is OFF).
    if (lpCmdLine && std::wstring(lpCmdLine).find(L"--adapter-keeper") != std::wstring::npos) {
        log_info("KEEPER", "Starting Permanent Wintun Adapter Keeper Service v4.8.1...");
        HANDLE kmu = CreateMutexW(nullptr, TRUE, L"Global\\GreenTunnelAdapterKeeperMutex");
        if (kmu && GetLastError() == ERROR_ALREADY_EXISTS) {
            log_warn("KEEPER", "Adapter Keeper Service already running — exiting duplicate.");
            CloseHandle(kmu);
            GdiplusShutdown(gdip_token);
            WSACleanup();
            return 0;
        }

        WNDCLASSW kwc{};
        kwc.lpfnWndProc = [](HWND hw, UINT msg, WPARAM wp, LPARAM lp) -> LRESULT {
            if (msg == WM_CLOSE || msg == WM_ENDSESSION || msg == WM_QUERYENDSESSION) {
                KeeperCoordinator::remove_evidence(G.app_dir);
                G.wintun.delete_adapter();
                if (msg == WM_CLOSE) DestroyWindow(hw);
                return 1;
            }
            if (msg == WM_DESTROY) { PostQuitMessage(0); return 0; }
            return DefWindowProcW(hw, msg, wp, lp);
        };
        kwc.hInstance = hInst;
        kwc.lpszClassName = L"GreenTunnelKeeperHiddenWnd";
        RegisterClassW(&kwc);
        HWND hKeepWnd = CreateWindowExW(0, kwc.lpszClassName, L"GreenTunnelAdapterKeeper",
                                        WS_OVERLAPPEDWINDOW, 0, 0, 0, 0, nullptr, nullptr, hInst, nullptr);

        if (G.wintun.ensure_adapter(G.app_dir, G.cfg.adapter_name, G.cfg.adapter_ip, G.cfg.adapter_mask,
                                    G.cfg.adapter_mtu, G.cfg.adapter_route_metric,
                                    G.cfg.adapter_tunnel_type, G.cfg.adapter_inet6)) {
            KeeperCoordinator::write_evidence(G.app_dir, G.cfg.adapter_name, G.cfg.adapter_tunnel_type,
                                              G.cfg.adapter_ip, G.cfg.adapter_mask, G.wintun.if_index());
            log_info("KEEPER", "Permanent adapter '" + G.cfg.adapter_name + "' (" + G.cfg.adapter_tunnel_type +
                               " Tunnel) is LOCKED IN PLACE (greyed-out until Service 1 / Engine starts).");
            MSG km{};
            while (GetMessageW(&km, nullptr, 0, 0) > 0) {
                TranslateMessage(&km);
                DispatchMessageW(&km);
            }
        }
        KeeperCoordinator::remove_evidence(G.app_dir);
        G.wintun.delete_adapter();
        if (hKeepWnd && IsWindow(hKeepWnd)) DestroyWindow(hKeepWnd);
        if (kmu) { ReleaseMutex(kmu); CloseHandle(kmu); }
        GdiplusShutdown(gdip_token);
        WSACleanup();
        return 0;
    }

    // Headless Windows Service mode (NSSM)
    if (lpCmdLine && std::wstring(lpCmdLine).find(L"--headless") != std::wstring::npos) {
        log_info("MAIN", "Starting GreenTunnel Studio C++ v4.8.1 in --headless Windows Service mode.");
        G.sys_proxy.set_service_mode(true);
        if (!is_another_engine_running()) {
            G.sys_proxy.recover_if_stranded();
        }

        WNDCLASSW hwc{};
        hwc.lpfnWndProc = [](HWND hw, UINT msg, WPARAM wp, LPARAM lp) -> LRESULT {
            if (msg == WM_POWERBROADCAST && (wp == PBT_APMRESUMEAUTOMATIC || wp == PBT_APMRESUMESUSPEND)) {
                if (G.running.load()) G.uplink_monitor.refresh_now("service-power-resume");
                return TRUE;
            }
            if (msg == WM_CLOSE || msg == WM_ENDSESSION || msg == WM_QUERYENDSESSION) {
                stop_engine(false);
                if (msg == WM_CLOSE) DestroyWindow(hw);
                return 1;
            }
            if (msg == WM_DESTROY) { PostQuitMessage(0); return 0; }
            return DefWindowProcW(hw, msg, wp, lp);
        };
        hwc.hInstance = hInst;
        hwc.lpszClassName = L"GreenTunnelServiceHiddenWnd";
        RegisterClassW(&hwc);
        HWND hSvcWnd = CreateWindowExW(0, hwc.lpszClassName, L"GreenTunnelService",
                                       WS_OVERLAPPEDWINDOW, 0, 0, 0, 0, nullptr, nullptr, hInst, nullptr);

        if (start_engine()) {
            MSG sm{};
            while (G.running.load() && GetMessageW(&sm, nullptr, 0, 0) > 0) {
                TranslateMessage(&sm);
                DispatchMessageW(&sm);
            }
        }
        stop_engine(false);
        if (hSvcWnd && IsWindow(hSvcWnd)) DestroyWindow(hSvcWnd);
        GdiplusShutdown(gdip_token);
        WSACleanup();
        return 0;
    }

    if (!is_another_engine_running()) {
        G.sys_proxy.recover_if_stranded();
    }

    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);

    G.font_ui    = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    G.font_mono  = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Consolas");
    G.br_input   = CreateSolidBrush(REF_INPUT);
    G.br_console = CreateSolidBrush(RGB(9, 13, 20));

    WNDCLASSW wc{};
    wc.lpfnWndProc   = WndProc;
    wc.hInstance     = hInst;
    wc.lpszClassName = L"GreenTunnelStudioMainWnd";
    wc.hCursor       = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassW(&wc);

    RECT wr{0, 0, WIN_W, WIN_H};
    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    AdjustWindowRect(&wr, style, FALSE);

    G.hwnd = CreateWindowExW(
        0, wc.lpszClassName,
        L"GreenTunnel Studio C++ v4.8.1 — DPI Bypass & sing-box-style Wintun Adapter",
        style, CW_USEDEFAULT, CW_USEDEFAULT,
        wr.right - wr.left, wr.bottom - wr.top,
        nullptr, nullptr, hInst, nullptr);

    enable_win11_dark_chrome(G.hwnd);
    create_inputs();
    apply_cfg_to_inputs();
    scan_binaries();
    update_child_visibility();

    TraceLogger::instance().set_gui_callback([](LogLevel lv, const std::string& line) {
        {
            std::lock_guard<std::mutex> lk(G.log_mu);
            G.log_ring.push_back({lv, line});
            if (G.log_ring.size() > 1200) G.log_ring.pop_front();
        }
        if (G.hwnd) PostMessageW(G.hwnd, WM_APP_LOG, 0, 0);
    });



    SetTimer(G.hwnd, TIMER_STATS, 500, nullptr);
    log_info("GUI", "[START] GreenTunnel Studio C++ v4.8.1 initialized (TRACE log: " +
                    TraceLogger::instance().log_path().string() + ")");

    G.tray_popup.init(
        hInst, G.hwnd, G.app_dir, G.exe_path, &G.cfg,
        []() { ShowWindow(G.hwnd, SW_SHOW); ShowWindow(G.hwnd, SW_RESTORE); SetForegroundWindow(G.hwnd); },
        []() {
            if (G.sys_proxy.is_active()) {
                G.sys_proxy.update_bypass_list(ProcessExcluder::instance().build_known_game_bypass_suffix());
            }
        },
        []() { if (G.running.load()) stop_engine(false); });
    add_control_tray_icon(G.hwnd);
    ShowWindow(G.hwnd, nCmdShow);
    UpdateWindow(G.hwnd);

    if (G.cfg.turn_on_at_launch) start_engine();

    MSG m{};
    while (GetMessageW(&m, nullptr, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }

    stop_engine(false);
    GdiplusShutdown(gdip_token);
    WSACleanup();
    return 0;
}
