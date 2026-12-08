// main_gui.cpp — GreenTunnel Studio C++ v4.2.1 (Native Glossy GDI+ Glassmorphic GUI + GreenTunnel v3 Engine + Wintun Adapter).
// Exposes all GreenTunnel v3 options + crash-safe ephemeral System Proxy + Wintun Virtual Adapter for Proxifier + NSSM Service.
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
#include "nssm_manager.hpp"
#include "proxy_server.hpp"
#include "system_proxy.hpp"
#include "trace_logger.hpp"
#include "wintun_adapter.hpp"

using namespace sgr;
using namespace sgr::ui;

namespace {

constexpr int WIN_W = 980;
constexpr int WIN_H = 670;
constexpr int SIDEBAR_W = 250;

enum {
    WM_APP_LOG = WM_APP + 1,
    TIMER_STATS = 1,

    // Native child edit/combo IDs (only text inputs, dropdowns, and console)
    ID_ED_HOST = 2001, ID_ED_PORT, ID_CMB_FAMILY,
    ID_ED_FRAG_SIZE, ID_ED_FRAG_DELAY,
    ID_CMB_DNS_MODE, ID_ED_DOH_PRIMARY, ID_ED_DOH_FALLBACK,
    ID_ED_DOT_HOST, ID_ED_DOT_PORT, ID_ED_PLAIN_DNS,

    ID_ED_ADAPTER_NAME = 2100, ID_ED_ADAPTER_IP, ID_ED_ADAPTER_MASK, ID_ED_OUTBOUND_IP,

    ID_ED_SVC_NAME = 2200, ID_ED_SVC_DISPLAY,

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

    // Tab 1 (Adapter) pill toggles
    HIT_TGL_ADAPTER = 300, HIT_TGL_FIREWALL, HIT_TGL_ALLOW_LAN,

    // Tab 2 (Service & Deps) glossy buttons
    HIT_BTN_FETCH_DEPS = 400, HIT_BTN_RESCAN, HIT_BTN_OPEN_LOGS,
    HIT_BTN_NSSM_INSTALL, HIT_BTN_NSSM_START, HIT_BTN_NSSM_STOP,
    HIT_BTN_NSSM_RESTART, HIT_BTN_NSSM_STATUS, HIT_BTN_NSSM_REMOVE,

    // Tab 3 (Console) glossy buttons
    HIT_BTN_CLEAR = 500, HIT_BTN_CON_LOGS,
};

struct LogEntry { LogLevel level; std::string text; };

struct PhysicalUplink {
    uint32_t if_index = 0;
    std::string gw_ip;
    std::string local_ip;
};

struct AppState {
    std::filesystem::path exe_path;
    std::filesystem::path app_dir;
    std::filesystem::path cfg_path;
    AppConfig cfg;

    std::unique_ptr<WintunAdapter> wintun;
    std::unique_ptr<AdapterBridge> bridge;
    std::unique_ptr<WintunL3Bridge> l3_bridge;
    std::unique_ptr<WintunTunRouter> tun_router;
    std::unique_ptr<MixedProxyServer> proxy;
    SystemProxyManager sys_proxy;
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

PhysicalUplink detect_physical_uplink(const std::string& exclude_ip) {
    PhysicalUplink out{};
    in_addr dst_a{};
    inet_pton(AF_INET, "1.1.1.1", &dst_a);
    MIB_IPFORWARDROW row{};
    if (GetBestRoute(dst_a.s_addr, 0, &row) == NO_ERROR) {
        out.if_index = row.dwForwardIfIndex;
        in_addr gw{}; gw.s_addr = row.dwForwardNextHop;
        char gw_buf[64]{}; inet_ntop(AF_INET, &gw, gw_buf, sizeof(gw_buf));
        out.gw_ip = gw_buf;
    }
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s != INVALID_SOCKET) {
        sockaddr_in dst{}; dst.sin_family = AF_INET; dst.sin_port = htons(53); dst.sin_addr = dst_a;
        if (connect(s, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == 0) {
            sockaddr_in loc{}; int len = sizeof(loc);
            if (getsockname(s, reinterpret_cast<sockaddr*>(&loc), &len) == 0) {
                char buf[64]{}; inet_ntop(AF_INET, &loc.sin_addr, buf, sizeof(buf));
                if (exclude_ip != buf) out.local_ip = buf;
            }
        }
        closesocket(s);
    }
    return out;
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

    G.cfg.adapter_name  = get_ed(ID_ED_ADAPTER_NAME);
    G.cfg.adapter_ip    = get_ed(ID_ED_ADAPTER_IP);
    G.cfg.adapter_mask  = get_ed(ID_ED_ADAPTER_MASK);
    G.cfg.outbound_ip   = get_ed(ID_ED_OUTBOUND_IP);

    G.cfg.service_name    = get_ed(ID_ED_SVC_NAME);
    G.cfg.service_display = get_ed(ID_ED_SVC_DISPLAY);
}

void apply_cfg_to_inputs() {
    set_ed(ID_ED_HOST, G.cfg.host);
    set_ed(ID_ED_PORT, std::to_string(G.cfg.proxy_port));
    set_ed(ID_ED_FRAG_SIZE, std::to_string(G.cfg.fragment_size));
    set_ed(ID_ED_FRAG_DELAY, std::to_string(G.cfg.fragment_delay_ms));

    int fi = 0;
    if (G.cfg.ip_family == "ipv6") fi = 1;
    else if (G.cfg.ip_family == "ipv4-first") fi = 2;
    else if (G.cfg.ip_family == "ipv6-first") fi = 3;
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
    set_ed(ID_ED_OUTBOUND_IP, G.cfg.outbound_ip);

    set_ed(ID_ED_SVC_NAME, G.cfg.service_name);
    set_ed(ID_ED_SVC_DISPLAY, G.cfg.service_display);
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

    log_info("ENGINE", "[START] Starting GreenTunnel Studio C++ v4.2.1 (port=" + std::to_string(G.cfg.proxy_port) +
                       ", frag=" + std::to_string(G.cfg.fragment_size) + "B, tls_records=" +
                       std::string(G.cfg.tls_records ? "ON" : "OFF") + ", sys_proxy=" +
                       std::string(G.cfg.system_proxy ? "ON" : "OFF") + ", wintun=" +
                       std::string(G.cfg.adapter_enabled ? "ON" : "OFF") + ")...");

    PhysicalUplink up = detect_physical_uplink(G.cfg.adapter_ip);
    std::string phys_ip = G.cfg.outbound_ip.empty() ? up.local_ip : G.cfg.outbound_ip;
    log_info("ENGINE", "Physical uplink: ifIndex=" + std::to_string(up.if_index) +
                       " local=" + (phys_ip.empty() ? "auto" : phys_ip));

    // 1. Optional Wintun Virtual Adapter (for Proxifier — L3 ring bridged to GreenTunnel Core!)
    std::string tun_gw = WintunAdapter::compute_tun_gateway(G.cfg.adapter_ip);
    if (G.cfg.adapter_enabled) {
        G.wintun = std::make_unique<WintunAdapter>();
        G.l3_bridge = std::make_unique<WintunL3Bridge>();
        G.tun_router = std::make_unique<WintunTunRouter>();
        in_addr gwa{}; inet_pton(AF_INET, tun_gw.c_str(), &gwa);
        uint32_t gw_net = gwa.s_addr;
        uint16_t pport = static_cast<uint16_t>(G.cfg.proxy_port);
        G.wintun->start(G.app_dir, G.cfg.adapter_name, G.cfg.adapter_ip, G.cfg.adapter_mask,
                        G.cfg.proxy_port, G.cfg.auto_firewall, false, 0, "",
                        [gw_net, pport](const uint8_t* p, size_t n) {
                            // Route packets targeting tun_gw:proxy_port to L3 Bridge, and ALL other
                            // traffic (from Proxifier "Direct via DPI Circumvention") to WintunTunRouter!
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
                        });
    }

    // 2. Start GreenTunnel v3 Core Engine on 127.0.0.1:<port>
    G.proxy = std::make_unique<MixedProxyServer>();
    if (!G.proxy->start(G.cfg, G.cfg.host, phys_ip, up.if_index)) {
        if (G.wintun) { G.wintun->stop(); G.wintun.reset(); }
        if (G.engine_mutex) { ReleaseMutex(G.engine_mutex); CloseHandle(G.engine_mutex); G.engine_mutex = nullptr; }
        return false;
    }

    // 2b. Start Wintun L3 Ring Bridge: tun_gw (10.77.0.2:<port>) -> 127.0.0.1:<port> (GreenTunnel)
    if (G.cfg.adapter_enabled && G.wintun && G.wintun->is_up()) {
        auto send_fn = [](const uint8_t* p, size_t n) {
            return G.wintun && G.wintun->send_packet(p, n);
        };
        if (G.tun_router) {
            G.tun_router->start(G.cfg, phys_ip, up.if_index, send_fn);
        }
        if (G.l3_bridge) {
            G.l3_bridge->start(tun_gw, G.cfg.proxy_port, send_fn);
        }
        G.bridge = std::make_unique<AdapterBridge>();
        G.bridge->start(G.cfg.adapter_ip, G.cfg.proxy_port, "127.0.0.1");
    }

    // 3. GreenTunnel v3 Crash-Safe Ephemeral System Proxy (snapshots & auto-restores on stop/close/crash!)
    if (G.cfg.system_proxy) {
        G.sys_proxy.enable(G.cfg.host, G.cfg.proxy_port);
    }

    G.running = true;
    log_info("ENGINE", "[START] GreenTunnel Studio READY | Proxy=127.0.0.1:" + std::to_string(G.cfg.proxy_port) +
                       " | Proxifier=" + tun_gw + ":" + std::to_string(G.cfg.proxy_port));
    if (G.hwnd) InvalidateRect(G.hwnd, nullptr, FALSE);
    return true;
}

void stop_engine() {
    if (!G.running.load() && !G.proxy && !G.wintun && !G.sys_proxy.is_active()) return;
    log_info("ENGINE", "[STOP] Stopping GreenTunnel Studio (restoring System Proxy + stopping Engine + closing Wintun)...");
    G.running = false;
    G.sys_proxy.restore();
    if (G.tun_router) { G.tun_router->stop(); G.tun_router.reset(); }
    if (G.l3_bridge) { G.l3_bridge->stop(); G.l3_bridge.reset(); }
    if (G.bridge) { G.bridge->stop(); G.bridge.reset(); }
    if (G.proxy)  { G.proxy->stop();  G.proxy.reset(); }
    if (G.wintun) { G.wintun->stop(); G.wintun.reset(); }
    if (G.engine_mutex) { ReleaseMutex(G.engine_mutex); CloseHandle(G.engine_mutex); G.engine_mutex = nullptr; }
    log_info("ENGINE", "[STOP] Stopped cleanly. Original OS networking & proxy settings restored.");
    if (G.hwnd) InvalidateRect(G.hwnd, nullptr, FALSE);
}

void run_nyaa_test() {
    std::string loop_ep = "127.0.0.1:" + std::to_string(G.cfg.proxy_port);
    std::string adap_ep = WintunAdapter::compute_tun_gateway(G.cfg.adapter_ip) + ":" + std::to_string(G.cfg.proxy_port);
    bool adap_on = G.wintun && G.wintun->is_up();
    log_info("DIAG", "[START] Testing https://nyaa.si via Loopback (" + loop_ep + ") AND Wintun Adapter (" + adap_ep + ")...");
    std::thread([loop_ep, adap_ep, adap_on]() {
        auto probe = [](const std::string& label, const std::string& ep) {
            std::wstring pw(ep.begin(), ep.end());
            HINTERNET hS = WinHttpOpen(L"GreenTunnelStudio/4.2.1", WINHTTP_ACCESS_TYPE_NAMED_PROXY,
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
        if (adap_on) {
            // Diagnose route + raw TCP reachability to adapter_ip:port
            in_addr aa{};
            if (inet_pton(AF_INET, adap_ep.substr(0, adap_ep.find(':')).c_str(), &aa) == 1) {
                MIB_IPFORWARDROW r{};
                if (GetBestRoute(aa.s_addr, 0, &r) == NO_ERROR) {
                    in_addr nh{}; nh.s_addr = r.dwForwardNextHop;
                    char nhb[64]{}; inet_ntop(AF_INET, &nh, nhb, sizeof(nhb));
                    log_trace("DIAG", "Route to " + adap_ep + " -> ifIndex=" + std::to_string(r.dwForwardIfIndex) +
                                      " nextHop=" + std::string(nhb));
                }
                SOCKET ts = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                if (ts != INVALID_SOCKET) {
                    DWORD tv = 3000;
                    setsockopt(ts, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
                    setsockopt(ts, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
                    sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_addr = aa;
                    sa.sin_port = htons(static_cast<uint16_t>(std::stoi(adap_ep.substr(adap_ep.find(':') + 1))));
                    if (connect(ts, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0) {
                        log_trace("DIAG", "Raw TCP connect to " + adap_ep + " -> OK");
                    } else {
                        log_err("DIAG", "Raw TCP connect to " + adap_ep + " -> FAILED wsa=" + std::to_string(WSAGetLastError()));
                    }
                    closesocket(ts);
                }
            }
            probe("Wintun Adapter Proxy (" + adap_ep + ")", adap_ep);
        }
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
    show_ids({ID_ED_ADAPTER_NAME, ID_ED_ADAPTER_IP, ID_ED_ADAPTER_MASK, ID_ED_OUTBOUND_IP}, G.active_tab == 1);
    show_ids({ID_ED_SVC_NAME, ID_ED_SVC_DISPLAY}, G.active_tab == 2);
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
    Font f(&ff, 8.8f, muted ? FontStyleRegular : FontStyleBold, UnitPoint);
    SolidBrush br(muted ? rgba(148, 163, 184, 235) : rgba(226, 232, 240, 250));
    g.DrawString(text, -1, &f, PointF(x, y), &br);
}

void render_window(HDC hdc, int w, int h) {
    // Double-buffered GDI+ offscreen bitmap -> zero flicker!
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

    // Brand Title + Version Badge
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
        g.DrawString(L"STUDIO v4.2.1", -1, &fb, PointF(152.0f, 24.0f), &ftb);
    }

    // 3. Iconic Glowing GreenTunnel Power Orb
    draw_power_orb(g, 125.0f, 134.0f, 52.0f, on, G.hover_id == HIT_ORB);
    add_hit(HIT_ORB, 125 - 56, 134 - 56, 112, 112, true);

    // Status Text + Endpoints + Live Telemetry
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

        uint64_t tx = G.proxy ? G.proxy->stats().tx_bytes.load() : 0;
        uint64_t rx = G.proxy ? G.proxy->stats().rx_bytes.load() : 0;
        uint64_t cc = G.proxy ? G.proxy->stats().total_conns.load() : 0;
        std::wstring tel = L"\u2191 " + format_bytes_w(tx) + L"   \u2193 " + format_bytes_w(rx) +
                           L"   \u21C5 " + std::to_wstring(cc);
        Font ftel(&ff, 8.2f, FontStyleRegular, UnitPoint);
        SolidBrush telb(rgba(138, 152, 174, 230));
        g.DrawString(tel.c_str(), -1, &ftel, RectF(0, 244, SIDEBAR_W, 20), &sf, &telb);
    }

    // Status Pills (System Proxy + Wintun Adapter)
    draw_status_pill(g, 18, 274, 214, 24,
                     G.sys_proxy.is_active() ? L"System Proxy: ACTIVE" : L"System Proxy: OFF",
                     G.sys_proxy.is_active(), false);
    bool tun_up = G.wintun && G.wintun->is_up();
    draw_status_pill(g, 18, 304, 214, 24,
                     tun_up ? L"Wintun Adapter: UP (Proxifier)" : L"Wintun Adapter: OFF",
                     tun_up, true);

    // Navigation Pills
    const wchar_t* nav_labels[] = {L"GreenTunnel", L"Adapter & Proxifier", L"Service & Deps", L"Live Console"};
    for (int i = 0; i < 4; ++i) {
        int ny = 350 + i * 44;
        int nid = HIT_NAV_GT + i;
        draw_pill_button(g, 18, static_cast<float>(ny), 214, 36, nav_labels[i],
                         false, G.hover_id == nid, G.active_tab == i);
        add_hit(nid, 18, ny, 214, 36);
    }

    // Bottom Quick Action Buttons
    draw_pill_button(g, 18, 558, 214, 38, L"Test nyaa.si", true, G.hover_id == HIT_BTN_TEST);
    add_hit(HIT_BTN_TEST, 18, 558, 214, 38);
    draw_pill_button(g, 18, 606, 214, 34, L"Save & Apply", false, G.hover_id == HIT_BTN_SAVE);
    add_hit(HIT_BTN_SAVE, 18, 606, 214, 34);

    // 4. Right Content Area Cards (Per Active Tab)
    if (G.active_tab == 0) {
        // Card 1: NETWORK & SYSTEM PROXY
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

        // Card 2: DPI FRAGMENTATION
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

        // Card 3: ENCRYPTED DNS & STARTUP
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
        draw_glass_card(g, 272, 18, 686, 290, L"WINTUN VIRTUAL ADAPTER (FOR PROXIFIER)");
        draw_toggle_switch(g, 290, 64, G.cfg.adapter_enabled, G.hover_id == HIT_TGL_ADAPTER,
                           L"Enable Wintun Virtual Network Adapter",
                           L"Creates an ephemeral virtual interface for Proxifier & per-app routing");
        add_hit(HIT_TGL_ADAPTER, 290, 60, 620, 36);

        draw_label(g, 290, 114, L"Adapter Name");
        draw_label(g, 520, 114, L"Adapter IP");
        draw_label(g, 690, 114, L"Subnet Mask");
        draw_label(g, 290, 174, L"Outbound Physical NIC IP (blank = auto)");

        draw_toggle_switch(g, 290, 232, G.cfg.auto_firewall, G.hover_id == HIT_TGL_FIREWALL,
                           L"Auto-Firewall Inbound Rule", L"Allows local TCP connections to adapter port");
        add_hit(HIT_TGL_FIREWALL, 290, 228, 320, 36);

        draw_toggle_switch(g, 625, 232, G.cfg.allow_lan, G.hover_id == HIT_TGL_ALLOW_LAN,
                           L"Allow LAN (0.0.0.0)", L"Accept LAN proxy clients");
        add_hit(HIT_TGL_ALLOW_LAN, 625, 228, 280, 36);

        draw_glass_card(g, 272, 324, 686, 195, L"PROXIFIER INTEGRATION GUIDE");
        FontFamily ff(L"Segoe UI");
        Font fb(&ff, 9.5f, FontStyleRegular, UnitPoint);
        SolidBrush tb(rgba(203, 213, 225, 240));
        std::wstring guide =
            L"GreenTunnel Studio runs a dual-protocol Mixed Inbound (HTTP/HTTPS CONNECT + SOCKS5)\n"
            L"on BOTH loopback (127.0.0.1:" + to_w(std::to_string(G.cfg.proxy_port)) +
            L") and the Wintun adapter (" + to_w(WintunAdapter::compute_tun_gateway(G.cfg.adapter_ip) + ":" + std::to_string(G.cfg.proxy_port)) + L").\n\n"
            L"\u2022 Browsers (Brave, Chrome, Edge, Firefox): Covered automatically when System Proxy is ON.\n"
            L"\u2022 Proxifier Apps (qBittorrent, Taiga, mpv, games): Add SOCKS5 or HTTPS Proxy at " +
            to_w(WintunAdapter::compute_tun_gateway(G.cfg.adapter_ip) + ":" + std::to_string(G.cfg.proxy_port)) + L".";
        g.DrawString(guide.c_str(), -1, &fb, RectF(290, 370, 646, 140), nullptr, &tb);

    } else if (G.active_tab == 2) {
        draw_glass_card(g, 272, 18, 686, 185, L"BINARY DEPENDENCIES (./bin/)");
        draw_status_pill(g, 290, 66, 295, 28,
                         G.bin_wintun_ok ? L"wintun.dll (Virtual Adapter): READY" : L"wintun.dll (Virtual Adapter): MISSING",
                         G.bin_wintun_ok, true);
        draw_status_pill(g, 600, 66, 336, 28,
                         G.bin_nssm_ok ? L"nssm.exe (Windows Service): READY" : L"nssm.exe (Windows Service): MISSING",
                         G.bin_nssm_ok, false);

        draw_pill_button(g, 290, 124, 220, 36, L"Fetch Binaries (setup_deps.ps1)", true, G.hover_id == HIT_BTN_FETCH_DEPS);
        add_hit(HIT_BTN_FETCH_DEPS, 290, 124, 220, 36);
        draw_pill_button(g, 524, 124, 140, 36, L"Re-scan bin/", false, G.hover_id == HIT_BTN_RESCAN);
        add_hit(HIT_BTN_RESCAN, 524, 124, 140, 36);
        draw_pill_button(g, 678, 124, 160, 36, L"Open Logs Folder", false, G.hover_id == HIT_BTN_OPEN_LOGS);
        add_hit(HIT_BTN_OPEN_LOGS, 678, 124, 160, 36);

        draw_glass_card(g, 272, 220, 686, 235, L"OPTIONAL WINDOWS SERVICE (NSSM)");
        draw_label(g, 290, 264, L"Service Name");
        draw_label(g, 550, 264, L"Display Name");

        const wchar_t* slbls[] = {L"Install", L"Start", L"Stop", L"Restart", L"Status", L"Remove"};
        for (int i = 0; i < 6; ++i) {
            int bx = 290 + i * 108;
            int bid = HIT_BTN_NSSM_INSTALL + i;
            draw_pill_button(g, static_cast<float>(bx), 344, 98, 36, slbls[i],
                             i == 0, G.hover_id == bid);
            add_hit(bid, bx, 344, 98, 36);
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
        if (G.running.load()) stop_engine();
        else start_engine();
        return;
    }
    if (id >= HIT_NAV_GT && id <= HIT_NAV_CONSOLE) {
        switch_tab(id - HIT_NAV_GT);
        return;
    }
    if (id == HIT_BTN_TEST) {
        switch_tab(3);
        run_nyaa_test();
        return;
    }
    if (id == HIT_BTN_SAVE) {
        collect_inputs_to_cfg();
        save_config_ini(G.cfg_path, G.cfg);
        set_launch_at_login(G.cfg.launch_at_login);
        log_info("CONFIG", "[SAVE] Saved configuration -> " + G.cfg_path.string());
        if (G.running.load()) {
            log_info("ENGINE", "[RESTART] Applying updated settings...");
            stop_engine();
            start_engine();
        }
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
                if (G.cfg.system_proxy) G.sys_proxy.enable(G.cfg.host, G.cfg.proxy_port);
                else G.sys_proxy.restore();
                InvalidateRect(G.hwnd, nullptr, FALSE);
            }
            return;
        case HIT_TGL_HTTPS_ONLY: toggle_and_save(G.cfg.https_only, "https_only"); return;
        case HIT_TGL_DPI:        toggle_and_save(G.cfg.dpi_enabled, "dpi_enabled"); return;
        case HIT_TGL_TLS_REC:    toggle_and_save(G.cfg.tls_records, "tls_records"); return;
        case HIT_TGL_SNI_MID:    toggle_and_save(G.cfg.sni_midpoint_split, "sni_midpoint_split"); return;
        case HIT_TGL_STRICT_DNS: toggle_and_save(G.cfg.strict_encrypted_dns, "strict_encrypted_dns"); return;
        case HIT_TGL_AUTO_ON:    toggle_and_save(G.cfg.turn_on_at_launch, "turn_on_at_launch"); return;
        case HIT_TGL_LOGIN:
            toggle_and_save(G.cfg.launch_at_login, "launch_at_login");
            set_launch_at_login(G.cfg.launch_at_login);
            return;
        case HIT_TGL_ADAPTER:    toggle_and_save(G.cfg.adapter_enabled, "adapter_enabled"); return;
        case HIT_TGL_FIREWALL:   toggle_and_save(G.cfg.auto_firewall, "auto_firewall"); return;
        case HIT_TGL_ALLOW_LAN:  toggle_and_save(G.cfg.allow_lan, "allow_lan"); return;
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

    if (id >= HIT_BTN_NSSM_INSTALL && id <= HIT_BTN_NSSM_REMOVE) {
        collect_inputs_to_cfg();
        save_config_ini(G.cfg_path, G.cfg);
        auto nssm = NssmManager::find_nssm(G.app_dir);
        if (nssm.empty()) {
            log_err("NSSM", "nssm.exe not found in bin\\. Click 'Fetch Binaries' first.");
            return;
        }
        if (id == HIT_BTN_NSSM_START || id == HIT_BTN_NSSM_RESTART) {
            if (G.running.load()) {
                log_info("NSSM", "Stopping local GUI engine first so Windows Service can take over cleanly...");
                stop_engine();
            }
        }
        if (id == HIT_BTN_NSSM_INSTALL) NssmManager::install(G.app_dir, G.exe_path, G.cfg.service_name, G.cfg.service_display, G.cfg.service_startup);
        else if (id == HIT_BTN_NSSM_START)   NssmManager::run_nssm(nssm, "start \"" + G.cfg.service_name + "\"");
        else if (id == HIT_BTN_NSSM_STOP)    NssmManager::run_nssm(nssm, "stop \"" + G.cfg.service_name + "\"");
        else if (id == HIT_BTN_NSSM_RESTART) NssmManager::run_nssm(nssm, "restart \"" + G.cfg.service_name + "\"");
        else if (id == HIT_BTN_NSSM_STATUS)  NssmManager::run_nssm(nssm, "status \"" + G.cfg.service_name + "\"");
        else if (id == HIT_BTN_NSSM_REMOVE)  {
            NssmManager::run_nssm(nssm, "stop \"" + G.cfg.service_name + "\"");
            NssmManager::run_nssm(nssm, "remove \"" + G.cfg.service_name + "\" confirm");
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

    // Tab 1: Adapter
    make_edit(290, 134, 210, 24, ID_ED_ADAPTER_NAME);
    make_edit(520, 134, 150, 24, ID_ED_ADAPTER_IP);
    make_edit(690, 134, 180, 24, ID_ED_ADAPTER_MASK);
    make_edit(290, 194, 260, 24, ID_ED_OUTBOUND_IP);

    // Tab 2: Service
    make_edit(290, 286, 240, 24, ID_ED_SVC_NAME);
    make_edit(550, 286, 380, 24, ID_ED_SVC_DISPLAY);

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
        case WM_ERASEBKGND:
            return 1;  // Double-buffered GDI+ paints full frame -> zero flicker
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
            if (h != G.hover_id) {
                G.hover_id = h;
                InvalidateRect(hw, nullptr, FALSE);
            }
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
            int id = LOWORD(wp);
            int notif = HIWORD(wp);
            if (id == ID_CMB_LOG_FILTER && notif == CBN_SELCHANGE) {
                static const char* flts[] = {"ALL", "TRACE", "INFO", "WARNING", "ERROR"};
                int sel = static_cast<int>(SendMessageW(GetDlgItem(hw, ID_CMB_LOG_FILTER), CB_GETCURSEL, 0, 0));
                if (sel >= 0 && sel < 5) {
                    G.console_filter = flts[sel];
                    rerender_console();
                }
            }
            return 0;
        }
        case WM_APP_LOG:
            rerender_console();
            return 0;
        case WM_QUERYENDSESSION:
        case WM_ENDSESSION:
            stop_engine();
            return 1;
        case WM_CLOSE:
            stop_engine();
            DestroyWindow(hw);
            return 0;
        case WM_DESTROY:
            KillTimer(hw, TIMER_STATS);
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
    G.sys_proxy.set_snapshot_path(G.app_dir / "system_proxy_snapshot.ini");
    G.sys_proxy.recover_if_stranded();  // GreenTunnel v3 crash-safety recovery on startup!

    // Headless Windows Service mode (NSSM)
    if (lpCmdLine && std::wstring(lpCmdLine).find(L"--headless") != std::wstring::npos) {
        log_info("MAIN", "Starting GreenTunnel Studio C++ v4.2.1 in --headless Windows Service mode.");
        G.sys_proxy.set_service_mode(true);
        G.sys_proxy.recover_if_stranded();

        WNDCLASSW hwc{};
        hwc.lpfnWndProc = [](HWND hw, UINT msg, WPARAM wp, LPARAM lp) -> LRESULT {
            if (msg == WM_CLOSE || msg == WM_ENDSESSION || msg == WM_QUERYENDSESSION) {
                stop_engine();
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
        stop_engine();
        if (hSvcWnd && IsWindow(hSvcWnd)) DestroyWindow(hSvcWnd);
        GdiplusShutdown(gdip_token);
        WSACleanup();
        return 0;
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
        L"GreenTunnel Studio C++ v4.2.1 — DPI Bypass & Wintun Proxifier Adapter",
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
    log_info("GUI", "[START] GreenTunnel Studio C++ v4.2.1 initialized (TRACE log: " +
                    TraceLogger::instance().log_path().string() + ")");

    ShowWindow(G.hwnd, nCmdShow);
    UpdateWindow(G.hwnd);

    if (G.cfg.turn_on_at_launch) {
        start_engine();
    }

    MSG m{};
    while (GetMessageW(&m, nullptr, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }

    stop_engine();
    GdiplusShutdown(gdip_token);
    WSACleanup();
    return 0;
}
