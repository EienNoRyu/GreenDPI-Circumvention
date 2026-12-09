// main_gui.cpp — SingGreenRouter C++ v3.3.1 Native Windows 11 Dark GUI + Headless Service Engine.
// Pure Wintun L3 TUN-to-Winsock Global Mode + Mixed Proxy for Proxifier.
// ZERO Windows System Proxy / physical-NIC DNS modifications. Statically linked, zero non-system DLL dependencies.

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

#include <atomic>
#include <deque>
#include <filesystem>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "config.hpp"
#include "dns_resolver.hpp"
#include "dpi_engine.hpp"
#include "nssm_manager.hpp"
#include "proxy_server.hpp"
#include "trace_logger.hpp"
#include "wintun_adapter.hpp"
#include "wintun_tun_router.hpp"

using namespace sgr;

namespace {

// Dark Windows 11 Palette
constexpr COLORREF COL_BG      = RGB(18, 20, 26);
constexpr COLORREF COL_PANEL   = RGB(26, 29, 38);
constexpr COLORREF COL_INPUT   = RGB(32, 36, 48);
constexpr COLORREF COL_TEXT    = RGB(236, 240, 248);
constexpr COLORREF COL_MUTED   = RGB(154, 164, 184);
constexpr COLORREF COL_ACCENT  = RGB(56, 189, 248);
constexpr COLORREF COL_GREEN   = RGB(52, 211, 153);

// Control IDs
enum {
    WM_APP_LOG = WM_APP + 1,
    ID_TAB_CONFIG = 1001, ID_TAB_SETTINGS, ID_TAB_CONSOLE,
    ID_BTN_START = 1010, ID_BTN_STOP, ID_BTN_RESTART, ID_BTN_TEST_NYAA, ID_BTN_SAVE,
    // Config controls
    ID_CMB_MODE = 1100, ID_CHK_ADAPTER, ID_ED_ADAPTER_NAME, ID_ED_ADAPTER_IP, ID_ED_PROXY_PORT,
    ID_ED_OUTBOUND_IP, ID_CHK_ALLOW_LAN, ID_CHK_FIREWALL,
    ID_CHK_DPI, ID_ED_FRAG_SIZE, ID_ED_FRAG_DELAY, ID_CHK_TLS_REC, ID_CHK_SNI_MID,
    ID_CHK_WD_HTTPS, ID_CHK_WD_HTTP, ID_CHK_WD_DOH, ID_CHK_WD_DISORDER, ID_ED_WD_TTL,
    ID_CMB_DNS_MODE, ID_ED_DOH_PRIMARY, ID_ED_DOH_FALLBACK, ID_CHK_STRICT_DNS,
    // Settings controls
    ID_ED_SVC_NAME = 1200, ID_ED_SVC_DISPLAY, ID_BTN_NSSM_INSTALL, ID_BTN_NSSM_START,
    ID_BTN_NSSM_STOP, ID_BTN_NSSM_RESTART, ID_BTN_NSSM_STATUS, ID_BTN_NSSM_REMOVE,
    ID_BTN_FETCH_DEPS, ID_BTN_RESCAN_BIN, ID_BTN_OPEN_LOGS, ID_LBL_BIN_STATUS,
    // Console controls
    ID_CMB_LOG_FILTER = 1300, ID_BTN_CLEAR, ID_ED_CONSOLE,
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
    std::unique_ptr<WintunTunRouter> tun_router;
    std::unique_ptr<MixedProxyServer> proxy;
    HANDLE engine_mutex = nullptr;
    std::atomic<bool> running{false};

    HWND hwnd_main = nullptr;
    HWND panel_config = nullptr;
    HWND panel_settings = nullptr;
    HWND panel_console = nullptr;
    HWND lbl_status = nullptr;
    int active_tab = 0;

    HFONT font_ui = nullptr;
    HFONT font_bold = nullptr;
    HFONT font_mono = nullptr;
    HBRUSH br_bg = nullptr;
    HBRUSH br_panel = nullptr;
    HBRUSH br_input = nullptr;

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

std::string get_ctrl_text(HWND parent, int id) {
    HWND hw = GetDlgItem(parent, id);
    if (!hw) return "";
    int len = GetWindowTextLengthW(hw);
    if (len <= 0) return "";
    std::wstring w(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(hw, w.data(), len + 1);
    w.resize(static_cast<size_t>(len));
    return trim_str(from_w(w));
}

void set_ctrl_text(HWND parent, int id, const std::string& s) {
    SetWindowTextW(GetDlgItem(parent, id), to_w(s).c_str());
}

bool get_chk(HWND parent, int id) {
    return SendMessageW(GetDlgItem(parent, id), BM_GETCHECK, 0, 0) == BST_CHECKED;
}

void set_chk(HWND parent, int id, bool v) {
    SendMessageW(GetDlgItem(parent, id), BM_SETCHECK, v ? BST_CHECKED : BST_UNCHECKED, 0);
}

PhysicalUplink detect_physical_uplink(const std::string& exclude_ip) {
    PhysicalUplink out{};
    in_addr dst_a{};
    inet_pton(AF_INET, "1.1.1.1", &dst_a);
    MIB_IPFORWARDROW row{};
    if (GetBestRoute(dst_a.s_addr, 0, &row) == NO_ERROR) {
        out.if_index = row.dwForwardIfIndex;
        in_addr gw{};
        gw.s_addr = row.dwForwardNextHop;
        char gw_buf[64]{};
        inet_ntop(AF_INET, &gw, gw_buf, sizeof(gw_buf));
        out.gw_ip = gw_buf;

        DWORD tbl_sz = 0;
        if (GetIpAddrTable(nullptr, &tbl_sz, FALSE) == ERROR_INSUFFICIENT_BUFFER && tbl_sz > 0) {
            std::vector<uint8_t> buf(tbl_sz);
            auto* tbl = reinterpret_cast<MIB_IPADDRTABLE*>(buf.data());
            if (GetIpAddrTable(tbl, &tbl_sz, FALSE) == NO_ERROR) {
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    if (tbl->table[i].dwIndex == out.if_index) {
                        in_addr loc{};
                        loc.s_addr = tbl->table[i].dwAddr;
                        char lbuf[64]{};
                        inet_ntop(AF_INET, &loc, lbuf, sizeof(lbuf));
                        if (exclude_ip != lbuf) {
                            out.local_ip = lbuf;
                            break;
                        }
                    }
                }
            }
        }
    }

    if (out.local_ip.empty()) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s != INVALID_SOCKET) {
            sockaddr_in dst{};
            dst.sin_family = AF_INET;
            dst.sin_port = htons(53);
            dst.sin_addr = dst_a;
            if (connect(s, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == 0) {
                sockaddr_in loc{};
                int len = sizeof(loc);
                if (getsockname(s, reinterpret_cast<sockaddr*>(&loc), &len) == 0) {
                    char buf[64]{};
                    inet_ntop(AF_INET, &loc.sin_addr, buf, sizeof(buf));
                    if (exclude_ip != buf) out.local_ip = buf;
                }
            }
            closesocket(s);
        }
    }
    return out;
}

void update_status_bar() {
    if (!G.lbl_status) return;
    bool global_on = G.tun_router && G.wintun && G.wintun->has_global_routes();
    std::string st = G.running.load()
        ? ("RUNNING  |  Global Wintun TUN=" + std::string(global_on ? "ACTIVE" : "OFF") +
           "  |  Proxifier=" + G.cfg.adapter_ip + ":" + std::to_string(G.cfg.proxy_port) + "  |  System Proxy=UNTOUCHED")
        : "STOPPED  |  OS Networking 100% Direct (Zero System Proxy / Zero Physical-NIC DNS Edits)";
    SetWindowTextW(G.lbl_status, to_w(st).c_str());
}

bool start_engine() {
    if (G.running.load()) return true;
    G.engine_mutex = CreateMutexW(nullptr, TRUE, L"Global\\SingGreenRouterEngineMutex");
    if (G.engine_mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        log_err("ENGINE", "Another SingGreenRouter instance (or Windows Service) is already running! Stop it first.");
        CloseHandle(G.engine_mutex);
        G.engine_mutex = nullptr;
        return false;
    }

    bool enable_global = (G.cfg.routing_mode == "hybrid" || G.cfg.routing_mode == "global-windivert");
    bool enable_proxy  = (G.cfg.routing_mode == "hybrid" || G.cfg.routing_mode == "proxifier-wintun");

    log_info("ENGINE", "[START] Launching SingGreenRouter C++ v3.3.1 (mode=" + G.cfg.routing_mode +
                       ", frag=" + std::to_string(G.cfg.fragment_size) + "B, global_tun=" +
                       std::string(enable_global ? "ON" : "OFF") + ", ZERO system proxy changes)...");

    PhysicalUplink uplink = detect_physical_uplink(G.cfg.adapter_ip);
    std::string phys_ip = G.cfg.outbound_ip.empty() ? uplink.local_ip : G.cfg.outbound_ip;
    log_info("ENGINE", "Physical uplink detected: ifIndex=" + std::to_string(uplink.if_index) +
                       " local=" + (phys_ip.empty() ? "auto" : phys_ip) +
                       " gw=" + (uplink.gw_ip.empty() ? "none" : uplink.gw_ip));

    if (enable_global || (enable_proxy && G.cfg.adapter_enabled)) {
        G.wintun = std::make_unique<WintunAdapter>();
        WintunAdapter::PacketCallback cb = nullptr;
        if (enable_global) {
            G.tun_router = std::make_unique<WintunTunRouter>();
            cb = [](const uint8_t* p, size_t n) {
                if (G.tun_router) G.tun_router->handle_ip_packet(p, n);
            };
        }
        bool tun_ok = G.wintun->start(
            G.app_dir, G.cfg.adapter_name, G.cfg.adapter_ip, G.cfg.adapter_mask,
            G.cfg.proxy_port, G.cfg.auto_firewall,
            enable_global, uplink.if_index, uplink.gw_ip, std::move(cb));

        if (tun_ok && enable_global && G.tun_router) {
            G.tun_router->start(G.cfg, phys_ip, uplink.if_index, [](const uint8_t* p, size_t n) {
                return G.wintun && G.wintun->send_packet(p, n);
            });
        } else if (!tun_ok && enable_global) {
            log_err("ENGINE", "Wintun adapter failed to start — Global Wintun TUN DPI routing inactive.");
            G.tun_router.reset();
        }
    }

    if (enable_proxy) {
        G.proxy = std::make_unique<MixedProxyServer>();
        G.proxy->start(G.cfg, G.cfg.adapter_ip, phys_ip, uplink.if_index);
    }

    G.running = true;
    bool global_on = G.tun_router && G.wintun && G.wintun->has_global_routes();
    log_info("ENGINE", "[START] Engine READY. Global Wintun TUN=" + std::string(global_on ? "ACTIVE" : "OFF") +
                       " | Proxifier endpoint=" + G.cfg.adapter_ip + ":" + std::to_string(G.cfg.proxy_port));
    update_status_bar();
    return true;
}

void stop_engine() {
    if (!G.running.load() && !G.tun_router && !G.proxy && !G.wintun) return;
    log_info("ENGINE", "[STOP] Stopping SingGreenRouter engine (TUN Router + Proxy + Wintun Routes/Adapter)...");
    G.running = false;
    if (G.tun_router) { G.tun_router->stop(); G.tun_router.reset(); }
    if (G.proxy)      { G.proxy->stop();      G.proxy.reset(); }
    if (G.wintun)     { G.wintun->stop();     G.wintun.reset(); }
    if (G.engine_mutex) { ReleaseMutex(G.engine_mutex); CloseHandle(G.engine_mutex); G.engine_mutex = nullptr; }
    log_info("ENGINE", "[STOP] Engine fully stopped. OS networking is 100% clean (System Proxy & Physical DNS untouched).");
    update_status_bar();
}

void run_nyaa_diagnostic() {
    std::string proxy_ep = "127.0.0.1:" + std::to_string(G.cfg.proxy_port);
    log_info("DIAG", "[START] Testing https://nyaa.si (1) Direct Global Wintun TUN+DoH AND (2) Proxifier Mixed Proxy " + proxy_ep + "...");
    std::thread([proxy_ep]() {
        auto probe = [](const char* label, DWORD access_type, const std::wstring& proxy_w) {
            HINTERNET hS = WinHttpOpen(L"SingGreenDiag/3.3", access_type,
                                       proxy_w.empty() ? WINHTTP_NO_PROXY_NAME : proxy_w.c_str(),
                                       WINHTTP_NO_PROXY_BYPASS, 0);
            if (!hS) { log_err("DIAG", std::string(label) + ": WinHttpOpen failed."); return; }
            WinHttpSetTimeouts(hS, 8000, 8000, 8000, 8000);
            HINTERNET hC = WinHttpConnect(hS, L"nyaa.si", INTERNET_DEFAULT_HTTPS_PORT, 0);
            HINTERNET hR = hC ? WinHttpOpenRequest(hC, L"HEAD", L"/", nullptr, WINHTTP_NO_REFERER,
                                                   WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) : nullptr;
            if (hR && WinHttpSendRequest(hR, WINHTTP_NO_ADDITIONAL_HEADERS, 0, nullptr, 0, 0, 0) &&
                WinHttpReceiveResponse(hR, nullptr)) {
                DWORD status = 0, sz = sizeof(status);
                WinHttpQueryHeaders(hR, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX);
                log_info("DIAG", std::string("[OK] ") + label + " -> https://nyaa.si returned HTTP " + std::to_string(status));
            } else {
                log_err("DIAG", std::string(label) + " -> https://nyaa.si failed, WinHTTP err=" + std::to_string(GetLastError()));
            }
            if (hR) WinHttpCloseHandle(hR);
            if (hC) WinHttpCloseHandle(hC);
            WinHttpCloseHandle(hS);
        };
        probe("Direct (Global Wintun TUN+DoH)", WINHTTP_ACCESS_TYPE_NO_PROXY, L"");
        std::wstring pw(proxy_ep.begin(), proxy_ep.end());
        probe("Proxifier Mixed Proxy", WINHTTP_ACCESS_TYPE_NAMED_PROXY, pw);
    }).detach();
}

void apply_cfg_to_ui() {
    int mode_idx = G.cfg.routing_mode == "global-windivert" ? 1 : (G.cfg.routing_mode == "proxifier-wintun" ? 2 : 0);
    SendMessageW(GetDlgItem(G.panel_config, ID_CMB_MODE), CB_SETCURSEL, mode_idx, 0);
    set_chk(G.panel_config, ID_CHK_ADAPTER, G.cfg.adapter_enabled);
    set_ctrl_text(G.panel_config, ID_ED_ADAPTER_NAME, G.cfg.adapter_name);
    set_ctrl_text(G.panel_config, ID_ED_ADAPTER_IP, G.cfg.adapter_ip);
    set_ctrl_text(G.panel_config, ID_ED_PROXY_PORT, std::to_string(G.cfg.proxy_port));
    set_ctrl_text(G.panel_config, ID_ED_OUTBOUND_IP, G.cfg.outbound_ip);
    set_chk(G.panel_config, ID_CHK_ALLOW_LAN, G.cfg.allow_lan);
    set_chk(G.panel_config, ID_CHK_FIREWALL, G.cfg.auto_firewall);

    set_chk(G.panel_config, ID_CHK_DPI, G.cfg.dpi_enabled);
    set_ctrl_text(G.panel_config, ID_ED_FRAG_SIZE, std::to_string(G.cfg.fragment_size));
    set_ctrl_text(G.panel_config, ID_ED_FRAG_DELAY, std::to_string(G.cfg.fragment_delay_ms));
    set_chk(G.panel_config, ID_CHK_TLS_REC, G.cfg.tls_records);
    set_chk(G.panel_config, ID_CHK_SNI_MID, G.cfg.sni_midpoint_split);

    set_chk(G.panel_config, ID_CHK_WD_HTTPS, G.cfg.windivert_https);
    set_chk(G.panel_config, ID_CHK_WD_HTTP, G.cfg.windivert_http);
    set_chk(G.panel_config, ID_CHK_WD_DOH, G.cfg.windivert_dns_doh);
    set_chk(G.panel_config, ID_CHK_WD_DISORDER, G.cfg.windivert_disorder);
    set_ctrl_text(G.panel_config, ID_ED_WD_TTL, std::to_string(G.cfg.windivert_fake_ttl));

    SendMessageW(GetDlgItem(G.panel_config, ID_CMB_DNS_MODE), CB_SETCURSEL, G.cfg.dns_mode == "plain" ? 1 : 0, 0);
    set_ctrl_text(G.panel_config, ID_ED_DOH_PRIMARY, G.cfg.doh_primary);
    set_ctrl_text(G.panel_config, ID_ED_DOH_FALLBACK, G.cfg.doh_fallback);
    set_chk(G.panel_config, ID_CHK_STRICT_DNS, G.cfg.strict_encrypted_dns);

    set_ctrl_text(G.panel_settings, ID_ED_SVC_NAME, G.cfg.service_name);
    set_ctrl_text(G.panel_settings, ID_ED_SVC_DISPLAY, G.cfg.service_display);
}

void collect_cfg_from_ui() {
    static const char* modes[] = {"hybrid", "global-windivert", "proxifier-wintun"};
    int m = static_cast<int>(SendMessageW(GetDlgItem(G.panel_config, ID_CMB_MODE), CB_GETCURSEL, 0, 0));
    if (m >= 0 && m < 3) G.cfg.routing_mode = modes[m];
    G.cfg.adapter_enabled    = get_chk(G.panel_config, ID_CHK_ADAPTER);
    G.cfg.adapter_name       = get_ctrl_text(G.panel_config, ID_ED_ADAPTER_NAME);
    G.cfg.adapter_ip         = get_ctrl_text(G.panel_config, ID_ED_ADAPTER_IP);
    try { G.cfg.proxy_port   = std::stoi(get_ctrl_text(G.panel_config, ID_ED_PROXY_PORT)); } catch (...) {}
    G.cfg.outbound_ip        = get_ctrl_text(G.panel_config, ID_ED_OUTBOUND_IP);
    G.cfg.allow_lan          = get_chk(G.panel_config, ID_CHK_ALLOW_LAN);
    G.cfg.auto_firewall      = get_chk(G.panel_config, ID_CHK_FIREWALL);

    G.cfg.dpi_enabled        = get_chk(G.panel_config, ID_CHK_DPI);
    try { G.cfg.fragment_size = std::stoi(get_ctrl_text(G.panel_config, ID_ED_FRAG_SIZE)); } catch (...) {}
    try { G.cfg.fragment_delay_ms = std::stoi(get_ctrl_text(G.panel_config, ID_ED_FRAG_DELAY)); } catch (...) {}
    G.cfg.tls_records        = get_chk(G.panel_config, ID_CHK_TLS_REC);
    G.cfg.sni_midpoint_split = get_chk(G.panel_config, ID_CHK_SNI_MID);

    G.cfg.windivert_https    = get_chk(G.panel_config, ID_CHK_WD_HTTPS);
    G.cfg.windivert_http     = get_chk(G.panel_config, ID_CHK_WD_HTTP);
    G.cfg.windivert_dns_doh  = get_chk(G.panel_config, ID_CHK_WD_DOH);
    G.cfg.windivert_disorder = get_chk(G.panel_config, ID_CHK_WD_DISORDER);
    try { G.cfg.windivert_fake_ttl = std::stoi(get_ctrl_text(G.panel_config, ID_ED_WD_TTL)); } catch (...) {}

    int dm = static_cast<int>(SendMessageW(GetDlgItem(G.panel_config, ID_CMB_DNS_MODE), CB_GETCURSEL, 0, 0));
    G.cfg.dns_mode           = (dm == 1) ? "plain" : "doh";
    G.cfg.doh_primary        = get_ctrl_text(G.panel_config, ID_ED_DOH_PRIMARY);
    G.cfg.doh_fallback       = get_ctrl_text(G.panel_config, ID_ED_DOH_FALLBACK);
    G.cfg.strict_encrypted_dns = get_chk(G.panel_config, ID_CHK_STRICT_DNS);

    G.cfg.service_name       = get_ctrl_text(G.panel_settings, ID_ED_SVC_NAME);
    G.cfg.service_display    = get_ctrl_text(G.panel_settings, ID_ED_SVC_DISPLAY);
}

void refresh_binary_status() {
    auto ok = [&](const char* f) {
        return std::filesystem::is_regular_file(G.app_dir / "bin" / f) ? "OK" : "MISSING";
    };
    std::string st = std::string("wintun.dll (REQUIRED): ") + ok("wintun.dll") +
                     "   |   nssm.exe (Optional Service): " + ok("nssm.exe") +
                     "   |   WinDivert: Not Required in v3.3.1";
    set_ctrl_text(G.panel_settings, ID_LBL_BIN_STATUS, st);
}

bool passes_filter(LogLevel lv) {
    if (G.console_filter == "ALL") return true;
    return G.console_filter == level_name(lv);
}

void rerender_console() {
    HWND ed = GetDlgItem(G.panel_console, ID_ED_CONSOLE);
    if (!ed) return;
    std::ostringstream oss;
    {
        std::lock_guard<std::mutex> lk(G.log_mu);
        for (const auto& e : G.log_ring) {
            if (passes_filter(e.level)) oss << e.text << "\r\n";
        }
    }
    std::wstring ws = to_w(oss.str());
    SetWindowTextW(ed, ws.c_str());
    int len = GetWindowTextLengthW(ed);
    SendMessageW(ed, EM_SETSEL, len, len);
    SendMessageW(ed, EM_SCROLLCARET, 0, 0);
}

void switch_tab(int idx) {
    G.active_tab = idx;
    ShowWindow(G.panel_config,   idx == 0 ? SW_SHOW : SW_HIDE);
    ShowWindow(G.panel_settings, idx == 1 ? SW_SHOW : SW_HIDE);
    ShowWindow(G.panel_console,  idx == 2 ? SW_SHOW : SW_HIDE);
    InvalidateRect(G.hwnd_main, nullptr, TRUE);
    const char* names[] = {"Config", "Settings", "Console"};
    log_trace("GUI", std::string("[ACTIVITY] Switched tab -> ") + names[idx]);
}

HWND make_lbl(HWND p, const wchar_t* text, int x, int y, int w, int h, int id = 0) {
    HWND hw = CreateWindowExW(0, L"STATIC", text, WS_CHILD | WS_VISIBLE, x, y, w, h, p,
                              reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), nullptr, nullptr);
    SendMessageW(hw, WM_SETFONT, reinterpret_cast<WPARAM>(G.font_ui), TRUE);
    return hw;
}

HWND make_edit(HWND p, int x, int y, int w, int h, int id) {
    HWND hw = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                              x, y, w, h, p, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), nullptr, nullptr);
    SendMessageW(hw, WM_SETFONT, reinterpret_cast<WPARAM>(G.font_ui), TRUE);
    return hw;
}

HWND make_chk(HWND p, const wchar_t* text, int x, int y, int w, int h, int id) {
    HWND hw = CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                              x, y, w, h, p, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), nullptr, nullptr);
    SendMessageW(hw, WM_SETFONT, reinterpret_cast<WPARAM>(G.font_ui), TRUE);
    return hw;
}

HWND make_btn(HWND p, const wchar_t* text, int x, int y, int w, int h, int id) {
    HWND hw = CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                              x, y, w, h, p, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), nullptr, nullptr);
    SendMessageW(hw, WM_SETFONT, reinterpret_cast<WPARAM>(G.font_bold), TRUE);
    return hw;
}

HWND make_cmb(HWND p, int x, int y, int w, int h, int id) {
    HWND hw = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
                              x, y, w, h, p, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), nullptr, nullptr);
    SendMessageW(hw, WM_SETFONT, reinterpret_cast<WPARAM>(G.font_ui), TRUE);
    return hw;
}

LRESULT CALLBACK PanelProc(HWND hw, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_CTLCOLORSTATIC || msg == WM_CTLCOLORBTN) {
        HDC hdc = reinterpret_cast<HDC>(wp);
        SetTextColor(hdc, COL_TEXT);
        SetBkColor(hdc, COL_PANEL);
        return reinterpret_cast<LRESULT>(G.br_panel);
    }
    if (msg == WM_CTLCOLOREDIT || msg == WM_CTLCOLORLISTBOX) {
        HDC hdc = reinterpret_cast<HDC>(wp);
        SetTextColor(hdc, COL_TEXT);
        SetBkColor(hdc, COL_INPUT);
        return reinterpret_cast<LRESULT>(G.br_input);
    }
    if (msg == WM_COMMAND) {
        return SendMessageW(G.hwnd_main, msg, wp, lp);
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

void build_panels(HWND parent) {
    WNDCLASSW pc{};
    pc.lpfnWndProc = PanelProc;
    pc.hInstance = GetModuleHandleW(nullptr);
    pc.lpszClassName = L"SgrPanelClass";
    pc.hbrBackground = G.br_panel;
    RegisterClassW(&pc);

    G.panel_config   = CreateWindowExW(0, L"SgrPanelClass", L"", WS_CHILD | WS_VISIBLE, 16, 98, 928, 495, parent, nullptr, pc.hInstance, nullptr);
    G.panel_settings = CreateWindowExW(0, L"SgrPanelClass", L"", WS_CHILD,              16, 98, 928, 495, parent, nullptr, pc.hInstance, nullptr);
    G.panel_console  = CreateWindowExW(0, L"SgrPanelClass", L"", WS_CHILD,              16, 98, 928, 495, parent, nullptr, pc.hInstance, nullptr);

    // --- Config Panel ---
    int y = 16;
    make_lbl(G.panel_config, L"Routing Mode (Zero System Proxy):", 18, y + 3, 240, 22);
    HWND cmb_mode = make_cmb(G.panel_config, 265, y, 340, 120, ID_CMB_MODE);
    SendMessageW(cmb_mode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Hybrid (Global Wintun TUN + Proxifier Mixed Proxy)"));
    SendMessageW(cmb_mode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Global Wintun TUN Only (All Apps Direct + DoH)"));
    SendMessageW(cmb_mode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Proxifier Wintun Adapter Only"));

    y += 38;
    make_chk(G.panel_config, L"Enable Wintun Virtual Adapter (Proxifier)", 18, y, 310, 22, ID_CHK_ADAPTER);
    make_chk(G.panel_config, L"Auto-Firewall TCP Rule", 340, y, 185, 22, ID_CHK_FIREWALL);
    make_chk(G.panel_config, L"Allow LAN (0.0.0.0)", 540, y, 160, 22, ID_CHK_ALLOW_LAN);

    y += 34;
    make_lbl(G.panel_config, L"Adapter Name:", 18, y + 3, 105, 22);
    make_edit(G.panel_config, 128, y, 165, 24, ID_ED_ADAPTER_NAME);
    make_lbl(G.panel_config, L"Adapter IP:", 310, y + 3, 80, 22);
    make_edit(G.panel_config, 395, y, 115, 24, ID_ED_ADAPTER_IP);
    make_lbl(G.panel_config, L"Proxy Port:", 525, y + 3, 80, 22);
    make_edit(G.panel_config, 608, y, 75, 24, ID_ED_PROXY_PORT);
    make_lbl(G.panel_config, L"Outbound NIC:", 698, y + 3, 95, 22);
    make_edit(G.panel_config, 796, y, 112, 24, ID_ED_OUTBOUND_IP);

    y += 46;
    make_chk(G.panel_config, L"Enable GreenTunnel v3 DPI Splitting", 18, y, 270, 22, ID_CHK_DPI);
    make_chk(G.panel_config, L"SNI Midpoint Split (nyaa.si)", 300, y, 215, 22, ID_CHK_SNI_MID);
    make_chk(G.panel_config, L"TLS Record Re-framing (OFF=GreenTunnel)", 530, y, 310, 22, ID_CHK_TLS_REC);

    y += 34;
    make_lbl(G.panel_config, L"Fragment Size (B):", 18, y + 3, 125, 22);
    make_edit(G.panel_config, 148, y, 70, 24, ID_ED_FRAG_SIZE);
    make_lbl(G.panel_config, L"Fragment Delay (ms):", 235, y + 3, 140, 22);
    make_edit(G.panel_config, 380, y, 70, 24, ID_ED_FRAG_DELAY);
    make_lbl(G.panel_config, L"Decoy Fake TTL (0=off):", 470, y + 3, 155, 22);
    make_edit(G.panel_config, 630, y, 70, 24, ID_ED_WD_TTL);

    y += 46;
    make_chk(G.panel_config, L"Global TUN TCP/443 (HTTPS + QUIC Fallback)", 18, y, 290, 22, ID_CHK_WD_HTTPS);
    make_chk(G.panel_config, L"Global TUN TCP/80 (HTTP)", 320, y, 200, 22, ID_CHK_WD_HTTP);
    make_chk(G.panel_config, L"Transparent UDP/53 -> DoH (Zero Phys DNS)", 530, y, 330, 22, ID_CHK_WD_DOH);

    y += 32;
    make_chk(G.panel_config, L"Legacy Disorder Flag (Unused in Pure Wintun TUN)", 18, y, 350, 22, ID_CHK_WD_DISORDER);

    y += 44;
    make_lbl(G.panel_config, L"DNS Mode:", 18, y + 3, 85, 22);
    HWND cmb_dns = make_cmb(G.panel_config, 108, y, 160, 90, ID_CMB_DNS_MODE);
    SendMessageW(cmb_dns, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"DoH (Encrypted)"));
    SendMessageW(cmb_dns, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"System Plain DNS"));
    make_chk(G.panel_config, L"Strict Encrypted DNS", 290, y + 2, 180, 22, ID_CHK_STRICT_DNS);

    y += 36;
    make_lbl(G.panel_config, L"Primary DoH URL:", 18, y + 3, 125, 22);
    make_edit(G.panel_config, 148, y, 310, 24, ID_ED_DOH_PRIMARY);
    make_lbl(G.panel_config, L"Fallback DoH:", 475, y + 3, 95, 22);
    make_edit(G.panel_config, 575, y, 330, 24, ID_ED_DOH_FALLBACK);

    y += 48;
    make_btn(G.panel_config, L"Save Configuration", 18, y, 175, 34, ID_BTN_SAVE);

    // --- Settings Panel ---
    int sy = 20;
    make_lbl(G.panel_settings, L"Binary Dependencies (./bin/):", 18, sy, 250, 22);
    sy += 28;
    make_lbl(G.panel_settings, L"Scanning...", 18, sy, 880, 24, ID_LBL_BIN_STATUS);
    sy += 34;
    make_btn(G.panel_settings, L"Fetch Binaries (setup_deps.ps1)", 18, sy, 235, 32, ID_BTN_FETCH_DEPS);
    make_btn(G.panel_settings, L"Re-scan bin/", 265, sy, 125, 32, ID_BTN_RESCAN_BIN);
    make_btn(G.panel_settings, L"Open Logs Folder", 402, sy, 145, 32, ID_BTN_OPEN_LOGS);

    sy += 56;
    make_lbl(G.panel_settings, L"Optional Windows Service (NSSM):", 18, sy, 280, 22);
    sy += 30;
    make_lbl(G.panel_settings, L"Service Name:", 18, sy + 3, 105, 22);
    make_edit(G.panel_settings, 128, sy, 210, 24, ID_ED_SVC_NAME);
    make_lbl(G.panel_settings, L"Display Name:", 360, sy + 3, 100, 22);
    make_edit(G.panel_settings, 465, sy, 310, 24, ID_ED_SVC_DISPLAY);
    sy += 38;
    make_btn(G.panel_settings, L"Install Service", 18, sy, 125, 32, ID_BTN_NSSM_INSTALL);
    make_btn(G.panel_settings, L"Start Service",   153, sy, 115, 32, ID_BTN_NSSM_START);
    make_btn(G.panel_settings, L"Stop Service",    278, sy, 115, 32, ID_BTN_NSSM_STOP);
    make_btn(G.panel_settings, L"Restart Service", 403, sy, 125, 32, ID_BTN_NSSM_RESTART);
    make_btn(G.panel_settings, L"Status",          538, sy, 90, 32, ID_BTN_NSSM_STATUS);
    make_btn(G.panel_settings, L"Remove Service",  638, sy, 130, 32, ID_BTN_NSSM_REMOVE);

    // --- Console Panel ---
    make_lbl(G.panel_console, L"Log Level Filter:", 14, 14, 110, 22);
    HWND cmb_flt = make_cmb(G.panel_console, 128, 10, 130, 140, ID_CMB_LOG_FILTER);
    for (const wchar_t* lv : {L"ALL", L"TRACE", L"INFO", L"WARNING", L"ERROR"}) {
        SendMessageW(cmb_flt, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(lv));
    }
    SendMessageW(cmb_flt, CB_SETCURSEL, 0, 0);
    make_btn(G.panel_console, L"Clear Console", 272, 10, 120, 26, ID_BTN_CLEAR);

    HWND ed_con = CreateWindowExW(
        WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
        14, 46, 900, 435, G.panel_console, reinterpret_cast<HMENU>(ID_ED_CONSOLE), nullptr, nullptr);
    SendMessageW(ed_con, WM_SETFONT, reinterpret_cast<WPARAM>(G.font_mono), TRUE);
    SendMessageW(ed_con, EM_SETLIMITTEXT, 2000000, 0);
}

LRESULT CALLBACK MainWndProc(HWND hw, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CTLCOLORSTATIC: {
            HDC hdc = reinterpret_cast<HDC>(wp);
            SetTextColor(hdc, hw == G.lbl_status ? COL_GREEN : COL_TEXT);
            SetBkColor(hdc, COL_BG);
            return reinterpret_cast<LRESULT>(G.br_bg);
        }
        case WM_APP_LOG: {
            rerender_console();
            return 0;
        }
        case WM_COMMAND: {
            int id = LOWORD(wp);
            int notif = HIWORD(wp);
            if (id == ID_TAB_CONFIG)   { switch_tab(0); return 0; }
            if (id == ID_TAB_SETTINGS) { switch_tab(1); return 0; }
            if (id == ID_TAB_CONSOLE)  { switch_tab(2); return 0; }
            if (id == ID_BTN_SAVE) {
                collect_cfg_from_ui();
                save_config_ini(G.cfg_path, G.cfg);
                log_info("CONFIG", "[SAVE] Saved configuration -> " + G.cfg_path.string());
                return 0;
            }
            if (id == ID_BTN_START) {
                collect_cfg_from_ui();
                save_config_ini(G.cfg_path, G.cfg);
                switch_tab(2);
                start_engine();
                return 0;
            }
            if (id == ID_BTN_STOP) {
                stop_engine();
                return 0;
            }
            if (id == ID_BTN_RESTART) {
                collect_cfg_from_ui();
                save_config_ini(G.cfg_path, G.cfg);
                log_info("ENGINE", "[RESTART] Restarting SingGreenRouter engine...");
                stop_engine();
                start_engine();
                return 0;
            }
            if (id == ID_BTN_TEST_NYAA) {
                switch_tab(2);
                run_nyaa_diagnostic();
                return 0;
            }
            if (id == ID_BTN_CLEAR) {
                { std::lock_guard<std::mutex> lk(G.log_mu); G.log_ring.clear(); }
                SetWindowTextW(GetDlgItem(G.panel_console, ID_ED_CONSOLE), L"");
                return 0;
            }
            if (id == ID_CMB_LOG_FILTER && notif == CBN_SELCHANGE) {
                static const char* flts[] = {"ALL", "TRACE", "INFO", "WARNING", "ERROR"};
                int sel = static_cast<int>(SendMessageW(GetDlgItem(G.panel_console, ID_CMB_LOG_FILTER), CB_GETCURSEL, 0, 0));
                if (sel >= 0 && sel < 5) {
                    G.console_filter = flts[sel];
                    log_trace("CONSOLE", "[FILTER] Console filter -> " + G.console_filter);
                    rerender_console();
                }
                return 0;
            }
            if (id == ID_BTN_RESCAN_BIN) { refresh_binary_status(); log_info("SETTINGS", "[ACTIVITY] Re-scanned bin/ dependencies."); return 0; }
            if (id == ID_BTN_OPEN_LOGS) {
                ShellExecuteW(nullptr, L"open", (G.app_dir / G.cfg.log_dir).c_str(), nullptr, nullptr, SW_SHOW);
                return 0;
            }
            if (id == ID_BTN_FETCH_DEPS) {
                auto ps1 = G.app_dir / "setup_deps.ps1";
                std::wstring params = L"-ExecutionPolicy Bypass -File \"" + ps1.wstring() + L"\"";
                ShellExecuteW(nullptr, L"open", L"powershell.exe", params.c_str(), G.app_dir.c_str(), SW_SHOW);
                log_info("SETTINGS", "[START] Launched setup_deps.ps1 in PowerShell.");
                return 0;
            }
            if (id >= ID_BTN_NSSM_INSTALL && id <= ID_BTN_NSSM_REMOVE) {
                collect_cfg_from_ui();
                save_config_ini(G.cfg_path, G.cfg);
                auto nssm = NssmManager::find_nssm(G.app_dir);
                if (nssm.empty()) {
                    log_err("NSSM", "nssm.exe not found in bin\\. Click 'Fetch Binaries' first.");
                    return 0;
                }
                if (id == ID_BTN_NSSM_INSTALL) NssmManager::install(G.app_dir, G.exe_path, G.cfg.service_name, G.cfg.service_display, G.cfg.service_startup);
                else if (id == ID_BTN_NSSM_START)   NssmManager::run_nssm(nssm, "start \"" + G.cfg.service_name + "\"");
                else if (id == ID_BTN_NSSM_STOP)    NssmManager::run_nssm(nssm, "stop \"" + G.cfg.service_name + "\"");
                else if (id == ID_BTN_NSSM_RESTART) NssmManager::run_nssm(nssm, "restart \"" + G.cfg.service_name + "\"");
                else if (id == ID_BTN_NSSM_STATUS)  NssmManager::run_nssm(nssm, "status \"" + G.cfg.service_name + "\"");
                else if (id == ID_BTN_NSSM_REMOVE)  {
                    NssmManager::run_nssm(nssm, "stop \"" + G.cfg.service_name + "\"");
                    NssmManager::run_nssm(nssm, "remove \"" + G.cfg.service_name + "\" confirm");
                }
                return 0;
            }
            if ((id >= ID_CMB_MODE && id <= ID_CHK_STRICT_DNS) &&
                (notif == BN_CLICKED || notif == CBN_SELCHANGE)) {
                collect_cfg_from_ui();
                save_config_ini(G.cfg_path, G.cfg);
                log_info("CONFIG", "[MODIFY] Option ctrl_id=" + std::to_string(id) + " updated by user.");
                return 0;
            }
            break;
        }
        case WM_CLOSE:
            stop_engine();
            DestroyWindow(hw);
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

void enable_dark_titlebar(HWND hw) {
    HMODULE hDwm = LoadLibraryW(L"dwmapi.dll");
    if (!hDwm) return;
    using FnDwmSetAttr = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
    auto fn = reinterpret_cast<FnDwmSetAttr>(GetProcAddress(hDwm, "DwmSetWindowAttribute"));
    if (fn) {
        BOOL dark = TRUE;
        fn(hw, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dark, sizeof(dark));
    }
    FreeLibrary(hDwm);
}

}  // namespace

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR lpCmdLine, int nCmdShow) {
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    wchar_t mod_buf[MAX_PATH]{};
    GetModuleFileNameW(nullptr, mod_buf, MAX_PATH);
    G.exe_path = mod_buf;
    G.app_dir  = G.exe_path.parent_path();
    G.cfg_path = G.app_dir / "router_config.ini";
    G.cfg      = load_config_ini(G.cfg_path);

    TraceLogger::instance().init(G.app_dir / G.cfg.log_dir);

    // Headless Windows Service mode
    if (lpCmdLine && std::wstring(lpCmdLine).find(L"--headless") != std::wstring::npos) {
        log_info("MAIN", "Starting in --headless service mode.");
        start_engine();
        while (G.running.load()) Sleep(500);
        stop_engine();
        WSACleanup();
        return 0;
    }

    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);

    G.font_ui   = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    G.font_bold = CreateFontW(-14, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
    G.font_mono = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Consolas");
    G.br_bg     = CreateSolidBrush(COL_BG);
    G.br_panel  = CreateSolidBrush(COL_PANEL);
    G.br_input  = CreateSolidBrush(COL_INPUT);

    WNDCLASSW wc{};
    wc.lpfnWndProc   = MainWndProc;
    wc.hInstance     = hInst;
    wc.lpszClassName = L"SingGreenRouterMainWnd";
    wc.hbrBackground = G.br_bg;
    wc.hCursor       = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassW(&wc);

    G.hwnd_main = CreateWindowExW(
        0, wc.lpszClassName,
        L"SingGreenRouter C++ v3.3.1 — Global Wintun TUN DPI Bypass & Proxifier Engine",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 976, 668,
        nullptr, nullptr, hInst, nullptr);

    enable_dark_titlebar(G.hwnd_main);

    // Top action bar
    make_btn(G.hwnd_main, L"Config",      16, 16, 95, 32, ID_TAB_CONFIG);
    make_btn(G.hwnd_main, L"Settings",   118, 16, 95, 32, ID_TAB_SETTINGS);
    make_btn(G.hwnd_main, L"Console",    220, 16, 95, 32, ID_TAB_CONSOLE);

    make_btn(G.hwnd_main, L"Start Engine",  450, 16, 118, 32, ID_BTN_START);
    make_btn(G.hwnd_main, L"Stop Engine",   576, 16, 110, 32, ID_BTN_STOP);
    make_btn(G.hwnd_main, L"Restart",       694, 16, 95, 32, ID_BTN_RESTART);
    make_btn(G.hwnd_main, L"Test nyaa.si",  797, 16, 145, 32, ID_BTN_TEST_NYAA);

    G.lbl_status = make_lbl(G.hwnd_main, L"STOPPED", 18, 60, 926, 24);
    SendMessageW(G.lbl_status, WM_SETFONT, reinterpret_cast<WPARAM>(G.font_bold), TRUE);

    build_panels(G.hwnd_main);
    apply_cfg_to_ui();
    refresh_binary_status();
    update_status_bar();

    TraceLogger::instance().set_gui_callback([](LogLevel lv, const std::string& line) {
        {
            std::lock_guard<std::mutex> lk(G.log_mu);
            G.log_ring.push_back({lv, line});
            if (G.log_ring.size() > 1200) G.log_ring.pop_front();
        }
        if (G.hwnd_main) PostMessageW(G.hwnd_main, WM_APP_LOG, 0, 0);
    });

    log_info("GUI", "[START] SingGreenRouter C++ v3.3.1 GUI initialized (TRACE disk log: " +
                    TraceLogger::instance().log_path().string() + ")");

    ShowWindow(G.hwnd_main, nCmdShow);
    UpdateWindow(G.hwnd_main);

    MSG m{};
    while (GetMessageW(&m, nullptr, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }

    stop_engine();
    WSACleanup();
    return 0;
}
