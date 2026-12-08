#pragma once
// wintun_adapter.hpp — Wintun virtual adapter lifecycle for both Global L3 TUN DPI routing
// and Proxifier exclusive routing.
// Zero Windows System Proxy edits. Zero physical-NIC DNS edits. Automatically tears down on stop/exit.

#ifdef _WIN32

#include <atomic>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <windows.h>

#include "trace_logger.hpp"

namespace sgr {

class WintunAdapter {
public:
    using PacketCallback         = std::function<void(const uint8_t*, size_t)>;
    using FnCreateAdapter        = HANDLE(WINAPI*)(const wchar_t*, const wchar_t*, const GUID*);
    using FnCloseAdapter         = void(WINAPI*)(HANDLE);
    using FnGetAdapterLUID       = void(WINAPI*)(HANDLE, NET_LUID*);
    using FnStartSession         = HANDLE(WINAPI*)(HANDLE, DWORD);
    using FnEndSession           = void(WINAPI*)(HANDLE);
    using FnGetReadWaitEvent     = HANDLE(WINAPI*)(HANDLE);
    using FnReceivePacket        = BYTE*(WINAPI*)(HANDLE, DWORD*);
    using FnReleaseReceivePacket = void(WINAPI*)(HANDLE, const BYTE*);
    using FnAllocateSendPacket   = BYTE*(WINAPI*)(HANDLE, DWORD);
    using FnSendPacket           = void(WINAPI*)(HANDLE, const BYTE*);

    ~WintunAdapter() { stop(); }

    static int run_hidden(const std::string& cmd) {
        STARTUPINFOA si{};
        PROCESS_INFORMATION pi{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        std::string mutable_cmd = "cmd.exe /C " + cmd;
        if (!CreateProcessA(nullptr, mutable_cmd.data(), nullptr, nullptr, FALSE,
                            CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            return -1;
        }
        WaitForSingleObject(pi.hProcess, 10000);
        DWORD code = 0;
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return static_cast<int>(code);
    }

    static void flush_windows_dns_cache() {
        HMODULE hDns = LoadLibraryW(L"dnsapi.dll");
        if (!hDns) return;
        using FnFlush = BOOL(WINAPI*)();
        auto fn = reinterpret_cast<FnFlush>(GetProcAddress(hDns, "DnsFlushResolverCache"));
        if (fn) {
            BOOL ok = fn();
            log_trace("WINTUN", std::string("DnsFlushResolverCache() -> ") + (ok ? "OK" : "FAIL"));
        }
        FreeLibrary(hDns);
    }

    static std::string compute_tun_gateway(const std::string& ip) {
        in_addr a{};
        if (inet_pton(AF_INET, ip.c_str(), &a) != 1) return "10.77.0.2";
        uint8_t* b = reinterpret_cast<uint8_t*>(&a.s_addr);
        b[3] = (b[3] < 254) ? static_cast<uint8_t>(b[3] + 1) : static_cast<uint8_t>(b[3] - 1);
        char buf[32]{};
        inet_ntop(AF_INET, &a, buf, sizeof(buf));
        return buf;
    }

    bool start(const std::filesystem::path& app_dir,
               const std::string& name, const std::string& ip, const std::string& mask,
               int proxy_port, bool auto_firewall,
               bool enable_global_tun = false,
               uint32_t phys_ifidx = 0,
               const std::string& phys_gw = "",
               PacketCallback on_packet = nullptr) {
        stop();
        name_ = name.empty() ? "SingGreenRouter" : name;
        auto_fw_ = auto_firewall;
        on_packet_ = std::move(on_packet);

        std::vector<std::filesystem::path> cands = {
            app_dir / "bin" / "wintun.dll",
            app_dir / "wintun.dll",
            std::filesystem::current_path() / "bin" / "wintun.dll",
        };
        std::filesystem::path dll_path;
        for (const auto& c : cands) {
            if (std::filesystem::is_regular_file(c)) { dll_path = c; break; }
        }
        if (dll_path.empty()) {
            log_err("WINTUN", "wintun.dll not found in ./bin/ — run setup_deps.ps1 first.");
            return false;
        }

        log_info("WINTUN", "Loading Wintun driver from " + dll_path.string());
        mod_ = LoadLibraryW(dll_path.c_str());
        if (!mod_) {
            log_err("WINTUN", "LoadLibraryW(wintun.dll) failed, err=" + std::to_string(GetLastError()));
            return false;
        }

        auto fnCreate    = reinterpret_cast<FnCreateAdapter>(GetProcAddress(mod_, "WintunCreateAdapter"));
        fnClose_         = reinterpret_cast<FnCloseAdapter>(GetProcAddress(mod_, "WintunCloseAdapter"));
        auto fnGetLuid   = reinterpret_cast<FnGetAdapterLUID>(GetProcAddress(mod_, "WintunGetAdapterLUID"));
        auto fnStart     = reinterpret_cast<FnStartSession>(GetProcAddress(mod_, "WintunStartSession"));
        fnEnd_           = reinterpret_cast<FnEndSession>(GetProcAddress(mod_, "WintunEndSession"));
        fnWaitEvent_     = reinterpret_cast<FnGetReadWaitEvent>(GetProcAddress(mod_, "WintunGetReadWaitEvent"));
        fnRecv_          = reinterpret_cast<FnReceivePacket>(GetProcAddress(mod_, "WintunReceivePacket"));
        fnRelease_       = reinterpret_cast<FnReleaseReceivePacket>(GetProcAddress(mod_, "WintunReleaseReceivePacket"));
        fnAllocSend_     = reinterpret_cast<FnAllocateSendPacket>(GetProcAddress(mod_, "WintunAllocateSendPacket"));
        fnSend_          = reinterpret_cast<FnSendPacket>(GetProcAddress(mod_, "WintunSendPacket"));

        if (!fnCreate || !fnClose_ || !fnGetLuid || !fnStart || !fnEnd_ ||
            !fnWaitEvent_ || !fnRecv_ || !fnRelease_ || !fnAllocSend_ || !fnSend_) {
            log_err("WINTUN", "Failed to resolve Wintun exports.");
            stop();
            return false;
        }

        std::wstring wname(name_.begin(), name_.end());
        adapter_ = fnCreate(wname.c_str(), L"SingGreenRouter", nullptr);
        if (!adapter_) {
            log_err("WINTUN", "WintunCreateAdapter failed (err=" + std::to_string(GetLastError()) + "). Run as Administrator.");
            stop();
            return false;
        }

        NET_LUID luid{};
        fnGetLuid(adapter_, &luid);
        NET_IFINDEX idx = 0;
        if (ConvertInterfaceLuidToIndex(&luid, &idx) == NO_ERROR) {
            tun_ifidx_ = static_cast<uint32_t>(idx);
        }

        int rc_dad = run_hidden("netsh interface ipv4 set interface \"" + name_ + "\" dadtransmits=0 store=active");
        log_trace("WINTUN", "netsh dadtransmits=0 rc=" + std::to_string(rc_dad));
        int rc_ip = run_hidden("netsh interface ipv4 set address name=\"" + name_ +
                               "\" static " + ip + " " + mask + " store=active");
        log_trace("WINTUN", "netsh set address rc=" + std::to_string(rc_ip));
        log_info("WINTUN", "Virtual adapter '" + name_ + "' is UP at " + ip + "/" + mask +
                           " (ifIndex=" + std::to_string(tun_ifidx_) + ")");

        if (auto_fw_) {
            wchar_t exe_buf[MAX_PATH]{};
            GetModuleFileNameW(nullptr, exe_buf, MAX_PATH);
            int n = WideCharToMultiByte(CP_UTF8, 0, exe_buf, -1, nullptr, 0, nullptr, nullptr);
            std::string exe_utf8(n > 1 ? static_cast<size_t>(n - 1) : 0, '\0');
            if (n > 1) WideCharToMultiByte(CP_UTF8, 0, exe_buf, -1, exe_utf8.data(), n - 1, nullptr, nullptr);

            run_hidden("netsh advfirewall firewall delete rule name=\"SingGreenRouterCpp_Inbound\"");
            run_hidden("netsh advfirewall firewall delete rule name=\"SingGreenRouterCpp_AppIn\"");
            run_hidden("netsh advfirewall firewall delete rule name=\"SingGreenRouterCpp_AppOut\"");
            if (!exe_utf8.empty()) {
                run_hidden("netsh advfirewall firewall delete rule name=all program=\"" + exe_utf8 + "\"");
            }
            int rc_fw = run_hidden(
                "netsh advfirewall firewall add rule name=\"SingGreenRouterCpp_Inbound\" dir=in action=allow "
                "profile=any protocol=TCP localport=" + std::to_string(proxy_port));
            if (!exe_utf8.empty()) {
                run_hidden("netsh advfirewall firewall add rule name=\"SingGreenRouterCpp_AppIn\" dir=in action=allow "
                           "profile=any program=\"" + exe_utf8 + "\"");
                run_hidden("netsh advfirewall firewall add rule name=\"SingGreenRouterCpp_AppOut\" dir=out action=allow "
                           "profile=any program=\"" + exe_utf8 + "\"");
            }
            if (tun_ifidx_ != 0) {
                run_hidden("powershell -NoProfile -ExecutionPolicy Bypass -Command \""
                           "Get-NetConnectionProfile -InterfaceIndex " + std::to_string(tun_ifidx_) +
                           " -ErrorAction SilentlyContinue | Set-NetConnectionProfile -NetworkCategory Private "
                           "-ErrorAction SilentlyContinue\"");
            }
            log_info("FIREWALL", "Added profile=any TCP/" + std::to_string(proxy_port) +
                                 " + app allow rules & set Private profile (rc=" + std::to_string(rc_fw) + ")");
        }

        session_ = fnStart(adapter_, 0x400000);
        if (!session_) {
            log_err("WINTUN", "WintunStartSession failed, err=" + std::to_string(GetLastError()));
            stop();
            return false;
        }

        running_ = true;
        drain_thread_ = std::thread(&WintunAdapter::drain_loop, this);

        if (!enable_global_tun && tun_ifidx_ != 0) {
            // High-metric (9999) ephemeral default route on the Wintun adapter ONLY:
            // Normal Windows traffic ignores it (stays on Wi-Fi/USB), while Proxifier's
            // "Direct via DPI Circumvention" binds to this adapter and routes cleanly into Wintun
            // without hitting WSAENETUNREACH (error 10051)!
            std::string tun_gw = compute_tun_gateway(ip);
            run_hidden("netsh interface ipv4 set interface \"" + name_ + "\" metric=9999 mtu=1500 store=active");
            int rc_gw = run_hidden("route add 0.0.0.0 mask 0.0.0.0 " + tun_gw +
                                   " metric 9999 if " + std::to_string(tun_ifidx_));
            proxifier_gw_ip_ = tun_gw;
            proxifier_gw_added_ = (rc_gw == 0);
            log_info("WINTUN", "Proxifier interface gateway route ACTIVE (0.0.0.0/0 -> " + tun_gw +
                               " metric=9999 if=" + std::to_string(tun_ifidx_) + " rc=" + std::to_string(rc_gw) + ")");
        }

        if (enable_global_tun && tun_ifidx_ != 0) {
            std::string tun_gw = compute_tun_gateway(ip);
            run_hidden("netsh interface ipv4 set interface \"" + name_ + "\" metric=5 mtu=1500 store=active");
            // Configure ephemeral Wintun adapter's own DNS to tun_gw (never touches physical NIC DNS!)
            int rc_dns = run_hidden("netsh interface ipv4 set dnsservers name=\"" + name_ +
                                    "\" static " + tun_gw + " primary validate=no");
            log_trace("WINTUN", "Ephemeral TUN DNS=" + tun_gw + " rc=" + std::to_string(rc_dns));

            // Add ephemeral /32 bypass routes for DoH upstream resolvers via physical NIC
            if (phys_ifidx != 0 && !phys_gw.empty()) {
                for (const char* doh_ip : {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"}) {
                    int rc = run_hidden("route add " + std::string(doh_ip) + " mask 255.255.255.255 " +
                                        phys_gw + " metric 1 if " + std::to_string(phys_ifidx));
                    if (rc == 0) bypass_routes_.emplace_back(doh_ip);
                }
            }

            // Add ephemeral split-default routes (0.0.0.0/1 + 128.0.0.0/1) — auto-vanish when Wintun closes
            int r1 = run_hidden("route add 0.0.0.0 mask 128.0.0.0 " + tun_gw +
                                " metric 5 if " + std::to_string(tun_ifidx_));
            int r2 = run_hidden("route add 128.0.0.0 mask 128.0.0.0 " + tun_gw +
                                " metric 5 if " + std::to_string(tun_ifidx_));
            global_routes_added_ = true;
            flush_windows_dns_cache();
            log_info("WINTUN", "Global L3 TUN routes ACTIVE (0.0.0.0/1 rc=" + std::to_string(r1) +
                               ", 128.0.0.0/1 rc=" + std::to_string(r2) + ", gw=" + tun_gw +
                               ", DoH bypass=" + std::to_string(bypass_routes_.size()) + ")");
        }
        return true;
    }

    bool send_packet(const uint8_t* data, size_t len) {
        if (!running_.load() || !session_ || !fnAllocSend_ || !fnSend_ || !data || len == 0 || len > 65535) {
            return false;
        }
        std::lock_guard<std::mutex> lk(send_mu_);
        if (!running_.load() || !session_) return false;
        for (int tries = 0; tries < 5; ++tries) {
            BYTE* buf = fnAllocSend_(session_, static_cast<DWORD>(len));
            if (buf) {
                std::memcpy(buf, data, len);
                fnSend_(session_, buf);
                return true;
            }
            if (GetLastError() == ERROR_BUFFER_OVERFLOW) {
                Sleep(1);
                continue;
            }
            return false;
        }
        return false;
    }

    void stop() {
        running_ = false;
        if (proxifier_gw_added_ && !proxifier_gw_ip_.empty()) {
            run_hidden("route delete 0.0.0.0 mask 0.0.0.0 " + proxifier_gw_ip_);
            proxifier_gw_added_ = false;
            proxifier_gw_ip_.clear();
        }
        if (global_routes_added_) {
            run_hidden("route delete 0.0.0.0 mask 128.0.0.0");
            run_hidden("route delete 128.0.0.0 mask 128.0.0.0");
            for (const auto& bip : bypass_routes_) {
                run_hidden("route delete " + bip + " mask 255.255.255.255");
            }
            bypass_routes_.clear();
            global_routes_added_ = false;
            log_info("WINTUN", "Removed all ephemeral TUN split-default & DoH bypass routes.");
        }
        if (session_ && fnEnd_) {
            fnEnd_(session_);
            session_ = nullptr;
        }
        if (drain_thread_.joinable()) drain_thread_.join();
        if (adapter_ && fnClose_) {
            fnClose_(adapter_);
            adapter_ = nullptr;
            flush_windows_dns_cache();
            log_info("WINTUN", "Virtual adapter '" + name_ + "' closed and removed.");
        }
        if (auto_fw_) {
            run_hidden("netsh advfirewall firewall delete rule name=\"SingGreenRouterCpp_Inbound\"");
            run_hidden("netsh advfirewall firewall delete rule name=\"SingGreenRouterCpp_AppIn\"");
            run_hidden("netsh advfirewall firewall delete rule name=\"SingGreenRouterCpp_AppOut\"");
            auto_fw_ = false;
        }
        if (mod_) {
            FreeLibrary(mod_);
            mod_ = nullptr;
        }
        tun_ifidx_ = 0;
        on_packet_ = nullptr;
    }

    bool is_up() const { return running_.load() && adapter_ != nullptr; }
    bool has_global_routes() const { return global_routes_added_; }
    uint32_t if_index() const { return tun_ifidx_; }

private:
    void drain_loop() {
        HANDLE ev = fnWaitEvent_(session_);
        uint64_t pkt_num = 0;
        while (running_) {
            DWORD sz = 0;
            BYTE* pkt = fnRecv_(session_, &sz);
            if (pkt) {
                ++pkt_num;
                if (pkt_num <= 10 || (pkt_num % 500 == 0)) {
                    TraceLogger::instance().trace_io("WINTUN", 0, "L3_RX", sz,
                                                     "pkt#" + std::to_string(pkt_num), pkt, sz);
                }
                if (on_packet_) {
                    on_packet_(pkt, static_cast<size_t>(sz));
                }
                fnRelease_(session_, pkt);
            } else {
                if (GetLastError() == ERROR_NO_MORE_ITEMS) {
                    WaitForSingleObject(ev, 50);
                } else {
                    break;
                }
            }
        }
    }

    std::string name_;
    bool auto_fw_ = false;
    bool global_routes_added_ = false;
    bool proxifier_gw_added_ = false;
    std::string proxifier_gw_ip_;
    uint32_t tun_ifidx_ = 0;
    std::vector<std::string> bypass_routes_;
    PacketCallback on_packet_;
    HMODULE mod_ = nullptr;
    HANDLE adapter_ = nullptr;
    HANDLE session_ = nullptr;
    FnCloseAdapter fnClose_ = nullptr;
    FnEndSession fnEnd_ = nullptr;
    FnGetReadWaitEvent fnWaitEvent_ = nullptr;
    FnReceivePacket fnRecv_ = nullptr;
    FnReleaseReceivePacket fnRelease_ = nullptr;
    FnAllocateSendPacket fnAllocSend_ = nullptr;
    FnSendPacket fnSend_ = nullptr;
    std::mutex send_mu_;
    std::atomic<bool> running_{false};
    std::thread drain_thread_;
};

}  // namespace sgr
#endif
