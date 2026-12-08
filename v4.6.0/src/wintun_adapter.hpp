#pragma once
// wintun_adapter.hpp — Persistent/Duplicate-Aware Wintun Virtual Adapter Lifecycle (v4.3.0).
// - Uses WintunOpenAdapter() first + a deterministic RequestedGUID so duplicate adapters are NEVER created.
// - Supports keeping the adapter alive when the engine is stopped (stop_session_only) and explicit manual
//   deletion at any time (delete_adapter).
// - Applies sing-box-style TUN profile settings (interface_name, address, mtu, metric, auto_route, strict_route).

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
    using FnOpenAdapter          = HANDLE(WINAPI*)(const wchar_t*);
    using FnCloseAdapter         = void(WINAPI*)(HANDLE);
    using FnGetAdapterLUID       = void(WINAPI*)(HANDLE, NET_LUID*);
    using FnStartSession         = HANDLE(WINAPI*)(HANDLE, DWORD);
    using FnEndSession           = void(WINAPI*)(HANDLE);
    using FnGetReadWaitEvent     = HANDLE(WINAPI*)(HANDLE);
    using FnReceivePacket        = BYTE*(WINAPI*)(HANDLE, DWORD*);
    using FnReleaseReceivePacket = void(WINAPI*)(HANDLE, const BYTE*);
    using FnAllocateSendPacket   = BYTE*(WINAPI*)(HANDLE, DWORD);
    using FnSendPacket           = void(WINAPI*)(HANDLE, const BYTE*);

    // Deterministic GUID prevents Windows from ever creating duplicate "Adapter 2", "Adapter 3" profiles
    static constexpr GUID kAdapterGuid = {
        0x7a4b2e10, 0x9c3d, 0x4f81, {0xa6, 0xe2, 0x51, 0xd9, 0x0b, 0x8c, 0x4f, 0x77}
    };

    ~WintunAdapter() { delete_adapter(); }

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

    bool load_dll(const std::filesystem::path& app_dir) {
        if (mod_) return true;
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
        fnCreate_    = reinterpret_cast<FnCreateAdapter>(GetProcAddress(mod_, "WintunCreateAdapter"));
        fnOpen_      = reinterpret_cast<FnOpenAdapter>(GetProcAddress(mod_, "WintunOpenAdapter"));
        fnClose_     = reinterpret_cast<FnCloseAdapter>(GetProcAddress(mod_, "WintunCloseAdapter"));
        fnGetLuid_   = reinterpret_cast<FnGetAdapterLUID>(GetProcAddress(mod_, "WintunGetAdapterLUID"));
        fnStart_     = reinterpret_cast<FnStartSession>(GetProcAddress(mod_, "WintunStartSession"));
        fnEnd_       = reinterpret_cast<FnEndSession>(GetProcAddress(mod_, "WintunEndSession"));
        fnWaitEvent_ = reinterpret_cast<FnGetReadWaitEvent>(GetProcAddress(mod_, "WintunGetReadWaitEvent"));
        fnRecv_      = reinterpret_cast<FnReceivePacket>(GetProcAddress(mod_, "WintunReceivePacket"));
        fnRelease_   = reinterpret_cast<FnReleaseReceivePacket>(GetProcAddress(mod_, "WintunReleaseReceivePacket"));
        fnAllocSend_ = reinterpret_cast<FnAllocateSendPacket>(GetProcAddress(mod_, "WintunAllocateSendPacket"));
        fnSend_      = reinterpret_cast<FnSendPacket>(GetProcAddress(mod_, "WintunSendPacket"));

        if (!fnCreate_ || !fnOpen_ || !fnClose_ || !fnGetLuid_ || !fnStart_ || !fnEnd_ ||
            !fnWaitEvent_ || !fnRecv_ || !fnRelease_ || !fnAllocSend_ || !fnSend_) {
            log_err("WINTUN", "Failed to resolve Wintun exports.");
            FreeLibrary(mod_);
            mod_ = nullptr;
            return false;
        }
        return true;
    }

    // Ensures our adapter exists WITHOUT ever creating a duplicate:
    // 1. Reuses already-held adapter handle if name matches.
    // 2. Otherwise tries WintunOpenAdapter(name) to attach to an existing adapter.
    // 3. Otherwise creates a new adapter with deterministic kAdapterGuid.
    bool ensure_adapter(const std::filesystem::path& app_dir,
                        const std::string& name, const std::string& ip, const std::string& mask,
                        int mtu = 1500, int route_metric = 9999,
                        const std::string& tunnel_type = "GreenTunnel",
                        const std::string& inet6_cidr = "") {
        if (!load_dll(app_dir)) return false;
        std::string target_name = name.empty() ? "DPI Circumvention" : name;

        std::string target_tt = tunnel_type.empty() ? "GreenTunnel" : tunnel_type;
        if (adapter_ && (name_ != target_name || tunnel_type_ != target_tt)) {
            delete_adapter();
            if (!load_dll(app_dir)) return false;
        }
        name_ = target_name;
        tunnel_type_ = target_tt;
        ip_   = ip;
        mask_ = mask;
        mtu_  = std::clamp(mtu, 1280, 9000);
        metric_ = std::clamp(route_metric, 1, 9999);

        std::wstring wname(name_.begin(), name_.end());
        if (!adapter_) {
            adapter_ = fnOpen_(wname.c_str());
            if (adapter_) {
                log_info("WINTUN", "Reattached to existing virtual adapter '" + name_ + "' (zero duplicates).");
            } else {
                std::wstring wtt(tunnel_type_.begin(), tunnel_type_.end());
                adapter_ = fnCreate_(wname.c_str(), wtt.c_str(), &kAdapterGuid);
                if (!adapter_) {
                    log_err("WINTUN", "WintunCreateAdapter failed (err=" + std::to_string(GetLastError()) + "). Run as Administrator.");
                    return false;
                }
                log_info("WINTUN", "Created virtual adapter '" + name_ + "' with fixed GUID.");
            }
        } else {
            log_info("WINTUN", "Reusing persistent virtual adapter '" + name_ + "' (already present).");
        }

        NET_LUID luid{};
        fnGetLuid_(adapter_, &luid);
        NET_IFINDEX idx = 0;
        if (ConvertInterfaceLuidToIndex(&luid, &idx) == NO_ERROR) {
            tun_ifidx_ = static_cast<uint32_t>(idx);
        }

        int rc_dad = run_hidden("netsh interface ipv4 set interface \"" + name_ +
                                "\" dadtransmits=0 mtu=" + std::to_string(mtu_) +
                                " metric=" + std::to_string(metric_) + " store=active");
        log_trace("WINTUN", "netsh interface config (mtu=" + std::to_string(mtu_) +
                            ", metric=" + std::to_string(metric_) + ") rc=" + std::to_string(rc_dad));
        int rc_ip = run_hidden("netsh interface ipv4 set address name=\"" + name_ +
                               "\" static " + ip_ + " " + mask_ + " store=active");
        log_trace("WINTUN", "netsh set address rc=" + std::to_string(rc_ip));
        if (!inet6_cidr.empty()) {
            run_hidden("netsh interface ipv6 add address interface=\"" + name_ + "\" address=" + inet6_cidr + " store=active");
        }
        log_info("WINTUN", "Virtual adapter '" + name_ + "' (" + tunnel_type_ + " Tunnel) READY at " + ip_ + "/" + mask_ +
                           " (ifIndex=" + std::to_string(tun_ifidx_) + ", MTU=" + std::to_string(mtu_) + ")");
        return true;
    }

    bool start(const std::filesystem::path& app_dir,
               const std::string& name, const std::string& ip, const std::string& mask,
               int proxy_port, bool auto_firewall,
               bool enable_global_tun = false,
               uint32_t phys_ifidx = 0,
               const std::string& phys_gw = "",
               PacketCallback on_packet = nullptr,
               int mtu = 1500,
               int route_metric = 9999,
               const std::string& tunnel_type = "GreenTunnel",
               const std::string& inet6_cidr = "") {
        stop_session_only();
        auto_fw_ = auto_firewall;
        on_packet_ = std::move(on_packet);

        if (!ensure_adapter(app_dir, name, ip, mask, mtu, route_metric, tunnel_type, inet6_cidr)) {
            return false;
        }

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

        session_ = fnStart_(adapter_, 0x400000);
        if (!session_) {
            log_err("WINTUN", "WintunStartSession failed, err=" + std::to_string(GetLastError()));
            stop_session_only();
            return false;
        }

        running_ = true;
        drain_thread_ = std::thread(&WintunAdapter::drain_loop, this);

        std::string tun_gw = compute_tun_gateway(ip_);
        if (!enable_global_tun && tun_ifidx_ != 0) {
            int rc_gw = run_hidden("route add 0.0.0.0 mask 0.0.0.0 " + tun_gw +
                                   " metric " + std::to_string(metric_) + " if " + std::to_string(tun_ifidx_));
            proxifier_gw_ip_ = tun_gw;
            proxifier_gw_added_ = (rc_gw == 0);
            log_info("WINTUN", "Proxifier gateway route ACTIVE (0.0.0.0/0 -> " + tun_gw +
                               " metric=" + std::to_string(metric_) + " if=" + std::to_string(tun_ifidx_) +
                               " rc=" + std::to_string(rc_gw) + ")");
        } else if (enable_global_tun && tun_ifidx_ != 0) {
            run_hidden("netsh interface ipv4 set interface \"" + name_ + "\" metric=5 mtu=" + std::to_string(mtu_) + " store=active");
            int rc_dns = run_hidden("netsh interface ipv4 set dnsservers name=\"" + name_ +
                                    "\" static " + tun_gw + " primary validate=no");
            log_trace("WINTUN", "Ephemeral TUN DNS=" + tun_gw + " rc=" + std::to_string(rc_dns));
            if (phys_ifidx != 0 && !phys_gw.empty()) {
                for (const char* doh_ip : {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"}) {
                    int rc = run_hidden("route add " + std::string(doh_ip) + " mask 255.255.255.255 " +
                                        phys_gw + " metric 1 if " + std::to_string(phys_ifidx));
                    if (rc == 0) bypass_routes_.emplace_back(doh_ip);
                }
            }
            int r1 = run_hidden("route add 0.0.0.0 mask 128.0.0.0 " + tun_gw +
                                " metric 5 if " + std::to_string(tun_ifidx_));
            int r2 = run_hidden("route add 128.0.0.0 mask 128.0.0.0 " + tun_gw +
                                " metric 5 if " + std::to_string(tun_ifidx_));
            global_routes_added_ = true;
            flush_windows_dns_cache();
            log_info("WINTUN", "Global Auto-Route ACTIVE (0.0.0.0/1 rc=" + std::to_string(r1) +
                               ", 128.0.0.0/1 rc=" + std::to_string(r2) + ", gw=" + tun_gw + ")");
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
            if (GetLastError() == ERROR_BUFFER_OVERFLOW) { Sleep(1); continue; }
            return false;
        }
        return false;
    }

    // Stops active packet routing & removes temporary routes, KEEPING the Wintun adapter present!
    void stop_session_only() {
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
            flush_windows_dns_cache();
        }
        if (session_ && fnEnd_) {
            fnEnd_(session_);
            session_ = nullptr;
        }
        if (drain_thread_.joinable()) drain_thread_.join();
        on_packet_ = nullptr;
    }

    // Permanently deletes the Wintun adapter & firewall rules (manual delete or non-persistent stop)
    void delete_adapter() {
        stop_session_only();
        if (adapter_ && fnClose_) {
            fnClose_(adapter_);
            adapter_ = nullptr;
            flush_windows_dns_cache();
            log_info("WINTUN", "Virtual adapter '" + name_ + "' deleted and removed from Windows.");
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
    }

    void stop(bool keep_adapter = false) {
        if (keep_adapter) {
            stop_session_only();
            if (adapter_) {
                log_info("WINTUN", "Engine paused — virtual adapter '" + name_ + "' kept present (Persistent Mode ON).");
            }
        } else {
            delete_adapter();
        }
    }

    bool is_up() const { return running_.load() && adapter_ != nullptr; }
    bool exists() const { return adapter_ != nullptr; }
    bool has_global_routes() const { return global_routes_added_; }
    uint32_t if_index() const { return tun_ifidx_; }
    const std::string& adapter_name() const { return name_; }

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
                if (on_packet_) on_packet_(pkt, static_cast<size_t>(sz));
                fnRelease_(session_, pkt);
            } else {
                if (GetLastError() == ERROR_NO_MORE_ITEMS) WaitForSingleObject(ev, 50);
                else break;
            }
        }
    }

    std::string name_;
    std::string tunnel_type_;
    std::string ip_;
    std::string mask_;
    int mtu_ = 1500;
    int metric_ = 9999;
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
    FnCreateAdapter fnCreate_ = nullptr;
    FnOpenAdapter fnOpen_ = nullptr;
    FnCloseAdapter fnClose_ = nullptr;
    FnGetAdapterLUID fnGetLuid_ = nullptr;
    FnStartSession fnStart_ = nullptr;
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
