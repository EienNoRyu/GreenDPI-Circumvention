#pragma once
// wintun_adapter.hpp — High-Throughput Zero-Deadlock Persistent Wintun Adapter (v4.8.0).
// - 16 MB Wintun ring buffer (0x1000000) + fast SwitchToThread() overflow backoff (eliminates speed throttling).
// - Native IP Helper API routing (CreateIpForwardEntry2 / DeleteIpForwardEntry2) for <5ms route setup,
//   RFC 1918 LAN bypasses (adapter_exclude_cidrs), DoH /32 bypasses, and live uplink failover updates.
// - Dynamic SetInterfaceDnsSettings() (Win10 2004+/Win11) + async DnsFlushResolverCache() + async firewall rules
//   (completely eliminates 16–66s startup stalls and netsh rc=259 STILL_ACTIVE timeouts).

#ifdef _WIN32

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <functional>
#include <mutex>
#include <sstream>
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

    static int run_hidden(const std::string& cmd, DWORD timeout_ms = 6000) {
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
        DWORD wr = WaitForSingleObject(pi.hProcess, timeout_ms);
        DWORD code = 0;
        if (wr == WAIT_TIMEOUT) {
            TerminateProcess(pi.hProcess, 1);
            code = 259;
        } else {
            GetExitCodeProcess(pi.hProcess, &code);
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return static_cast<int>(code);
    }

    // Non-blocking DNS cache flush so startup/shutdown NEVER blocks 15–52s on the Windows DNS Client lock!
    static void flush_windows_dns_cache_async() {
        std::thread([]() {
            HMODULE hDns = LoadLibraryW(L"dnsapi.dll");
            if (!hDns) return;
            using FnFlush = BOOL(WINAPI*)();
            auto fn = reinterpret_cast<FnFlush>(GetProcAddress(hDns, "DnsFlushResolverCache"));
            if (fn) {
                BOOL ok = fn();
                log_trace("WINTUN", std::string("DnsFlushResolverCache() [async] -> ") + (ok ? "OK" : "FAIL"));
            }
            FreeLibrary(hDns);
        }).detach();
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

    struct CidrRoute {
        std::string prefix_ip;
        uint8_t prefix_len = 32;
    };

    static std::vector<CidrRoute> parse_cidrs(const std::string& csv) {
        std::vector<CidrRoute> out;
        std::stringstream ss(csv);
        std::string item;
        while (std::getline(ss, item, ',')) {
            size_t a = 0;
            while (a < item.size() && std::isspace(static_cast<unsigned char>(item[a]))) ++a;
            size_t b = item.size();
            while (b > a && std::isspace(static_cast<unsigned char>(item[b - 1]))) --b;
            std::string tok = item.substr(a, b - a);
            if (tok.empty()) continue;
            auto sl = tok.find('/');
            std::string ip = (sl == std::string::npos) ? tok : tok.substr(0, sl);
            int plen = 32;
            if (sl != std::string::npos) {
                try { plen = std::stoi(tok.substr(sl + 1)); } catch (...) { continue; }
            }
            in_addr tmp{};
            if (inet_pton(AF_INET, ip.c_str(), &tmp) == 1 && plen >= 0 && plen <= 32) {
                // Mask off host bits to satisfy CreateIpForwardEntry2 strict prefix validation
                uint32_t mask = (plen == 0) ? 0u : htonl(~((1u << (32 - plen)) - 1u));
                tmp.s_addr &= mask;
                char norm[32]{};
                inet_ntop(AF_INET, &tmp, norm, sizeof(norm));
                out.push_back({norm, static_cast<uint8_t>(plen)});
            }
        }
        return out;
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
        tun_luid_ = luid;
        NET_IFINDEX idx = 0;
        if (ConvertInterfaceLuidToIndex(&luid, &idx) == NO_ERROR) {
            tun_ifidx_ = static_cast<uint32_t>(idx);
        }

        // Fast native IPv4 address + interface MTU/metric setup via IP Helper API (instant, zero netsh hang!)
        configure_ipv4_native(luid, ip_, mask_, mtu_, metric_);

        if (!inet6_cidr.empty()) {
            run_hidden("netsh interface ipv6 add address interface=\"" + name_ + "\" address=" + inet6_cidr + " store=active", 4000);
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
               const std::string& inet6_cidr = "",
               const std::string& exclude_cidrs = "192.168.0.0/16,10.0.0.0/8,172.16.0.0/12") {
        stop_session_only();
        auto_fw_ = auto_firewall;
        on_packet_ = std::move(on_packet);
        exclude_cidrs_ = exclude_cidrs;

        if (!ensure_adapter(app_dir, name, ip, mask, mtu, route_metric, tunnel_type, inet6_cidr)) {
            return false;
        }

        // Apply Windows Firewall rules asynchronously so startup is never delayed by netsh/PowerShell!
        if (auto_fw_) {
            uint32_t tif = tun_ifidx_;
            std::thread([proxy_port, tif]() {
                wchar_t exe_buf[MAX_PATH]{};
                GetModuleFileNameW(nullptr, exe_buf, MAX_PATH);
                int n = WideCharToMultiByte(CP_UTF8, 0, exe_buf, -1, nullptr, 0, nullptr, nullptr);
                std::string exe_utf8(n > 1 ? static_cast<size_t>(n - 1) : 0, '\0');
                if (n > 1) WideCharToMultiByte(CP_UTF8, 0, exe_buf, -1, exe_utf8.data(), n - 1, nullptr, nullptr);

                run_hidden("netsh advfirewall firewall delete rule name=\"SingGreenRouterCpp_Inbound\"", 4000);
                run_hidden("netsh advfirewall firewall delete rule name=\"SingGreenRouterCpp_AppIn\"", 4000);
                run_hidden("netsh advfirewall firewall delete rule name=\"SingGreenRouterCpp_AppOut\"", 4000);
                int rc_fw = run_hidden(
                    "netsh advfirewall firewall add rule name=\"SingGreenRouterCpp_Inbound\" dir=in action=allow "
                    "profile=any protocol=TCP localport=" + std::to_string(proxy_port), 4000);
                if (!exe_utf8.empty()) {
                    run_hidden("netsh advfirewall firewall add rule name=\"SingGreenRouterCpp_AppIn\" dir=in action=allow "
                               "profile=any program=\"" + exe_utf8 + "\"", 4000);
                    run_hidden("netsh advfirewall firewall add rule name=\"SingGreenRouterCpp_AppOut\" dir=out action=allow "
                               "profile=any program=\"" + exe_utf8 + "\"", 4000);
                }
                if (tif != 0) {
                    run_hidden("powershell -NoProfile -ExecutionPolicy Bypass -Command \""
                               "Get-NetConnectionProfile -InterfaceIndex " + std::to_string(tif) +
                               " -ErrorAction SilentlyContinue | Set-NetConnectionProfile -NetworkCategory Private "
                               "-ErrorAction SilentlyContinue\"", 6000);
                }
                log_info("FIREWALL", "Added profile=any TCP/" + std::to_string(proxy_port) +
                                     " + app allow rules & Private profile [async] (rc=" + std::to_string(rc_fw) + ")");
            }).detach();
        }

        // 16 MB Wintun ring buffer (4x larger than v4.7) — eliminates ring overflows under gigabit bursts!
        session_ = fnStart_(adapter_, 0x1000000);
        if (!session_) {
            log_warn("WINTUN", "WintunStartSession(16MB) failed err=" + std::to_string(GetLastError()) + ", retrying 8MB...");
            session_ = fnStart_(adapter_, 0x800000);
        }
        if (!session_) {
            log_err("WINTUN", "WintunStartSession failed, err=" + std::to_string(GetLastError()));
            stop_session_only();
            return false;
        }

        running_ = true;
        drain_thread_ = std::thread(&WintunAdapter::drain_loop, this);

        std::string tun_gw = compute_tun_gateway(ip_);
        if (!enable_global_tun && tun_ifidx_ != 0) {
            bool ok = add_route_native("0.0.0.0", 0, tun_gw, tun_ifidx_, static_cast<ULONG>(metric_));
            proxifier_gw_ip_ = tun_gw;
            proxifier_gw_added_ = ok;
            log_info("WINTUN", "Proxifier gateway route ACTIVE (0.0.0.0/0 -> " + tun_gw +
                               " metric=" + std::to_string(metric_) + " if=" + std::to_string(tun_ifidx_) +
                               " native=" + (ok ? "OK" : "FAIL") + ")");
        } else if (enable_global_tun && tun_ifidx_ != 0) {
            set_interface_metric_mtu_native(tun_luid_, 5, mtu_);
            set_adapter_dns_fast(tun_luid_, name_, tun_gw);

            // Install DoH /32 + RFC 1918 LAN bypass routes via live physical uplink
            update_physical_bypass_routes(phys_ifidx, phys_gw);

            bool r1 = add_route_native("0.0.0.0", 1, tun_gw, tun_ifidx_, 5);
            bool r2 = add_route_native("128.0.0.0", 1, tun_gw, tun_ifidx_, 5);
            global_routes_added_ = true;
            flush_windows_dns_cache_async();
            log_info("WINTUN", "Global Auto-Route ACTIVE [native] (0.0.0.0/1=" + std::string(r1 ? "OK" : "FAIL") +
                               ", 128.0.0.0/1=" + std::string(r2 ? "OK" : "FAIL") + ", gw=" + tun_gw + ")");
        }
        return true;
    }

    // Dynamically replaces DoH + RFC 1918 LAN bypass routes when UplinkMonitor detects a NIC/gateway switch!
    void update_physical_bypass_routes(uint32_t new_phys_ifidx, const std::string& new_phys_gw) {
        std::lock_guard<std::mutex> lk(route_mu_);
        // Remove previous physical bypass routes first
        for (const auto& r : active_bypass_routes_) {
            DeleteIpForwardEntry2(const_cast<PMIB_IPFORWARD_ROW2>(&r));
        }
        active_bypass_routes_.clear();

        if (new_phys_ifidx == 0 || new_phys_gw.empty() || new_phys_gw == "0.0.0.0") return;

        auto install_bypass = [&](const std::string& prefix, uint8_t plen, uint32_t ifidx, const std::string& gw, ULONG metric) {
            MIB_IPFORWARD_ROW2 row{};
            if (add_route_native(prefix, plen, gw, ifidx, metric, &row)) {
                active_bypass_routes_.push_back(row);
            }
        };

        // 1. DoH upstream endpoints always bypass TUN via active physical uplink so DNS never loops
        for (const char* doh_ip : {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"}) {
            install_bypass(doh_ip, 32, new_phys_ifidx, new_phys_gw, 1);
        }

        // 2. v4.8.1: Pin every UP physical NIC's on-link LAN subnet (e.g., Wi-Fi 192.168.18.0/24)
        //    to its OWN interface (metric=1, on-link gw=0.0.0.0) so switching default internet to
        //    USB Tethering never hijacks local Wi-Fi LAN devices (like Chromecast :8009)!
        {
            ULONG buflen = 32768;
            std::vector<uint8_t> abuf(buflen);
            ULONG rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                            nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(abuf.data()), &buflen);
            if (rc == ERROR_BUFFER_OVERFLOW) {
                abuf.resize(buflen);
                rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                          nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(abuf.data()), &buflen);
            }
            if (rc == NO_ERROR) {
                for (auto* a = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(abuf.data()); a != nullptr; a = a->Next) {
                    if (a->IfIndex == 0 || a->IfIndex == tun_ifidx_) continue;
                    if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->OperStatus != IfOperStatusUp) continue;
                    if (a->Description && wcsstr(a->Description, L"Wintun")) continue;
                    for (auto* ua = a->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
                        if (!ua->Address.lpSockaddr || ua->Address.lpSockaddr->sa_family != AF_INET) continue;
                        uint8_t plen = ua->OnLinkPrefixLength;
                        if (plen == 0 || plen > 30) continue;
                        auto* sin = reinterpret_cast<sockaddr_in*>(ua->Address.lpSockaddr);
                        uint32_t ip_h = ntohl(sin->sin_addr.s_addr);
                        if ((ip_h >> 24) == 127 || (ip_h >> 16) == 0xA9FEu) continue;
                        uint32_t mask_h = (plen == 0) ? 0u : (0xFFFFFFFFu << (32 - plen));
                        uint32_t net_n = htonl(ip_h & mask_h);
                        char nbuf[32]{};
                        inet_ntop(AF_INET, &net_n, nbuf, sizeof(nbuf));
                        install_bypass(nbuf, plen, a->IfIndex, "0.0.0.0", 1);
                    }
                }
            }
        }

        // 3. Broad RFC 1918 & user-configured excluded CIDRs at metric=50 (strictly lower priority
        //    than specific on-link /24 subnets above, so Wi-Fi LAN never gets routed over USB tethering!)
        auto cidrs = parse_cidrs(exclude_cidrs_);
        for (const auto& c : cidrs) {
            install_bypass(c.prefix_ip, c.prefix_len, new_phys_ifidx, new_phys_gw, 50);
        }
        install_bypass("169.254.0.0", 16, new_phys_ifidx, new_phys_gw, 50);

        log_info("WINTUN", "Updated " + std::to_string(active_bypass_routes_.size()) +
                           " physical bypass routes (DoH + LAN CIDRs) -> ifIndex=" +
                           std::to_string(new_phys_ifidx) + " gw=" + new_phys_gw);
    }

    bool send_packet(const uint8_t* data, size_t len) {
        if (!running_.load(std::memory_order_relaxed) || !session_ || !fnAllocSend_ || !fnSend_ || !data || len == 0 || len > 65535) {
            return false;
        }
        std::lock_guard<std::mutex> lk(send_mu_);
        if (!running_.load(std::memory_order_relaxed) || !session_) return false;
        for (int tries = 0; tries < 16; ++tries) {
            BYTE* buf = fnAllocSend_(session_, static_cast<DWORD>(len));
            if (buf) {
                std::memcpy(buf, data, len);
                fnSend_(session_, buf);
                return true;
            }
            if (GetLastError() == ERROR_BUFFER_OVERFLOW) {
                if (tries < 8) SwitchToThread();
                else Sleep(1);
                continue;
            }
            return false;
        }
        return false;
    }

    void stop_session_only() {
        running_ = false;
        if (proxifier_gw_added_ && !proxifier_gw_ip_.empty() && tun_ifidx_ != 0) {
            delete_route_native("0.0.0.0", 0, proxifier_gw_ip_, tun_ifidx_);
            proxifier_gw_added_ = false;
            proxifier_gw_ip_.clear();
        }
        if (global_routes_added_) {
            std::string tun_gw = compute_tun_gateway(ip_);
            if (tun_ifidx_ != 0) {
                delete_route_native("0.0.0.0", 1, tun_gw, tun_ifidx_);
                delete_route_native("128.0.0.0", 1, tun_gw, tun_ifidx_);
            }
            {
                std::lock_guard<std::mutex> lk(route_mu_);
                for (const auto& r : active_bypass_routes_) {
                    DeleteIpForwardEntry2(const_cast<PMIB_IPFORWARD_ROW2>(&r));
                }
                active_bypass_routes_.clear();
            }
            global_routes_added_ = false;
            flush_windows_dns_cache_async();
        }
        if (session_ && fnEnd_) {
            fnEnd_(session_);
            session_ = nullptr;
        }
        if (drain_thread_.joinable()) drain_thread_.join();
        on_packet_ = nullptr;
    }

    void delete_adapter() {
        stop_session_only();
        if (adapter_ && fnClose_) {
            fnClose_(adapter_);
            adapter_ = nullptr;
            flush_windows_dns_cache_async();
            log_info("WINTUN", "Virtual adapter '" + name_ + "' deleted and removed from Windows.");
        }
        if (auto_fw_) {
            run_hidden("netsh advfirewall firewall delete rule name=\"SingGreenRouterCpp_Inbound\"", 3000);
            run_hidden("netsh advfirewall firewall delete rule name=\"SingGreenRouterCpp_AppIn\"", 3000);
            run_hidden("netsh advfirewall firewall delete rule name=\"SingGreenRouterCpp_AppOut\"", 3000);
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
    static uint8_t mask_to_prefix_len(const std::string& mask) {
        in_addr a{};
        if (inet_pton(AF_INET, mask.c_str(), &a) != 1) return 30;
        uint32_t m = ntohl(a.s_addr);
        uint8_t bits = 0;
        while (m & 0x80000000u) { ++bits; m <<= 1; }
        return bits > 0 ? bits : 30;
    }

    static void set_interface_metric_mtu_native(NET_LUID luid, int metric, int mtu) {
        MIB_IPINTERFACE_ROW row{};
        InitializeIpInterfaceEntry(&row);
        row.Family = AF_INET;
        row.InterfaceLuid = luid;
        if (GetIpInterfaceEntry(&row) == NO_ERROR) {
            row.UseAutomaticMetric = FALSE;
            row.Metric = static_cast<ULONG>(std::clamp(metric, 1, 9999));
            row.NlMtu = static_cast<ULONG>(std::clamp(mtu, 1280, 9000));
            row.DadTransmits = 0;
            row.SitePrefixLength = 0;
            SetIpInterfaceEntry(&row);
        }
    }

    static void configure_ipv4_native(NET_LUID luid, const std::string& ip, const std::string& mask, int mtu, int metric) {
        set_interface_metric_mtu_native(luid, metric, mtu);

        MIB_UNICASTIPADDRESS_ROW addr{};
        InitializeUnicastIpAddressEntry(&addr);
        addr.InterfaceLuid = luid;
        addr.Address.Ipv4.sin_family = AF_INET;
        inet_pton(AF_INET, ip.c_str(), &addr.Address.Ipv4.sin_addr);
        addr.OnLinkPrefixLength = mask_to_prefix_len(mask);
        addr.DadState = IpDadStatePreferred;
        DWORD rc = CreateUnicastIpAddressEntry(&addr);
        if (rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS) {
            log_warn("WINTUN", "CreateUnicastIpAddressEntry returned rc=" + std::to_string(rc));
        }
    }

    static void set_adapter_dns_fast(NET_LUID luid, const std::string& name, const std::string& dns_ip) {
        // Dynamically call SetInterfaceDnsSettings (Windows 10 2004+ / Windows 11) — instant, zero netsh hang!
        struct LocalDnsSettings {
            ULONG Version;
            ULONG64 Flags;
            PWSTR Domain;
            PWSTR NameServer;
            PWSTR SearchList;
            ULONG RegistrationEnabled;
            ULONG RegisterAdapterName;
            ULONG EnableLLMNR;
            ULONG QueryAdapterName;
            PWSTR ProfileNameServer;
        };
        GUID if_guid{};
        if (ConvertInterfaceLuidToGuid(&luid, &if_guid) == NO_ERROR) {
            HMODULE hIp = GetModuleHandleW(L"iphlpapi.dll");
            if (!hIp) hIp = LoadLibraryW(L"iphlpapi.dll");
            if (hIp) {
                using FnSetDns = NTSTATUS(WINAPI*)(GUID, const LocalDnsSettings*);
                auto fn = reinterpret_cast<FnSetDns>(GetProcAddress(hIp, "SetInterfaceDnsSettings"));
                if (fn) {
                    std::wstring wdns(dns_ip.begin(), dns_ip.end());
                    LocalDnsSettings ds{};
                    ds.Version = 1;           // DNS_INTERFACE_SETTINGS_VERSION1
                    ds.Flags   = 0x0002ULL;   // DNS_SETTING_NAMESERVER
                    ds.NameServer = wdns.data();
                    NTSTATUS st = fn(if_guid, &ds);
                    if (st == 0) {
                        log_trace("WINTUN", "Ephemeral TUN DNS=" + dns_ip + " [SetInterfaceDnsSettings OK]");
                        return;
                    }
                }
            }
        }
        // Fallback on older Windows 10 builds (with 4s hard timeout)
        int rc_dns = run_hidden("netsh interface ipv4 set dnsservers name=\"" + name +
                                "\" static " + dns_ip + " primary validate=no", 4000);
        log_trace("WINTUN", "Ephemeral TUN DNS=" + dns_ip + " [netsh fallback rc=" + std::to_string(rc_dns) + "]");
    }

    static bool add_route_native(const std::string& prefix_ip, uint8_t prefix_len,
                                 const std::string& gw_ip, uint32_t if_index, ULONG metric,
                                 MIB_IPFORWARD_ROW2* out_row = nullptr) {
        MIB_IPFORWARD_ROW2 row{};
        InitializeIpForwardEntry(&row);
        row.InterfaceIndex = if_index;
        row.DestinationPrefix.Prefix.si_family = AF_INET;
        if (inet_pton(AF_INET, prefix_ip.c_str(), &row.DestinationPrefix.Prefix.Ipv4.sin_addr) != 1) return false;
        row.DestinationPrefix.PrefixLength = prefix_len;
        row.NextHop.si_family = AF_INET;
        if (inet_pton(AF_INET, gw_ip.c_str(), &row.NextHop.Ipv4.sin_addr) != 1) return false;
        row.Metric = metric;
        row.Protocol = static_cast<NL_ROUTE_PROTOCOL>(MIB_IPPROTO_NETMGMT);
        DWORD rc = CreateIpForwardEntry2(&row);
        if (rc == ERROR_OBJECT_ALREADY_EXISTS) {
            DeleteIpForwardEntry2(&row);
            rc = CreateIpForwardEntry2(&row);
        }
        if (rc == NO_ERROR && out_row) *out_row = row;
        return (rc == NO_ERROR || rc == ERROR_OBJECT_ALREADY_EXISTS);
    }

    static void delete_route_native(const std::string& prefix_ip, uint8_t prefix_len,
                                    const std::string& gw_ip, uint32_t if_index) {
        MIB_IPFORWARD_ROW2 row{};
        InitializeIpForwardEntry(&row);
        row.InterfaceIndex = if_index;
        row.DestinationPrefix.Prefix.si_family = AF_INET;
        if (inet_pton(AF_INET, prefix_ip.c_str(), &row.DestinationPrefix.Prefix.Ipv4.sin_addr) != 1) return;
        row.DestinationPrefix.PrefixLength = prefix_len;
        row.NextHop.si_family = AF_INET;
        if (inet_pton(AF_INET, gw_ip.c_str(), &row.NextHop.Ipv4.sin_addr) != 1) return;
        DeleteIpForwardEntry2(&row);
    }

    void drain_loop() {
        // Elevate drain thread slightly so incoming ring packets never back up under load
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
        HANDLE ev = fnWaitEvent_(session_);
        uint64_t pkt_num = 0;
        while (running_.load(std::memory_order_relaxed)) {
            DWORD sz = 0;
            BYTE* pkt = fnRecv_(session_, &sz);
            if (pkt) {
                ++pkt_num;
                if (pkt_num <= 5 || (pkt_num % 5000 == 0)) {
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
    std::string exclude_cidrs_;
    int mtu_ = 1500;
    int metric_ = 9999;
    bool auto_fw_ = false;
    bool global_routes_added_ = false;
    bool proxifier_gw_added_ = false;
    std::string proxifier_gw_ip_;
    uint32_t tun_ifidx_ = 0;
    NET_LUID tun_luid_{};
    std::mutex route_mu_;
    std::vector<MIB_IPFORWARD_ROW2> active_bypass_routes_;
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
