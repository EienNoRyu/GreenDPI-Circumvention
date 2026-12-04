#pragma once
// uplink_monitor.hpp — Real-Time Physical Uplink Monitor & Self-Healing Network Change Detector (v4.8.0).
// Watches Windows IP Helper notifications (NotifyIpInterfaceChange, NotifyUnicastIpAddressChange,
// NotifyRouteChange2) + periodic watchdog + sleep/wake triggers to keep phys_ifidx, phys_ip, and
// phys_gw continuously synchronized across Wi-Fi <-> USB Tethering switches and DHCP renewals.

#ifdef _WIN32

#include <atomic>
#include <chrono>
#include <cstring>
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

struct PhysicalUplinkInfo {
    uint32_t if_index = 0;
    std::string local_ip;
    std::string gw_ip;
    uint32_t mtu = 1500;
    bool is_mobile_tether = false;
    uint64_t generation = 0;

    static bool is_unusable_ip(const std::string& ip) {
        return ip.empty() || ip == "0.0.0.0" || ip.rfind("169.254.", 0) == 0 || ip.rfind("127.", 0) == 0;
    }

    bool valid() const { return if_index != 0 && !is_unusable_ip(local_ip); }
    bool same_endpoint(const PhysicalUplinkInfo& o) const {
        return if_index == o.if_index && local_ip == o.local_ip && gw_ip == o.gw_ip;
    }
};

class UplinkMonitor {
public:
    using OnChangeCallback = std::function<void(const PhysicalUplinkInfo&)>;

    ~UplinkMonitor() { stop(); }

    // Detect the best active physical IPv4 uplink, strictly excluding the virtual Wintun adapter.
    static PhysicalUplinkInfo detect_best(uint32_t exclude_tun_ifidx,
                                          const std::string& exclude_tun_ip,
                                          const std::string& override_ip = "") {
        PhysicalUplinkInfo best{};

        // Map of UP non-loopback, non-TUN interfaces -> (ipv4_addr, ipv4_metric)
        struct NicInfo {
            std::string ip;
            uint32_t metric = 0;
            uint32_t mtu = 1500;
            bool is_mobile_tether = false;
            bool is_up = false;
        };
        std::unordered_map<uint32_t, NicInfo> nics;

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
                uint32_t idx = a->IfIndex;
                if (idx == 0 || idx == exclude_tun_ifidx) continue;
                if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
                if (a->OperStatus != IfOperStatusUp) continue;
                // Skip Wintun/TUN virtual adapters by description/friendly name as an extra guard
                if (a->Description && wcsstr(a->Description, L"Wintun")) continue;

                std::string ip;
                for (auto* ua = a->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
                    if (ua->Address.lpSockaddr && ua->Address.lpSockaddr->sa_family == AF_INET) {
                        auto* sin = reinterpret_cast<sockaddr_in*>(ua->Address.lpSockaddr);
                        char sbuf[64]{};
                        inet_ntop(AF_INET, &sin->sin_addr, sbuf, sizeof(sbuf));
                        std::string cand(sbuf);
                        if (cand == exclude_tun_ip || cand.rfind("169.254.", 0) == 0 || cand.rfind("127.", 0) == 0) continue;
                        ip = cand;
                        break;
                    }
                }
                if (!ip.empty()) {
                    uint32_t nic_mtu = (a->Mtu >= 1280 && a->Mtu <= 9000) ? static_cast<uint32_t>(a->Mtu) : 1500u;
                    bool tether = false;
                    if (a->Description) {
                        if (wcsstr(a->Description, L"NDIS") || wcsstr(a->Description, L"RNDIS") ||
                            wcsstr(a->Description, L"Mobile") || wcsstr(a->Description, L"Cellular") ||
                            wcsstr(a->Description, L"USB")) {
                            tether = true;
                        }
                    }
                    if (a->FriendlyName && (wcsstr(a->FriendlyName, L"Phone") || wcsstr(a->FriendlyName, L"Tether") ||
                                            wcsstr(a->FriendlyName, L"USB"))) {
                        tether = true;
                    }
                    nics[idx] = {ip, a->Ipv4Metric, nic_mtu, tether, true};
                }
            }
        }

        // If user explicitly pinned an outbound_ip, match it first
        if (!override_ip.empty() && override_ip != "auto") {
            for (const auto& [idx, ni] : nics) {
                if (ni.ip == override_ip) {
                    best.if_index = idx;
                    best.local_ip = ni.ip;
                    best.mtu = ni.mtu;
                    best.is_mobile_tether = ni.is_mobile_tether;
                    break;
                }
            }
        }

        // Walk IPv4 routing table for 0.0.0.0/0 default routes on UP physical NICs
        PMIB_IPFORWARD_TABLE2 table = nullptr;
        if (GetIpForwardTable2(AF_INET, &table) == NO_ERROR && table) {
            uint64_t best_metric = UINT64_MAX;
            for (ULONG i = 0; i < table->NumEntries; ++i) {
                const auto& r = table->Table[i];
                if (r.DestinationPrefix.PrefixLength != 0) continue;  // Only 0.0.0.0/0 default routes
                uint32_t idx = r.InterfaceIndex;
                if (idx == 0 || idx == exclude_tun_ifidx) continue;
                auto it = nics.find(idx);
                if (it == nics.end()) continue;

                char gw_buf[64]{};
                inet_ntop(AF_INET, &r.NextHop.Ipv4.sin_addr, gw_buf, sizeof(gw_buf));
                std::string gw(gw_buf);
                if (gw == "0.0.0.0" || gw.empty()) continue;

                if (best.if_index != 0 && best.if_index == idx && best.gw_ip.empty()) {
                    best.gw_ip = gw;  // Fill gateway for user-pinned override_ip
                }

                uint64_t total_metric = static_cast<uint64_t>(r.Metric) + static_cast<uint64_t>(it->second.metric);
                if ((override_ip.empty() || override_ip == "auto") && total_metric < best_metric) {
                    best_metric = total_metric;
                    best.if_index = idx;
                    best.local_ip = it->second.ip;
                    best.gw_ip = gw;
                    best.mtu = it->second.mtu;
                    best.is_mobile_tether = it->second.is_mobile_tether;
                }
            }
            FreeMibTable(table);
        }

        // Fallback if GetIpForwardTable2 yielded nothing (strictly rejecting APIPA 169.254.x.x!)
        if (!best.valid()) {
            in_addr dst_a{};
            inet_pton(AF_INET, "1.1.1.1", &dst_a);
            MIB_IPFORWARDROW row{};
            if (GetBestRoute(dst_a.s_addr, 0, &row) == NO_ERROR && row.dwForwardIfIndex != exclude_tun_ifidx) {
                auto it = nics.find(row.dwForwardIfIndex);
                if (it != nics.end() && !PhysicalUplinkInfo::is_unusable_ip(it->second.ip)) {
                    best.if_index = row.dwForwardIfIndex;
                    in_addr gw{}; gw.s_addr = row.dwForwardNextHop;
                    char gw_buf[64]{}; inet_ntop(AF_INET, &gw, gw_buf, sizeof(gw_buf));
                    if (!PhysicalUplinkInfo::is_unusable_ip(gw_buf)) best.gw_ip = gw_buf;
                    best.local_ip = it->second.ip;
                    best.mtu = it->second.mtu;
                    best.is_mobile_tether = it->second.is_mobile_tether;
                }
            }
            if (!best.valid()) {
                SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
                if (s != INVALID_SOCKET) {
                    sockaddr_in dst{}; dst.sin_family = AF_INET; dst.sin_port = htons(53); dst.sin_addr = dst_a;
                    if (connect(s, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == 0) {
                        sockaddr_in loc{}; int len = sizeof(loc);
                        if (getsockname(s, reinterpret_cast<sockaddr*>(&loc), &len) == 0) {
                            char buf[64]{}; inet_ntop(AF_INET, &loc.sin_addr, buf, sizeof(buf));
                            std::string cand(buf);
                            if (cand != exclude_tun_ip && !PhysicalUplinkInfo::is_unusable_ip(cand)) {
                                best.local_ip = cand;
                                for (const auto& [idx, ni] : nics) {
                                    if (ni.ip == cand) {
                                        best.if_index = idx;
                                        best.mtu = ni.mtu;
                                        best.is_mobile_tether = ni.is_mobile_tether;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    closesocket(s);
                }
            }
        }
        return best;
    }

    void start(uint32_t exclude_tun_ifidx,
               const std::string& exclude_tun_ip,
               const std::string& override_ip,
               OnChangeCallback on_change) {
        stop();
        {
            std::lock_guard<std::mutex> lk(mu_);
            exclude_tun_ifidx_ = exclude_tun_ifidx;
            exclude_tun_ip_    = exclude_tun_ip;
            override_ip_       = override_ip;
            on_change_         = std::move(on_change);
            // Retry briefly if Windows NICs are mid-DHCP transition at startup (prevents ifIndex=0 race)
            for (int attempt = 0; attempt < 5; ++attempt) {
                current_ = detect_best(exclude_tun_ifidx_, exclude_tun_ip_, override_ip_);
                if (current_.valid()) break;
                Sleep(100);
            }
            current_.generation = 1;
        }
        running_ = true;
        dirty_   = false;

        NotifyIpInterfaceChange(AF_INET, &UplinkMonitor::on_if_change, this, FALSE, &h_if_notify_);
        NotifyUnicastIpAddressChange(AF_INET, &UplinkMonitor::on_addr_change, this, FALSE, &h_addr_notify_);
        NotifyRouteChange2(AF_INET, &UplinkMonitor::on_route_change, this, FALSE, &h_route_notify_);

        watcher_thread_ = std::thread(&UplinkMonitor::watch_loop, this);
        log_info("UPLINK", "Dynamic UplinkMonitor ACTIVE (ifIndex=" + std::to_string(current_.if_index) +
                           ", local=" + (current_.local_ip.empty() ? "auto" : current_.local_ip) +
                           ", gw=" + (current_.gw_ip.empty() ? "none" : current_.gw_ip) + ")");
    }

    void set_tun_ifidx(uint32_t tun_ifidx) {
        std::lock_guard<std::mutex> lk(mu_);
        exclude_tun_ifidx_ = tun_ifidx;
    }

    void stop() {
        running_ = false;
        if (h_if_notify_)    { CancelMibChangeNotify2(h_if_notify_);    h_if_notify_ = nullptr; }
        if (h_addr_notify_)  { CancelMibChangeNotify2(h_addr_notify_);  h_addr_notify_ = nullptr; }
        if (h_route_notify_) { CancelMibChangeNotify2(h_route_notify_); h_route_notify_ = nullptr; }
        if (watcher_thread_.joinable()) watcher_thread_.join();
    }

    PhysicalUplinkInfo current() const {
        std::lock_guard<std::mutex> lk(mu_);
        return current_;
    }

    // Immediate thread-safe refresh (called on WSA 10049/10051/10065 or WM_POWERBROADCAST wake).
    PhysicalUplinkInfo refresh_now(const char* reason = "on-demand") {
        uint32_t excl_idx = 0;
        std::string excl_ip, ov_ip;
        {
            std::lock_guard<std::mutex> lk(mu_);
            excl_idx = exclude_tun_ifidx_;
            excl_ip  = exclude_tun_ip_;
            ov_ip    = override_ip_;
        }
        PhysicalUplinkInfo fresh = detect_best(excl_idx, excl_ip, ov_ip);
        OnChangeCallback cb;
        bool changed = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (fresh.valid() && !fresh.same_endpoint(current_)) {
                fresh.generation = current_.generation + 1;
                current_ = fresh;
                changed = true;
                cb = on_change_;
            } else {
                fresh = current_;
            }
        }
        if (changed) {
            log_info("UPLINK", std::string("Physical uplink switched (") + reason + ") -> ifIndex=" +
                               std::to_string(fresh.if_index) + " local=" + fresh.local_ip +
                               " gw=" + fresh.gw_ip + " (gen=" + std::to_string(fresh.generation) + ")");
            if (cb) cb(fresh);
        }
        return fresh;
    }

private:
    static VOID NETIOAPI_API_ on_if_change(PVOID ctx, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE) {
        if (auto* self = static_cast<UplinkMonitor*>(ctx)) self->dirty_.store(true, std::memory_order_relaxed);
    }
    static VOID NETIOAPI_API_ on_addr_change(PVOID ctx, PMIB_UNICASTIPADDRESS_ROW, MIB_NOTIFICATION_TYPE) {
        if (auto* self = static_cast<UplinkMonitor*>(ctx)) self->dirty_.store(true, std::memory_order_relaxed);
    }
    static VOID NETIOAPI_API_ on_route_change(PVOID ctx, PMIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE) {
        if (auto* self = static_cast<UplinkMonitor*>(ctx)) self->dirty_.store(true, std::memory_order_relaxed);
    }

    void watch_loop() {
        int ticks = 0;
        while (running_.load()) {
            Sleep(250);
            if (!running_.load()) break;
            ++ticks;
            bool need = dirty_.exchange(false, std::memory_order_relaxed);
            if (need) {
                Sleep(150);  // Brief debounce for multi-event NIC transitions
                if (running_.load()) refresh_now("iphlpapi-event");
                ticks = 0;
            } else if (ticks >= 12) {  // Every ~3 seconds watchdog fallback
                ticks = 0;
                refresh_now("watchdog");
            }
        }
    }

    mutable std::mutex mu_;
    uint32_t exclude_tun_ifidx_ = 0;
    std::string exclude_tun_ip_;
    std::string override_ip_;
    PhysicalUplinkInfo current_{};
    OnChangeCallback on_change_;

    HANDLE h_if_notify_    = nullptr;
    HANDLE h_addr_notify_  = nullptr;
    HANDLE h_route_notify_ = nullptr;
    std::atomic<bool> running_{false};
    std::atomic<bool> dirty_{false};
    std::thread watcher_thread_;
};

}  // namespace sgr
#endif
