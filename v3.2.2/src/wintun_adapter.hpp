#pragma once
// wintun_adapter.hpp — Wintun virtual adapter lifecycle for Proxifier exclusive routing.
// Zero OS DNS or System Proxy edits. Automatically tears down on stop/exit.

#ifdef _WIN32

#include <atomic>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

#include <winsock2.h>
#include <windows.h>

#include "trace_logger.hpp"

namespace sgr {

class WintunAdapter {
public:
    using FnCreateAdapter = HANDLE(WINAPI*)(const wchar_t*, const wchar_t*, const GUID*);
    using FnCloseAdapter  = void(WINAPI*)(HANDLE);
    using FnStartSession  = HANDLE(WINAPI*)(HANDLE, DWORD);
    using FnEndSession    = void(WINAPI*)(HANDLE);
    using FnGetReadWaitEvent = HANDLE(WINAPI*)(HANDLE);
    using FnReceivePacket = BYTE*(WINAPI*)(HANDLE, DWORD*);
    using FnReleaseReceivePacket = void(WINAPI*)(HANDLE, const BYTE*);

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

    bool start(const std::filesystem::path& app_dir,
               const std::string& name, const std::string& ip, const std::string& mask,
               int proxy_port, bool auto_firewall) {
        stop();
        name_ = name.empty() ? "SingGreenRouter" : name;
        auto_fw_ = auto_firewall;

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
            log_warn("WINTUN", "wintun.dll not found in ./bin/ — Virtual adapter skipped (run setup_deps.ps1).");
            return false;
        }

        log_info("WINTUN", "Loading Wintun driver from " + dll_path.string());
        mod_ = LoadLibraryW(dll_path.c_str());
        if (!mod_) {
            log_err("WINTUN", "LoadLibraryW(wintun.dll) failed, err=" + std::to_string(GetLastError()));
            return false;
        }

        auto fnCreate  = reinterpret_cast<FnCreateAdapter>(GetProcAddress(mod_, "WintunCreateAdapter"));
        fnClose_       = reinterpret_cast<FnCloseAdapter>(GetProcAddress(mod_, "WintunCloseAdapter"));
        auto fnStart   = reinterpret_cast<FnStartSession>(GetProcAddress(mod_, "WintunStartSession"));
        fnEnd_         = reinterpret_cast<FnEndSession>(GetProcAddress(mod_, "WintunEndSession"));
        fnWaitEvent_   = reinterpret_cast<FnGetReadWaitEvent>(GetProcAddress(mod_, "WintunGetReadWaitEvent"));
        fnRecv_        = reinterpret_cast<FnReceivePacket>(GetProcAddress(mod_, "WintunReceivePacket"));
        fnRelease_     = reinterpret_cast<FnReleaseReceivePacket>(GetProcAddress(mod_, "WintunReleaseReceivePacket"));

        if (!fnCreate || !fnClose_ || !fnStart || !fnEnd_ || !fnWaitEvent_ || !fnRecv_ || !fnRelease_) {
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

        int rc_dad = run_hidden("netsh interface ipv4 set interface \"" + name_ + "\" dadtransmits=0 store=active");
        log_trace("WINTUN", "netsh dadtransmits=0 rc=" + std::to_string(rc_dad));
        int rc_ip = run_hidden("netsh interface ipv4 set address name=\"" + name_ +
                               "\" static " + ip + " " + mask + " store=active");
        log_trace("WINTUN", "netsh set address rc=" + std::to_string(rc_ip));
        log_info("WINTUN", "Virtual adapter '" + name_ + "' is UP at " + ip + "/" + mask);

        if (auto_fw_) {
            int rc_fw = run_hidden(
                "netsh advfirewall firewall add rule name=\"SingGreenRouterCpp_Inbound\" dir=in action=allow "
                "protocol=TCP localport=" + std::to_string(proxy_port));
            log_info("FIREWALL", "Added temporary TCP/" + std::to_string(proxy_port) +
                                 " allow rule (rc=" + std::to_string(rc_fw) + ")");
        }

        session_ = fnStart(adapter_, 0x400000);
        if (!session_) {
            log_err("WINTUN", "WintunStartSession failed, err=" + std::to_string(GetLastError()));
            stop();
            return false;
        }

        running_ = true;
        drain_thread_ = std::thread(&WintunAdapter::drain_loop, this);
        return true;
    }

    void stop() {
        running_ = false;
        if (session_ && fnEnd_) {
            fnEnd_(session_);
            session_ = nullptr;
        }
        if (drain_thread_.joinable()) drain_thread_.join();
        if (adapter_ && fnClose_) {
            fnClose_(adapter_);
            adapter_ = nullptr;
            log_info("WINTUN", "Virtual adapter '" + name_ + "' closed and removed.");
        }
        if (auto_fw_) {
            run_hidden("netsh advfirewall firewall delete rule name=\"SingGreenRouterCpp_Inbound\"");
            auto_fw_ = false;
        }
        if (mod_) {
            FreeLibrary(mod_);
            mod_ = nullptr;
        }
    }

    bool is_up() const { return running_.load() && adapter_ != nullptr; }

private:
    void drain_loop() {
        HANDLE ev = fnWaitEvent_(session_);
        uint64_t pkt_num = 0;
        while (running_) {
            DWORD sz = 0;
            BYTE* pkt = fnRecv_(session_, &sz);
            if (pkt) {
                ++pkt_num;
                if (pkt_num <= 20 || (pkt_num % 100 == 0)) {
                    TraceLogger::instance().trace_io("WINTUN", 0, "L3_RX", sz,
                                                     "pkt#" + std::to_string(pkt_num), pkt, sz);
                }
                fnRelease_(session_, pkt);
            } else {
                if (GetLastError() == ERROR_NO_MORE_ITEMS) {
                    WaitForSingleObject(ev, 100);
                } else {
                    break;
                }
            }
        }
    }

    std::string name_;
    bool auto_fw_ = false;
    HMODULE mod_ = nullptr;
    HANDLE adapter_ = nullptr;
    HANDLE session_ = nullptr;
    FnCloseAdapter fnClose_ = nullptr;
    FnEndSession fnEnd_ = nullptr;
    FnGetReadWaitEvent fnWaitEvent_ = nullptr;
    FnReceivePacket fnRecv_ = nullptr;
    FnReleaseReceivePacket fnRelease_ = nullptr;
    std::atomic<bool> running_{false};
    std::thread drain_thread_;
};

}  // namespace sgr
#endif
