#pragma once
// system_proxy.hpp — GreenTunnel v3 Crash-Safe Ephemeral Windows System Proxy Manager.
// Snapshots pre-existing HKCU Internet Settings to disk BEFORE enabling 127.0.0.1:<port>,
// broadcasts WinINet refresh immediately, and restores byte-for-byte on Stop, Close, or next-launch recovery.

#ifdef _WIN32

#include <filesystem>
#include <fstream>
#include <string>
#include <unordered_map>

#include <windows.h>

#include "trace_logger.hpp"

namespace sgr {

class SystemProxyManager {
public:
    static constexpr const wchar_t* REG_SUBKEY = L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

    struct Snapshot {
        bool valid = false;
        DWORD proxy_enable = 0;
        bool had_server = false;
        std::string proxy_server;
        bool had_override = false;
        std::string proxy_override;
    };

    ~SystemProxyManager() { restore(); }

    void set_snapshot_path(const std::filesystem::path& path) {
        snapshot_path_ = path;
    }

    // Called at app startup: if a previous run crashed/was killed while proxy was enabled, restore cleanly!
    void recover_if_stranded() {
        if (snapshot_path_.empty() || !std::filesystem::is_regular_file(snapshot_path_)) return;
        Snapshot snap = load_snapshot_file(snapshot_path_);
        if (snap.valid) {
            log_warn("SYSPROXY", "Detected stranded system proxy snapshot from previous crash — restoring original settings...");
            if (apply_snapshot(snap)) {
                std::error_code ec;
                std::filesystem::remove(snapshot_path_, ec);
                log_info("SYSPROXY", "Recovered and restored original Windows System Proxy settings cleanly.");
            }
        }
    }

    bool enable(const std::string& host, int port) {
        if (active_) return true;
        // First capture current OS proxy state (only if we don't already have an un-restored snapshot)
        if (!snapshot_path_.empty() && std::filesystem::is_regular_file(snapshot_path_)) {
            snap_ = load_snapshot_file(snapshot_path_);
        } else {
            snap_ = read_current_registry();
            // Never snapshot our own leftover 127.0.0.1 proxy as "original"
            if (snap_.proxy_enable == 1 && snap_.proxy_server.find("127.0.0.1:") == 0) {
                snap_.proxy_enable = 0;
                snap_.had_server = false;
                snap_.proxy_server.clear();
            }
            if (!snapshot_path_.empty()) {
                save_snapshot_file(snapshot_path_, snap_);
            }
        }

        std::string target = (host.empty() || host == "0.0.0.0") ? "127.0.0.1" : host;
        std::string server = target + ":" + std::to_string(port);
        std::string bypass = "localhost;127.0.0.1;::1;10.77.0.*;<local>";

        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, REG_SUBKEY, 0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS) {
            log_err("SYSPROXY", "Failed to open HKCU Internet Settings registry key.");
            return false;
        }

        DWORD en = 1;
        RegSetValueExW(hKey, L"ProxyEnable", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&en), sizeof(en));
        std::wstring wsrv(server.begin(), server.end());
        std::wstring wbyp(bypass.begin(), bypass.end());
        RegSetValueExW(hKey, L"ProxyServer", 0, REG_SZ,
                       reinterpret_cast<const BYTE*>(wsrv.c_str()),
                       static_cast<DWORD>((wsrv.size() + 1) * sizeof(wchar_t)));
        RegSetValueExW(hKey, L"ProxyOverride", 0, REG_SZ,
                       reinterpret_cast<const BYTE*>(wbyp.c_str()),
                       static_cast<DWORD>((wbyp.size() + 1) * sizeof(wchar_t)));
        RegCloseKey(hKey);

        notify_wininet();
        active_ = true;
        log_info("SYSPROXY", "Ephemeral Windows System Proxy ENABLED -> " + server + " (auto-restores on stop/close/crash)");
        return true;
    }

    void restore() {
        if (!active_) return;
        active_ = false;
        if (apply_snapshot(snap_)) {
            if (!snapshot_path_.empty()) {
                std::error_code ec;
                std::filesystem::remove(snapshot_path_, ec);
            }
            log_info("SYSPROXY", "Restored original Windows System Proxy settings cleanly (ProxyEnable=" +
                                 std::to_string(snap_.proxy_enable) + ").");
        }
    }

    bool is_active() const { return active_; }

private:
    static void notify_wininet() {
        HMODULE hInet = LoadLibraryW(L"wininet.dll");
        if (!hInet) return;
        using FnSetOpt = BOOL(WINAPI*)(void*, DWORD, void*, DWORD);
        auto fn = reinterpret_cast<FnSetOpt>(GetProcAddress(hInet, "InternetSetOptionW"));
        if (fn) {
            fn(nullptr, 39 /*INTERNET_OPTION_SETTINGS_CHANGED*/, nullptr, 0);
            fn(nullptr, 37 /*INTERNET_OPTION_REFRESH*/, nullptr, 0);
        }
        FreeLibrary(hInet);
    }

    static std::string read_reg_str(HKEY hKey, const wchar_t* name, bool& exists) {
        exists = false;
        DWORD type = 0, sz = 0;
        if (RegQueryValueExW(hKey, name, nullptr, &type, nullptr, &sz) != ERROR_SUCCESS || sz == 0) {
            return "";
        }
        if (type != REG_SZ && type != REG_EXPAND_SZ) return "";
        std::wstring w(sz / sizeof(wchar_t), L'\0');
        if (RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<BYTE*>(w.data()), &sz) != ERROR_SUCCESS) {
            return "";
        }
        while (!w.empty() && w.back() == L'\0') w.pop_back();
        exists = true;
        int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
        std::string s(static_cast<size_t>(n), '\0');
        WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
        return s;
    }

    static Snapshot read_current_registry() {
        Snapshot s{};
        s.valid = true;
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, REG_SUBKEY, 0, KEY_QUERY_VALUE, &hKey) != ERROR_SUCCESS) {
            return s;
        }
        DWORD type = 0, val = 0, sz = sizeof(val);
        if (RegQueryValueExW(hKey, L"ProxyEnable", nullptr, &type, reinterpret_cast<BYTE*>(&val), &sz) == ERROR_SUCCESS) {
            s.proxy_enable = val;
        }
        s.proxy_server = read_reg_str(hKey, L"ProxyServer", s.had_server);
        s.proxy_override = read_reg_str(hKey, L"ProxyOverride", s.had_override);
        RegCloseKey(hKey);
        return s;
    }

    static bool apply_snapshot(const Snapshot& s) {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, REG_SUBKEY, 0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS) {
            return false;
        }
        DWORD en = s.proxy_enable;
        RegSetValueExW(hKey, L"ProxyEnable", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&en), sizeof(en));
        if (s.had_server) {
            std::wstring ws(s.proxy_server.begin(), s.proxy_server.end());
            RegSetValueExW(hKey, L"ProxyServer", 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(ws.c_str()),
                           static_cast<DWORD>((ws.size() + 1) * sizeof(wchar_t)));
        } else {
            RegDeleteValueW(hKey, L"ProxyServer");
        }
        if (s.had_override) {
            std::wstring wo(s.proxy_override.begin(), s.proxy_override.end());
            RegSetValueExW(hKey, L"ProxyOverride", 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(wo.c_str()),
                           static_cast<DWORD>((wo.size() + 1) * sizeof(wchar_t)));
        } else {
            RegDeleteValueW(hKey, L"ProxyOverride");
        }
        RegCloseKey(hKey);
        notify_wininet();
        return true;
    }

    static void save_snapshot_file(const std::filesystem::path& p, const Snapshot& s) {
        std::ofstream f(p, std::ios::trunc);
        if (!f) return;
        f << "proxy_enable=" << s.proxy_enable << "\n";
        f << "had_server=" << (s.had_server ? 1 : 0) << "\n";
        f << "proxy_server=" << s.proxy_server << "\n";
        f << "had_override=" << (s.had_override ? 1 : 0) << "\n";
        f << "proxy_override=" << s.proxy_override << "\n";
    }

    static Snapshot load_snapshot_file(const std::filesystem::path& p) {
        Snapshot s{};
        std::ifstream f(p);
        if (!f) return s;
        std::string line;
        while (std::getline(f, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            size_t eq = line.find('=');
            if (eq == std::string::npos) continue;
            std::string k = line.substr(0, eq);
            std::string v = line.substr(eq + 1);
            if (k == "proxy_enable") s.proxy_enable = static_cast<DWORD>(std::stoul(v));
            else if (k == "had_server") s.had_server = (v == "1");
            else if (k == "proxy_server") s.proxy_server = v;
            else if (k == "had_override") s.had_override = (v == "1");
            else if (k == "proxy_override") s.proxy_override = v;
            s.valid = true;
        }
        return s;
    }

    std::filesystem::path snapshot_path_;
    Snapshot snap_{};
    bool active_ = false;
};

}  // namespace sgr
#endif
