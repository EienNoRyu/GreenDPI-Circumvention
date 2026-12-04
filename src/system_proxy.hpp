#pragma once
// system_proxy.hpp — GreenTunnel v3 Crash-Safe Ephemeral Windows System Proxy Manager (GUI + LocalSystem Service aware).
// In interactive GUI mode: snapshots & updates HKCU Internet Settings.
// In --headless Windows Service (LocalSystem) mode: snapshots & updates EVERY logged-in interactive user hive
// under HKEY_USERS\S-1-5-21-* so browsers automatically use 127.0.0.1:<port> even when running as a Windows Service,
// and restores every hive byte-for-byte on Stop, Service Stop, Shutdown, or crash recovery!

#ifdef _WIN32

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <windows.h>

#include "trace_logger.hpp"

namespace sgr {

class SystemProxyManager {
public:
    static constexpr const wchar_t* REG_SUBKEY = L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

    struct HiveSnapshot {
        std::string sid;  // "HKCU" or "S-1-5-21-..."
        DWORD proxy_enable = 0;
        bool had_server = false;
        std::string proxy_server;
        bool had_override = false;
        std::string proxy_override;
    };

    ~SystemProxyManager() { restore(); }

    void set_snapshot_path(const std::filesystem::path& path) { snapshot_path_ = path; }
    void set_service_mode(bool svc) { service_mode_ = svc; }

    void recover_if_stranded() {
        if (snapshot_path_.empty() || !std::filesystem::is_regular_file(snapshot_path_)) return;
        auto snaps = load_snapshot_file(snapshot_path_);
        if (!snaps.empty()) {
            log_warn("SYSPROXY", "Detected stranded system proxy snapshot from previous crash — restoring...");
            bool all_ok = true;
            for (const auto& s : snaps) {
                if (!apply_snapshot(s)) all_ok = false;
            }
            if (all_ok) {
                notify_wininet();
                std::error_code ec;
                std::filesystem::remove(snapshot_path_, ec);
                log_info("SYSPROXY", "Recovered and restored original Windows System Proxy settings cleanly.");
            }
        }
    }

    bool enable(const std::string& host, int port, const std::string& extra_bypass = "") {
        if (active_) return true;

        std::vector<std::string> targets;
        if (service_mode_) {
            targets = enumerate_user_sids();
            if (targets.empty()) targets.push_back("HKCU");
        } else {
            targets.push_back("HKCU");
        }

        if (!snapshot_path_.empty() && std::filesystem::is_regular_file(snapshot_path_)) {
            snaps_ = load_snapshot_file(snapshot_path_);
        } else {
            snaps_.clear();
            for (const auto& sid : targets) {
                HiveSnapshot s = read_hive(sid);
                if (s.proxy_enable == 1 && s.proxy_server.find("127.0.0.1:") == 0) {
                    s.proxy_enable = 0;
                    s.had_server = false;
                    s.proxy_server.clear();
                }
                snaps_.push_back(std::move(s));
            }
            if (!snapshot_path_.empty()) save_snapshot_file(snapshot_path_, snaps_);
        }

        std::string target = (host.empty() || host == "0.0.0.0") ? "127.0.0.1" : host;
        std::string server = target + ":" + std::to_string(port);
        std::string bypass = "localhost;127.0.0.1;::1;10.77.0.*;<local>";
        if (!extra_bypass.empty()) bypass += ";" + extra_bypass;
        last_host_ = host; last_port_ = port; last_targets_ = targets;

        int applied = 0;
        for (const auto& sid : targets) {
            HKEY hKey = open_hive_key(sid, KEY_SET_VALUE);
            if (!hKey) continue;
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
            ++applied;
        }

        if (applied == 0) {
            log_err("SYSPROXY", "Failed to write Windows System Proxy registry settings.");
            return false;
        }
        notify_wininet();
        active_ = true;
        log_info("SYSPROXY", "Ephemeral Windows System Proxy ENABLED -> " + server +
                             " (hives=" + std::to_string(applied) + ", service_mode=" +
                             std::string(service_mode_ ? "YES" : "NO") + ", auto-restores on stop/close)");
        return true;
    }

    void restore() {
        if (!active_) return;
        active_ = false;
        bool all_ok = true;
        for (const auto& s : snaps_) {
            if (!apply_snapshot(s)) all_ok = false;
        }
        notify_wininet();
        if (all_ok && !snapshot_path_.empty()) {
            std::error_code ec;
            std::filesystem::remove(snapshot_path_, ec);
        }
        log_info("SYSPROXY", "Restored original Windows System Proxy settings cleanly (" +
                             std::to_string(snaps_.size()) + " hive(s)).");
        snaps_.clear();
    }

    void update_bypass_list(const std::string& extra_bypass) {
        if (!active_) return;
        std::string bypass = "localhost;127.0.0.1;::1;10.77.0.*;<local>";
        if (!extra_bypass.empty()) bypass += ";" + extra_bypass;
        std::wstring wbyp(bypass.begin(), bypass.end());
        for (const auto& sid : last_targets_) {
            HKEY hKey = open_hive_key(sid, KEY_SET_VALUE);
            if (!hKey) continue;
            RegSetValueExW(hKey, L"ProxyOverride", 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(wbyp.c_str()),
                           static_cast<DWORD>((wbyp.size() + 1) * sizeof(wchar_t)));
            RegCloseKey(hKey);
        }
        notify_wininet();
        log_info("SYSPROXY", "Updated ProxyOverride bypass list (" + std::to_string(bypass.size()) + " chars).");
    }

    bool is_active() const { return active_; }

private:
    static std::vector<std::string> enumerate_user_sids() {
        std::vector<std::string> out;
        DWORD idx = 0;
        wchar_t name[256];
        while (true) {
            DWORD len = 255;
            LONG rc = RegEnumKeyExW(HKEY_USERS, idx++, name, &len, nullptr, nullptr, nullptr, nullptr);
            if (rc != ERROR_SUCCESS) break;
            std::wstring ws(name, len);
            // Only real interactive user SIDs (S-1-5-21-...) and skip *_Classes
            if (ws.rfind(L"S-1-5-21-", 0) == 0 && ws.find(L"_Classes") == std::wstring::npos) {
                std::string s(ws.begin(), ws.end());
                out.push_back(s);
            }
        }
        return out;
    }

    static HKEY open_hive_key(const std::string& sid, REGSAM access) {
        HKEY hKey = nullptr;
        if (sid == "HKCU" || sid.empty()) {
            if (RegOpenKeyExW(HKEY_CURRENT_USER, REG_SUBKEY, 0, access, &hKey) == ERROR_SUCCESS) return hKey;
            return nullptr;
        }
        std::wstring sub = std::wstring(sid.begin(), sid.end()) + L"\\" + REG_SUBKEY;
        if (RegOpenKeyExW(HKEY_USERS, sub.c_str(), 0, access, &hKey) == ERROR_SUCCESS) return hKey;
        return nullptr;
    }

    static void notify_wininet() {
        HMODULE hInet = LoadLibraryW(L"wininet.dll");
        if (hInet) {
            using FnSetOpt = BOOL(WINAPI*)(void*, DWORD, void*, DWORD);
            auto fn = reinterpret_cast<FnSetOpt>(GetProcAddress(hInet, "InternetSetOptionW"));
            if (fn) {
                fn(nullptr, 39 /*INTERNET_OPTION_SETTINGS_CHANGED*/, nullptr, 0);
                fn(nullptr, 37 /*INTERNET_OPTION_REFRESH*/, nullptr, 0);
            }
            FreeLibrary(hInet);
        }
        DWORD_PTR res = 0;
        SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0,
                            reinterpret_cast<LPARAM>(L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"),
                            SMTO_ABORTIFHUNG, 500, &res);
    }

    static std::string read_reg_str(HKEY hKey, const wchar_t* name, bool& exists) {
        exists = false;
        DWORD type = 0, sz = 0;
        if (RegQueryValueExW(hKey, name, nullptr, &type, nullptr, &sz) != ERROR_SUCCESS || sz == 0) return "";
        if (type != REG_SZ && type != REG_EXPAND_SZ) return "";
        std::wstring w(sz / sizeof(wchar_t), L'\0');
        if (RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<BYTE*>(w.data()), &sz) != ERROR_SUCCESS) return "";
        while (!w.empty() && w.back() == L'\0') w.pop_back();
        exists = true;
        int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
        std::string s(static_cast<size_t>(n), '\0');
        WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
        return s;
    }

    static HiveSnapshot read_hive(const std::string& sid) {
        HiveSnapshot s{};
        s.sid = sid;
        HKEY hKey = open_hive_key(sid, KEY_QUERY_VALUE);
        if (!hKey) return s;
        DWORD type = 0, val = 0, sz = sizeof(val);
        if (RegQueryValueExW(hKey, L"ProxyEnable", nullptr, &type, reinterpret_cast<BYTE*>(&val), &sz) == ERROR_SUCCESS) {
            s.proxy_enable = val;
        }
        s.proxy_server = read_reg_str(hKey, L"ProxyServer", s.had_server);
        s.proxy_override = read_reg_str(hKey, L"ProxyOverride", s.had_override);
        RegCloseKey(hKey);
        return s;
    }

    static bool apply_snapshot(const HiveSnapshot& s) {
        HKEY hKey = open_hive_key(s.sid, KEY_SET_VALUE);
        if (!hKey) return false;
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
        return true;
    }

    static void save_snapshot_file(const std::filesystem::path& p, const std::vector<HiveSnapshot>& snaps) {
        std::ofstream f(p, std::ios::trunc);
        if (!f) return;
        for (const auto& s : snaps) {
            f << "[HIVE]\n";
            f << "sid=" << s.sid << "\n";
            f << "proxy_enable=" << s.proxy_enable << "\n";
            f << "had_server=" << (s.had_server ? 1 : 0) << "\n";
            f << "proxy_server=" << s.proxy_server << "\n";
            f << "had_override=" << (s.had_override ? 1 : 0) << "\n";
            f << "proxy_override=" << s.proxy_override << "\n";
        }
    }

    static std::vector<HiveSnapshot> load_snapshot_file(const std::filesystem::path& p) {
        std::vector<HiveSnapshot> out;
        std::ifstream f(p);
        if (!f) return out;
        HiveSnapshot cur{};
        bool has_cur = false;
        std::string line;
        while (std::getline(f, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line == "[HIVE]") {
                if (has_cur) out.push_back(cur);
                cur = HiveSnapshot{};
                has_cur = true;
                continue;
            }
            size_t eq = line.find('=');
            if (eq == std::string::npos) continue;
            if (!has_cur) { cur.sid = "HKCU"; has_cur = true; }
            std::string k = line.substr(0, eq), v = line.substr(eq + 1);
            if (k == "sid") cur.sid = v;
            else if (k == "proxy_enable") cur.proxy_enable = static_cast<DWORD>(std::stoul(v));
            else if (k == "had_server") cur.had_server = (v == "1");
            else if (k == "proxy_server") cur.proxy_server = v;
            else if (k == "had_override") cur.had_override = (v == "1");
            else if (k == "proxy_override") cur.proxy_override = v;
        }
        if (has_cur) out.push_back(cur);
        return out;
    }

    std::filesystem::path snapshot_path_;
    bool service_mode_ = false;
    std::vector<HiveSnapshot> snaps_;
    bool active_ = false;
    std::string last_host_;
    int last_port_ = 8000;
    std::vector<std::string> last_targets_;
};

}  // namespace sgr
#endif
