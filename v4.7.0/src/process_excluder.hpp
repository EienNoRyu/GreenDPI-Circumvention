#pragma once
// process_excluder.hpp — Live Windows Process Enumerator, PID-to-Process Resolver (GetExtendedTcpTable),
// Persistent Exclusion List (excluded_processes.txt), and Automatic Game/Domain ProxyOverride Helper.

#ifdef _WIN32

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <set>
#include <string>
#include <unordered_set>
#include <vector>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <tlhelp32.h>

#include "trace_logger.hpp"

namespace sgr {

class ProcessExcluder {
public:
    static ProcessExcluder& instance() {
        static ProcessExcluder inst;
        return inst;
    }

    static std::string to_lower(std::string s) {
        std::transform(s.begin(), s.end(), s.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return s;
    }

    void init(const std::filesystem::path& app_dir) {
        std::lock_guard<std::mutex> lk(mu_);
        file_path_ = app_dir / "excluded_processes.txt";
        reload_locked();
    }

    void reload_if_changed() {
        std::lock_guard<std::mutex> lk(mu_);
        if (file_path_.empty()) return;
        std::error_code ec;
        if (!std::filesystem::is_regular_file(file_path_, ec)) return;
        auto wt = std::filesystem::last_write_time(file_path_, ec);
        if (!ec && wt != last_write_) {
            reload_locked();
        }
    }

    bool is_excluded(const std::string& proc_name) {
        if (proc_name.empty()) return false;
        reload_if_changed();
        std::lock_guard<std::mutex> lk(mu_);
        return excluded_lower_.count(to_lower(proc_name)) > 0;
    }

    void add_exclusions(const std::vector<std::string>& names) {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& n : names) {
            if (!n.empty()) excluded_lower_.insert(to_lower(n));
        }
        save_locked();
    }

    void remove_exclusions(const std::vector<std::string>& names) {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& n : names) {
            excluded_lower_.erase(to_lower(n));
        }
        save_locked();
    }

    void toggle_exclusions(const std::vector<std::string>& names) {
        std::lock_guard<std::mutex> lk(mu_);
        bool all_present = !names.empty();
        for (const auto& n : names) {
            if (excluded_lower_.count(to_lower(n)) == 0) { all_present = false; break; }
        }
        for (const auto& n : names) {
            std::string lo = to_lower(n);
            if (all_present) excluded_lower_.erase(lo);
            else excluded_lower_.insert(lo);
        }
        save_locked();
    }

    std::vector<std::string> list_excluded() {
        reload_if_changed();
        std::lock_guard<std::mutex> lk(mu_);
        std::vector<std::string> out(excluded_lower_.begin(), excluded_lower_.end());
        std::sort(out.begin(), out.end());
        return out;
    }

    size_t excluded_count() {
        reload_if_changed();
        std::lock_guard<std::mutex> lk(mu_);
        return excluded_lower_.size();
    }

    // Build extra ProxyOverride bypass patterns for known anti-cheat/game processes in the exclusion list
    std::string build_known_game_bypass_suffix() {
        auto excl = list_excluded();
        std::set<std::string> domains;
        for (const auto& p : excl) {
            if (p.find("genshin") != std::string::npos || p.find("hyp") != std::string::npos ||
                p.find("starrail") != std::string::npos || p.find("zenless") != std::string::npos ||
                p.find("hoyoverse") != std::string::npos || p.find("mihoyo") != std::string::npos) {
                for (const char* d : {"*.hoyoverse.com", "*.mihoyo.com", "*.yuanshen.com",
                                      "*.starrails.com", "*.zenlesszonezero.com", "*.hoyolab.com"}) {
                    domains.insert(d);
                }
            }
            if (p.find("valorant") != std::string::npos || p.find("riot") != std::string::npos ||
                p.find("league") != std::string::npos) {
                for (const char* d : {"*.riotgames.com", "*.pvp.net", "*.leagueoflegends.com"}) {
                    domains.insert(d);
                }
            }
            if (p.find("steam") != std::string::npos) {
                for (const char* d : {"*.steampowered.com", "*.steamcommunity.com", "*.steamstatic.com"}) {
                    domains.insert(d);
                }
            }
            if (p.find("epic") != std::string::npos || p.find("fortnite") != std::string::npos) {
                for (const char* d : {"*.epicgames.com", "*.unrealengine.com"}) {
                    domains.insert(d);
                }
            }
        }
        std::string res;
        for (const auto& d : domains) {
            if (!res.empty()) res += ";";
            res += d;
        }
        return res;
    }

    // Enumerate ALL running unique process names (names ONLY, sorted case-insensitively)
    static std::vector<std::string> enumerate_running_process_names() {
        std::set<std::string> seen_lower;
        std::vector<std::string> names;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return names;

        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                std::wstring ws(pe.szExeFile);
                if (ws.empty()) continue;
                int n = WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), static_cast<int>(ws.size()),
                                            nullptr, 0, nullptr, nullptr);
                if (n <= 0) continue;
                std::string s(static_cast<size_t>(n), '\0');
                WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), static_cast<int>(ws.size()),
                                    s.data(), n, nullptr, nullptr);
                std::string lo = to_lower(s);
                if (seen_lower.insert(lo).second) {
                    names.push_back(std::move(s));
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);

        std::sort(names.begin(), names.end(), [](const std::string& a, const std::string& b) {
            return to_lower(a) < to_lower(b);
        });
        return names;
    }

    // Resolve the exact process name owning an incoming local TCP connection (client_ip:client_port -> local_port)
    static std::string resolve_client_process_name(uint32_t client_ip_net, uint16_t client_port_host,
                                                   uint16_t local_port_host) {
        DWORD sz = 0;
        if (GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != ERROR_INSUFFICIENT_BUFFER || sz == 0) {
            return "";
        }
        std::vector<uint8_t> buf(sz);
        auto* tbl = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
        if (GetExtendedTcpTable(tbl, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR) {
            return "";
        }
        DWORD pid = 0;
        uint16_t cport_net = htons(client_port_host);
        uint16_t lport_net = htons(local_port_host);
        for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
            const auto& row = tbl->table[i];
            if (row.dwLocalAddr == client_ip_net &&
                static_cast<uint16_t>(row.dwLocalPort & 0xFFFF) == cport_net &&
                static_cast<uint16_t>(row.dwRemotePort & 0xFFFF) == lport_net) {
                pid = row.dwOwningPid;
                break;
            }
        }
        if (pid == 0) return "";
        return pid_to_exe_name(pid);
    }

    static std::string pid_to_exe_name(DWORD pid) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!h) return "";
        wchar_t path[MAX_PATH * 2]{};
        DWORD len = MAX_PATH * 2;
        std::string out;
        if (QueryFullProcessImageNameW(h, 0, path, &len) && len > 0) {
            std::wstring ws(path, len);
            size_t slash = ws.find_last_of(L"\\/");
            std::wstring base = (slash == std::wstring::npos) ? ws : ws.substr(slash + 1);
            int n = WideCharToMultiByte(CP_UTF8, 0, base.c_str(), static_cast<int>(base.size()),
                                        nullptr, 0, nullptr, nullptr);
            if (n > 0) {
                out.resize(static_cast<size_t>(n));
                WideCharToMultiByte(CP_UTF8, 0, base.c_str(), static_cast<int>(base.size()),
                                    out.data(), n, nullptr, nullptr);
            }
        }
        CloseHandle(h);
        return out;
    }

private:
    void reload_locked() {
        excluded_lower_.clear();
        if (file_path_.empty()) return;
        std::error_code ec;
        if (!std::filesystem::is_regular_file(file_path_, ec)) return;
        last_write_ = std::filesystem::last_write_time(file_path_, ec);
        std::ifstream f(file_path_);
        std::string line;
        while (std::getline(f, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) line.pop_back();
            if (!line.empty() && line[0] != '#') excluded_lower_.insert(to_lower(line));
        }
    }

    void save_locked() {
        if (file_path_.empty()) return;
        std::ofstream f(file_path_, std::ios::trunc);
        if (!f) return;
        std::vector<std::string> sorted(excluded_lower_.begin(), excluded_lower_.end());
        std::sort(sorted.begin(), sorted.end());
        for (const auto& s : sorted) f << s << "\n";
        f.flush();
        std::error_code ec;
        last_write_ = std::filesystem::last_write_time(file_path_, ec);
        log_info("EXCLUDE", "Saved " + std::to_string(sorted.size()) + " excluded process(es) -> " + file_path_.string());
    }

    std::mutex mu_;
    std::filesystem::path file_path_;
    std::filesystem::file_time_type last_write_{};
    std::unordered_set<std::string> excluded_lower_;
};

}  // namespace sgr
#endif
