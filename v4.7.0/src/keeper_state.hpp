#pragma once
// keeper_state.hpp — Cooperative Evidence File & Service-2 Orchestration for GreenTunnel Studio C++ v4.6.0.
// Service 2 (--adapter-keeper) writes `adapter_keeper_state.ini` while holding the Wintun adapter.
// Service 1 (--headless / GUI) checks this evidence file; if Service 2 is not installed/running,
// Service 1 automatically installs and starts Service 2 via NSSM and waits for the evidence file.
// Service 2 NEVER calls Service 1.

#ifdef _WIN32

#include <filesystem>
#include <fstream>
#include <string>
#include <unordered_map>

#include <windows.h>

#include "config.hpp"
#include "nssm_manager.hpp"
#include "trace_logger.hpp"

namespace sgr {

struct KeeperEvidence {
    bool valid = false;
    bool pid_alive = false;
    DWORD pid = 0;
    std::string adapter_name;
    std::string tunnel_type;
    std::string adapter_ip;
    std::string adapter_mask;
    uint32_t if_index = 0;
};

class KeeperCoordinator {
public:
    static std::filesystem::path evidence_path(const std::filesystem::path& app_dir) {
        return app_dir / "adapter_keeper_state.ini";
    }

    static bool is_pid_alive(DWORD pid) {
        if (pid == 0) return false;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!h) return false;
        DWORD code = 0;
        bool alive = GetExitCodeProcess(h, &code) && (code == STILL_ACTIVE);
        CloseHandle(h);
        return alive;
    }

    static bool write_evidence(const std::filesystem::path& app_dir,
                               const std::string& adapter_name,
                               const std::string& tunnel_type,
                               const std::string& adapter_ip,
                               const std::string& adapter_mask,
                               uint32_t if_index) {
        auto p = evidence_path(app_dir);
        std::ofstream f(p, std::ios::trunc);
        if (!f) return false;
        f << "[AdapterKeeper]\n";
        f << "status=RUNNING\n";
        f << "pid=" << GetCurrentProcessId() << "\n";
        f << "adapter_name=" << adapter_name << "\n";
        f << "tunnel_type=" << tunnel_type << "\n";
        f << "adapter_ip=" << adapter_ip << "\n";
        f << "adapter_mask=" << adapter_mask << "\n";
        f << "if_index=" << if_index << "\n";
        f.flush();
        log_info("KEEPER", "Wrote adapter evidence file -> " + p.string() +
                           " (pid=" + std::to_string(GetCurrentProcessId()) +
                           ", adapter='" + adapter_name + "', ifIndex=" + std::to_string(if_index) + ")");
        return true;
    }

    static void remove_evidence(const std::filesystem::path& app_dir) {
        std::error_code ec;
        auto p = evidence_path(app_dir);
        if (std::filesystem::remove(p, ec)) {
            log_info("KEEPER", "Removed adapter evidence file: " + p.string());
        }
    }

    static KeeperEvidence read_evidence(const std::filesystem::path& app_dir) {
        KeeperEvidence ev{};
        auto p = evidence_path(app_dir);
        std::ifstream f(p);
        if (!f) return ev;
        std::unordered_map<std::string, std::string> kv;
        std::string line;
        while (std::getline(f, line)) {
            line = trim_str(line);
            if (line.empty() || line[0] == '[' || line[0] == '#') continue;
            auto eq = line.find('=');
            if (eq == std::string::npos) continue;
            kv[trim_str(line.substr(0, eq))] = trim_str(line.substr(eq + 1));
        }
        if (kv["status"] != "RUNNING") return ev;
        try { ev.pid = static_cast<DWORD>(std::stoul(kv["pid"])); } catch (...) { ev.pid = 0; }
        ev.adapter_name = kv["adapter_name"];
        ev.tunnel_type  = kv["tunnel_type"];
        ev.adapter_ip   = kv["adapter_ip"];
        ev.adapter_mask = kv["adapter_mask"];
        ev.if_index     = static_cast<uint32_t>(parse_int(kv["if_index"], 0));
        ev.pid_alive    = is_pid_alive(ev.pid);
        ev.valid        = ev.pid_alive && !ev.adapter_name.empty();
        return ev;
    }

    static bool service_exists(const std::string& svc_name) {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) return false;
        std::wstring ws(svc_name.begin(), svc_name.end());
        SC_HANDLE svc = OpenServiceW(scm, ws.c_str(), SERVICE_QUERY_STATUS);
        bool exists = (svc != nullptr);
        if (svc) CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return exists;
    }

    // Called ONLY by Service 1 (--headless) or GUI engine startup:
    // 1. Checks local evidence file `adapter_keeper_state.ini`.
    // 2. If Service 2 is not running, automatically installs (if missing) & starts Service 2 via NSSM.
    // 3. Waits for Service 2 to write `adapter_keeper_state.ini` so Service 1 can attach cleanly.
    static KeeperEvidence ensure_keeper_running(const std::filesystem::path& app_dir,
                                                const std::filesystem::path& exe_path,
                                                const AppConfig& cfg) {
        KeeperEvidence ev = read_evidence(app_dir);
        if (ev.valid) {
            log_info("ENGINE", "Found active Service 2 evidence file: adapter='" + ev.adapter_name +
                               "' (pid=" + std::to_string(ev.pid) + ", ifIndex=" + std::to_string(ev.if_index) + ")");
            return ev;
        }

        // Remove stale evidence file if PID died
        if (std::filesystem::is_regular_file(evidence_path(app_dir))) {
            log_warn("ENGINE", "Found stale adapter_keeper_state.ini (dead PID) — cleaning up and starting Service 2...");
            remove_evidence(app_dir);
        }

        auto nssm = NssmManager::find_nssm(app_dir);
        if (nssm.empty()) {
            log_warn("ENGINE", "nssm.exe not found in bin/ — cannot auto-create Service 2; creating adapter directly.");
            return {};
        }

        const std::string& kname = cfg.keeper_service_name.empty()
            ? std::string("SingGreenRouterAdapterKeeper") : cfg.keeper_service_name;
        const std::string& kdisp = cfg.keeper_service_display.empty()
            ? std::string("GreenTunnel Permanent Wintun Adapter Keeper") : cfg.keeper_service_display;

        if (!service_exists(kname)) {
            log_info("ENGINE", "Service 2 ('" + kname + "') not found — automatically installing via NSSM...");
            NssmManager::install(app_dir, exe_path, kname, kdisp, "SERVICE_AUTO_START", "--adapter-keeper");
        }

        log_info("ENGINE", "Starting Service 2 ('" + kname + "') to lock Wintun adapter in place...");
        NssmManager::run_nssm(nssm, "start \"" + kname + "\"");

        // Wait up to 6 seconds for Service 2 to create the adapter and write adapter_keeper_state.ini
        for (int i = 0; i < 30; ++i) {
            Sleep(200);
            ev = read_evidence(app_dir);
            if (ev.valid) {
                log_info("ENGINE", "Service 2 is UP and evidence file confirmed: adapter='" + ev.adapter_name +
                                   "' (pid=" + std::to_string(ev.pid) + ", ifIndex=" + std::to_string(ev.if_index) + ")");
                return ev;
            }
        }
        log_warn("ENGINE", "Timed out waiting for Service 2 evidence file — falling back to direct adapter open/create.");
        return {};
    }
};

}  // namespace sgr
#endif
