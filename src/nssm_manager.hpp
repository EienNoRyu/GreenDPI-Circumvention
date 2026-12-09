#pragma once
// nssm_manager.hpp — Optional NSSM Windows Service manager.

#ifdef _WIN32

#include <filesystem>
#include <string>
#include <vector>

#include <windows.h>
#include "trace_logger.hpp"

namespace sgr {

class NssmManager {
public:
    static std::filesystem::path find_nssm(const std::filesystem::path& app_dir) {
        std::vector<std::filesystem::path> cands = {
            app_dir / "bin" / "nssm.exe",
            app_dir / "nssm.exe",
            std::filesystem::current_path() / "bin" / "nssm.exe",
        };
        for (const auto& c : cands) {
            if (std::filesystem::is_regular_file(c)) return c;
        }
        return {};
    }

    static int run_nssm(const std::filesystem::path& nssm, const std::string& args) {
        std::string full = "\"" + nssm.string() + "\" " + args;
        log_trace("NSSM", "Executing: " + full);
        STARTUPINFOA si{};
        PROCESS_INFORMATION pi{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        if (!CreateProcessA(nullptr, full.data(), nullptr, nullptr, FALSE,
                            CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            log_err("NSSM", "CreateProcess failed err=" + std::to_string(GetLastError()));
            return -1;
        }
        WaitForSingleObject(pi.hProcess, 15000);
        DWORD code = 0;
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        log_info("NSSM", "Command '" + args + "' exited rc=" + std::to_string(code));
        return static_cast<int>(code);
    }

    static bool install(const std::filesystem::path& app_dir, const std::filesystem::path& exe_path,
                        const std::string& svc_name, const std::string& display_name,
                        const std::string& startup_type, const std::string& exe_args = "--headless") {
        auto nssm = find_nssm(app_dir);
        if (nssm.empty()) return false;
        int rc = run_nssm(nssm, "install \"" + svc_name + "\" \"" + exe_path.string() + "\" " + exe_args);
        if (rc != 0) return false;
        run_nssm(nssm, "set \"" + svc_name + "\" AppDirectory \"" + app_dir.string() + "\"");
        run_nssm(nssm, "set \"" + svc_name + "\" DisplayName \"" + display_name + "\"");
        run_nssm(nssm, "set \"" + svc_name + "\" Start " + startup_type);
        run_nssm(nssm, "set \"" + svc_name + "\" AppExit Default Restart");
        return true;
    }
};

}  // namespace sgr
#endif
