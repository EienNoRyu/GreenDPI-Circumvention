#pragma once
// trace_logger.hpp — Centralized microsecond-timestamped disk TRACE logger + GUI ring sink.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <string>

namespace sgr {

enum class LogLevel { Trace = 0, Info = 1, Warning = 2, Error = 3 };

inline const char* level_tag(LogLevel lv) {
    switch (lv) {
        case LogLevel::Trace:   return "TRACE  ";
        case LogLevel::Info:    return "INFO   ";
        case LogLevel::Warning: return "WARNING";
        case LogLevel::Error:   return "ERROR  ";
    }
    return "INFO   ";
}

inline const char* level_name(LogLevel lv) {
    switch (lv) {
        case LogLevel::Trace:   return "TRACE";
        case LogLevel::Info:    return "INFO";
        case LogLevel::Warning: return "WARNING";
        case LogLevel::Error:   return "ERROR";
    }
    return "INFO";
}

class TraceLogger {
public:
    using GuiCallback = std::function<void(LogLevel, const std::string&)>;

    static TraceLogger& instance() {
        static TraceLogger inst;
        return inst;
    }

    void init(const std::filesystem::path& log_dir, const std::string& filename = "sing_green_router_trace.log") {
        std::lock_guard<std::mutex> lk(mu_);
        std::error_code ec;
        std::filesystem::create_directories(log_dir, ec);
        log_path_ = log_dir / filename;
        if (file_.is_open()) file_.close();
        file_.open(log_path_, std::ios::out | std::ios::app | std::ios::binary);
    }

    void set_gui_callback(GuiCallback cb) {
        std::lock_guard<std::mutex> lk(mu_);
        gui_cb_ = std::move(cb);
    }

    std::filesystem::path log_path() const {
        std::lock_guard<std::mutex> lk(mu_);
        return log_path_;
    }

    void log(LogLevel lv, const std::string& comp, const std::string& msg) {
        std::string line = format_line(lv, comp, msg);
        GuiCallback cb;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (file_.is_open()) {
                file_ << line << "\r\n";
                file_.flush();
            }
            cb = gui_cb_;
        }
        if (cb) cb(lv, line);
    }

    void trace_io(const std::string& comp, uint64_t conn_id, const std::string& dir,
                  size_t bytes, const std::string& meta, const uint8_t* data, size_t data_len) {
        std::ostringstream oss;
        oss << "[conn=" << conn_id << "] IO " << dir << " bytes=" << bytes;
        if (!meta.empty()) oss << " " << meta;
        if (data && data_len > 0) {
            oss << " hex=";
            size_t n = data_len < 24 ? data_len : 24;
            static const char* hd = "0123456789abcdef";
            for (size_t i = 0; i < n; ++i) {
                oss << hd[(data[i] >> 4) & 0x0F] << hd[data[i] & 0x0F];
            }
        }
        log(LogLevel::Trace, comp, oss.str());
    }

private:
    static std::string format_line(LogLevel lv, const std::string& comp, const std::string& msg) {
        using namespace std::chrono;
        auto now = system_clock::now();
        auto us = duration_cast<microseconds>(now.time_since_epoch()) % 1000000;
        std::time_t tt = system_clock::to_time_t(now);
        std::tm tm_val{};
#ifdef _WIN32
        localtime_s(&tm_val, &tt);
#else
        localtime_r(&tt, &tm_val);
#endif
        char ts[64];
        std::snprintf(ts, sizeof(ts), "%04d-%02d-%02d %02d:%02d:%02d.%06lld",
                      tm_val.tm_year + 1900, tm_val.tm_mon + 1, tm_val.tm_mday,
                      tm_val.tm_hour, tm_val.tm_min, tm_val.tm_sec,
                      static_cast<long long>(us.count()));
        char comp_buf[16];
        std::snprintf(comp_buf, sizeof(comp_buf), "%-10.10s", comp.c_str());
        return std::string(ts) + " [" + level_tag(lv) + "] [" + comp_buf + "] " + msg;
    }

    mutable std::mutex mu_;
    std::ofstream file_;
    std::filesystem::path log_path_;
    GuiCallback gui_cb_;
};

inline void log_trace(const std::string& c, const std::string& m) { TraceLogger::instance().log(LogLevel::Trace, c, m); }
inline void log_info(const std::string& c, const std::string& m)  { TraceLogger::instance().log(LogLevel::Info, c, m); }
inline void log_warn(const std::string& c, const std::string& m)  { TraceLogger::instance().log(LogLevel::Warning, c, m); }
inline void log_err(const std::string& c, const std::string& m)   { TraceLogger::instance().log(LogLevel::Error, c, m); }

}  // namespace sgr
