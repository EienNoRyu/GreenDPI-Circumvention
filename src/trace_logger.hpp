#pragma once
// trace_logger.hpp — High-throughput rotating microsecond-timestamped disk TRACE logger + GUI ring sink (v4.8.0).
// - Automatic 10 MB log rotation (.log -> .log.1 -> .log.2) prevents unbounded disk growth on 24/7 operation.
// - Buffered flushing for TRACE/INFO (flushes every 32 lines or 500ms) and immediate flush for WARNING/ERROR
//   eliminates synchronous disk-I/O stalls on the packet hot path.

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

inline LogLevel parse_log_level(const std::string& s) {
    if (s == "trace" || s == "TRACE") return LogLevel::Trace;
    if (s == "warning" || s == "WARNING" || s == "warn") return LogLevel::Warning;
    if (s == "error" || s == "ERROR") return LogLevel::Error;
    return LogLevel::Info;
}

class TraceLogger {
public:
    using GuiCallback = std::function<void(LogLevel, const std::string&)>;
    static constexpr uint64_t MAX_LOG_BYTES = 10ULL * 1024ULL * 1024ULL;  // 10 MB rotation cap

    static TraceLogger& instance() {
        static TraceLogger inst;
        return inst;
    }

    ~TraceLogger() {
        std::lock_guard<std::mutex> lk(mu_);
        if (file_.is_open()) {
            file_.flush();
            file_.close();
        }
    }

    void init(const std::filesystem::path& log_dir, const std::string& filename = "sing_green_router_trace.log") {
        std::lock_guard<std::mutex> lk(mu_);
        std::error_code ec;
        std::filesystem::create_directories(log_dir, ec);
        log_path_ = log_dir / filename;
        if (file_.is_open()) {
            file_.flush();
            file_.close();
        }
        rotate_if_needed_locked();
        file_.open(log_path_, std::ios::out | std::ios::app | std::ios::binary);
        written_bytes_ = std::filesystem::is_regular_file(log_path_, ec) ? std::filesystem::file_size(log_path_, ec) : 0;
        last_flush_ = std::chrono::steady_clock::now();
    }

    void set_min_level(LogLevel lv) { min_level_.store(static_cast<int>(lv), std::memory_order_relaxed); }
    LogLevel min_level() const { return static_cast<LogLevel>(min_level_.load(std::memory_order_relaxed)); }

    void set_gui_callback(GuiCallback cb) {
        std::lock_guard<std::mutex> lk(mu_);
        gui_cb_ = std::move(cb);
    }

    std::filesystem::path log_path() const {
        std::lock_guard<std::mutex> lk(mu_);
        return log_path_;
    }

    void flush() {
        std::lock_guard<std::mutex> lk(mu_);
        if (file_.is_open()) {
            file_.flush();
            unflushed_lines_ = 0;
            last_flush_ = std::chrono::steady_clock::now();
        }
    }

    void log(LogLevel lv, const std::string& comp, const std::string& msg) {
        if (static_cast<int>(lv) < min_level_.load(std::memory_order_relaxed)) return;
        std::string line = format_line(lv, comp, msg);
        GuiCallback cb;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (file_.is_open()) {
                file_.write(line.data(), static_cast<std::streamsize>(line.size()));
                file_.write("\r\n", 2);
                written_bytes_ += line.size() + 2;
                ++unflushed_lines_;

                auto now = std::chrono::steady_clock::now();
                bool force_flush = (lv >= LogLevel::Warning) ||
                                   (unflushed_lines_ >= 32) ||
                                   (std::chrono::duration_cast<std::chrono::milliseconds>(now - last_flush_).count() >= 500);
                if (force_flush) {
                    file_.flush();
                    unflushed_lines_ = 0;
                    last_flush_ = now;
                }
                if (written_bytes_ >= MAX_LOG_BYTES) {
                    file_.flush();
                    file_.close();
                    rotate_if_needed_locked();
                    file_.open(log_path_, std::ios::out | std::ios::app | std::ios::binary);
                    written_bytes_ = 0;
                    unflushed_lines_ = 0;
                }
            }
            cb = gui_cb_;
        }
        if (cb) cb(lv, line);
    }

    void trace_io(const std::string& comp, uint64_t conn_id, const std::string& dir,
                  size_t bytes, const std::string& meta, const uint8_t* data, size_t data_len) {
        if (static_cast<int>(LogLevel::Trace) < min_level_.load(std::memory_order_relaxed)) return;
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
    void rotate_if_needed_locked() {
        std::error_code ec;
        if (log_path_.empty() || !std::filesystem::is_regular_file(log_path_, ec)) return;
        if (std::filesystem::file_size(log_path_, ec) < MAX_LOG_BYTES) return;
        auto p1 = std::filesystem::path(log_path_.string() + ".1");
        auto p2 = std::filesystem::path(log_path_.string() + ".2");
        std::filesystem::remove(p2, ec);
        if (std::filesystem::is_regular_file(p1, ec)) std::filesystem::rename(p1, p2, ec);
        std::filesystem::rename(log_path_, p1, ec);
    }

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
    uint64_t written_bytes_ = 0;
    uint32_t unflushed_lines_ = 0;
    std::chrono::steady_clock::time_point last_flush_ = std::chrono::steady_clock::now();
    std::atomic<int> min_level_{static_cast<int>(LogLevel::Trace)};
};

inline void log_trace(const std::string& c, const std::string& m) { TraceLogger::instance().log(LogLevel::Trace, c, m); }
inline void log_info(const std::string& c, const std::string& m)  { TraceLogger::instance().log(LogLevel::Info, c, m); }
inline void log_warn(const std::string& c, const std::string& m)  { TraceLogger::instance().log(LogLevel::Warning, c, m); }
inline void log_err(const std::string& c, const std::string& m)   { TraceLogger::instance().log(LogLevel::Error, c, m); }

}  // namespace sgr
