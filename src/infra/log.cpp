#include "infra/log.hpp"
#include "infra/runtime_config_types.hpp"

#include "common/session.hpp"

#include <moodycamel/concurrentqueue.h>
#include <moodycamel/lightweightsemaphore.h>
#include <zlib.h>

#include <cerrno>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <unistd.h>
#include <array>
#include <cassert>
#include <charconv>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <algorithm>
#include <limits>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <unordered_map>
#include <vector>


namespace infra {

std::atomic<LogLevel> Log::min_level_{LogLevel::INFO};
std::atomic_bool Log::initialized_{false};

namespace {

using namespace std::chrono_literals;

// 获取当前时间戳（微秒，Unix 纪元）
int64_t NowMicros() {
    return std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
}

// 使用系统本地时区转换时间，避免依赖 chrono tzdb 在静态环境中漂移。
std::tm LocalTime(std::time_t timestamp) noexcept {
    std::tm tm{};
    localtime_r(&timestamp, &tm);
    return tm;
}

std::string FormatLocalTime(
    std::chrono::system_clock::time_point tp,
    const char* format) {
    const auto timestamp = std::chrono::system_clock::to_time_t(tp);
    const std::tm tm = LocalTime(timestamp);

    char buffer[64]{};
    const size_t written = std::strftime(buffer, sizeof(buffer), format, &tm);
    return written > 0 ? std::string(buffer, written) : std::string{};
}

enum class LogChannel {
    Error,
    Access
};

struct LogRecord {
    LogChannel channel{LogChannel::Error};
    LogLevel level{LogLevel::INFO};
    int64_t timestamp_us{0};
    std::string message;
    std::string_view source_file;
    std::optional<ConnectionLogContext> connection;
};

struct LogTarget {
    std::string fallback_prefix;
    std::filesystem::path configured_path;
    std::filesystem::path active_path;
    bool failed{false};
    bool close_failure_reported{false};
    std::chrono::seconds retry_delay{1};
    uint64_t discarded{0};
    std::chrono::steady_clock::time_point retry_at{};
};

struct DailyLogSpec {
    std::filesystem::path directory;
    std::string stem;
    std::string extension{".log"};
};

// The writer drains continuously. Keep a bounded burst window without paying
// for 65K preallocated LogRecord slots throughout the process lifetime.
constexpr size_t kAsyncLogQueueCapacity = 8 * 1024;
constexpr size_t kWorkerAccessCapacity = 512;
constexpr size_t kWriterBatchSize = 64;
// Retry delay after a daily rotation fails to open the new files; the old
// files stay active until a retry succeeds.
constexpr auto kRotationRetryDelay = 1s;

std::string_view LevelName(LogLevel level) noexcept {
    switch (level) {
        case LogLevel::TRACE: return "Debug";
        case LogLevel::DEBUG: return "Debug";
        case LogLevel::INFO:  return "Info";
        case LogLevel::WARN:  return "Warning";
        case LogLevel::ERROR: return "Error";
        case LogLevel::NONE:  return "None";
    }
    return "?";
}

void AppendConsoleTimestamp(std::string& out, int64_t timestamp_us) {
    const auto tm = LocalTime(static_cast<std::time_t>(timestamp_us / 1'000'000));
    char buffer[48]{};
    const auto written = std::strftime(
        buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%S%z", &tm);
    if (written == 0) return;
    if (written >= 5 &&
        (buffer[written - 5] == '+' || buffer[written - 5] == '-')) {
        out.append(buffer, written - 2);
        out.push_back(':');
        out.append(buffer + written - 2, 2);
    } else {
        out.append(buffer, written);
    }
}

std::string_view ConsoleLevelName(LogLevel level) noexcept {
    switch (level) {
        case LogLevel::TRACE: return "trace";
        case LogLevel::DEBUG: return "debug";
        case LogLevel::INFO: return "info";
        case LogLevel::WARN: return "warning";
        case LogLevel::ERROR: return "error";
        case LogLevel::NONE: return "none";
    }
    return "unknown";
}

size_t FindPathSegment(std::string_view file, std::string_view name) {
    size_t pos = file.rfind(name);
    while (pos != std::string_view::npos) {
        const bool left_ok =
            pos == 0 || file[pos - 1] == '/' || file[pos - 1] == '\\';
        const auto end = pos + name.size();
        const bool right_ok =
            end == file.size() || file[end] == '/' || file[end] == '\\';
        if (left_ok && right_ok) {
            return pos;
        }
        if (pos == 0) {
            break;
        }
        pos = file.rfind(name, pos - 1);
    }
    return std::string_view::npos;
}

std::string_view AfterMarker(std::string_view file, std::string_view name) {
    const auto pos = FindPathSegment(file, name);
    if (pos == std::string_view::npos) {
        return {};
    }
    auto rest = file.substr(pos + name.size());
    while (!rest.empty() && (rest.front() == '/' || rest.front() == '\\')) {
        rest.remove_prefix(1);
    }
    return rest;
}

std::string ComponentName(std::string_view file) {
    auto relative = AfterMarker(file, "src");
    if (relative.empty()) {
        relative = AfterMarker(file, "include");
    }
    if (relative.empty()) {
        relative = file;
    }

    const auto extension = relative.rfind('.');
    if (extension != std::string_view::npos) {
        relative = relative.substr(0, extension);
    }

    std::string normalized;
    normalized.reserve(relative.size());
    for (const char ch : relative) {
        normalized.push_back(ch == '\\' ? '/' : ch);
    }
    if (normalized.empty()) {
        return "cnode";
    }

    size_t parts = 1;
    for (const char ch : normalized) {
        if (ch == '/') {
            ++parts;
        }
    }
    if (parts >= 3) {
        const auto slash = normalized.rfind('/');
        if (slash != std::string::npos && slash > 0) {
            normalized.resize(slash);
        }
    }
    return normalized;
}

void AppendEscapedLogText(std::string& result, std::string_view text, bool quoted) {
    constexpr char hex[] = "0123456789abcdef";
    if (quoted) result.push_back('"');
    for (const unsigned char ch : text) {
        switch (ch) {
            case '\n': result.append("\\n"); break;
            case '\r': result.append("\\r"); break;
            case '\t': result.append("\\t"); break;
            case '"': result.append(quoted ? "\\\"" : "\""); break;
            case '\\': result.append(quoted ? "\\\\" : "\\"); break;
            default:
                if (ch < 0x20 || ch == 0x7f) {
                    result.append("\\x");
                    result.push_back(hex[ch >> 4]);
                    result.push_back(hex[ch & 0x0f]);
                } else {
                    result.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    if (quoted) result.push_back('"');
}

void AppendConsoleField(std::string& out, std::string_view value) {
    const bool quote = value.empty() || value.find_first_not_of(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./-") !=
        std::string_view::npos;
    AppendEscapedLogText(out, value, quote);
}

void AppendPanelOrigin(std::string& out, std::string_view host) {
    const auto scheme_end = host.find("://");
    if (scheme_end == std::string_view::npos) {
        out.append("\"<invalid host>\"");
        return;
    }
    const auto scheme = host.substr(0, scheme_end);
    if (scheme != "https" && scheme != "http") {
        out.append("\"<invalid host>\"");
        return;
    }
    auto authority = host.substr(scheme_end + 3);
    authority = authority.substr(0, authority.find_first_of("/?#"));
    if (const auto credentials = authority.rfind('@'); credentials != std::string_view::npos) {
        authority.remove_prefix(credentials + 1);
    }
    if (authority.empty() || authority.find_first_of("\r\n\t\\ ") != std::string_view::npos) {
        out.append("\"<invalid host>\"");
        return;
    }
    constexpr char kHex[] = "0123456789abcdef";
    out.push_back('"');
    out.append(scheme);
    out.append("://");
    for (const unsigned char ch : authority) {
        if (ch == '"') {
            out.append("\\\"");
        } else if (ch < 0x20 || ch == 0x7f) {
            out.append("\\x");
            out.push_back(kHex[ch >> 4]);
            out.push_back(kHex[ch & 0x0f]);
        } else {
            out.push_back(static_cast<char>(ch));
        }
    }
    out.push_back('"');
}

std::string FormatConsoleRecord(int64_t timestamp_us,
                                LogLevel level,
                                std::string_view message,
                                const PanelLogContext* panel = nullptr) {
    std::string line;
    line.reserve(65 + message.size() + (panel ? 64 : 0));
    line.append("time=\"");
    AppendConsoleTimestamp(line, timestamp_us);
    line.append("\" level=");
    line.append(ConsoleLevelName(level));
    line.append(" msg=");
    AppendEscapedLogText(line, message, true);
    if (panel) {
        if (!panel->host.empty()) {
            line.append(" Host=");
            AppendPanelOrigin(line, panel->host);
        }
        if (panel->node_id > 0) {
            line.append(" ID=");
            char id_buf[24];
            auto [ptr, ec] = std::to_chars(id_buf, id_buf + sizeof(id_buf), panel->node_id);
            if (ec == std::errc{}) line.append(id_buf, ptr);
        }
        if (!panel->name.empty()) {
            line.append(" Name=");
            AppendConsoleField(line, panel->name);
        }
        if (!panel->type.empty()) {
            line.append(" Type=");
            AppendConsoleField(line, panel->type);
        }
    }
    return line;
}

// Writer-owned formatting state, serialized with the log files it feeds: one
// reusable line buffer and the local-time prefix of the last formatted second.
// A given second always maps to the same local time, so the bytes match a
// fresh strftime for every record.
class RecordFormatter {
public:
    const std::string& Format(const LogRecord& record) {
        line_.clear();
        AppendTimestamp(record.timestamp_us);
        if (record.channel == LogChannel::Access) {
            line_.reserve(line_.size() + 1 + record.message.size());
            line_.push_back(' ');
            AppendEscapedLogText(line_, record.message, false);
            return line_;
        }
        line_.reserve(line_.size() + 64 + record.message.size());
        line_.append(" [").append(LevelName(record.level)).append("] ");
        if (record.connection && record.connection->conn_id != 0) {
            std::format_to(std::back_inserter(line_), "[{}] ", record.connection->conn_id);
        }
        line_.append(CachedComponentName(record.source_file)).append(": ");
        if (record.connection) {
            const auto& context = *record.connection;
            if (!context.inbound_tag.empty()) {
                line_.push_back('[');
                AppendEscapedLogText(line_, context.inbound_tag, false);
                if (!context.outbound_tag.empty() && context.inbound_tag != context.outbound_tag) {
                    line_.append(" -> ");
                    AppendEscapedLogText(line_, context.outbound_tag, false);
                }
                line_.append("] ");
            } else if (!context.outbound_tag.empty()) {
                line_.append("[outbound ");
                AppendEscapedLogText(line_, context.outbound_tag, false);
                line_.append("] ");
            }
            if (context.user_id > 0) {
                std::format_to(std::back_inserter(line_), "user:{} ", context.user_id);
            }
        }
        AppendEscapedLogText(line_, record.message, false);
        return line_;
    }

private:
    // An unformattable second contributes no timestamp at all.
    void AppendTimestamp(int64_t timestamp_us) {
        const auto seconds = timestamp_us / 1'000'000;
        if (!has_cached_second_ || seconds != cached_second_) {
            const auto tm = LocalTime(static_cast<std::time_t>(seconds));
            second_prefix_size_ = std::strftime(
                second_prefix_.data(), second_prefix_.size(), "%Y/%m/%d %H:%M:%S", &tm);
            cached_second_ = seconds;
            has_cached_second_ = true;
        }
        if (second_prefix_size_ == 0) return;
        line_.append(second_prefix_.data(), second_prefix_size_);
        std::format_to(std::back_inserter(line_), ".{:06}", timestamp_us % 1'000'000);
    }

    // source_location::file_name() 指向静态存储，按指针缓存，每个源文件只解析一次。
    std::string_view CachedComponentName(std::string_view file) {
        auto [entry, inserted] = component_names_.try_emplace(file.data());
        if (inserted) entry->second = ComponentName(file);
        return entry->second;
    }

    std::string line_;
    std::unordered_map<const char*, std::string> component_names_;
    std::array<char, 32> second_prefix_{};
    size_t second_prefix_size_ = 0;
    int64_t cached_second_ = 0;
    bool has_cached_second_ = false;
};

std::string DateString(std::chrono::system_clock::time_point now) {
    return FormatLocalTime(now, "%Y-%m-%d");
}

// Next local day boundary; tm_isdst = -1 lets mktime resolve DST changes.
// The writer compares it against the system clock before every batch, so a
// clock step still rotates before the next record is written.
std::chrono::system_clock::time_point NextLocalMidnight(
    std::chrono::system_clock::time_point now) {
    auto tm = LocalTime(std::chrono::system_clock::to_time_t(now));
    tm.tm_mday += 1;
    tm.tm_hour = 0;
    tm.tm_min = 0;
    tm.tm_sec = 0;
    tm.tm_isdst = -1;
    const auto midnight = std::mktime(&tm);
    if (midnight == static_cast<std::time_t>(-1)) {
        return now + kRotationRetryDelay;
    }
    return std::chrono::system_clock::from_time_t(midnight);
}

bool IsDateString(std::string_view value) noexcept {
    if (value.size() != 10) return false;
    for (size_t i = 0; i < value.size(); ++i) {
        if (i == 4 || i == 7) {
            if (value[i] != '-') return false;
            continue;
        }
        if (value[i] < '0' || value[i] > '9') return false;
    }
    return true;
}

int ParseDigits(std::string_view value, size_t offset, size_t length) noexcept {
    int parsed = 0;
    for (size_t i = 0; i < length; ++i) {
        parsed = parsed * 10 + (value[offset + i] - '0');
    }
    return parsed;
}

std::optional<std::chrono::sys_days> ParseDateDays(std::string_view value) {
    if (!IsDateString(value)) return std::nullopt;

    const int year = ParseDigits(value, 0, 4);
    const int month = ParseDigits(value, 5, 2);
    const int day = ParseDigits(value, 8, 2);
    const auto ymd = std::chrono::year{year} /
        std::chrono::month{static_cast<unsigned>(month)} /
        std::chrono::day{static_cast<unsigned>(day)};
    if (!ymd.ok()) return std::nullopt;
    return std::chrono::sys_days{ymd};
}

std::optional<int64_t> DateAgeDays(std::string_view file_date,
                                   std::string_view today) {
    const auto file_days = ParseDateDays(file_date);
    const auto today_days = ParseDateDays(today);
    if (!file_days || !today_days) return std::nullopt;
    return (*today_days - *file_days).count();
}

void EnsureParentDirectory(const std::filesystem::path& path) {
    if (auto parent = path.parent_path(); !parent.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(parent, ec);
    }
}

bool RemovePath(const std::filesystem::path& path) {
    std::error_code ec;
    std::filesystem::remove(path, ec);
    return !ec;
}

bool GzipFile(const std::filesystem::path& src) {
    auto dst = src;
    dst += ".gz";

    std::ifstream in(src, std::ios::binary);
    if (!in) return false;

    std::error_code ec;
    std::filesystem::remove(dst, ec);
    if (ec) return false;

    gzFile gz = gzopen(dst.string().c_str(), "wb6");
    if (!gz) return false;

    auto fail = [&]() {
        gzclose(gz);
        RemovePath(dst);
        return false;
    };

    std::array<char, 64 * 1024> buf{};
    while (in.read(buf.data(), static_cast<std::streamsize>(buf.size())) ||
           in.gcount() > 0) {
        const auto count = in.gcount();
        if (count <= 0) continue;
        const int written = gzwrite(gz, buf.data(), static_cast<unsigned>(count));
        if (written != static_cast<int>(count)) {
            return fail();
        }
    }

    if (in.bad()) return fail();

    const int close_result = gzclose(gz);
    gz = nullptr;
    if (close_result != Z_OK) {
        RemovePath(dst);
        return false;
    }

    in.close();
    if (!RemovePath(src)) {
        return false;
    }
    return true;
}

std::string LogStem(const std::filesystem::path& configured_path,
                    std::string_view fallback_prefix) {
    if (configured_path.empty()) {
        return std::string(fallback_prefix);
    }

    auto path_for_stem = configured_path;
    if (path_for_stem.extension() == ".gz") {
        path_for_stem = path_for_stem.stem();
    }

    auto stem = path_for_stem.stem().string();
    if (stem.empty()) {
        stem = std::string(fallback_prefix);
    }
    return stem;
}

std::string LogExtension(const std::filesystem::path& configured_path) {
    if (configured_path.empty()) {
        return ".log";
    }

    auto path_for_extension = configured_path;
    if (path_for_extension.extension() == ".gz") {
        path_for_extension = path_for_extension.stem();
    }

    auto extension = path_for_extension.extension().string();
    return extension.empty() ? ".log" : extension;
}

std::filesystem::path ResolveConfiguredLogPath(
    const std::filesystem::path& log_dir,
    const std::filesystem::path& configured_path,
    std::string_view fallback_prefix) {
    std::filesystem::path path = configured_path.empty()
        ? std::filesystem::path(std::format("{}.log", fallback_prefix))
        : configured_path;
    if (path.is_absolute()) {
        return path;
    }
    return log_dir / path;
}

DailyLogSpec MakeDailySpec(const std::filesystem::path& log_dir,
                           const std::filesystem::path& configured_path,
                           std::string_view fallback_prefix) {
    const auto resolved_path =
        ResolveConfiguredLogPath(log_dir, configured_path, fallback_prefix);
    DailyLogSpec spec;
    spec.directory = resolved_path.parent_path();
    spec.stem = LogStem(resolved_path, fallback_prefix);
    spec.extension = LogExtension(resolved_path);
    return spec;
}

std::filesystem::path MakeDailyLogPath(const DailyLogSpec& spec,
                                       std::string_view date) {
    const auto filename = std::format("{}_{}{}", spec.stem, date, spec.extension);
    if (spec.directory.empty()) {
        return std::filesystem::path(filename);
    }
    return spec.directory / filename;
}

std::filesystem::path ResolveLogPath(
    const std::filesystem::path& log_dir,
    const std::filesystem::path& configured_path,
    std::string_view fallback_prefix,
    bool rotate_daily,
    std::string_view date) {
    if (!rotate_daily) {
        return ResolveConfiguredLogPath(log_dir, configured_path, fallback_prefix);
    }
    return MakeDailyLogPath(
        MakeDailySpec(log_dir, configured_path, fallback_prefix), date);
}

std::optional<std::string> ExtractDailyDate(std::string_view filename,
                                            const DailyLogSpec& spec) {
    const std::string prefix = spec.stem + "_";
    if (!filename.starts_with(prefix)) return std::nullopt;

    const std::string plain_suffix = spec.extension;
    const std::string gzip_suffix = spec.extension + ".gz";
    std::string_view date;

    if (filename.ends_with(gzip_suffix)) {
        if (filename.size() - prefix.size() < gzip_suffix.size()) {
            return std::nullopt;
        }
        date = filename.substr(
            prefix.size(), filename.size() - prefix.size() - gzip_suffix.size());
    } else if (filename.ends_with(plain_suffix)) {
        if (filename.size() - prefix.size() < plain_suffix.size()) {
            return std::nullopt;
        }
        date = filename.substr(
            prefix.size(), filename.size() - prefix.size() - plain_suffix.size());
    } else {
        return std::nullopt;
    }

    if (!IsDateString(date)) return std::nullopt;
    return std::string(date);
}

// Console owns separate nonblocking open descriptions: setting O_NONBLOCK on
// dup(stdout) would also change the caller's descriptor. Linux is the supported
// runtime; /proc/self/fd reopens pipes and terminals without that side effect.
// Pipe records are at most PIPE_BUF, hence a full pipe loses a whole record,
// never a prefix. No console write or join waits for a reader.
class AsyncConsole {
    static constexpr size_t kCapacity = 256;
    static constexpr size_t kMaxRecordBytes = 4096;
    struct Record {
        std::string line;
        bool error{false};
    };
    struct Output {
        int fd{-1};
        dev_t device{};
        ino_t inode{};
        size_t atomic_limit{kMaxRecordBytes};
        bool failed{false};
        bool partial_write{false};
        bool socket{false};
    };

public:
    AsyncConsole() : queue_(kCapacity) {}
    ~AsyncConsole() { Stop(); }

    void Start() {
        if (running_.load(std::memory_order_acquire)) return;
        pending_.store(0, std::memory_order_relaxed);
        dropped_.store(0, std::memory_order_relaxed);
        unreported_drops_ = 0;
        Open(stdout_, STDOUT_FILENO);
        Open(stderr_, STDERR_FILENO);
        // stdout/stderr frequently alias the same journald socket. A partial
        // record retires the underlying sink, not just the logical channel:
        // a diagnostic must never be appended through the other descriptor.
        error_output_ = SameSink(stdout_, stderr_) ? &stdout_ : &stderr_;
        running_.store(true, std::memory_order_release);
        try {
            writer_ = std::thread([this] { Run(); });
        } catch (...) {
            running_.store(false, std::memory_order_release);
            Close();
            throw;
        }
        accepting_.store(true, std::memory_order_release);
    }

    void Stop() {
        accepting_.store(false, std::memory_order_seq_cst);
        auto producers = producers_.load(std::memory_order_seq_cst);
        while (producers != 0) {
            producers_.wait(producers, std::memory_order_seq_cst);
            producers = producers_.load(std::memory_order_seq_cst);
        }
        running_.store(false, std::memory_order_seq_cst);
        wakeup_.signal();
        if (writer_.joinable()) writer_.join();
        if (stdout_.fd >= 0 || stderr_.fd >= 0) {
            auto next_report = std::chrono::steady_clock::time_point{};
            DrainAvailable();
            ReportDrops(next_report, true);
        }
        Close();
    }

    void Enqueue(std::string line, bool error) {
        line.push_back('\n');
        {
            producers_.fetch_add(1, std::memory_order_seq_cst);
            struct ReleaseProducer {
                std::atomic<size_t>& count;
                ~ReleaseProducer() {
                    if (count.fetch_sub(1, std::memory_order_acq_rel) == 1) count.notify_all();
                }
            } release{producers_};
            if (accepting_.load(std::memory_order_seq_cst)) {
                if (line.size() > kMaxRecordBytes) {
                    dropped_.fetch_add(1, std::memory_order_relaxed);
                    RingConsole();
                    return;
                }
                const auto previous = pending_.fetch_add(1, std::memory_order_acq_rel);
                if (previous >= kCapacity || !queue_.enqueue(Record{std::move(line), error})) {
                    pending_.fetch_sub(1, std::memory_order_acq_rel);
                    dropped_.fetch_add(1, std::memory_order_relaxed);
                }
                RingConsole();
                return;
            }
        }
        // Startup/after-shutdown failures still have a bounded diagnostic
        // path even when the logging threads were never started.
        Output output;
        Open(output, error ? STDERR_FILENO : STDOUT_FILENO);
        const auto written = Send(output, line);
        if (!written) Emergency("console startup write-failure: record dropped", output);
        if (output.fd >= 0) ::close(output.fd);
    }

private:
    static bool SameSink(const Output& left, const Output& right) {
        return left.fd >= 0 && right.fd >= 0 &&
               left.device == right.device && left.inode == right.inode;
    }

    static void Open(Output& output, int fd) {
        output = Output{};
        struct stat status{};
        if (::fstat(fd, &status) != 0) return;
        output.device = status.st_dev;
        output.inode = status.st_ino;
        output.socket = S_ISSOCK(status.st_mode);
        if (output.socket || S_ISREG(status.st_mode)) {
            // MSG_DONTWAIT preserves socket flags. Regular files must share
            // the caller's offset so direct emergency writes cannot overwrite
            // console records; O_NONBLOCK does not make file I/O asynchronous.
            output.fd = ::fcntl(fd, F_DUPFD_CLOEXEC, 3);
        } else {
            const auto path = std::format("/proc/self/fd/{}", fd);
            output.fd = ::open(path.c_str(), O_WRONLY | O_APPEND | O_NONBLOCK | O_CLOEXEC);
        }
        if (output.fd < 0) return;
        if (S_ISFIFO(status.st_mode)) {
            const auto limit = ::fpathconf(output.fd, _PC_PIPE_BUF);
            if (limit > 0) output.atomic_limit =
                std::min(kMaxRecordBytes, static_cast<size_t>(limit));
        }
    }

    static bool Send(Output& output, std::string_view line, bool sigpipe_blocked = false) {
        if (output.fd < 0 || output.failed || line.size() > output.atomic_limit) return false;
        if (output.socket) {
            const auto count = ::send(output.fd, line.data(), line.size(),
                                      MSG_DONTWAIT | MSG_NOSIGNAL);
            if (count == static_cast<ssize_t>(line.size())) return true;
            output.partial_write = count > 0;
            if (count > 0 || (count < 0 && errno != EAGAIN &&
                             errno != EWOULDBLOCK && errno != EINTR)) {
                output.failed = true;
            }
            return false;
        }
        sigset_t signals, previous, pending;
        if (!sigpipe_blocked) {
            sigemptyset(&signals);
            sigaddset(&signals, SIGPIPE);
            if (pthread_sigmask(SIG_BLOCK, &signals, &previous) != 0) return false;
            sigpending(&pending);
        }
        const auto count = ::write(output.fd, line.data(), line.size());
        const auto error = errno;
        if (count < 0 && error == EPIPE) {
            if (sigpipe_blocked) {
                sigemptyset(&signals);
                sigaddset(&signals, SIGPIPE);
                timespec timeout{};
                sigtimedwait(&signals, nullptr, &timeout);
            } else if (!sigismember(&pending, SIGPIPE)) {
                timespec timeout{};
                sigtimedwait(&signals, nullptr, &timeout);
            }
        }
        if (!sigpipe_blocked) {
            pthread_sigmask(SIG_SETMASK, &previous, nullptr);
        }
        if (count == static_cast<ssize_t>(line.size())) return true;
        if (count > 0) {
            // Non-pipe targets may accept a prefix. Retire the sink rather than
            // concatenate a later record onto it; report the truncation on the
            // independent diagnostic output.
            output.failed = true;
            output.partial_write = true;
        } else if (count < 0 && error != EAGAIN && error != EWOULDBLOCK && error != EINTR) {
            output.failed = true;
        }
        return false;
    }

    static void Emergency(std::string_view text, const Output& failed_output) {
        Output output;
        Open(output, STDERR_FILENO);
        if (failed_output.partial_write && SameSink(output, failed_output)) {
            ::close(output.fd);
            return;
        }
        if (output.fd >= 0) {
            Send(output, FormatConsoleRecord(NowMicros(), LogLevel::ERROR, text) + '\n');
            ::close(output.fd);
        }
    }

    void DrainAvailable(bool sigpipe_blocked = false) {
        Record record;
        while (queue_.try_dequeue(record)) {
            pending_.fetch_sub(1, std::memory_order_release);
            auto& output = record.error ? *error_output_ : stdout_;
            if (!Send(output, record.line, sigpipe_blocked)) {
                dropped_.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }

    void ReportDrops(std::chrono::steady_clock::time_point& next_report, bool force, bool sigpipe_blocked = false) {
        const auto dropped = dropped_.exchange(0, std::memory_order_acq_rel);
        unreported_drops_ += dropped;
        const auto now = std::chrono::steady_clock::now();
        if (unreported_drops_ != 0 && (force || now >= next_report)) {
            next_report = now + 1s;
            const auto message = std::format(
                "console queue/write-failure dropped {} records; stdout_failed={} stderr_failed={} stdout_partial_record={} stderr_partial_record={}",
                unreported_drops_, stdout_.failed, error_output_->failed,
                stdout_.partial_write, error_output_->partial_write);
            auto line = FormatConsoleRecord(NowMicros(), LogLevel::WARN, message) + '\n';
            if (Send(*error_output_, line, sigpipe_blocked)) unreported_drops_ = 0;
        }
    }

    void RingConsole() noexcept {
        std::atomic_thread_fence(std::memory_order_seq_cst);
        if (armed_.load(std::memory_order_relaxed) &&
            armed_.exchange(false, std::memory_order_acq_rel)) {
            wakeup_.signal();
        }
    }

    void Run() {
        sigset_t sigpipe_mask;
        sigemptyset(&sigpipe_mask);
        sigaddset(&sigpipe_mask, SIGPIPE);
        const bool sigpipe_blocked = (pthread_sigmask(SIG_BLOCK, &sigpipe_mask, nullptr) == 0);
        auto next_report = std::chrono::steady_clock::time_point{};
        constexpr auto max_wakeups =
            std::numeric_limits<moodycamel::LightweightSemaphore::ssize_t>::max();
        while (running_.load(std::memory_order_acquire)) {
            wakeup_.tryWaitMany(max_wakeups);
            DrainAvailable(sigpipe_blocked);
            ReportDrops(next_report, !running_.load(std::memory_order_acquire), sigpipe_blocked);
            if (!running_.load(std::memory_order_acquire)) break;
            armed_.store(true, std::memory_order_seq_cst);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            if (!running_.load(std::memory_order_acquire) ||
                pending_.load(std::memory_order_acquire) != 0) {
                armed_.store(false, std::memory_order_relaxed);
                continue;
            }
            std::int64_t wait_us = -1;
            if (unreported_drops_ > 0 || dropped_.load(std::memory_order_relaxed) > 0) {
                const auto remaining = next_report - std::chrono::steady_clock::now();
                wait_us = remaining <= std::chrono::steady_clock::duration::zero()
                    ? 0
                    : std::chrono::ceil<std::chrono::microseconds>(remaining).count();
            }
            wakeup_.waitMany(max_wakeups, wait_us);
        }
        DrainAvailable(sigpipe_blocked);
        ReportDrops(next_report, true, sigpipe_blocked);
    }

    void Close() {
        if (stdout_.fd >= 0) ::close(std::exchange(stdout_.fd, -1));
        if (stderr_.fd >= 0) ::close(std::exchange(stderr_.fd, -1));
        dropped_.store(0, std::memory_order_relaxed);
        unreported_drops_ = 0;
    }

    moodycamel::ConcurrentQueue<Record> queue_;
    moodycamel::LightweightSemaphore wakeup_{0, 0};
    std::atomic_bool accepting_{false};
    std::atomic_bool running_{false};
    std::atomic_bool armed_{true};
    std::atomic<size_t> pending_{0};
    std::atomic<size_t> producers_{0};
    std::atomic<uint64_t> dropped_{0};
    uint64_t unreported_drops_{0};
    Output stdout_;
    Output stderr_;
    Output* error_output_{&stderr_};
    std::thread writer_;
};

AsyncConsole g_console;

void WriteStderrFallback(LogLevel level, std::string_view msg) {
    g_console.Enqueue(FormatConsoleRecord(NowMicros(), level, msg), true);
}

class WorkerAccessLog {
public:
    void Enqueue(std::string& message, moodycamel::LightweightSemaphore& wakeup) noexcept {
        const size_t tail = producer_.next;
        if ((tail - producer_.cached_head) / kIndexStep == kWorkerAccessCapacity)
            producer_.cached_head = consumer_.head.load(std::memory_order_acquire);
        if ((tail - producer_.cached_head) / kIndexStep == kWorkerAccessCapacity) {
            producer_.dropped.store(
                producer_.dropped.load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);
        } else {
            auto& slot = Slot(tail);
            slot.timestamp_us = NowMicros();
            slot.message.swap(message);
            producer_.next = tail + kIndexStep;
        }
        // Publish the new tail (or a drop) and consume the doorbell in one
        // shard-local operation. Only the first producer operation after
        // arming signals the shared writer.
        if (producer_.tail.exchange(producer_.next, std::memory_order_release) & kWakeWriter)
            wakeup.signal();
    }

    size_t DequeueBatch(std::span<LogRecord> batch) noexcept {
        const size_t head = consumer_.head.load(std::memory_order_relaxed);
        const size_t tail = producer_.tail.load(std::memory_order_acquire) & ~kWakeWriter;
        const size_t count = std::min((tail - head) / kIndexStep, batch.size());
        for (size_t i = 0; i < count; ++i) {
            auto& slot = Slot(head + i * kIndexStep);
            auto& record = batch[i];
            record.channel = LogChannel::Access;
            record.timestamp_us = slot.timestamp_us;
            record.message.swap(slot.message);
        }
        // Return the slots together, before formatting or writing the batch.
        if (count != 0)
            consumer_.head.store(head + count * kIndexStep, std::memory_order_release);
        return count;
    }

    bool ArmWhenEmpty() noexcept {
        const size_t head = consumer_.head.load(std::memory_order_relaxed);
        const size_t tail = producer_.tail.load(std::memory_order_acquire);
        if ((tail & ~kWakeWriter) != head) return false;
        if (tail & kWakeWriter) return true;
        // A racing publish is either visible in the same RMW that arms the
        // shard, or observes the arm and wakes the writer. Neither can miss it.
        return (producer_.tail.fetch_or(kWakeWriter, std::memory_order_acquire) &
                ~kWakeWriter) == head;
    }

    uint64_t TakeDrops() noexcept {
        const auto dropped = producer_.dropped.load(std::memory_order_relaxed);
        return dropped - std::exchange(consumer_.reported_drops, dropped);
    }

private:
    // The low bit is the writer's doorbell, not part of the index. Unsigned
    // subtraction remains valid at wraparound because the ring is bounded.
    static constexpr size_t kWakeWriter = 1;
    static constexpr size_t kIndexStep = 2;
    static_assert(std::atomic<size_t>::is_always_lock_free);
    static_assert(std::atomic<uint64_t>::is_always_lock_free);
    static_assert((kWorkerAccessCapacity & (kWorkerAccessCapacity - 1)) == 0);

    struct alignas(64) ProducerSide {
        std::atomic<size_t> tail{0};
        std::atomic<uint64_t> dropped{0};
        size_t next = 0;
        size_t cached_head = 0;
    } producer_;
    struct alignas(64) ConsumerSide {
        std::atomic<size_t> head{0};
        uint64_t reported_drops = 0;
    } consumer_;

    struct AccessRecord {
        int64_t timestamp_us{0};
        std::string message;
    };
    AccessRecord& Slot(size_t index) noexcept {
        return slots_[(index / kIndexStep) & (kWorkerAccessCapacity - 1)];
    }
    std::array<AccessRecord, kWorkerAccessCapacity> slots_;
};

thread_local WorkerAccessLog* worker_access_log = nullptr;

class AsyncLogBackend {
public:
    AsyncLogBackend() : queue_(0) {}

    ~AsyncLogBackend() {
        Stop();
    }

    AsyncLogBackend(const AsyncLogBackend&) = delete;
    AsyncLogBackend& operator=(const AsyncLogBackend&) = delete;

    [[nodiscard]] bool Start(const std::filesystem::path& log_dir,
                             const std::filesystem::path& error_path,
                             const std::filesystem::path& access_path,
                             uint16_t max_days,
                             bool rotate_daily,
                             bool gzip_enabled,
                             size_t worker_count) {
        Stop();

        log_dir_ = log_dir;
        max_days_ = max_days;
        rotate_daily_ = rotate_daily;
        gzip_enabled_ = gzip_enabled;
        const auto now = std::chrono::system_clock::now();
        current_date_ = DateString(now);
        next_rotation_at_ = NextLocalMidnight(now);
        pending_.store(0, std::memory_order_relaxed);
        dropped_.store(0, std::memory_order_relaxed);
        pending_drops_ = 0;
        next_drop_report_ = {};
        flush_requested_.store(false, std::memory_order_relaxed);
        error_target_ = LogTarget{
            .fallback_prefix = "error",
            .configured_path = error_path,
            .active_path = {},
        };
        access_target_ = LogTarget{
            .fallback_prefix = "access",
            .configured_path = access_path,
            .active_path = {},
        };
        error_target_.discarded = 0;
        access_target_.discarded = 0;

        const auto resolved_error_path = ResolveTargetPath(error_target_, current_date_);
        const auto resolved_access_path = ResolveTargetPath(access_target_, current_date_);
        if (resolved_error_path.lexically_normal() ==
            resolved_access_path.lexically_normal()) {
            return false;
        }
        if (!OpenFiles(resolved_error_path, resolved_access_path)) {
            CloseFiles();
            return false;
        }

        worker_access_logs_ = std::vector<WorkerAccessLog>(worker_count);
        running_.store(true, std::memory_order_release);
        try {
            if (rotate_daily_) {
                StartMaintenance();
            }
            writer_ = std::thread([this] { Run(); });
        } catch (...) {
            running_.store(false, std::memory_order_release);
            StopMaintenance();
            CloseFiles();
            throw;
        }
        accepting_.store(true, std::memory_order_release);
        if (rotate_daily_) {
            EnqueueMaintenance(MakeMaintenanceTask({}, {}));
        }
        return true;
    }

    void Stop() {
        accepting_.store(false, std::memory_order_seq_cst);
        auto producers = producers_.load(std::memory_order_seq_cst);
        while (producers != 0) {
            producers_.wait(producers, std::memory_order_seq_cst);
            producers = producers_.load(std::memory_order_seq_cst);
        }
        if (running_.exchange(false, std::memory_order_seq_cst)) {
            writer_wakeup_.signal();
        }
        if (writer_.joinable()) {
            writer_.join();
        }
        StopMaintenance();
        // The owner has joined all Workers; the file writer drained both
        // backends before it exited, and no shard remains bound to a thread.
        worker_access_logs_ = std::vector<WorkerAccessLog>{};
        CloseFiles();
    }

    [[nodiscard]] WorkerAccessLog* WorkerShard(size_t worker_id) noexcept {
        if (worker_access_logs_.empty()) return nullptr;
        assert(worker_id < worker_access_logs_.size());
        return &worker_access_logs_[worker_id];
    }

    void EnqueueWorkerAccess(WorkerAccessLog& shard, std::string& message) noexcept {
        shard.Enqueue(message, writer_wakeup_);
    }

    void Enqueue(LogRecord record) {
        producers_.fetch_add(1, std::memory_order_seq_cst);
        struct ReleaseProducer {
            std::atomic<size_t>& count;
            ~ReleaseProducer() {
                if (count.fetch_sub(1, std::memory_order_acq_rel) == 1) count.notify_all();
            }
        } release{producers_};
        if (!accepting_.load(std::memory_order_seq_cst)) return;

        if (pending_.fetch_add(1, std::memory_order_acq_rel) >= kAsyncLogQueueCapacity ||
            !queue_.enqueue(std::move(record))) {
            pending_.fetch_sub(1, std::memory_order_acq_rel);
            dropped_.fetch_add(1, std::memory_order_relaxed);
            RingWriter();
            return;
        }
        RingWriter();
    }

    void RequestFlush() {
        flush_requested_.store(true, std::memory_order_release);
        RingWriter();
    }

    const std::filesystem::path& ErrorPath() const noexcept {
        return error_target_.active_path;
    }

    const std::filesystem::path& AccessPath() const noexcept {
        return access_target_.active_path;
    }

private:
    std::array<DailyLogSpec, 2> DailySpecs() const {
        return {
            MakeDailySpec(
                log_dir_, error_target_.configured_path, error_target_.fallback_prefix),
            MakeDailySpec(
                log_dir_, access_target_.configured_path, access_target_.fallback_prefix),
        };
    }

    std::filesystem::path ResolveTargetPath(
        const LogTarget& target,
        std::string_view date) const {
        return ResolveLogPath(
            log_dir_, target.configured_path, target.fallback_prefix, rotate_daily_, date);
    }

    [[nodiscard]] bool OpenFiles(const std::filesystem::path& error_path,
                                 const std::filesystem::path& access_path) {
        EnsureParentDirectory(error_path);
        EnsureParentDirectory(access_path);

        std::ofstream error_file(error_path, std::ios::out | std::ios::app);
        std::ofstream access_file(access_path, std::ios::out | std::ios::app);
        if (!error_file || !access_file) {
            return false;
        }

        error_file_ = std::move(error_file);
        access_file_ = std::move(access_file);
        error_target_.active_path = error_path;
        access_target_.active_path = access_path;
        error_target_.failed = false;
        access_target_.failed = false;
        return true;
    }

    void RingWriter() noexcept {
        std::atomic_thread_fence(std::memory_order_seq_cst);
        if (control_armed_.load(std::memory_order_relaxed) &&
            control_armed_.exchange(false, std::memory_order_acq_rel)) {
            writer_wakeup_.signal();
        }
    }

    void Run() {
        constexpr auto max_wakeups =
            std::numeric_limits<moodycamel::LightweightSemaphore::ssize_t>::max();
        std::array<LogRecord, kWriterBatchSize> batch;
        bool flush = false;
        while (running_.load(std::memory_order_acquire)) {
            // Clear older notifications before polling; a control record or
            // flush request racing with the poll leaves a fresh notification.
            writer_wakeup_.tryWaitMany(max_wakeups);
            flush |= flush_requested_.exchange(false, std::memory_order_acq_rel);
            MaybeRotate();
            const bool work = DrainBatch(batch);
            const bool shards_idle = !work && ArmWorkerShards();
            ReportDrops();
            if (work) continue;
            if (std::exchange(flush, false)) FlushFiles();
            if (shards_idle && running_.load(std::memory_order_acquire)) {
                control_armed_.store(true, std::memory_order_seq_cst);
                std::atomic_thread_fence(std::memory_order_seq_cst);
                if (!running_.load(std::memory_order_acquire) ||
                    pending_.load(std::memory_order_acquire) != 0 ||
                    flush_requested_.load(std::memory_order_acquire) ||
                    dropped_.load(std::memory_order_acquire) != 0) {
                    control_armed_.store(false, std::memory_order_relaxed);
                    continue;
                }
                writer_wakeup_.waitMany(max_wakeups, IdleWaitMicros());
            }
        }

        while (DrainBatch(batch)) {}
        ReportDrops();
        FlushFiles();
    }

    // Fixed-path logging has no deadline unless rate-limited drop reporting is pending.
    std::int64_t IdleWaitMicros() const {
        std::int64_t wait_us = -1;
        if (rotate_daily_) {
            const auto remaining = next_rotation_at_ - std::chrono::system_clock::now();
            wait_us = remaining <= std::chrono::system_clock::duration::zero()
                ? 0
                : std::chrono::ceil<std::chrono::microseconds>(remaining).count();
        }
        if (pending_drops_ > 0 || dropped_.load(std::memory_order_relaxed) > 0) {
            const auto remaining = next_drop_report_ - std::chrono::steady_clock::now();
            const std::int64_t drop_wait_us =
                remaining <= std::chrono::steady_clock::duration::zero()
                    ? 0
                    : std::chrono::ceil<std::chrono::microseconds>(remaining).count();
            wait_us = wait_us < 0 ? drop_wait_us : std::min(wait_us, drop_wait_us);
        }
        return wait_us;
    }

    void MaybeRotate() {
        if (!rotate_daily_) return;

        const auto now = std::chrono::system_clock::now();
        if (now < next_rotation_at_) return;

        const auto today = DateString(now);
        if (today == current_date_ || RotateToDate(today)) {
            next_rotation_at_ = NextLocalMidnight(now);
        } else {
            next_rotation_at_ = now + kRotationRetryDelay;
        }
    }

    [[nodiscard]] bool RotateToDate(std::string_view date) {
        const auto old_error_path = error_target_.active_path;
        const auto old_access_path = access_target_.active_path;
        const auto new_error_path = ResolveTargetPath(error_target_, date);
        const auto new_access_path = ResolveTargetPath(access_target_, date);

        FlushFiles();
        CloseFiles();

        if (!OpenFiles(new_error_path, new_access_path)) {
            WriteStderrFallback(
                LogLevel::ERROR,
                std::format("log rotation failed date={} access={} error={}",
                            date, new_access_path.string(), new_error_path.string()));
            if (!OpenFiles(old_error_path, old_access_path)) {
                WriteStderrFallback(
                    LogLevel::ERROR,
                    std::format("log reopen failed access={} error={}",
                                old_access_path.string(), old_error_path.string()));
            }
            return false;
        }

        current_date_ = std::string(date);
        WriteBackendLine(
            LogLevel::INFO,
            std::format("logging rotated date={} access={} error={}",
                        date, new_access_path.string(), new_error_path.string()));

        // Offload historical gzip compression and retention sweep off the sole
        // active writer thread so active access-log rings never stall at midnight.
        EnqueueMaintenance(MakeMaintenanceTask(old_error_path, old_access_path));
        return true;
    }

    struct MaintenanceTask {
        std::array<DailyLogSpec, 2> specs;
        std::string current_date;
        std::filesystem::path closed_error_path;
        std::filesystem::path closed_access_path;
        std::filesystem::path active_error_path;
        std::filesystem::path active_access_path;
        uint16_t max_days = 0;
        bool gzip_enabled = false;
    };

    static constexpr size_t kMaxMaintenanceTasks = 8;

    [[nodiscard]] MaintenanceTask MakeMaintenanceTask(
        std::filesystem::path closed_error_path,
        std::filesystem::path closed_access_path) const {
        return MaintenanceTask{
            .specs = DailySpecs(),
            .current_date = current_date_,
            .closed_error_path = std::move(closed_error_path),
            .closed_access_path = std::move(closed_access_path),
            .active_error_path = error_target_.active_path,
            .active_access_path = access_target_.active_path,
            .max_days = max_days_,
            .gzip_enabled = gzip_enabled_,
        };
    }

    void StartMaintenance() {
        std::lock_guard lock(maintenance_mutex_);
        maintenance_stopping_ = false;
        maintenance_running_ = false;
        maintenance_tasks_.clear();
    }

    void StopMaintenance() {
        std::thread to_join;
        {
            std::lock_guard lock(maintenance_mutex_);
            maintenance_stopping_ = true;
            to_join = std::move(maintenance_thread_);
        }
        if (to_join.joinable()) {
            to_join.join();
        }
        std::lock_guard lock(maintenance_mutex_);
        maintenance_running_ = false;
        maintenance_tasks_.clear();
    }

    void EnqueueMaintenance(MaintenanceTask task) noexcept {
        try {
            std::thread finished_previous;
            {
                std::lock_guard lock(maintenance_mutex_);
                if (maintenance_stopping_) return;
                if (maintenance_tasks_.size() >= kMaxMaintenanceTasks) {
                    // Coalesce onto the newest snapshot under repeated rotations.
                    maintenance_tasks_.back() = std::move(task);
                } else {
                    maintenance_tasks_.push_back(std::move(task));
                }
                if (!maintenance_running_) {
                    finished_previous = std::move(maintenance_thread_);
                    maintenance_thread_ = std::thread([this] { RunMaintenance(); });
                    maintenance_running_ = true;
                }
            }
            if (finished_previous.joinable()) {
                finished_previous.join();
            }
        } catch (...) {
            WriteStderrFallback(LogLevel::WARN, "log maintenance enqueue failed");
        }
    }

    void ReportMaintenanceWarning(std::string msg) noexcept {
        if (accepting_.load(std::memory_order_acquire)) {
            Enqueue(LogRecord{
                .channel = LogChannel::Error,
                .level = LogLevel::WARN,
                .timestamp_us = NowMicros(),
                .message = std::move(msg),
                .source_file = "src/infra/log.cpp",
                .connection = std::nullopt,
            });
            return;
        }
        WriteStderrFallback(LogLevel::WARN, msg);
    }

    void RunMaintenance() {
        for (;;) {
            MaintenanceTask task;
            {
                std::lock_guard lock(maintenance_mutex_);
                if (maintenance_stopping_ || maintenance_tasks_.empty()) {
                    maintenance_running_ = false;
                    return;
                }
                task = std::move(maintenance_tasks_.front());
                maintenance_tasks_.pop_front();
            }
            CompressClosedFile(task, task.closed_error_path);
            if (task.closed_access_path != task.closed_error_path) {
                CompressClosedFile(task, task.closed_access_path);
            }
            CleanupManagedFiles(task);
        }
    }

    // Retention and compression sweep over the date-suffixed files of both
    // targets; runs on the dedicated maintenance thread.
    void CleanupManagedFiles(const MaintenanceTask& task) {
        try {
            for (const auto& spec : task.specs) {
                const auto dir = spec.directory.empty()
                    ? std::filesystem::path(".")
                    : spec.directory;
                if (!std::filesystem::exists(dir) ||
                    !std::filesystem::is_directory(dir)) {
                    continue;
                }

                for (const auto& entry : std::filesystem::directory_iterator(dir)) {
                    if (!entry.is_regular_file()) continue;

                    const auto name = entry.path().filename().string();
                    const auto file_date = ExtractDailyDate(name, spec);
                    if (!file_date) continue;

                    if (task.max_days > 0) {
                        const auto age_days = DateAgeDays(*file_date, task.current_date);
                        if (age_days && *age_days > task.max_days) {
                            if (!RemovePath(entry.path())) {
                                ReportMaintenanceWarning(
                                    std::format("log retention remove failed file={}",
                                                entry.path().string()));
                            }
                            continue;
                        }
                    }

                    if (task.gzip_enabled &&
                        *file_date != task.current_date &&
                        name.ends_with(spec.extension) &&
                        !GzipFile(entry.path())) {
                        ReportMaintenanceWarning(
                            std::format("log gzip failed file={}", entry.path().string()));
                    }
                }
            }
        } catch (const std::exception& e) {
            ReportMaintenanceWarning(
                std::format("log cleanup failed error={}", e.what()));
        }
    }

    void CompressClosedFile(const MaintenanceTask& task, const std::filesystem::path& path) {
        if (!task.gzip_enabled || path.empty()) return;
        if (path == task.active_error_path || path == task.active_access_path) return;

        std::error_code ec;
        if (!std::filesystem::is_regular_file(path, ec) || ec) return;

        if (!GzipFile(path)) {
            ReportMaintenanceWarning(
                std::format("log gzip failed file={}", path.string()));
        }
    }

    void WriteBatch(std::span<LogRecord> batch) {
        for (auto& record : batch) {
            WriteRecord(record);
            record = LogRecord{};
        }
    }

    bool DrainBatch(std::span<LogRecord> batch) {
        const size_t control = queue_.try_dequeue_bulk(batch.begin(), batch.size());
        if (control != 0) {
            pending_.fetch_sub(control, std::memory_order_acq_rel);
            WriteBatch(batch.first(control));
        }
        bool work = control != 0;
        for (auto& shard : worker_access_logs_) {
            const size_t count = shard.DequeueBatch(batch);
            if (count != 0) {
                WriteBatch(batch.first(count));
                work = true;
            }
            pending_drops_ += shard.TakeDrops();
        }
        return work;
    }

    bool ArmWorkerShards() {
        bool idle = true;
        for (auto& shard : worker_access_logs_) {
            idle &= shard.ArmWhenEmpty();
            // Recheck after arming: even a producer that dropped a record
            // against a stale head cannot strand its drop count while idle.
            pending_drops_ += shard.TakeDrops();
        }
        return idle;
    }

    void SinkFailure(LogTarget& target, std::string_view operation) {
        if (target.failed) return;
        target.failed = true;
        target.retry_delay = 1s;
        target.retry_at = std::chrono::steady_clock::now() + 1s;
        WriteStderrFallback(LogLevel::ERROR, std::format(
            "log channel={} write-failure operation={} path={}; sink disabled pending recovery",
            target.fallback_prefix, operation, target.active_path.string()));
    }

    // Real records trigger one reopen after an exponentially backed-off
    // deadline (capped at 30s). Never permanently abandon a recoverable disk,
    // poll an idle sink, or write synthetic recovery records to the access log.
    bool Recover(std::ofstream& file, LogTarget& target) {
        if (!running_.load(std::memory_order_acquire) ||
            std::chrono::steady_clock::now() < target.retry_at) return false;
        target.retry_at = std::chrono::steady_clock::now() + target.retry_delay;
        target.retry_delay = std::min(target.retry_delay * 2, 30s);
        CloseFile(file, target);
        file.clear();
        file.open(target.active_path, std::ios::out | std::ios::app);
        return static_cast<bool>(file);
    }

    bool WriteLine(std::ofstream& file, LogTarget& target, const LogRecord& record) {
        const bool recovering = target.failed;
        if (recovering && !Recover(file, target)) {
            ++target.discarded;
            return false;
        }
        if (!file.is_open()) {
            SinkFailure(target, "not-open");
            ++target.discarded;
            return false;
        }
        file << formatter_.Format(record) << '\n';
        if (!file) {
            SinkFailure(target, "write");
            ++target.discarded;
            return false;
        }
        if (recovering || record.level >= LogLevel::WARN) {
            file.flush();
            if (!file) {
                SinkFailure(target, "flush");
                ++target.discarded;
                return false;
            }
        }
        if (recovering) {
            target.failed = false;
            target.close_failure_reported = false;
            WriteStderrFallback(LogLevel::WARN, std::format(
                "log channel={} recovered; discarded={}",
                target.fallback_prefix, target.discarded));
            target.discarded = 0;
        }
        return true;
    }

    void WriteRecord(const LogRecord& record) {
        switch (record.channel) {
            case LogChannel::Error:
                WriteLine(error_file_, error_target_, record);
                break;
            case LogChannel::Access:
                WriteLine(access_file_, access_target_, record);
                break;
        }
    }

    void WriteBackendLine(LogLevel level, std::string msg) {
        LogRecord record{
            .channel = LogChannel::Error,
            .level = level,
            .timestamp_us = NowMicros(),
            .message = std::move(msg),
            .source_file = "src/infra/log.cpp",
            .connection = std::nullopt,
        };
        if (!WriteLine(error_file_, error_target_, record)) {
            WriteStderrFallback(level, record.message);
        }
    }

    void ReportDrops() {
        if (dropped_.load(std::memory_order_relaxed) != 0)
            pending_drops_ += dropped_.exchange(0, std::memory_order_acq_rel);
        if (pending_drops_ == 0) return;
        const auto now = std::chrono::steady_clock::now();
        if (running_.load(std::memory_order_acquire) && now < next_drop_report_) return;
        next_drop_report_ = now + 1s;
        WriteBackendLine(LogLevel::WARN, std::format(
            "log queue dropped {} records", std::exchange(pending_drops_, 0)));
    }

    void FlushFile(std::ofstream& file, LogTarget& target) {
        if (!file.is_open() || target.failed) return;
        file.flush();
        if (!file) SinkFailure(target, "flush");
    }

    void FlushFiles() {
        FlushFile(error_file_, error_target_);
        FlushFile(access_file_, access_target_);
    }

    void CloseFile(std::ofstream& file, LogTarget& target) {
        if (!file.is_open()) return;
        file.clear();
        file.close();
        if (!file && !target.close_failure_reported) {
            target.close_failure_reported = true;
            if (target.failed) {
                WriteStderrFallback(LogLevel::ERROR, std::format(
                    "log channel={} write-failure operation=close path={}",
                    target.fallback_prefix, target.active_path.string()));
            } else {
                SinkFailure(target, "close");
            }
        }
    }

    void CloseFiles() {
        CloseFile(error_file_, error_target_);
        CloseFile(access_file_, access_target_);
        for (auto* target : {&error_target_, &access_target_}) {
            if (target->discarded == 0) continue;
            WriteStderrFallback(LogLevel::WARN, std::format(
                "log channel={} unavailable; discarded {} records",
                target->fallback_prefix, std::exchange(target->discarded, 0)));
        }
    }

    moodycamel::ConcurrentQueue<LogRecord> queue_;
    std::vector<WorkerAccessLog> worker_access_logs_;
    moodycamel::LightweightSemaphore writer_wakeup_{0, 0};
    std::atomic_bool accepting_{false};
    std::atomic_bool running_{false};
    std::atomic_bool control_armed_{true};
    std::atomic_bool flush_requested_{false};
    std::atomic<size_t> pending_{0};
    std::atomic<size_t> producers_{0};
    std::atomic<uint64_t> dropped_{0};
    uint64_t pending_drops_{0};
    std::chrono::steady_clock::time_point next_drop_report_{};
    std::thread writer_;
    std::mutex maintenance_mutex_;
    std::deque<MaintenanceTask> maintenance_tasks_;
    bool maintenance_stopping_{false};
    bool maintenance_running_{false};
    std::thread maintenance_thread_;
    std::filesystem::path log_dir_;
    uint16_t max_days_{15};
    bool rotate_daily_{true};
    bool gzip_enabled_{true};
    std::string current_date_;
    std::chrono::system_clock::time_point next_rotation_at_{};
    LogTarget error_target_{
        .fallback_prefix = "error",
        .configured_path = {},
        .active_path = {},
    };
    LogTarget access_target_{
        .fallback_prefix = "access",
        .configured_path = {},
        .active_path = {},
    };
    std::ofstream error_file_;
    std::ofstream access_file_;
    RecordFormatter formatter_;
};

AsyncLogBackend g_async_log_backend;

}  // namespace

std::optional<LogLevel> ParseLogLevel(std::string_view name) noexcept {
    if (name == "none") return LogLevel::NONE;
    if (name == "trace") return LogLevel::TRACE;
    if (name == "debug") return LogLevel::DEBUG;
    if (name == "info") return LogLevel::INFO;
    if (name == "warning") return LogLevel::WARN;
    if (name == "error") return LogLevel::ERROR;
    return std::nullopt;
}

bool Log::Init(const LogConfig& config, std::size_t worker_count) {
    if (initialized_.load(std::memory_order_acquire)) return true;

    min_level_.store(config.level, std::memory_order_release);

    try {
        g_console.Start();
        if (!g_async_log_backend.Start(
                config.log_dir, config.error_path, config.access_path, config.max_days,
                config.rotate_daily, config.gzip, worker_count)) {
            WriteConsole(LogLevel::ERROR,
                         "Failed to initialize logging > cannot open access/error log files");
            g_console.Stop();
            return false;
        }

        const auto resolved_error_path = g_async_log_backend.ErrorPath();
        const auto resolved_access_path = g_async_log_backend.AccessPath();
        const auto rotation = config.rotate_daily ? "daily" : "fixed";
        const auto compression = (config.rotate_daily && config.gzip) ? "gzip" : "none";

        initialized_.store(true, std::memory_order_release);
        WriteConsole(LogLevel::INFO, std::format(
            "Logging initialized: level {}; access {}; error {}; directory {}; "
            "{} rotation; compression {}; retention {} days",
            ConsoleLevelName(config.level), resolved_access_path.string(), resolved_error_path.string(),
            config.log_dir.string(), rotation, compression, config.max_days));
    } catch (const std::exception& e) {
        WriteConsole(LogLevel::ERROR,
                     std::format("Failed to initialize logging > {}", e.what()));
        g_async_log_backend.Stop();
        initialized_.store(false, std::memory_order_release);
        g_console.Stop();
        return false;
    }

    return true;
}

void Log::Shutdown() {
    initialized_.store(false, std::memory_order_release);
    g_async_log_backend.Stop();
    g_console.Stop();
    min_level_.store(LogLevel::INFO, std::memory_order_release);
}

Log::WorkerAccessScope::WorkerAccessScope(std::size_t worker_id) noexcept {
    assert(worker_access_log == nullptr);
    worker_access_log = g_async_log_backend.WorkerShard(worker_id);
}

Log::WorkerAccessScope::~WorkerAccessScope() {
    worker_access_log = nullptr;
}

void Log::Flush() {
    g_async_log_backend.RequestFlush();
}

void Log::WriteSystem(LogLevel level,
                      std::string message,
                      std::source_location location) {
    if (!ShouldLog(level)) return;
    if (!initialized_.load(std::memory_order_acquire)) {
        if (level >= LogLevel::WARN) {
            WriteStderrFallback(level, message);
        }
        return;
    }

    g_async_log_backend.Enqueue(LogRecord{
        .channel = LogChannel::Error,
        .level = level,
        .timestamp_us = NowMicros(),
        .message = std::move(message),
        .source_file = location.file_name(),
        .connection = std::nullopt,
    });
}

void Log::WriteConnection(LogLevel level,
                          std::string message,
                          std::source_location location) {
    if (!ShouldLog(level)) return;
    if (!initialized_.load(std::memory_order_acquire)) return;

    g_async_log_backend.Enqueue(LogRecord{
        .channel = LogChannel::Error,
        .level = level,
        .timestamp_us = NowMicros(),
        .message = std::move(message),
        .source_file = location.file_name(),
        .connection = std::nullopt,
    });
}

void Log::WriteConnection(LogLevel level,
                          ConnectionLogContext context,
                          std::string message,
                          std::source_location location) {
    if (!ShouldLog(level)) return;
    if (!initialized_.load(std::memory_order_acquire)) return;

    g_async_log_backend.Enqueue(LogRecord{
        .channel = LogChannel::Error,
        .level = level,
        .timestamp_us = NowMicros(),
        .message = std::move(message),
        .source_file = location.file_name(),
        .connection = std::move(context),
    });
}

void Log::WriteConnection(LogLevel level,
                          uint64_t conn_id,
                          std::string message,
                          std::source_location location) {
    if (!ShouldLog(level) || !initialized_.load(std::memory_order_acquire)) {
        return;
    }
    ConnectionLogContext log_context;
    log_context.conn_id = conn_id;
    WriteConnection(level, std::move(log_context), std::move(message), location);
}

void Log::WriteConnection(LogLevel level,
                          const common::Context& ctx,
                          std::string message,
                          std::source_location location) {
    if (!ShouldLog(level) || !initialized_.load(std::memory_order_acquire)) {
        return;
    }
    ConnectionLogContext log_context;
    log_context.conn_id = ctx.conn_id;
    log_context.inbound_tag = std::string(ctx.inbound.tag);
    if (ctx.inbound.user_id > 0) {
        log_context.user_id = ctx.inbound.user_id;
    }
    const std::string_view outbound = ctx.outbound.tag;
    if (outbound != log_context.inbound_tag) {
        log_context.outbound_tag = outbound;
    }
    WriteConnection(level, std::move(log_context), std::move(message), location);
}

void Log::WriteAccess(std::string message) {
    if (auto* shard = worker_access_log) {
        g_async_log_backend.EnqueueWorkerAccess(*shard, message);
        return;
    }
    if (!initialized_.load(std::memory_order_acquire)) return;
    g_async_log_backend.Enqueue(LogRecord{
        .channel = LogChannel::Access,
        .level = LogLevel::INFO,
        .timestamp_us = NowMicros(),
        .message = std::move(message),
        .source_file = {},
        .connection = std::nullopt,
    });
}

void Log::WriteConsole(LogLevel level,
                       std::string message,
                       std::source_location location) {
    // Fatal startup callers use this direct API even with logging disabled;
    // ordinary diagnostic macros perform the configured severity check first.
    if (level != LogLevel::ERROR && !ShouldLog(level)) return;
    if (message.empty()) return;
    const int64_t timestamp_us = NowMicros();
    auto console_line = FormatConsoleRecord(timestamp_us, level, message);
    if (level >= LogLevel::WARN && ShouldLog(level) &&
        initialized_.load(std::memory_order_acquire)) {
        g_async_log_backend.Enqueue(LogRecord{
            .channel = LogChannel::Error,
            .level = level,
            .timestamp_us = timestamp_us,
            .message = std::move(message),
            .source_file = location.file_name(),
            .connection = std::nullopt,
        });
    }
    g_console.Enqueue(std::move(console_line), level == LogLevel::ERROR);
}

void Log::WritePanel(LogLevel level,
                     PanelLogContext context,
                     std::string message,
                     std::source_location location) {
    if (!ShouldLog(level)) return;
    const bool initialized = initialized_.load(std::memory_order_acquire);
    if (level < LogLevel::INFO && !initialized) return;
    const int64_t timestamp_us = NowMicros();
    if ((level < LogLevel::INFO || level >= LogLevel::WARN) && initialized) {
        auto diagnostic = context.node_id > 0
            ? std::format("[{}/{}] {}", context.name, context.node_id, message)
            : std::format("[{}] {}", context.name, message);
        if (!context.host.empty()) {
            diagnostic.append(" Host=");
            AppendPanelOrigin(diagnostic, context.host);
        }
        if (!context.type.empty()) {
            diagnostic.append(" Type=");
            AppendConsoleField(diagnostic, context.type);
        }
        g_async_log_backend.Enqueue(LogRecord{
            .channel = LogChannel::Error,
            .level = level,
            .timestamp_us = timestamp_us,
            .message = std::move(diagnostic),
            .source_file = location.file_name(),
            .connection = std::nullopt,
        });
    }
    if (level < LogLevel::INFO) return;
    g_console.Enqueue(
        FormatConsoleRecord(timestamp_us, level, message, &context),
        level == LogLevel::ERROR);
}

std::filesystem::path Log::ResolveTargetPath(
    const std::filesystem::path& log_dir,
    const std::filesystem::path& configured_path,
    std::string_view fallback_prefix,
    bool rotate_daily,
    std::string_view date) {
    return ResolveLogPath(
        log_dir, configured_path, fallback_prefix, rotate_daily, date).lexically_normal();
}

bool Log::ShouldLog(LogLevel level) noexcept {
    const auto min_level = min_level_.load(std::memory_order_relaxed);
    if (min_level == LogLevel::NONE) return false;
    return level >= min_level;
}

}  // namespace infra

