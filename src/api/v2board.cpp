#include "api/api.hpp"
#include "common/http_headers.hpp"
#include "common/ip_address.hpp"
#include "common/constants.hpp"
#include "infra/config.hpp"
#include "transport/dns_resolver.hpp"
#include "infra/json.hpp"
#include "infra/log.hpp"
#include "panel_wire.hpp"
#include "request_task.hpp"
#include "transport/http1_handshake.hpp"
#include "transport/tcp_stream.hpp"
#include "transport/transport_security.hpp"

#include <asio/co_spawn.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/redirect_error.hpp>
#include <asio/cancel_after.hpp>
#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <format>
#include <stdexcept>
#include <limits>
#include <optional>
#include "common/linear_regex.hpp"
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>
#include <zlib.h>

namespace api {

namespace {

std::string NormalizeV2BoardApiNodeType(std::string_view node_type) {
    auto lowered = common::LowerAscii(node_type);
    if (lowered.empty() || lowered == "vmess") {
        return "v2ray";
    }
    return lowered;
}

constexpr size_t kHttpErrorDetailLimit = 256;

enum class HttpMethod : uint8_t {
    Get,
    Post,
};


std::string CompactLogText(std::string_view text, std::string_view api_key) {
    std::string result;
    result.reserve(text.size() < kHttpErrorDetailLimit ? text.size()
                                                       : kHttpErrorDetailLimit);

    bool truncated = false;
    bool last_space = false;
    for (size_t offset = 0; offset < text.size();) {
        if (result.size() >= kHttpErrorDetailLimit) {
            truncated = true;
            break;
        }
        // Mask before truncating so a key crossing the preview boundary cannot leak.
        if (!api_key.empty() && text.substr(offset).starts_with(api_key)) {
            constexpr std::string_view redacted = "[redacted]";
            if (redacted.size() > kHttpErrorDetailLimit - result.size()) {
                truncated = true;
                break;
            }
            result += redacted;
            offset += api_key.size();
            last_space = false;
            continue;
        }
        char ch = text[offset++];
        const unsigned char uch = static_cast<unsigned char>(ch);
        if (ch == '\r' || ch == '\n' || ch == '\t') {
            ch = ' ';
        } else if (std::iscntrl(uch)) {
            continue;
        }
        if (ch == ' ') {
            if (last_space) continue;
            last_space = true;
        } else {
            last_space = false;
        }
        result.push_back(ch);
    }
    while (!result.empty() && result.back() == ' ') result.pop_back();
    if (truncated) result += "...";
    return result;
}

std::string FormatHttpFailure(const PanelHttpResponse& resp) {
    // Server response bodies can echo request queries, API keys or credentials.
    // Only locally generated transport/parser diagnostics are safe to include.
    const std::string detail = resp.status <= 0 ? CompactLogText(resp.body, {}) : std::string{};

    if (resp.status <= 0) {
        if (!detail.empty()) {
            return std::format(
                "request failed before HTTP response (status {}): {}",
                resp.status, detail);
        }
        return std::format("request failed before HTTP response (status {})",
                           resp.status);
    }

    return std::format("HTTP status {}", resp.status);
}

std::string FormatReportFailure(const PanelHttpResponse& response, std::string_view api_key) {
    auto summary = FormatHttpFailure(response);
    if (response.status > 0) {
        const auto detail = CompactLogText(response.body, api_key);
        if (!detail.empty()) {
            summary.reserve(summary.size() + 2 + detail.size());
            summary.append(": ").append(detail);
        }
    }
    return summary;
}

std::string_view MethodName(HttpMethod method) noexcept {
    switch (method) {
        case HttpMethod::Get: return "GET";
        case HttpMethod::Post: return "POST";
    }
    return "GET";
}

// Guards an AsyncStream during HTTP/1.1 body reading. Any exception, early
// return, cancellation, or explicit close tears down the connection; only
// `ReleaseIfHealthy()` after a complete keep-alive response detaches it.
class PanelBodyLease final : public transport::AsyncStream {
public:
    explicit PanelBodyLease(std::unique_ptr<transport::AsyncStream> conn) noexcept
        : conn_(std::move(conn)) {}
    ~PanelBodyLease() noexcept override { Close(); }

    [[nodiscard]] std::unique_ptr<transport::AsyncStream> ReleaseIfHealthy() noexcept {
        if (!conn_ || failed_ || !conn_->IsOpen()) return nullptr;
        return std::move(conn_);
    }

    net::awaitable<size_t> AsyncRead(net::mutable_buffer buffer) override {
        return conn_->AsyncRead(buffer);
    }
    net::awaitable<common::MultiBuffer> ReadMultiBuffer() override {
        return conn_->ReadMultiBuffer();
    }
    [[nodiscard]] bool TryReadMultiBuffer(common::MultiBuffer& out) noexcept override {
        return conn_ && conn_->TryReadMultiBuffer(out);
    }
    net::awaitable<void> WriteBuffers(std::span<const net::const_buffer> buffers) override {
        return conn_->WriteBuffers(buffers);
    }
    void ShutdownRead() override {
        failed_ = true;
        if (conn_) conn_->ShutdownRead();
    }
    void ShutdownWrite() override {
        failed_ = true;
        if (conn_) conn_->ShutdownWrite();
    }
    net::awaitable<void> AsyncShutdownWrite() override {
        failed_ = true;
        if (conn_) {
            (void)conn_->StartPhaseDeadline(std::chrono::seconds(1));
            try {
                co_await conn_->AsyncShutdownWrite();
            } catch (...) {
                conn_->ClearPhaseDeadline();
                throw;
            }
            conn_->ClearPhaseDeadline();
        }
    }
    void Close() override {
        NotifyClosed();
        if (conn_) {
            conn_->Close();
            conn_.reset();
        }
    }
    void CloseAbortive() override {
        failed_ = true;
        NotifyClosed();
        if (conn_) {
            conn_->CloseAbortive();
            conn_.reset();
        }
    }
    void Cancel() noexcept override {
        failed_ = true;
        NotifyCancellation();
        if (conn_) conn_->Cancel();
    }
    bool IsOpen() const override { return conn_ && conn_->IsOpen(); }

private:
    std::unique_ptr<transport::AsyncStream> conn_;
    bool failed_ = false;
};

struct PanelOriginKey {
    std::string lower_host;
    uint16_t port = 0;
    bool use_ssl = false;
    const transport::SslContext* tls_context = nullptr;

    bool operator==(const PanelOriginKey&) const noexcept = default;
};

struct PanelOriginKeyHash {
    size_t operator()(const PanelOriginKey& key) const noexcept {
        uint64_t h = common::Fnv1a64(key.lower_host);
        h = common::Fnv1a64Step(h, static_cast<uint8_t>(key.port >> 8));
        h = common::Fnv1a64Step(h, static_cast<uint8_t>(key.port & 0xFF));
        h = common::Fnv1a64Step(h, key.use_ssl ? 1 : 0);
        h ^= reinterpret_cast<uintptr_t>(key.tls_context);
        return static_cast<size_t>(common::Mix64(h));
    }
};

// Bounded single-threaded (main_ctx) HTTP/1.1 keep-alive idle pool shared by
// all APIClient node instances targeting the same panel origin + TLS context.
class PanelOriginPool final {
public:
    static constexpr size_t kMaxIdleConnections = 4;
    static constexpr auto kMaxIdleAge = std::chrono::seconds(55);

    PanelOriginPool() = default;
    ~PanelOriginPool() { Shutdown(); }
    PanelOriginPool(const PanelOriginPool&) = delete;
    PanelOriginPool& operator=(const PanelOriginPool&) = delete;

    [[nodiscard]] std::unique_ptr<transport::AsyncStream> TakeIdle() noexcept {
        if (shutting_down_) return nullptr;
        const auto now = std::chrono::steady_clock::now();
        PruneExpired(now);
        while (!idle_.empty()) {
            auto conn = std::move(idle_.back().conn);
            idle_.pop_back();
            if (conn && conn->IsCleanForIdlePool()) {
                return conn;
            }
            if (conn) conn->Close();
        }
        return nullptr;
    }

    void PutIdle(std::unique_ptr<transport::AsyncStream> conn) noexcept {
        if (!conn) return;
        if (shutting_down_ || !conn->IsCleanForIdlePool()) {
            conn->Close();
            return;
        }
        const auto now = std::chrono::steady_clock::now();
        PruneExpired(now);
        while (idle_.size() >= kMaxIdleConnections) {
            if (idle_.front().conn) idle_.front().conn->Close();
            idle_.erase(idle_.begin());
        }
        try {
            idle_.push_back(IdleEntry{std::move(conn), now});
        } catch (const std::bad_alloc&) {
            if (conn) conn->Close();
        }
    }

    void Shutdown() noexcept {
        shutting_down_ = true;
        for (auto& entry : idle_) {
            if (entry.conn) entry.conn->Close();
        }
        std::vector<IdleEntry>{}.swap(idle_);
    }

private:
    struct IdleEntry {
        std::unique_ptr<transport::AsyncStream> conn;
        std::chrono::steady_clock::time_point idle_since{};
    };

    void PruneExpired(std::chrono::steady_clock::time_point now) noexcept {
        size_t keep_from = 0;
        while (keep_from < idle_.size() &&
               now - idle_[keep_from].idle_since >= kMaxIdleAge) {
            if (idle_[keep_from].conn) idle_[keep_from].conn->Close();
            ++keep_from;
        }
        if (keep_from > 0) {
            idle_.erase(idle_.begin(), idle_.begin() + static_cast<std::ptrdiff_t>(keep_from));
        }
    }

    std::vector<IdleEntry> idle_;
    bool shutting_down_ = false;
};

class PanelConnectionPoolService final : public net::execution_context::service {
public:
    static inline net::execution_context::id id;

    explicit PanelConnectionPoolService(net::execution_context& context)
        : net::execution_context::service(context) {}

    [[nodiscard]] std::shared_ptr<PanelOriginPool> Acquire(const PanelOriginKey& key) {
        for (auto it = pools_.begin(); it != pools_.end();) {
            if (it->second.expired()) it = pools_.erase(it);
            else ++it;
        }
        auto& slot = pools_[key];
        if (auto existing = slot.lock()) return existing;
        auto created = std::make_shared<PanelOriginPool>();
        slot = created;
        return created;
    }

private:
    void shutdown() override {
        for (auto& [key, weak_pool] : pools_) {
            (void)key;
            if (auto pool = weak_pool.lock()) {
                pool->Shutdown();
            }
        }
        pools_.clear();
    }

    std::unordered_map<PanelOriginKey, std::weak_ptr<PanelOriginPool>, PanelOriginKeyHash> pools_;
};

enum class PanelContentCoding : uint8_t {
    Identity,
    Gzip,
    Unsupported,
};

[[nodiscard]] PanelContentCoding ParsePanelContentEncoding(std::string_view head) noexcept {
    size_t line_start = 0;
    size_t token_count = 0;
    PanelContentCoding coding = PanelContentCoding::Identity;
    while (line_start < head.size()) {
        const size_t line_end = head.find("\r\n", line_start);
        if (line_end == std::string_view::npos || line_end == line_start) break;
        const std::string_view line = head.substr(line_start, line_end - line_start);
        if (const size_t colon = line.find(':');
            colon != std::string_view::npos &&
            common::EqualsAsciiCI(line.substr(0, colon), "Content-Encoding")) {
            std::string_view value = line.substr(colon + 1);
            while (!value.empty()) {
                const size_t comma = value.find(',');
                const std::string_view token = common::TrimAscii(value.substr(0, comma));
                if (!token.empty()) {
                    ++token_count;
                    if (token_count > 1) return PanelContentCoding::Unsupported;
                    if (common::EqualsAsciiCI(token, "identity")) {
                        coding = PanelContentCoding::Identity;
                    } else if (common::EqualsAsciiCI(token, "gzip") ||
                               common::EqualsAsciiCI(token, "x-gzip")) {
                        coding = PanelContentCoding::Gzip;
                    } else {
                        return PanelContentCoding::Unsupported;
                    }
                }
                if (comma == std::string_view::npos) break;
                value.remove_prefix(comma + 1);
            }
        }
        line_start = line_end + 2;
    }
    return coding;
}

class PanelGzipDecoder final {
public:
    PanelGzipDecoder() {
        if (inflateInit2(&stream_, 16 + MAX_WBITS) != Z_OK) {
            throw std::bad_alloc();
        }
        initialized_ = true;
    }
    ~PanelGzipDecoder() noexcept {
        if (initialized_) inflateEnd(&stream_);
    }
    PanelGzipDecoder(const PanelGzipDecoder&) = delete;
    PanelGzipDecoder& operator=(const PanelGzipDecoder&) = delete;

    [[nodiscard]] bool Feed(std::span<const uint8_t> input, std::string& out,
                            size_t max_bytes, bool& overflow) {
        if (input.empty()) return true;
        common::BufferGuard scratch{common::Buffer::New()};
        if (!scratch) throw std::bad_alloc();
        size_t offset = 0;
        while (offset < input.size()) {
            if (at_member_end_) {
                if (inflateReset(&stream_) != Z_OK) return false;
                at_member_end_ = false;
            }
            const size_t chunk_in = std::min<size_t>(
                input.size() - offset, std::numeric_limits<uInt>::max());
            stream_.next_in = const_cast<Bytef*>(
                reinterpret_cast<const Bytef*>(input.data() + offset));
            stream_.avail_in = static_cast<uInt>(chunk_in);

            bool hit_end = false;
            do {
                stream_.next_out = reinterpret_cast<Bytef*>(scratch->data);
                stream_.avail_out = static_cast<uInt>(common::Buffer::kSize);
                const int rc = inflate(&stream_, Z_NO_FLUSH);
                if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) {
                    return false;
                }
                const size_t produced = common::Buffer::kSize - stream_.avail_out;
                if (produced > 0) {
                    if (produced > max_bytes - out.size()) {
                        overflow = true;
                        return false;
                    }
                    out.append(reinterpret_cast<const char*>(scratch->data), produced);
                }
                if (rc == Z_STREAM_END) {
                    saw_any_member_ = true;
                    at_member_end_ = true;
                    hit_end = true;
                    break;
                }
            } while (stream_.avail_out == 0);

            const size_t consumed = chunk_in - stream_.avail_in;
            if (consumed == 0 && !hit_end) {
                return false;
            }
            offset += consumed;
        }
        return true;
    }

    [[nodiscard]] bool Finish() const noexcept {
        return saw_any_member_ && at_member_end_;
    }

private:
    z_stream stream_{};
    bool initialized_ = false;
    bool saw_any_member_ = false;
    bool at_member_end_ = false;
};

net::awaitable<PanelHttpResponse> WriteRequestAndReadResponse(
    std::unique_ptr<transport::AsyncStream> conn, std::string request,
    PanelOriginPool* pool, bool* write_attempted) {
    constexpr size_t kMaxBodySize = 64 * 1024 * 1024;
    constexpr size_t kMaxLineSize = 64 * 1024;
    constexpr size_t kMaxHeaderSize = 256 * 1024;
    const auto cancellation = co_await net::this_coro::cancellation_state;
    if (cancellation.cancelled() != net::cancellation_type::none) {
        std::string{}.swap(request);
        conn->Close();
        throw IoSystemError(net::error::operation_aborted);
    }
    const net::const_buffer request_buf(request.data(), request.size());
    // A failed write may have transferred a prefix. Only the caller that
    // owns an additive push needs this fact after timeout or cancellation.
    if (write_attempted) *write_attempted = true;
    try {
        co_await conn->WriteBuffers(std::span<const net::const_buffer>{&request_buf, 1});
    } catch (const std::exception&) {
        conn->Close();
        co_return PanelHttpResponse{.status = -1, .body = "HTTP request write failed"};
    }
    std::string{}.swap(request);
    transport::Http1ResponseHead response;
    if (auto read = co_await transport::ReadHttp1ResponseHead(*conn, response,
            {.max_head_bytes = kMaxHeaderSize, .max_line_bytes = kMaxLineSize}); !read) {
        conn->Close();
        co_return PanelHttpResponse{.status = -1,
            .body = read.error() == common::ErrorCode::PROTOCOL_UNSUPPORTED
                ? "unsupported HTTP transfer coding" : "invalid HTTP response headers"};
    }

    PanelHttpResponse result{.status = response.status};
    result.not_modified = result.status == 304;
    const auto head = response.head.Text();
    if (transport::CountHeadersCI(head, "ETag") > 1) {
        conn->Close();
        co_return PanelHttpResponse{.status = -1, .body = "duplicate ETag"};
    }
    auto etag = transport::ExtractHeaderValueCI(head, "ETag");
    if (etag.size() >= 2 && etag.front() == '"' && etag.back() == '"')
        etag = etag.substr(1, etag.size() - 2);
    if (!std::ranges::all_of(etag, [](unsigned char ch) {
            return ch > 0x20 && ch != 0x7f;
        })) {
        conn->Close();
        co_return PanelHttpResponse{.status = -1, .body = "invalid ETag"};
    }
    result.etag.assign(etag);

    const auto coding = ParsePanelContentEncoding(head);
    if (coding == PanelContentCoding::Unsupported) {
        conn->Close();
        co_return PanelHttpResponse{
            .status = -1, .body = "unsupported HTTP Content-Encoding"};
    }

    if (const auto* length = std::get_if<transport::Http1BodyContentLength>(&response.framing);
        length && length->bytes > kMaxBodySize) {
        conn->Close();
        co_return PanelHttpResponse{.status = -1, .body = "HTTP body too large"};
    }

    const bool has_body = result.status != 204 && result.status != 304;
    const bool had_no_body_read_ahead = !has_body && !response.head.ReadAhead().empty();
    const bool response_allows_keep_alive =
        pool != nullptr &&
        head.starts_with("HTTP/1.1 ") &&
        !std::holds_alternative<transport::Http1BodyUntilClose>(response.framing) &&
        !transport::HeaderListContainsTokenCI(head, "Connection", "close") &&
        !had_no_body_read_ahead;

    auto lease = std::make_unique<PanelBodyLease>(std::move(conn));
    auto* lease_ptr = lease.get();
    auto body = transport::MakeHttp1BodyStream(std::move(lease), response.framing, false,
        response.head.TakeReadAheadMultiBuffer(),
        {.max_body_bytes = kMaxBodySize,
         .max_line_bytes = kMaxLineSize,
         .max_trailer_lines = std::numeric_limits<size_t>::max(),
         .max_trailer_bytes = kMaxHeaderSize - response.header_bytes,
         .count_trailer_terminator = true,
         .reject_trailing_read_ahead = has_body});

    std::optional<PanelGzipDecoder> gzip_decoder;
    if (coding == PanelContentCoding::Gzip && has_body) {
        gzip_decoder.emplace();
    }

    for (;;) {
        auto chunk = co_await body->ReadMultiBuffer();
        const auto bytes = chunk.FrontSpan();
        if (bytes.empty()) break;
        if (gzip_decoder) {
            bool overflow = false;
            if (!gzip_decoder->Feed(bytes, result.body, kMaxBodySize, overflow)) {
                co_return PanelHttpResponse{
                    .status = -1,
                    .body = overflow ? "HTTP body too large" : "invalid gzip HTTP body",
                };
            }
        } else {
            if (bytes.size() > kMaxBodySize - result.body.size())
                co_return PanelHttpResponse{
                    .status = -1, .body = "HTTP body too large"};
            // Grow for bytes actually received, never for a declared length.
            result.body.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        }
    }
    if (gzip_decoder && !gzip_decoder->Finish()) {
        co_return PanelHttpResponse{
            .status = -1, .body = "invalid gzip HTTP body"};
    }
    if (response_allows_keep_alive &&
        cancellation.cancelled() == net::cancellation_type::none) {
        if (auto reusable = lease_ptr->ReleaseIfHealthy()) {
            body.reset();
            pool->PutIdle(std::move(reusable));
            co_return result;
        }
    }

    // Non-reusable or close-delimited connection: best-effort orderly close.
    try { co_await body->AsyncShutdownWrite(); } catch (const std::exception&) {}
    co_return result;
}

// 同进程的 HTTPS 面板客户端共享一份只读客户端 SslContext（一份系统 CA store）。
// SNI、主机名/IP 校验都设置在逐连接的 SSL 对象上；客户端会话不缓存在 ctx 中。
// 仅在控制线程构造 APIClient 时调用；全部客户端释放后由下一次构造重建。

}  // namespace

// ============================================================================
// APIClient 实现
// ============================================================================

class APIClient final : public API {
public:
    APIClient(net::io_context& io_context,
              Config config,
              transport::DnsResolver& dns_service);
    ~APIClient() override = default;

    net::awaitable<NodeInfoFetchResult>
    GetNodeInfo(std::string committed_etag) override;

    net::awaitable<UserListFetchResult>
    GetUserList(std::string committed_etag, net::any_io_executor decode_executor) override;

    net::awaitable<bool>
    ReportNodeOnlineUsers(const std::vector<OnlineUser>& online_users) override;

    net::awaitable<TrafficReportStatus>
    ReportUserTraffic(const std::vector<UserTraffic>& data) override;

private:
    [[nodiscard]] const std::string& ApiNodeType() const noexcept {
        return api_node_type_;
    }

    // Parameters are owned by the coroutine frame: ExecutePanelHttpRequest starts the
    // exchange lazily and may cancel it after the caller's arguments are gone.
    net::awaitable<PanelHttpResponse>
    HttpRequest(HttpMethod method,
                std::string path,
                std::string body_text,
                std::string if_none_match,
                bool* write_attempted = nullptr);

    net::awaitable<PanelHttpResponse>
    HttpExchange(HttpMethod method,
                 std::string path,
                 std::string body_text,
                 std::string if_none_match,
                 bool* write_attempted);

    // 依次尝试候选地址。回退只发生在连接与 TLS 握手阶段：一旦开始发送，
    // 失败也无法证明面板未处理请求（流量上报是累加的），因此不换地址重发。
    net::awaitable<PanelHttpResponse>
    ConnectAndExchange(std::vector<tcp::endpoint> endpoints,
                       std::string request,
                       bool* write_attempted);

    template <typename FetchResult>
    net::awaitable<tl::expected<PanelHttpResponse, FetchResult>>
    FetchConditionalResource(std::string_view endpoint,
                             std::string committed_etag,
                             std::string_view missing_etag_error,
                             std::string_view pull_failure_label,
                             bool log_not_modified = false);

    // Synchronous and CPU-bound for large lists; runs on the decode executor.
    [[nodiscard]] UserListFetchResult DecodeUserList(std::string body, std::string etag) const;

    net::io_context& io_context_;
    Config config_;
    const infra::PanelLogContext log_context_;
    infra::PanelApiUrlParts url_parts_;
    std::optional<net::ip::address> literal_address_;
    std::string api_node_type_;
    std::string host_header_;
    transport::DnsResolver& dns_service_;

    std::shared_ptr<transport::SslContext> https_context_;
    std::shared_ptr<PanelOriginPool> origin_pool_;
};

APIClient::APIClient(net::io_context& io_context,
                     Config config,
                     transport::DnsResolver& dns_service)
    : io_context_(io_context)
    , config_(std::move(config))
    , log_context_{config_.Name, config_.APIHost, config_.NodeID, config_.NodeType}
    , dns_service_(dns_service) {
    if (config_.RequestTimeout <= std::chrono::seconds::zero() ||
        config_.RequestTimeout > std::chrono::seconds(common::kMaxPanelRequestTimeout)) {
        throw std::invalid_argument("API RequestTimeout is outside the supported range");
    }
    if (!infra::IsValidPanelName(config_.Name)) {
        throw std::invalid_argument("Invalid panel name");
    }
    if (!infra::IsValidPanelKey(config_.Key)) {
        throw std::invalid_argument("Invalid panel API key");
    }

    auto parts = infra::ParsePanelApiUrl(config_.APIHost);
    if (!parts) {
        throw std::invalid_argument("Invalid panel API host");
    }
    url_parts_ = std::move(*parts);
    literal_address_ = common::ParseLiteral(url_parts_.host);
    api_node_type_ = NormalizeV2BoardApiNodeType(config_.NodeType);
    common::FormatHttpHostHeaderInto(
        host_header_, url_parts_.host, url_parts_.port, url_parts_.use_ssl);

    if (url_parts_.use_ssl) https_context_ = transport::AcquireHttpsClientContext();
    origin_pool_ = net::use_service<PanelConnectionPoolService>(io_context_).Acquire(
        PanelOriginKey{
            .lower_host = common::LowerAscii(url_parts_.host),
            .port = url_parts_.port,
            .use_ssl = url_parts_.use_ssl,
            .tls_context = https_context_.get(),
        });
}

net::awaitable<PanelHttpResponse>
APIClient::HttpRequest(HttpMethod method,
                       std::string path,
                       std::string body_text,
                       std::string if_none_match,
                       bool* write_attempted) {
    return ExecutePanelHttpRequest(
        HttpExchange(method, std::move(path), std::move(body_text),
                     std::move(if_none_match), write_attempted),
        config_.RequestTimeout);
}

net::awaitable<PanelHttpResponse>
APIClient::HttpExchange(HttpMethod method,
                        std::string path,
                        std::string body_text,
                        std::string if_none_match,
                        bool* write_attempted) {
    const bool has_query = url_parts_.path_prefix.find('?') != std::string::npos ||
                           path.find('?') != std::string::npos;
    std::string request;
    request.reserve(544 + url_parts_.path_prefix.size() + path.size() + body_text.size());
    request += MethodName(method);
    request += ' ';
    if (url_parts_.path_prefix.empty() && path.empty()) {
        request += '/';
    } else {
        request += url_parts_.path_prefix;
        request += path;
    }
    request += has_query ? "&token=" : "?token=";
    request += config_.Key;
    request += " HTTP/1.1\r\nHost: ";
    request += host_header_;
    request += "\r\nUser-Agent: cnode/1.0\r\nAuthorization: Bearer ";
    request += config_.Key;
    request += "\r\nX-API-Key: ";
    request += config_.Key;
    request += "\r\nAccept: application/json\r\nAccept-Encoding: gzip\r\nConnection: keep-alive\r\n";
    if (!if_none_match.empty()) {
        request += "If-None-Match: ";
        request += if_none_match;
        request += "\r\n";
    }
    if (method == HttpMethod::Post) {
        request += "Content-Type: application/json\r\nContent-Length: ";
        char len_buf[24];
        auto [ptr, ec] = std::to_chars(len_buf, len_buf + sizeof(len_buf), body_text.size());
        (void)ec;
        request.append(len_buf, ptr);
        request += "\r\n";
    }
    request += "\r\n";
    request += body_text;
    std::string{}.swap(path);
    std::string{}.swap(body_text);
    std::string{}.swap(if_none_match);

    // Reuse a clean idle HTTP/1.1 connection validated via non-blocking MSG_PEEK
    // before sending any bytes. Once writing starts on the chosen connection,
    // failures never retry (preserving non-idempotent /push safety).
    if (origin_pool_) {
        if (auto pooled = origin_pool_->TakeIdle()) {
            co_return co_await WriteRequestAndReadResponse(
                std::move(pooled), std::move(request), origin_pool_.get(), write_attempted);
        }
    }

    PanelHttpResponse result;
    // 面板同步是冷路径；保留完整候选地址，避免双栈环境只尝试第一个解析结果。
    std::vector<tcp::endpoint> endpoints;
    const uint16_t port = url_parts_.port;

    if (literal_address_) {
        endpoints.emplace_back(*literal_address_, port);
    } else {
        auto dns_result = co_await dns_service_.Resolve(url_parts_.host);
        if (!dns_result.Ok() || dns_result.addresses.empty()) {
            std::string{}.swap(request);
            result.status = 0;
            result.body = "DNS resolve failed for " + url_parts_.host;
            co_return result;
        }
        endpoints.reserve(dns_result.addresses.size());
        for (const auto& address : dns_result.addresses) {
            endpoints.emplace_back(address, port);
        }
    }

    co_return co_await ConnectAndExchange(
        std::move(endpoints), std::move(request), write_attempted);
}

net::awaitable<PanelHttpResponse>
APIClient::ConnectAndExchange(std::vector<tcp::endpoint> endpoints,
                              std::string request,
                              bool* write_attempted) {
    const std::string_view scheme = url_parts_.use_ssl ? "HTTPS" : "HTTP";
    const auto cancellation = co_await net::this_coro::cancellation_state;
    const auto per_candidate_timeout = endpoints.size() <= 1
        ? config_.RequestTimeout
        : std::max(std::chrono::seconds(1),
                   std::min(std::chrono::seconds(5),
                            config_.RequestTimeout / static_cast<int64_t>(endpoints.size())));
    std::string last_error;
    for (const auto& endpoint : endpoints) {
        std::unique_ptr<transport::AsyncStream> stream;
        try {
            auto dial = co_await transport::TcpStream::Connect(
                io_context_, endpoint, nullptr, per_candidate_timeout);
            if (!dial.Ok()) {
                if (cancellation.cancelled() != net::cancellation_type::none) {
                    throw IoSystemError(net::error::operation_aborted);
                }
                last_error = common::ErrorMessage(dial.error, dial.error_msg);
                LOG_PANEL_DEBUG(log_context_, "{} endpoint connection failed: endpoint={} reason={}",
                          scheme,
                          common::FormatEndpointForLog(common::AddressText(endpoint.address()).View(), endpoint.port()),
                          last_error);
                continue;
            }
            if (url_parts_.use_ssl) {
                auto tcp_inner = std::unique_ptr<transport::TcpStream>(
                    dial.stream.release()->AsDirectTcpStream());
                auto shook = co_await transport::HandshakeClientTlsStream(
                    std::move(tcp_inner), *https_context_, url_parts_.host, per_candidate_timeout);
                if (shook.status == transport::ClientTlsHandshakeStatus::InvalidServerIdentity) {
                    co_return PanelHttpResponse{
                        .status = -1,
                        .body = literal_address_ ? "SSL IP verify param error" : "SSL SNI error",
                        .etag = {},
                        .not_modified = false,
                    };
                }
                if (shook.status != transport::ClientTlsHandshakeStatus::Ok || !shook.stream) {
                    last_error = "TLS handshake failed";
                    LOG_PANEL_DEBUG(log_context_, "{} endpoint connection failed: endpoint={} reason={}",
                              scheme,
                              common::FormatEndpointForLog(common::AddressText(endpoint.address()).View(), endpoint.port()),
                              last_error);
                    continue;
                }
                stream = std::move(shook.stream);
            } else {
                stream = std::move(dial.stream);
            }
        } catch (const std::exception& e) {
            if (cancellation.cancelled() != net::cancellation_type::none) {
                throw;
            }
            last_error = e.what();
            LOG_PANEL_DEBUG(log_context_, "{} endpoint connection failed: endpoint={} reason={}",
                      scheme,
                      common::FormatEndpointForLog(common::AddressText(endpoint.address()).View(), endpoint.port()),
                      last_error);
            continue;
        }

        std::vector<tcp::endpoint>{}.swap(endpoints);
        std::string{}.swap(last_error);
        co_return co_await WriteRequestAndReadResponse(
            std::move(stream), std::move(request), origin_pool_.get(), write_attempted);
    }
    co_return PanelHttpResponse{
        .status = -1,
        .body = last_error.empty() ? std::format("{} connect failed", scheme) : last_error,
        .etag = {},
        .not_modified = false,
    };
}

template <typename FetchResult>
net::awaitable<tl::expected<PanelHttpResponse, FetchResult>>
APIClient::FetchConditionalResource(std::string_view endpoint,
                                    std::string committed_etag,
                                    std::string_view missing_etag_error,
                                    std::string_view pull_failure_label,
                                    bool log_not_modified) {
    std::string path = std::format("/api/v1/server/UniProxy/{}?node_id={}&node_type={}",
                                   endpoint, config_.NodeID, ApiNodeType());
    const bool has_etag = !committed_etag.empty();
    auto resp = co_await HttpRequest(HttpMethod::Get, std::move(path), {}, std::move(committed_etag));
    if (resp.not_modified) {
        if (!has_etag) {
            co_return tl::unexpected(FetchResult::Fail(
                common::ErrorCode::PANEL_INVALID_RESPONSE,
                std::string(missing_etag_error)));
        }
        if (log_not_modified) {
            LOG_PANEL_DEBUG(log_context_, "Node users unchanged: HTTP status=304");
        }
        co_return tl::unexpected(FetchResult::NotModified());
    }
    if (resp.status != 200) {
        const auto error_message = FormatHttpFailure(resp);
        LOG_PANEL_DEBUG(log_context_, "{}: {}", pull_failure_label, error_message);
        co_return tl::unexpected(FetchResult::Fail(
            common::ErrorCode::PANEL_API_FAILED,
            error_message));
    }
    co_return resp;
}

net::awaitable<NodeInfoFetchResult>
APIClient::GetNodeInfo(std::string committed_etag) {
    auto fetched = co_await FetchConditionalResource<NodeInfoFetchResult>(
        "config",
        std::move(committed_etag),
        "received 304 without a committed node ETag",
        "Node configuration pull failed");
    if (!fetched) {
        co_return std::move(fetched.error());
    }
    auto& resp = *fetched;
    infra::value jv;
    try {
        jv = infra::parse(resp.body);
        std::string{}.swap(resp.body);
    } catch (const std::exception& e) {
        LOG_PANEL_ERROR(log_context_, "Node configuration parsing failed: {}", e.what());
        co_return NodeInfoFetchResult::Fail(common::ErrorCode::PANEL_INVALID_RESPONSE, e.what());
    }
    if (!jv.is_object()) {
        LOG_PANEL_ERROR(log_context_, "Invalid node configuration: root JSON value must be an object");
        co_return NodeInfoFetchResult::Fail(
            common::ErrorCode::PANEL_INVALID_RESPONSE,
            "root JSON value must be an object");
    }
    const auto& j = jv.as_object();

    auto parsed_config = ParseNodeInfo(j, config_.NodeType);
    if (!parsed_config) {
        LOG_PANEL_ERROR(log_context_, "Invalid node configuration: {}", parsed_config.error());
        co_return NodeInfoFetchResult::Fail(
            common::ErrorCode::PANEL_INVALID_RESPONSE,
            std::move(parsed_config.error()));
    }
    auto rules = ExtractBlockDetectRules(j);
    if (!rules) {
        LOG_PANEL_ERROR(log_context_, "Node configuration parsing failed: {}", rules.error());
        co_return NodeInfoFetchResult::Fail(
            common::ErrorCode::PANEL_INVALID_RESPONSE,
            std::move(rules.error()));
    }
    auto config = std::move(*parsed_config);

    LOG_PANEL_DEBUG(log_context_, "Node configuration received: protocol={} port={} network={}",
                    config.NodeType, config.Port, config.TransportProtocol);

    co_return NodeInfoFetchResult::Success(
        std::move(config), std::move(*rules), std::move(resp.etag));
}

net::awaitable<UserListFetchResult>
APIClient::GetUserList(std::string committed_etag, net::any_io_executor decode_executor) {
    // Only the owner of a committed user snapshot may supply its validator.
    // A successful fetch alone must not acknowledge a failed runtime update.
    auto fetched = co_await FetchConditionalResource<UserListFetchResult>(
        "user",
        std::move(committed_etag),
        "received 304 without a committed user ETag",
        "User list pull failed",
        true);
    if (!fetched) {
        co_return std::move(fetched.error());
    }
    co_return co_await net::co_spawn(std::move(decode_executor),
        [this, body = std::move(fetched->body), etag = std::move(fetched->etag)]() mutable
            -> net::awaitable<UserListFetchResult> {
            co_return DecodeUserList(std::move(body), std::move(etag));
        },
        net::use_awaitable);
}

UserListFetchResult APIClient::DecodeUserList(std::string body, std::string etag) const {
    try {
        auto jv = infra::parse(body);
        std::string{}.swap(body);
        if (!jv.is_object()) {
            LOG_PANEL_ERROR(log_context_, "User list parsing failed: root JSON value must be an object");
            return UserListFetchResult::Fail(
                common::ErrorCode::PANEL_INVALID_RESPONSE,
                "root JSON value must be an object");
        }

        auto users = ParseUserList(std::move(jv.as_object()));
        jv = infra::value{};
        if (!users) {
            LOG_PANEL_ERROR(log_context_, "User list parsing failed: {}", users.error());
            return UserListFetchResult::Fail(
                common::ErrorCode::PANEL_INVALID_RESPONSE,
                std::move(users.error()));
        }

        LOG_PANEL_DEBUG(log_context_, "User list received: users={}", users->size());
        return UserListFetchResult::Success(std::move(*users), std::move(etag));
    } catch (const std::exception& e) {
        LOG_PANEL_ERROR(log_context_, "User list parsing failed: {}", e.what());
        return UserListFetchResult::Fail(common::ErrorCode::PANEL_INVALID_RESPONSE, e.what());
    }
}

net::awaitable<TrafficReportStatus>
APIClient::ReportUserTraffic(const std::vector<UserTraffic>& data) {
    const int node_id = config_.NodeID;

    // V2Board UniProxy push 格式: {user_id: [upload, download], ...}
    const size_t reported_users = data.size();

    std::string body_json;
    body_json.reserve(2 + data.size() * 32);
    body_json.push_back('{');
    char num_buf[24];
    auto append_int = [&](int64_t val) {
        auto [ptr, ec] = std::to_chars(num_buf, num_buf + sizeof(num_buf), val);
        (void)ec;
        body_json.append(num_buf, ptr);
    };
    for (size_t i = 0; i < data.size(); ++i) {
        if (i != 0) body_json.push_back(',');
        body_json.push_back('"');
        append_int(data[i].UID);
        body_json.append("\":[");
        append_int(data[i].Upload);
        body_json.push_back(',');
        append_int(data[i].Download);
        body_json.push_back(']');
    }
    body_json.push_back('}');

    // 路径包含 node_id 和 node_type
    std::string path = std::format("/api/v1/server/UniProxy/push?node_id={}&node_type={}",
                                   node_id, ApiNodeType());

    // The exchange is joined on every exit. The marker therefore survives
    // all write/response failures, including a stop racing the deadline.
    bool write_attempted = false;
    try {
        auto resp = co_await HttpRequest(
            HttpMethod::Post, std::move(path), std::move(body_json), {}, &write_attempted);
        if (resp.status == 200) {
            LOG_PANEL_DEBUG(log_context_, "Traffic API accepted: users={} (not a billing commit acknowledgement)", reported_users);
            co_return TrafficReportStatus::Delivered;
        }
        LOG_PANEL_WARN(log_context_, "Traffic report failed: {}", FormatReportFailure(resp, config_.Key));
    } catch (const std::exception&) {
        if (!write_attempted) throw;
        // The controller records the indeterminate batch exactly once.
    }
    co_return write_attempted ? TrafficReportStatus::IndeterminateAfterWrite
                              : TrafficReportStatus::Unsent;
}

net::awaitable<bool>
APIClient::ReportNodeOnlineUsers(const std::vector<OnlineUser>& online_users) {
    const int node_id = config_.NodeID;
    auto report = BuildOnlineReportPayload(online_users, node_id);

    if (!report.alive_json.empty()) {
        std::string alive_path = std::format(
            "/api/v1/server/UniProxy/alive?node_id={}&node_type={}",
            node_id, ApiNodeType());
        auto alive_resp = co_await HttpRequest(
            HttpMethod::Post, std::move(alive_path), std::move(report.alive_json), {});
        if (alive_resp.status != 200) {
            LOG_PANEL_WARN(log_context_, "Online device report failed: {}", FormatReportFailure(alive_resp, config_.Key));
            co_return false;
        }
    }

    LOG_PANEL_DEBUG(log_context_, "Online devices reported: users={} devices={}", report.user_count, report.device_count);
    co_return true;
}

namespace {

std::unique_ptr<API> CreateV2BoardClient(
    net::io_context& io_context,
    Config config,
    transport::DnsResolver& dns_service) {
    return std::make_unique<APIClient>(io_context, std::move(config), dns_service);
}

std::unordered_map<std::string, PanelClientFactory>& PanelClientRegistry() {
    static std::unordered_map<std::string, PanelClientFactory> registry{
        {common::LowerAscii(common::kV2Board), &CreateV2BoardClient},
    };
    return registry;
}

}  // namespace

void RegisterPanelClient(std::string_view type, PanelClientFactory factory) {
    if (!factory) {
        throw std::invalid_argument("Panel client factory must not be null");
    }
    auto normalized = common::LowerAscii(type);
    if (normalized.empty()) {
        throw std::invalid_argument("Panel client type must not be empty");
    }
    PanelClientRegistry()[std::move(normalized)] = factory;
}

std::unique_ptr<API> CreatePanelClient(
    net::io_context& io_context,
    Config config,
    transport::DnsResolver& dns_service) {
    const std::string normalized = config.Type.empty()
        ? common::LowerAscii(common::kV2Board)
        : common::LowerAscii(config.Type);
    const auto& registry = PanelClientRegistry();
    const auto it = registry.find(normalized);
    if (it == registry.end()) {
        throw std::invalid_argument(
            std::format("Unsupported panel client type '{}'", config.Type));
    }
    return it->second(io_context, std::move(config), dns_service);
}

namespace {

tl::expected<uint16_t, std::string> ParsePanelPort(
    const infra::value& raw,
    std::string_view invalid_type_error,
    std::string_view out_of_range_error) {
    const auto result = PanelUnsignedInteger(raw);
    if (!result) {
        return tl::unexpected(std::string(invalid_type_error));
    }
    if (*result == 0 || *result > std::numeric_limits<uint16_t>::max()) {
        return tl::unexpected(std::string(out_of_range_error));
    }
    return static_cast<uint16_t>(*result);
}

tl::expected<uint16_t, std::string> ParseServerPort(const infra::object& source) {
    const auto* raw = source.if_contains("server_port");
    if (!raw || raw->is_null()) {
        return tl::unexpected("server_port is required");
    }
    return ParsePanelPort(
        *raw,
        "server_port must be an integer or decimal integer string",
        "server_port must be between 1 and 65535");
}

// 0 keeps the local default cadence; the bound keeps the value representable
// in NodeInfo and in steady_clock deadline arithmetic.
tl::expected<int, std::string> ParseReportInterval(
    const infra::object& base, std::string_view field, int current) {
    const auto* raw = base.if_contains(field);
    if (!raw || raw->is_null()) {
        return current;
    }
    const auto seconds = PanelUnsignedInteger(*raw);
    if (!seconds || *seconds > static_cast<uint64_t>(std::numeric_limits<int>::max())) {
        return tl::unexpected(std::format(
            "base_config.{} must be a non-negative integer number of seconds", field));
    }
    return static_cast<int>(*seconds);
}

tl::expected<const infra::value*, std::string> ResolveAlias(
    const infra::object& obj,
    std::string_view primary,
    std::string_view secondary,
    std::string_view context) {
    const auto* primary_val = obj.if_contains(primary);
    if (primary_val && primary_val->is_null()) {
        primary_val = nullptr;
    }
    const auto* secondary_val = obj.if_contains(secondary);
    if (secondary_val && secondary_val->is_null()) {
        secondary_val = nullptr;
    }
    if (primary_val && secondary_val && *primary_val != *secondary_val) {
        return tl::unexpected(std::format(
            "{} aliases '{}' and '{}' must match", context, primary, secondary));
    }
    return primary_val ? primary_val : secondary_val;
}

tl::expected<uint32_t, std::string> ParseRequiredPanelUint32(
    const infra::object& source,
    std::string_view field) {
    const auto* raw = source.if_contains(field);
    if (!raw || raw->is_null()) {
        return tl::unexpected(std::format("{} is required", field));
    }
    const auto value = PanelUnsignedInteger(*raw);
    if (!value || *value > std::numeric_limits<uint32_t>::max()) {
        return tl::unexpected(std::format(
            "{} must be a non-negative 32-bit integer or decimal integer string",
            field));
    }
    return static_cast<uint32_t>(*value);
}

// Reads one alias pair; null and absent are both "not declared".
tl::expected<const infra::value*, std::string> ResolveRealityAlias(
    const infra::object& obj,
    std::string_view primary,
    std::string_view secondary) {
    return ResolveAlias(obj, primary, secondary, "REALITY tls_settings");
}

tl::expected<std::optional<std::string>, std::string> ReadRealityStringAlias(
    const infra::object& obj,
    std::string_view primary,
    std::string_view secondary) {
    auto resolved = ResolveRealityAlias(obj, primary, secondary);
    if (!resolved) {
        return tl::unexpected(std::move(resolved.error()));
    }
    if (!*resolved) {
        return std::optional<std::string>{};
    }
    if (!(*resolved)->is_string()) {
        return tl::unexpected(std::format("REALITY {} must be a string", primary));
    }
    return std::optional<std::string>{std::string((*resolved)->as_string())};
}

tl::expected<bool, std::string> AssignOptionalNodeString(
    const infra::object& source,
    std::string_view key,
    std::string& out,
    std::string_view label = {},
    bool lowercase = false) {
    const auto* raw = source.if_contains(key);
    if (!raw || raw->is_null()) {
        return false;
    }
    if (!raw->is_string()) {
        return tl::unexpected(std::format(
            "{} must be a string", label.empty() ? key : label));
    }
    out.assign(raw->as_string());
    if (lowercase) {
        common::LowerAsciiInPlace(out);
    }
    return true;
}

tl::expected<void, std::string> ValidateUnsupportedPanelMode(
    const infra::object& source,
    std::string_view field,
    std::string_view unsupported_error,
    bool allow_none = true) {
    const auto* raw = source.if_contains(field);
    if (!raw || raw->is_null()) {
        return {};
    }
    if (!raw->is_string()) {
        return tl::unexpected(std::format("{} must be a string or null", field));
    }
    const std::string_view text = raw->as_string();
    if (!text.empty() &&
        (!allow_none || !common::EqualsAsciiCI(text, common::kNone))) {
        return tl::unexpected(std::string(unsupported_error));
    }
    return {};
}

tl::expected<void, std::string> ValidateOptionalPanelObject(
    const infra::object& source,
    std::string_view field) {
    const auto* settings = source.if_contains(field);
    if (settings && !settings->is_null() && !settings->is_object() &&
        !IsPanelEmptyObject(*settings)) {
        return tl::unexpected(std::format("{} must be an object or null", field));
    }
    return {};
}

tl::expected<std::vector<std::string>, std::string> ReadPanelStringList(
    const infra::value& value, std::string_view field, bool allow_scalar) {
    std::vector<std::string> out;
    if (allow_scalar && value.is_string()) {
        out.push_back(common::LowerAscii(std::string(value.as_string())));
        return out;
    }
    if (!value.is_array()) {
        return tl::unexpected(allow_scalar
            ? std::format("REALITY {} must be a string or array", field)
            : std::format("REALITY {} must be an array", field));
    }
    for (const auto& item : value.as_array()) {
        if (!item.is_string()) {
            return tl::unexpected(std::format(
                "REALITY {} must contain only strings", field));
        }
        out.push_back(common::LowerAscii(std::string(item.as_string())));
    }
    return out;
}

// Maps v2board tls_settings onto the shared REALITY server input; semantic
// validation belongs to infra::ApplyRealityServerInput.
tl::expected<void, std::string> MapRealitySettings(
    const infra::object& rs,
    std::string_view tls_server_name,
    transport::RealityConfig& out) {
    infra::RealityServerInput input;

    auto private_key = ReadRealityStringAlias(rs, "private_key", "privateKey");
    if (!private_key) {
        return tl::unexpected(std::move(private_key.error()));
    }
    if (*private_key) {
        input.private_key = std::move(**private_key);
    }

    const auto server_names_res = ResolveRealityAlias(rs, "server_names", "serverNames");
    if (!server_names_res) {
        return tl::unexpected(std::move(server_names_res.error()));
    }
    const infra::value* const server_names = *server_names_res;
    auto server_name = ReadRealityStringAlias(rs, "server_name", "serverName");
    if (!server_name) {
        return tl::unexpected(std::move(server_name.error()));
    }
    if (server_names) {
        auto names = ReadPanelStringList(*server_names, "server_names", false);
        if (!names) {
            return tl::unexpected(std::move(names.error()));
        }
        input.server_names = std::move(*names);
    }
    if (*server_name) {
        std::vector<std::string> single{common::LowerAscii(std::move(**server_name))};
        if (server_names && input.server_names != single) {
            return tl::unexpected(
                "REALITY server_names and server_name must match");
        }
        input.server_names = std::move(single);
    } else if (!server_names && !tls_server_name.empty()) {
        input.server_names.emplace_back(tls_server_name);
    }

    const auto short_ids_res = ResolveRealityAlias(rs, "short_ids", "shortIds");
    if (!short_ids_res) {
        return tl::unexpected(std::move(short_ids_res.error()));
    }
    const infra::value* const short_ids = *short_ids_res;
    const auto short_id_res = ResolveRealityAlias(rs, "short_id", "shortId");
    if (!short_id_res) {
        return tl::unexpected(std::move(short_id_res.error()));
    }
    const infra::value* const short_id = *short_id_res;
    if (short_ids) {
        auto ids = ReadPanelStringList(*short_ids, "short_ids", false);
        if (!ids) {
            return tl::unexpected(std::move(ids.error()));
        }
        input.short_ids = std::move(*ids);
    }
    if (short_id) {
        auto ids = ReadPanelStringList(*short_id, "short_id", true);
        if (!ids) {
            return tl::unexpected(std::move(ids.error()));
        }
        if (short_ids && input.short_ids != *ids) {
            return tl::unexpected("REALITY short_ids and short_id must match");
        }
        input.short_ids = std::move(*ids);
    } else if (!short_ids) {
        // Panel mapping default: a node without short ids admits the empty id.
        input.short_ids.emplace_back();
    }

    const auto server_port_res = ResolveRealityAlias(rs, "server_port", "serverPort");
    if (!server_port_res) {
        return tl::unexpected(std::move(server_port_res.error()));
    }
    const infra::value* const server_port = *server_port_res;
    std::optional<uint16_t> sp_port;
    if (server_port) {
        auto port = ParsePanelPort(
            *server_port,
            "REALITY tls_settings.server_port is invalid",
            "REALITY tls_settings.server_port is invalid");
        if (!port) {
            return tl::unexpected(std::move(port.error()));
        }
        sp_port = *port;
    }
    if (const auto* dest = rs.if_contains("dest"); dest && !dest->is_null()) {
        if (!dest->is_string()) {
            return tl::unexpected("REALITY dest must be a string");
        }
        input.dest = std::string(dest->as_string());
    } else if (sp_port && !input.server_names.empty() &&
               !input.server_names.front().empty()) {
        // v2board sends the fallback port separately from the SNI host.
        input.dest = std::format("{}:{}", input.server_names.front(), *sp_port);
    }

    if (const auto* xver = rs.if_contains("xver"); xver && !xver->is_null()) {
        const auto value = PanelUnsignedInteger(*xver);
        if (!value) {
            return tl::unexpected(
                "REALITY xver must be an integer between 0 and 2");
        }
        input.xver = *value;
    }

    auto mldsa65_seed = ReadRealityStringAlias(rs, "mldsa65_seed", "mldsa65Seed");
    if (!mldsa65_seed) {
        return tl::unexpected(std::move(mldsa65_seed.error()));
    }
    if (*mldsa65_seed) {
        input.mldsa65_seed = std::move(**mldsa65_seed);
    }

    auto min_ver = ReadRealityStringAlias(rs, "min_client_ver", "minClientVer");
    if (!min_ver) {
        return tl::unexpected(std::move(min_ver.error()));
    }
    if (*min_ver) {
        input.min_client_ver = std::move(**min_ver);
    }
    auto max_ver = ReadRealityStringAlias(rs, "max_client_ver", "maxClientVer");
    if (!max_ver) {
        return tl::unexpected(std::move(max_ver.error()));
    }
    if (*max_ver) {
        input.max_client_ver = std::move(**max_ver);
    }

    const auto max_time_res = ResolveRealityAlias(rs, "max_time_diff", "maxTimeDiff");
    if (!max_time_res) {
        return tl::unexpected(std::move(max_time_res.error()));
    }
    if (const infra::value* const max_time = *max_time_res) {
        const auto value = PanelUnsignedInteger(*max_time);
        if (!value) {
            return tl::unexpected(
                "REALITY max_time_diff must be a non-negative integer");
        }
        input.max_time_diff = *value;
    }

    if (auto applied = infra::ApplyRealityServerInput(input, out); !applied) {
        return applied;
    }
    // A synthesized dest always carries server_port; a declared one must agree.
    if (sp_port && out.HasDest() && out.dest_port != *sp_port) {
        return tl::unexpected("REALITY dest and server_port must not conflict");
    }
    return infra::ValidateInboundReality(out);
}


constexpr uint64_t kBytesPerSecondPerMbps = 1024ULL * 1024ULL / 8ULL;
constexpr uint64_t kMaxSpeedLimitMbps =
    std::numeric_limits<uint64_t>::max() / kBytesPerSecondPerMbps;

tl::expected<uint64_t, std::string> ParseOptionalLimit(
    const infra::object& source,
    std::string_view field,
    size_t user_index) {
    const auto* value = source.if_contains(field);
    if (!value || value->is_null()) return 0;

    const auto limit = PanelUnsignedInteger(*value);
    if (!limit) {
        return tl::unexpected(std::format(
            "users[{}].{} must be a non-negative integer or null", user_index, field));
    }
    return *limit;
}

tl::expected<std::string, std::string> ParseOptionalString(
    infra::object& source,
    std::string_view field,
    size_t user_index) {
    auto* value = source.if_contains(field);
    if (!value || value->is_null()) return std::string{};
    if (!value->is_string()) {
        return tl::unexpected(std::format(
            "users[{}].{} must be a string or null", user_index, field));
    }
    if (common::ContainsControlCharacter(value->as_string())) {
        return tl::unexpected(std::format(
            "users[{}].{} contains control characters", user_index, field));
    }
    return std::move(value->as_string());
}

}  // namespace

OnlineReportPayload BuildOnlineReportPayload(
    std::span<const OnlineUser> devices,
    int node_id) {
    OnlineReportPayload result;
    if (devices.empty()) {
        return result;
    }
    char node_buf[24];
    node_buf[0] = '_';
    const auto [node_end, node_ec] = std::to_chars(
        node_buf + 1, node_buf + sizeof(node_buf), node_id);
    (void)node_ec;
    const std::string_view suffix(
        node_buf, static_cast<size_t>(node_end - node_buf));

    result.device_count = devices.size();
    result.alive_json.reserve(2 + devices.size() * (24 + suffix.size()));
    result.alive_json.push_back('{');

    char uid_buf[24];
    for (size_t i = 0; i < devices.size();) {
        if (result.user_count != 0) {
            result.alive_json.push_back(',');
        }
        const int64_t uid = devices[i].UID;
        result.alive_json.push_back('"');
        const auto [uid_end, uid_ec] = std::to_chars(
            uid_buf, uid_buf + sizeof(uid_buf), uid);
        (void)uid_ec;
        result.alive_json.append(uid_buf, uid_end);
        result.alive_json.append("\":[");

        size_t j = i;
        while (j < devices.size() && devices[j].UID == uid) {
            if (j != i) {
                result.alive_json.push_back(',');
            }
            infra::append_json_string(result.alive_json, devices[j].IP);
            result.alive_json.pop_back();
            result.alive_json.append(suffix);
            result.alive_json.push_back('"');
            ++j;
        }
        result.alive_json.push_back(']');
        ++result.user_count;
        i = j;
    }
    result.alive_json.push_back('}');
    return result;
}

tl::expected<NodeInfo, std::string> ParseNodeInfo(
    const infra::object& source,
    std::string_view node_type) {
    auto port = ParseServerPort(source);
    if (!port) {
        return tl::unexpected(std::move(port.error()));
    }

    NodeInfo config;
    config.NodeType = common::LowerAscii(node_type);
    config.Port = *port;

    if (auto ok = AssignOptionalNodeString(
            source, "network", config.TransportProtocol, {}, true); !ok) {
        return tl::unexpected(std::move(ok.error()));
    }

    // These spellings belong to the V2Board wire format only.
    if (config.TransportProtocol.empty() || config.TransportProtocol == common::kRaw) {
        config.TransportProtocol = common::kTcp;
    } else if (config.TransportProtocol == common::kWebSocket) {
        config.TransportProtocol = common::kWs;
    } else if (config.TransportProtocol == "splithttp") {
        config.TransportProtocol = common::kXHttp;
    }

    if (const auto* network_settings = source.if_contains("networkSettings");
        network_settings && !network_settings->is_null() &&
        !IsPanelEmptyObject(*network_settings)) {
        if (!network_settings->is_object()) {
            return tl::unexpected("networkSettings must be an object");
        }
        const auto& settings = network_settings->as_object();
        if (auto ok = AssignOptionalNodeString(
                settings, "path", config.Path, "networkSettings path"); !ok) {
            return tl::unexpected(std::move(ok.error()));
        }
        if (auto ok = AssignOptionalNodeString(
                settings, "serviceName", config.ServiceName, "networkSettings serviceName"); !ok) {
            return tl::unexpected(std::move(ok.error()));
        }
        if (const auto* headers = settings.if_contains("headers");
            headers && !headers->is_null() && !IsPanelEmptyObject(*headers)) {
            if (!headers->is_object()) {
                return tl::unexpected(
                    "networkSettings headers must be an object");
            }
            std::optional<std::string> host;
            for (const auto& [name, raw_value] : headers->as_object()) {
                if (!common::EqualsAsciiCI(name, "host")) {
                    continue;
                }
                if (!raw_value.is_string()) {
                    return tl::unexpected(
                        "networkSettings Host must be a string");
                }
                auto value = infra::NormalizeHttpAuthority(
                    raw_value.as_string(), "networkSettings Host");
                if (!value) {
                    return tl::unexpected(std::move(value.error()));
                }
                if (host && *host != *value) {
                    return tl::unexpected(
                        "networkSettings Host aliases must match");
                }
                host = std::move(*value);
            }
            config.Host = std::move(host).value_or("");
        }
    }

    // gRPC carries its service in serviceName, falling back to path; every
    // other transport uses path with the shared "/" default.
    if (config.TransportProtocol == common::kGrpc) {
        if (config.ServiceName.empty()) {
            config.ServiceName = std::exchange(config.Path, {});
        }
        config.Path.clear();
        if (auto valid = infra::ValidateGrpcServiceName(
                config.ServiceName, "networkSettings serviceName");
            !valid) {
            return tl::unexpected(std::move(valid.error()));
        }
    } else {
        auto path = infra::NormalizeTransportPath(
            config.Path, "networkSettings path");
        if (!path) {
            return tl::unexpected(std::move(path.error()));
        }
        config.Path = std::move(*path);
    }

    if (const auto* tls = source.if_contains(common::kTls);
        tls && !tls->is_null()) {
        // V2Board encodes 0 = none, 1 = TLS, 2 = REALITY; older panels send a
        // boolean. Any other value is ambiguous and rejects the node.
        if (const auto mode = PanelBoolean(*tls)) {
            config.EnableTLS = *mode;
        } else if (const auto mode = PanelUnsignedInteger(*tls); mode && *mode <= 2) {
            config.EnableTLS = (*mode == 1);
            config.EnableReality = (*mode == 2);
        } else {
            return tl::unexpected(
                "tls must be a boolean or integer 0, 1, or 2");
        }
    }

    if (auto ok = AssignOptionalNodeString(source, "flow", config.Flow, {}, true); !ok) {
        return tl::unexpected(std::move(ok.error()));
    }

    std::string raw_server_name;
    if (auto has_sni = AssignOptionalNodeString(source, "server_name", raw_server_name); !has_sni) {
        return tl::unexpected(std::move(has_sni.error()));
    } else if (*has_sni) {
        auto normalized = infra::NormalizeTlsServerName(raw_server_name, "server_name");
        if (!normalized) {
            return tl::unexpected(std::move(normalized.error()));
        }
        config.TLSServerName = std::move(*normalized);
    }
    if (auto ok = AssignOptionalNodeString(source, "cipher", config.CypherMethod, {}, true); !ok) {
        return tl::unexpected(std::move(ok.error()));
    }
    if (auto ok = AssignOptionalNodeString(
            source, "server_key", config.ShadowsocksServerKey); !ok) {
        return tl::unexpected(std::move(ok.error()));
    }
    if (const auto* host = source.if_contains("host");
        host && !host->is_null() && !host->is_string()) {
        return tl::unexpected("host must be a string");
    }

    if (config.NodeType == common::kShadowsocks) {
        if (config.CypherMethod.empty()) config.CypherMethod = common::kAes256Gcm;
        if (auto ok = ValidateUnsupportedPanelMode(
                source, "obfs", "Shadowsocks obfs is not supported by this runtime"); !ok) {
            return tl::unexpected(std::move(ok.error()));
        }
        if (auto ok = ValidateOptionalPanelObject(source, "obfs_settings"); !ok) {
            return tl::unexpected(std::move(ok.error()));
        }
    }

    if (config.NodeType == common::kVless) {
        if (auto ok = ValidateUnsupportedPanelMode(
                source, "encryption", "panel VLESS encryption is not supported by this runtime"); !ok) {
            return tl::unexpected(std::move(ok.error()));
        }
        if (auto ok = ValidateOptionalPanelObject(source, "encryption_settings"); !ok) {
            return tl::unexpected(std::move(ok.error()));
        }
        if (auto ok = ValidateOptionalPanelObject(source, "tls_settings"); !ok) {
            return tl::unexpected(std::move(ok.error()));
        }
    }

    if (config.NodeType == common::kAnyTLS) {
        if (const auto* padding = source.if_contains("padding_scheme")) {
            auto scheme = infra::ParseAnyTlsPaddingScheme(*padding, "padding_scheme");
            if (!scheme) {
                return tl::unexpected(std::move(scheme.error()));
            }
            config.PaddingScheme = std::move(*scheme);
        }
    }

    if (config.NodeType == common::kHysteria ||
        config.NodeType == common::kHysteria2) {
        auto version = ParseRequiredPanelUint32(source, "version");
        if (!version || (*version != 1 && *version != 2)) {
            return tl::unexpected(
                version ? "version must be 1 or 2" : std::move(version.error()));
        }
        config.NodeType = *version == 1
            ? std::string(common::kHysteria)
            : std::string(common::kHysteria2);

        auto up_mbps = ParseRequiredPanelUint32(source, "up_mbps");
        if (!up_mbps) {
            return tl::unexpected(std::move(up_mbps.error()));
        }
        auto down_mbps = ParseRequiredPanelUint32(source, "down_mbps");
        if (!down_mbps) {
            return tl::unexpected(std::move(down_mbps.error()));
        }
        config.HysteriaUpMbps = *up_mbps;
        config.HysteriaDownMbps = *down_mbps;

        if (const auto* ignored = source.if_contains("ignore_client_bandwidth");
            ignored && !ignored->is_null() && !PanelBoolean(*ignored)) {
            return tl::unexpected(
                "ignore_client_bandwidth must be a boolean or 0/1");
        }

        for (const std::string_view field : {"obfs", "obfs-password"}) {
            if (auto ok = ValidateUnsupportedPanelMode(
                    source, field, "Hysteria obfs is not supported by this runtime", false); !ok) {
                return tl::unexpected(std::move(ok.error()));
            }
        }
    }


    if (config.EnableReality) {
        const auto tls_settings_res =
            ResolveAlias(source, "tls_settings", "tlsSettings", "REALITY");
        if (!tls_settings_res) {
            return tl::unexpected(std::move(tls_settings_res.error()));
        }
        const auto* tls_settings_val = *tls_settings_res;
        if (!tls_settings_val || !tls_settings_val->is_object()) {
            return tl::unexpected(
                "REALITY node requires tls_settings object");
        }
        auto mapped = MapRealitySettings(
            tls_settings_val->as_object(), config.TLSServerName, config.Reality);
        if (!mapped) {
            return tl::unexpected(std::move(mapped.error()));
        }
    }
    if (const auto* base_config = source.if_contains("base_config");
        base_config && !base_config->is_null()) {
        if (!base_config->is_object()) {
            return tl::unexpected("base_config must be an object");
        }
        const auto& base = base_config->as_object();
        auto pull = ParseReportInterval(base, "pull_interval", config.PullInterval);
        if (!pull) {
            return tl::unexpected(std::move(pull.error()));
        }
        auto push = ParseReportInterval(base, "push_interval", config.PushInterval);
        if (!push) {
            return tl::unexpected(std::move(push.error()));
        }
        config.PullInterval = *pull;
        config.PushInterval = *push;
    }

    return config;
}

tl::expected<std::vector<common::DetectRule>, std::string> ExtractBlockDetectRules(
    const infra::object& config) {
    std::vector<common::DetectRule> rules;
    const auto* routes_value = config.if_contains("routes");
    if (!routes_value || routes_value->is_null()) {
        return rules;
    }
    if (!routes_value->is_array()) {
        return tl::unexpected("routes must be an array");
    }

    const auto& routes = routes_value->as_array();
    rules.reserve(routes.size());
    for (size_t i = 0; i < routes.size(); ++i) {
        const auto& route_value = routes[i];
        if (!route_value.is_object()) {
            return tl::unexpected("route entries must be objects");
        }

        const auto& route = route_value.as_object();
        const auto* action = route.if_contains("action");
        if (action && !action->is_null() && !action->is_string()) {
            return tl::unexpected("route action must be a string");
        }
        if (!action || !action->is_string() || action->as_string() != "block") {
            continue;
        }

        const auto* match_value = route.if_contains("match");
        if (!match_value || !match_value->is_array()) {
            return tl::unexpected("block route match must be an array");
        }

        const auto& matches = match_value->as_array();
        if (matches.empty()) {
            return tl::unexpected("block route match must not be empty");
        }
        for (size_t j = 0; j < matches.size(); ++j) {
            const auto& match = matches[j];
            if (!match.is_string()) {
                return tl::unexpected(
                    "block route match entries must be strings");
            }
            const std::string_view entry = match.as_string();
            if (entry.empty()) {
                return tl::unexpected(
                    "block route match entries must not be empty");
            }
            if (common::ContainsControlCharacter(entry)) {
                return tl::unexpected(
                    "block route match entries must not contain control characters");
            }
            auto compiled = common::LinearRegex::Compile(entry);
            if (!compiled) {
                return tl::unexpected(std::format(
                    "Invalid block route detect rule {} (match {}): {}",
                    i, j, compiled.error()));
            }
            rules.push_back(common::DetectRule{
                .Pattern = std::move(*compiled),
            });
        }
    }
    return rules;
}

tl::expected<std::vector<UserInfo>, std::string>
ParseUserList(infra::object&& source) {
    auto* users_value = source.if_contains("users");
    if (!users_value) {
        return tl::unexpected("users is required");
    }
    if (!users_value->is_array()) {
        return tl::unexpected("users must be an array");
    }

    auto& users_array = users_value->as_array();
    std::vector<UserInfo> users;
    users.reserve(users_array.size());
    // A repeated id would merge accounting for two users. Credentials are
    // compared after protocol derivation, when the UserStore snapshot is built.
    std::unordered_set<int64_t> seen_ids;
    seen_ids.reserve(users_array.size());
    for (size_t i = 0; i < users_array.size(); ++i) {
        auto& user_value = users_array[i];
        if (!user_value.is_object()) {
            return tl::unexpected(std::format("users[{}] must be an object", i));
        }
        auto& source_user = user_value.as_object();
        UserInfo user;

        const auto* id = source_user.if_contains("id");
        const auto parsed_id = id ? PanelUnsignedInteger(*id) : std::nullopt;
        if (!parsed_id || *parsed_id == 0 ||
            *parsed_id > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
            return tl::unexpected(std::format(
                "users[{}].id must be a positive int64", i));
        }
        user.UID = static_cast<int64_t>(*parsed_id);
        if (!seen_ids.insert(user.UID).second) {
            return tl::unexpected(std::format("users[{}].id duplicates another user", i));
        }

        auto* uuid = source_user.if_contains("uuid");
        if (!uuid || !uuid->is_string() || uuid->as_string().empty()) {
            return tl::unexpected(std::format(
                "users[{}].uuid must be a non-empty string", i));
        }
        if (common::ContainsControlCharacter(uuid->as_string())) {
            return tl::unexpected(std::format(
                "users[{}].uuid contains control characters", i));
        }
        user.UUID = std::move(uuid->as_string());

        auto flow = ParseOptionalString(source_user, "flow", i);
        if (!flow) return tl::unexpected(std::move(flow.error()));
        user.Flow = common::LowerAscii(std::move(*flow));

        auto speed_limit = ParseOptionalLimit(source_user, "speed_limit", i);
        if (!speed_limit) {
            return tl::unexpected(std::move(speed_limit.error()));
        }
        if (*speed_limit > kMaxSpeedLimitMbps) {
            return tl::unexpected(std::format(
                "users[{}].speed_limit exceeds {} Mbps",
                i, kMaxSpeedLimitMbps));
        }
        user.SpeedLimit = *speed_limit * kBytesPerSecondPerMbps;

        auto device_limit = ParseOptionalLimit(source_user, "device_limit", i);
        if (!device_limit) {
            return tl::unexpected(std::move(device_limit.error()));
        }
        if (*device_limit > std::numeric_limits<uint32_t>::max()) {
            return tl::unexpected(std::format(
                "users[{}].device_limit exceeds {}",
                i, std::numeric_limits<uint32_t>::max()));
        }
        user.DeviceLimit = static_cast<uint32_t>(*device_limit);

        auto email = ParseOptionalString(source_user, "email", i);
        if (!email) return tl::unexpected(std::move(email.error()));
        user.Email = std::move(*email);
        user_value = infra::value{};
        users.push_back(std::move(user));
    }
    return users;
}

}  // namespace api
