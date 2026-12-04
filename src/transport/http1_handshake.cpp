#include "transport/http1_handshake.hpp"
#include "common/binary_text_codec.hpp"

#include "common/const_buffer_span.hpp"
#include "common/ip_address.hpp"
#include "infra/log.hpp"
#include "common/http_headers.hpp"
#include "transport/tcp_stream.hpp"
#include "transport/ws_stream.hpp"
#include <openssl/base64.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstring>
#include <limits>
#include <optional>
#include <string>

namespace transport {
namespace {

class Http1BodyStream final : public AsyncStream {
public:
    Http1BodyStream(std::unique_ptr<AsyncStream> inner,
                    const Http1ReadFraming& read_framing,
                    bool write_chunked, Http1BodyReadOptions read_options)
        : inner_(std::move(inner))
        , read_budget_(read_options.max_body_bytes)
        , max_line_bytes_(read_options.max_line_bytes)
        , max_trailer_lines_(read_options.max_trailer_lines)
        , max_trailer_bytes_(read_options.max_trailer_bytes)
        , count_trailer_terminator_(read_options.count_trailer_terminator)
        , unbounded_body_(read_options.max_body_bytes == std::numeric_limits<uint64_t>::max())
        , read_chunked_(std::holds_alternative<Http1BodyChunked>(read_framing))
        , write_chunked_(write_chunked)
        , reject_trailing_read_ahead_(read_options.reject_trailing_read_ahead) {
        if (const auto* length = std::get_if<Http1BodyContentLength>(&read_framing)) {
            if (length->bytes > read_budget_) FailBodyRead("HTTP body too large");
            content_remaining_ = length->bytes;
        }
    }

    ~Http1BodyStream() noexcept override {
        Close();
    }

    void SetPendingMultiBuffer(common::MultiBuffer&& mb) {
        if (closed_ || read_closed_) {
            mb.clear();
            return;
        }
        if (content_remaining_) {
            const auto max_bytes = static_cast<size_t>(
                std::min<uint64_t>(mb.byte_size(), *content_remaining_));
            if (max_bytes < mb.byte_size()) {
                if (reject_trailing_read_ahead_)
                    FailBodyRead("trailing bytes after HTTP/1 Content-Length body");
                common::MultiBuffer trimmed;
                if (!mb.MovePrefixTo(trimmed, max_bytes)) {
                    throw std::bad_alloc();
                }
                mb.clear();
                mb = std::move(trimmed);
            }
        }
        if (mb.byte_size() == 0) {
            mb.clear();
            return;
        }
        pending_.MoveTo(mb);
        pending_ = std::move(mb);
    }

    net::awaitable<size_t> AsyncRead(net::mutable_buffer buffer) override {
        if (read_chunked_) {
            return ReadChunked(buffer);
        }
        if (content_remaining_) {
            return ReadContentLength(buffer);
        }
        if (unbounded_body_ && pending_.empty() && !closed_ && !read_closed_) {
            return inner_->AsyncRead(buffer);
        }
        return ReadRaw(buffer);
    }

    net::awaitable<common::MultiBuffer> ReadMultiBuffer() override {
        if (content_remaining_) {
            return ReadContentLengthMultiBuffer();
        }
        if (!read_chunked_ && unbounded_body_ && pending_.empty() &&
            !closed_ && !read_closed_) {
            return inner_->ReadMultiBuffer();
        }
        return ReadFramedOrUntilCloseMultiBuffer();
    }

    net::awaitable<void> WriteMultiBuffer(common::MultiBuffer mb) override {
        struct ClearOwned {
            common::MultiBuffer& mb;
            ~ClearOwned() noexcept { mb.clear(); }
        } clear_owned{mb};
        if (closed_ || write_closed_) {
            throw IoSystemError(io_error::operation_aborted, "http1 body write closed");
        }
        const auto bytes = mb.FrontSpan();
        if (bytes.empty()) {
            co_return;
        }
        if (!write_chunked_) {
            try {
                co_await inner_->WriteMultiBuffer(std::move(mb));
            } catch (...) {
                CloseAbortive();
                throw;
            }
            co_return;
        }
        const net::const_buffer single(bytes.data(), bytes.size());
        Http1ChunkPrefixBuffer prefix{};
        common::ConstBufferSpanBuilder<4> chunk_buffers;
        if (!AppendHttp1Chunk(chunk_buffers, prefix, {&single, 1}, bytes.size())) {
            throw IoSystemError(io_error::fault, "http1 chunk size encode failed");
        }
        try {
            co_await inner_->WriteBuffers(chunk_buffers.Span());
        } catch (...) {
            CloseAbortive();
            throw;
        }
    }

    net::awaitable<void> WriteBuffers(
        std::span<const net::const_buffer> buffers) override {
        if (closed_ || write_closed_) {
            throw IoSystemError(io_error::operation_aborted, "http1 body write closed");
        }
        size_t len = 0;
        for (const auto& buffer : buffers) {
            if (buffer.size() > std::numeric_limits<size_t>::max() - len) {
                throw IoSystemError(io_error::message_size, "http1 chunk size overflow");
            }
            len += buffer.size();
        }
        if (len == 0) {
            co_return;
        }
        if (!write_chunked_) {
            try {
                co_await inner_->WriteBuffers(buffers);
            } catch (...) {
                CloseAbortive();
                throw;
            }
            co_return;
        }
        Http1ChunkPrefixBuffer prefix{};
        common::ConstBufferSpanBuilder<16> chunk_buffers;
        if (!AppendHttp1Chunk(chunk_buffers, prefix, buffers, len)) {
            throw IoSystemError(io_error::fault, "http1 chunk size encode failed");
        }
        try {
            co_await inner_->WriteBuffers(chunk_buffers.Span());
        } catch (...) {
            CloseAbortive();
            throw;
        }
    }

    void ShutdownRead() override {
        read_closed_ = true;
        pending_.clear();
        ResetLine();
        inner_->ShutdownRead();
    }

    void ShutdownWrite() override {
        if (closed_ || write_closed_) {
            return;
        }
        if (write_chunked_) {
            CloseAbortive();
            return;
        }
        write_closed_ = true;
        inner_->ShutdownWrite();
    }

    net::awaitable<void> AsyncShutdownWrite() override {
        if (closed_ || write_closed_) {
            co_return;
        }
        write_closed_ = true;
        try {
            if (write_chunked_) {
                constexpr std::string_view kTerminator = "0\r\n\r\n";
                const net::const_buffer buffer{kTerminator.data(), kTerminator.size()};
                co_await inner_->WriteBuffers({&buffer, 1});
            }
            co_await inner_->AsyncShutdownWrite();
        } catch (...) {
            CloseAbortive();
            throw;
        }
    }

    void Cancel() noexcept override {
        NotifyCancellation();
        inner_->Cancel();
    }

    common::CancellationSource& Cancellation() noexcept override {
        return inner_->Cancellation();
    }

    void Close() override {
        if (closed_) {
            return;
        }
        closed_ = true;
        NotifyClosed();
        pending_.clear();
        inner_->Close();
    }

    void CloseAbortive() override {
        if (closed_) {
            return;
        }
        closed_ = true;
        NotifyClosed();
        pending_.clear();
        inner_->CloseAbortive();
    }

    bool IsOpen() const override {
        return !closed_ && inner_->IsOpen();
    }

protected:
    TcpStream* BaseTcpStream() override {
        return BaseTcpStreamOf(*inner_);
    }

    const TcpStream* BaseTcpStream() const override {
        return BaseTcpStreamOf(*inner_);
    }

private:
    net::awaitable<common::MultiBuffer> ReadFramedOrUntilCloseMultiBuffer() {
        if (closed_ || read_closed_) {
            co_return common::MultiBuffer{};
        }
        if (!read_chunked_) {
            if (pending_.byte_size() != 0) {
                ChargeBodyRead(pending_.byte_size());
                co_return std::move(pending_);
            }
            auto payload = co_await inner_->ReadMultiBuffer();
            ChargeBodyRead(payload.byte_size());
            co_return payload;
        }
        if (chunk_remaining_ == 0) {
            const ChunkStep step = AdvanceChunkFraming();
            if (step == ChunkStep::End ||
                (step == ChunkStep::NeedBytes && !co_await EnsureChunkPayload())) {
                co_return common::MultiBuffer{};
            }
        }
        if (pending_.byte_size() == 0) {
            pending_ = co_await inner_->ReadMultiBuffer();
        }
        if (pending_.byte_size() == 0) {
            if (closed_ || read_closed_) co_return common::MultiBuffer{};
            FailBodyRead("truncated HTTP/1 chunk payload");
        }
        if (pending_.byte_size() <= chunk_remaining_) {
            ChargeBodyRead(pending_.byte_size());
            chunk_remaining_ -= pending_.byte_size();
            if (chunk_remaining_ == 0) chunk_terminator_pending_ = true;
            co_return std::move(pending_);
        }
        if (pending_.byte_size() == chunk_remaining_ + 2) {
            const auto bytes = pending_.FrontSpan();
            if (bytes[chunk_remaining_] == '\r' &&
                bytes[chunk_remaining_ + 1] == '\n') {
                ChargeBodyRead(chunk_remaining_);
                pending_.FrontBuffer()->end -= 2;
                chunk_remaining_ = 0;
                chunk_terminator_pending_ = false;
                co_return std::move(pending_);
            }
        }
        const size_t n = std::min(pending_.byte_size(), chunk_remaining_);
        common::MultiBuffer payload;
        if (!pending_.MovePrefixTo(payload, n)) throw std::bad_alloc();
        ChargeBodyRead(n);
        chunk_remaining_ -= n;
        if (chunk_remaining_ == 0) chunk_terminator_pending_ = true;
        co_return payload;
    }

    void ChargeTrailerLine(size_t bytes) {
        if (bytes > max_trailer_bytes_ - trailer_bytes_)
            FailBodyRead("HTTP/1 chunk trailers exceed limit");
        trailer_bytes_ += bytes;
    }

    // Completes a raw read without suspending: zero once reading has ended,
    // otherwise the read-ahead prefix charged to the body budget. Empty means
    // the caller must read from inner_ and charge the result itself.
    std::optional<size_t> TryReadBuffered(net::mutable_buffer buffer) {
        if (closed_ || read_closed_ || buffer.size() == 0) {
            return 0;
        }
        if (pending_.byte_size() == 0) {
            return std::nullopt;
        }
        const size_t n = pending_.ConsumePrefixTo(std::span<uint8_t>(
            static_cast<uint8_t*>(buffer.data()), buffer.size()));
        pending_.ReleaseIfIdle();
        ChargeBodyRead(n);
        return n;
    }

    net::awaitable<size_t> ReadRaw(net::mutable_buffer buffer) {
        if (const auto buffered = TryReadBuffered(buffer)) {
            co_return *buffered;
        }
        const size_t n = co_await inner_->AsyncRead(buffer);
        ChargeBodyRead(n);
        co_return n;
    }

    // RFC 9112 6.3: a Content-Length body ends after exactly that many bytes;
    // whatever follows on the connection is not body. EOF before the end is a
    // truncated message, not a clean close.
    net::awaitable<size_t> ReadContentLength(net::mutable_buffer buffer) {
        if (closed_ || read_closed_ || *content_remaining_ == 0 || buffer.size() == 0) {
            if (content_remaining_ && *content_remaining_ == 0) {
                pending_.clear();
            }
            co_return 0;
        }
        const auto want = static_cast<size_t>(
            std::min<uint64_t>(buffer.size(), *content_remaining_));
        const net::mutable_buffer raw(buffer.data(), want);
        const auto buffered = TryReadBuffered(raw);
        const size_t n = buffered ? *buffered : co_await inner_->AsyncRead(raw);
        if (!buffered) ChargeBodyRead(n);
        if (n == 0) {
            if (closed_ || read_closed_) co_return 0;
            FailBodyRead("truncated HTTP/1 Content-Length body");
        }
        *content_remaining_ -= n;
        if (*content_remaining_ == 0) {
            pending_.clear();
        }
        co_return n;
    }

    net::awaitable<common::MultiBuffer> ReadContentLengthMultiBuffer() {
        if (closed_ || read_closed_ || *content_remaining_ == 0) {
            if (content_remaining_ && *content_remaining_ == 0) {
                pending_.clear();
            }
            co_return common::MultiBuffer{};
        }
        if (pending_.byte_size() == 0) {
            pending_ = co_await inner_->ReadMultiBuffer();
            if (pending_.byte_size() == 0) {
                if (closed_ || read_closed_) co_return common::MultiBuffer{};
                FailBodyRead("truncated HTTP/1 Content-Length body");
            }
        }
        if (pending_.byte_size() <= *content_remaining_) {
            ChargeBodyRead(pending_.byte_size());
            *content_remaining_ -= pending_.byte_size();
            co_return std::move(pending_);
        }
        common::MultiBuffer payload;
        if (reject_trailing_read_ahead_)
            FailBodyRead("trailing bytes after HTTP/1 Content-Length body");
        if (!pending_.MovePrefixTo(payload, static_cast<size_t>(*content_remaining_))) {
            throw std::bad_alloc();
        }
        ChargeBodyRead(payload.byte_size());
        *content_remaining_ = 0;
        pending_.clear();
        co_return payload;
    }

    // Parser state belongs to the stream, not a suspended read. A sniff read
    // can be cancelled after consuming part of a size line or chunk terminator.
    void ResetLine() noexcept {
        std::string{}.swap(line_);
    }

    void ChargeBodyRead(size_t bytes) {
        if (bytes > read_budget_) FailBodyRead("HTTP body too large");
        read_budget_ -= bytes;
    }

    [[noreturn]] void FailBodyRead(const char* what) {
        read_closed_ = true;
        ResetLine();
        inner_->SetAbortiveClose(true);
        throw IoSystemError(io_error::invalid_argument, what);
    }

    enum class ChunkStep { Payload, End, NeedBytes };

    // The chunked framing state machine, run over the read-ahead only: skips
    // the previous chunk's terminator, then parses the chunk-size line and,
    // after the last chunk, the trailer section. Payload: chunk_remaining_ is
    // non-zero. End: the body is complete or reading has ended. NeedBytes:
    // the read-ahead is exhausted in the middle of the framing; the progress
    // is kept in the stream, so the step resumes once pending_ is refilled.
    ChunkStep AdvanceChunkFraming() {
        const size_t wire_limit = max_line_bytes_ + 2;
        while (chunk_remaining_ == 0) {
            if (chunk_terminator_pending_) {
                constexpr std::array<uint8_t, 2> terminator{'\r', '\n'};
                while (chunk_terminator_bytes_ != terminator.size()) {
                    if (pending_.byte_size() == 0) return ChunkStep::NeedBytes;
                    const auto bytes = pending_.FrontSpan();
                    const size_t count = std::min(bytes.size(),
                        terminator.size() - chunk_terminator_bytes_);
                    for (size_t i = 0; i < count; ++i) {
                        if (bytes[i] != terminator[chunk_terminator_bytes_ + i])
                            FailBodyRead("invalid HTTP/1 chunk terminator");
                    }
                    pending_.DropPrefixBytes(count);
                    pending_.ReleaseIfIdle();
                    chunk_terminator_bytes_ += count;
                }
                chunk_terminator_bytes_ = 0;
                chunk_terminator_pending_ = false;
            }
            bool line_ok = false;
            while (line_.size() < wire_limit) {
                if (pending_.byte_size() == 0) return ChunkStep::NeedBytes;
                const auto bytes = pending_.FrontSpan();
                const auto end = std::find(bytes.begin(), bytes.end(), uint8_t{'\n'});
                const bool finished = end != bytes.end();
                const size_t count = finished
                    ? static_cast<size_t>(end - bytes.begin()) + 1
                    : bytes.size();
                if (count > wire_limit - line_.size()) break;
                line_.append(reinterpret_cast<const char*>(bytes.data()), count);
                pending_.DropPrefixBytes(count);
                pending_.ReleaseIfIdle();
                if (finished) {
                    if (line_.size() >= 2 && line_[line_.size() - 2] == '\r') {
                        line_.resize(line_.size() - 2);
                        line_ok = line_.size() <= max_line_bytes_;
                    }
                    break;
                }
            }
            if (!line_ok) {
                if (closed_ || read_closed_) return ChunkStep::End;
                FailBodyRead("incomplete HTTP/1 chunk-size or trailer line");
            }
            if (reading_trailers_) {
                if (line_.empty()) {
                    if (count_trailer_terminator_) ChargeTrailerLine(2);
                    if (reject_trailing_read_ahead_ && pending_.byte_size() != 0)
                        FailBodyRead("trailing bytes after HTTP/1 chunked body");
                    ResetLine();
                    read_closed_ = true;
                    pending_.clear();
                    return ChunkStep::End;
                }
                std::string_view trailer_name;
                std::string_view trailer_value;
                if (!common::SplitAndValidateHttpHeaderLine(
                        line_, trailer_name, trailer_value)) {
                    FailBodyRead("invalid HTTP/1 chunk trailer line");
                }
                const size_t line_bytes = line_.size() + 2;
                ResetLine();
                ++trailer_lines_;
                if (trailer_lines_ > max_trailer_lines_)
                    FailBodyRead("HTTP/1 chunk trailers exceed limit");
                ChargeTrailerLine(line_bytes);
                continue;
            }
            const auto chunk_size = common::ParseHttpChunkSize(line_);
            ResetLine();
            if (!chunk_size) FailBodyRead("invalid HTTP/1 chunk-size line");
            if (*chunk_size == 0) {
                reading_trailers_ = true;
                continue;
            }
            if (*chunk_size > read_budget_) FailBodyRead("HTTP body too large");
            chunk_remaining_ = *chunk_size;
        }
        return ChunkStep::Payload;
    }

    // Slow path of AdvanceChunkFraming, entered only after it reported
    // NeedBytes: refills the read-ahead until the framing is decided.
    net::awaitable<bool> EnsureChunkPayload() {
        for (;;) {
            pending_ = co_await inner_->ReadMultiBuffer();
            if (pending_.byte_size() == 0) {
                if (closed_ || read_closed_) co_return false;
                FailBodyRead(chunk_terminator_pending_
                    ? "incomplete HTTP/1 chunk terminator"
                    : "incomplete HTTP/1 chunk-size or trailer line");
            }
            switch (AdvanceChunkFraming()) {
                case ChunkStep::Payload: co_return true;
                case ChunkStep::End: co_return false;
                case ChunkStep::NeedBytes: break;
            }
        }
    }

    net::awaitable<size_t> ReadChunked(net::mutable_buffer buffer) {
        if (closed_ || read_closed_) {
            co_return 0;
        }
        auto* out = static_cast<uint8_t*>(buffer.data());
        const size_t capacity = buffer.size();
        if (capacity == 0) {
            co_return 0;
        }

        if (chunk_remaining_ == 0) {
            const ChunkStep step = AdvanceChunkFraming();
            if (step == ChunkStep::End ||
                (step == ChunkStep::NeedBytes && !co_await EnsureChunkPayload())) {
                co_return 0;
            }
        }
        const net::mutable_buffer raw(out, std::min(capacity, chunk_remaining_));
        const auto buffered = TryReadBuffered(raw);
        const size_t n = buffered ? *buffered : co_await inner_->AsyncRead(raw);
        if (!buffered) ChargeBodyRead(n);
        if (n == 0) {
            if (closed_ || read_closed_) co_return 0;
            FailBodyRead("truncated HTTP/1 chunk payload");
        }
        chunk_remaining_ -= n;
        if (chunk_remaining_ == 0) chunk_terminator_pending_ = true;
        co_return n;
    }

    std::unique_ptr<AsyncStream> inner_;
    common::MultiBuffer pending_;
    size_t chunk_remaining_ = 0;
    // Unread Content-Length body bytes; empty unless the body is so framed.
    std::optional<uint64_t> content_remaining_;
    uint64_t read_budget_;
    size_t max_line_bytes_;
    size_t max_trailer_lines_;
    size_t max_trailer_bytes_;
    bool count_trailer_terminator_;
    bool unbounded_body_ = false;
    std::string line_;
    size_t chunk_terminator_bytes_ = 0;
    size_t trailer_lines_ = 0;
    size_t trailer_bytes_ = 0;
    bool chunk_terminator_pending_ = false;
    bool reading_trailers_ = false;
    bool read_chunked_ = false;
    bool write_chunked_ = false;
    bool reject_trailing_read_ahead_ = false;
    bool read_closed_ = false;
    bool write_closed_ = false;
    bool closed_ = false;
};

[[nodiscard]] bool IsReservedUpgradeHeader(std::string_view key) noexcept {
    return common::EqualsAsciiCI(key, "Host") ||
           common::EqualsAsciiCI(key, "Upgrade") ||
           common::EqualsAsciiCI(key, "Connection") ||
           common::EqualsAsciiCI(key, "Sec-WebSocket-Key") ||
           common::EqualsAsciiCI(key, "Sec-WebSocket-Version");
}

void LogHeadReadFailure(std::string_view scope, uint64_t conn_id, common::ErrorCode error) {
    if (error == common::ErrorCode::SOCKET_EOF) {
        LOG_CONN_DEBUG(conn_id, "{} peer closed while reading HTTP/1 message head", scope);
    } else if (error == common::ErrorCode::PROTOCOL_DECODE_FAILED) {
        LOG_CONN_DEBUG(conn_id, "{} invalid, oversized or incomplete HTTP/1 message head", scope);
    } else if (error == common::ErrorCode::PROTOCOL_UNSUPPORTED) {
        LOG_CONN_DEBUG(conn_id, "{} unsupported HTTP/1 transfer coding", scope);
    }
}

// HTTPUpgrade 与 WebSocket（RFC 6455 4.2.2）共用的 101 响应；WebSocket 在结束
// 空行之前追加 Sec-WebSocket-Accept。
constexpr std::string_view kSwitchingProtocolsResponse =
    "HTTP/1.1 101 Switching Protocols\r\n"
    "Upgrade: websocket\r\n"
    "Connection: Upgrade\r\n"
    "\r\n";
constexpr std::string_view kSwitchingProtocolsFields =
    kSwitchingProtocolsResponse.substr(0, kSwitchingProtocolsResponse.size() - 2);

// RFC 9110 7.2 / RFC 3986 3.2.2-3: Host is a URI host, not necessarily a
// DNS name. Empty is defined for a target without an authority.
bool IsValidHttp1Host(std::string_view value) {
    if (value.empty()) return true;
    constexpr std::string_view kNamePunctuation = "-._~!$&'()*+,;=";
    const auto is_name_char = [](unsigned char ch) {
        return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
               (ch >= '0' && ch <= '9');
    };
    if (value.front() == '[') {
        const auto close = value.find(']');
        if (close == std::string_view::npos) return false;
        const auto literal = value.substr(1, close - 1);
        if (literal.starts_with('v') || literal.starts_with('V')) {
            const auto dot = literal.find('.');
            if (dot == std::string_view::npos || dot < 2 || dot + 1 == literal.size() ||
                !std::ranges::all_of(literal.substr(1, dot - 1),
                    [](char ch) { return common::HexDigitValue(ch) >= 0; }) ||
                !std::ranges::all_of(literal.substr(dot + 1), [&](char ch) {
                    return is_name_char(ch) || ch == ':' ||
                           kNamePunctuation.find(ch) != std::string_view::npos;
                })) return false;
        } else {
            if (literal.find('%') != std::string_view::npos) return false;
            const auto ip = common::ParseLiteral(literal);
            if (!ip || !ip->is_v6()) return false;
        }
        value.remove_prefix(close + 1);
    } else {
        const auto colon = value.find(':');
        const auto name = value.substr(0, colon);
        if (name.empty()) return false;
        for (size_t i = 0; i < name.size(); ++i) {
            const char ch = name[i];
            if (is_name_char(ch) || kNamePunctuation.find(ch) != std::string_view::npos) continue;
            if (ch != '%' || name.size() - i < 3 ||
                common::HexDigitValue(name[i + 1]) < 0 ||
                common::HexDigitValue(name[i + 2]) < 0) return false;
            i += 2;
        }
        if (colon == std::string_view::npos) return true;
        value.remove_prefix(colon);
    }
    // The RFC port grammar is *DIGIT; an empty port has no effect.
    return value.empty() || (value.front() == ':' &&
        std::ranges::all_of(value.substr(1), [](char ch) { return ch >= '0' && ch <= '9'; }));
}

// RFC 9112 6.3 / RFC 9110 5.6.1: combine all field lines, ignore empty
// list members, and accept only equal, representable decimal lengths.
bool ReadContentLengths(std::string_view value, std::optional<uint64_t>& length) {
    while (!value.empty()) {
        const auto comma = value.find(',');
        const auto part = common::TrimHttpOws(value.substr(0, comma));
        if (!part.empty()) {
            uint64_t bytes = 0;
            const auto [last, ec] = std::from_chars(part.data(), part.data() + part.size(), bytes);
            if (ec != std::errc{} || last != part.data() + part.size() ||
                (length && *length != bytes)) return false;
            length = bytes;
        }
        if (comma == std::string_view::npos) break;
        value.remove_prefix(comma + 1);
    }
    return true;
}

struct Http1TransferCodings {
    bool chunked = false;
    bool final_chunked = false;
    bool unsupported = false;
};

// Parse transfer-coding parameters before looking for the next list comma:
// quoted values can contain commas. The field parser has checked CTLs.
bool ReadTransferCodings(std::string_view value, Http1TransferCodings& codings) {
    const auto consume_token = [&value] {
        size_t length = 0;
        while (length < value.size() && common::IsValidHttpHeaderName(value.substr(length, 1))) ++length;
        const auto token = value.substr(0, length);
        value.remove_prefix(length);
        return token;
    };
    while (!value.empty()) {
        value = common::TrimHttpOws(value);
        if (value.empty()) break;
        if (value.front() == ',') {
            value.remove_prefix(1);
            continue;
        }
        const auto coding = consume_token();
        if (coding.empty()) return false;
        const bool chunked = common::EqualsAsciiCI(coding, "chunked");
        if (chunked && codings.chunked) return false;
        codings.chunked |= chunked;
        codings.final_chunked = chunked;
        codings.unsupported |= !chunked;
        for (;;) {
            value = common::TrimHttpOws(value);
            if (value.empty() || value.front() == ',') break;
            // Chunked defines no parameters (RFC 9112 7.1).
            if (value.front() != ';' || chunked) return false;
            value = common::TrimHttpOws(value.substr(1));
            if (consume_token().empty()) return false;
            value = common::TrimHttpOws(value);
            if (!value.starts_with('=')) return false;
            value = common::TrimHttpOws(value.substr(1));
            if (!value.starts_with('"')) {
                if (consume_token().empty()) return false;
                continue;
            }
            size_t end = 1;
            for (; end < value.size(); ++end) {
                if (value[end] == '"') break;
                if (value[end] == '\\') ++end;
            }
            if (end >= value.size()) return false;
            value.remove_prefix(end + 1);
        }
    }
    return true;
}

enum class Http1FieldError { Malformed, UnsupportedCoding };

struct Http1Fields {
    std::optional<std::string_view> host;
    std::optional<Http1ReadFraming> framing;
    std::optional<std::string_view> ws_key;
    std::optional<std::string_view> ws_version;
    bool connection_close = false;
    bool connection_upgrade = false;
    bool seen_upgrade = false;
    bool first_upgrade_websocket = false;
    bool expect_100_continue = false;
    bool duplicate_ws_key = false;
    bool duplicate_ws_version = false;

    [[nodiscard]] bool HasWebSocketUpgrade() const noexcept {
        return first_upgrade_websocket && connection_upgrade;
    }
};

[[nodiscard]] bool HeaderValueContainsTokenCI(std::string_view value, std::string_view token) {
    while (!value.empty()) {
        const size_t comma = value.find(',');
        if (common::EqualsAsciiCI(common::TrimAscii(value.substr(0, comma)), token)) {
            return true;
        }
        if (comma == std::string_view::npos) {
            break;
        }
        value.remove_prefix(comma + 1);
    }
    return false;
}

// The single header pass is shared by both receivers. HTTP/1.0 TE is
// faulty regardless of body presence; otherwise bodyless responses apply
// rule 1 before CL/TE framing (RFC 9112 6.1 and 6.3).
tl::expected<Http1Fields, Http1FieldError> ParseHttp1Fields(
    std::string_view fields, bool http11, bool request, bool bodyless = false) {
    Http1Fields result;
    std::optional<uint64_t> length;
    Http1TransferCodings codings;
    bool has_length = false;
    bool has_transfer_encoding = false;
    while (fields != "\r\n") {
        const size_t end = fields.find("\r\n");
        if (end == std::string_view::npos) return tl::unexpected(Http1FieldError::Malformed);
        std::string_view name, value;
        if (!common::SplitAndValidateHttpHeaderLine(fields.substr(0, end), name, value))
            return tl::unexpected(Http1FieldError::Malformed);
        fields.remove_prefix(end + 2);
        if (request && common::EqualsAsciiCI(name, "Host")) {
            if (result.host || !IsValidHttp1Host(value))
                return tl::unexpected(Http1FieldError::Malformed);
            result.host = value;
        } else if (common::EqualsAsciiCI(name, "Transfer-Encoding")) {
            has_transfer_encoding = true;
            if (!http11 || (!bodyless && !ReadTransferCodings(value, codings)))
                return tl::unexpected(Http1FieldError::Malformed);
        } else if (!bodyless && common::EqualsAsciiCI(name, "Content-Length")) {
            has_length = true;
            if (!ReadContentLengths(value, length))
                return tl::unexpected(Http1FieldError::Malformed);
        } else if (common::EqualsAsciiCI(name, "Connection")) {
            result.connection_close |= HeaderValueContainsTokenCI(value, "close");
            result.connection_upgrade |= HeaderValueContainsTokenCI(value, "upgrade");
        } else if (common::EqualsAsciiCI(name, "Upgrade")) {
            if (!result.seen_upgrade) {
                result.seen_upgrade = true;
                result.first_upgrade_websocket =
                    common::EqualsAsciiCI(common::TrimAscii(value), "websocket");
            }
        } else if (request && common::EqualsAsciiCI(name, "Expect")) {
            result.expect_100_continue |= HeaderValueContainsTokenCI(value, "100-continue");
        } else if (request && common::EqualsAsciiCI(name, "Sec-WebSocket-Key")) {
            if (result.ws_key) result.duplicate_ws_key = true;
            else result.ws_key = common::TrimAscii(value);
        } else if (request && common::EqualsAsciiCI(name, "Sec-WebSocket-Version")) {
            if (result.ws_version) result.duplicate_ws_version = true;
            else result.ws_version = common::TrimAscii(value);
        }
    }
    if (request && http11 && !result.host)
        return tl::unexpected(Http1FieldError::Malformed);
    if (bodyless) {
        result.framing = Http1BodyContentLength{0};
    } else if (has_transfer_encoding) {
        // Reject TE+CL rather than interpreting ambiguous framing. A request
        // also has to end its coding list with chunked.
        if (has_length || (!codings.chunked && !codings.unsupported) ||
            (request && !codings.final_chunked))
            return tl::unexpected(Http1FieldError::Malformed);
        if (codings.unsupported) return tl::unexpected(Http1FieldError::UnsupportedCoding);
        result.framing = Http1BodyChunked{};
    } else if (has_length) {
        if (!length) return tl::unexpected(Http1FieldError::Malformed);
        result.framing = Http1BodyContentLength{*length};
    }
    return result;
}

std::string_view ExtractStartLine(std::string_view head) {
    return head.substr(0, head.find("\r\n"));
}

// `initial` holds bytes already consumed while sniffing the protocol.
net::awaitable<tl::expected<void, common::ErrorCode>> ReadHttp1MessageHead(
    AsyncStream& stream, Http1MessageHead& head, std::span<const uint8_t> initial = {},
    Http1HeadReadLimits limits = {});

net::awaitable<tl::expected<void, common::ErrorCode>> ReadHttp1Response(
    AsyncStream& stream, Http1ResponseHead& response, Http1HeadReadLimits limits,
    bool accept_switch) {
    for (;;) {
        auto remaining_limits = limits;
        if (limits.max_head_bytes != 0) {
            if (response.header_bytes >= limits.max_head_bytes)
                co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
            remaining_limits.max_head_bytes -= response.header_bytes;
        }
        auto read = co_await ReadHttp1MessageHead(stream, response.head, {}, remaining_limits);
        if (!read) co_return tl::unexpected(read.error());
        response.header_bytes += response.head.header_end;
        if (limits.max_head_bytes == 0 && response.header_bytes > 256 * 1024)
            co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
        const auto text = response.head.Text();
        const auto line = ExtractStartLine(text);
        const size_t space = line.find(' ');
        if (space == std::string_view::npos)
            co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
        const auto version = line.substr(0, space);
        const auto rest = line.substr(space + 1);
        const auto token = rest.substr(0, rest.find(' '));
        int status = 0;
        const auto [end, ec] = std::from_chars(
            token.data(), token.data() + token.size(), status);
        const bool http11 = version == "HTTP/1.1";
        if ((!http11 && version != "HTTP/1.0") ||
            token.size() != 3 || ec != std::errc{} ||
            end != token.data() + token.size() || status < 100 || status > 599 ||
            !common::IsValidHttpHeaderValue(rest))
            co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);

        const auto fields = ParseHttp1Fields(text.substr(line.size() + 2), http11,
            false, status < 200 || status == 204 || status == 304);
        if (!fields)
            co_return tl::unexpected(fields.error() == Http1FieldError::UnsupportedCoding
                ? common::ErrorCode::PROTOCOL_UNSUPPORTED : common::ErrorCode::PROTOCOL_DECODE_FAILED);
        if (status == 101 && (!accept_switch || !http11))
            co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
        if (status < 200 && status != 101) continue;
        response.status = status;
        response.framing = fields->framing.value_or(Http1BodyUntilClose{});
        response.keep_alive = http11 && !fields->connection_close &&
            !std::holds_alternative<Http1BodyUntilClose>(response.framing);
        response.has_websocket_upgrade = fields->HasWebSocketUpgrade();
        co_return tl::expected<void, common::ErrorCode>{};
    }
}

net::awaitable<tl::expected<void, common::ErrorCode>> ReadHttp1MessageHead(
    AsyncStream& stream, Http1MessageHead& head, std::span<const uint8_t> initial,
    Http1HeadReadLimits limits) {
    if (!head.extended_storage.empty() && head.header_end != 0) {
        head.extended_storage.erase(0, head.header_end);
        head.size = head.extended_storage.size();
        head.header_end = 0;
        head.bytes = reinterpret_cast<const uint8_t*>(head.extended_storage.data());
        if (head.extended_storage.empty()) std::string{}.swap(head.extended_storage);
    }
    if (head.storage) {
        if (head.header_end != 0) {
            const size_t remaining = head.size - head.header_end;
            if (remaining != 0) {
                uint8_t* data = head.storage->Tail().data();
                std::memmove(data, data + head.header_end, remaining);
                head.bytes = data;
                head.size = remaining;
                head.header_end = 0;
            } else if (initial.empty()) {
                head.storage.reset();
                head.bytes = nullptr;
                head.size = 0;
                head.header_end = 0;
            } else {
                head.bytes = head.storage->Tail().data();
                head.size = 0;
                head.header_end = 0;
            }
        } else if (head.size == 0 && initial.empty()) {
            head.storage.reset();
            head.bytes = nullptr;
        }
    }
    if (!head.storage) {
        if (initial.empty()) {
            common::MultiBuffer mb = co_await stream.ReadMultiBuffer();
            common::BufferGuard first = mb.pop_front();
            if (!mb.empty()) stream.PrependReadMultiBuffer(std::move(mb));
            if (!first || first->IsEmpty()) {
                co_return tl::unexpected(common::ErrorCode::SOCKET_EOF);
            }
            first->CompactToFront();
            const size_t first_len = first->Len();
            first->Reset();
            head.storage = std::move(first);
            head.bytes = head.storage->Tail().data();
            head.header_end = 0;
            head.size = first_len;
        } else {
            head.storage = common::BufferGuard{common::Buffer::New()};
            if (!head.storage) {
                co_return tl::unexpected(common::ErrorCode::RESOURCE_EXHAUSTED);
            }
            head.bytes = head.storage->Tail().data();
            head.header_end = 0;
            head.size = 0;
        }
    }
    uint8_t* data = head.storage->Tail().data();
    const size_t capacity = head.storage->Available();
    const size_t head_limit = limits.max_head_bytes ? limits.max_head_bytes : capacity;
    if (head.extended_storage.empty()) head.bytes = data;
    if (!initial.empty()) {
        if (initial.size() > head_limit || head.size > head_limit - initial.size())
            co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
        if (head.extended_storage.empty() && initial.size() <= capacity - head.size) {
            std::memcpy(data + head.size, initial.data(), initial.size());
        } else {
            if (head.extended_storage.empty())
                head.extended_storage.assign(reinterpret_cast<const char*>(data), head.size);
            head.extended_storage.append(
                reinterpret_cast<const char*>(initial.data()), initial.size());
            head.bytes = reinterpret_cast<const uint8_t*>(head.extended_storage.data());
        }
        head.size += initial.size();
    }

    constexpr std::string_view kTerminator = "\r\n\r\n";
    size_t scanned = 0;
    size_t line_start = 0;
    size_t line_scanned = 0;
    for (;;) {
        const std::string_view received(reinterpret_cast<const char*>(head.bytes), head.size);
        const size_t from = scanned < kTerminator.size() - 1
            ? 0 : scanned - (kTerminator.size() - 1);
        const size_t end = received.find(kTerminator, from);
        const size_t checked_size = end == std::string_view::npos
            ? received.size() : end + kTerminator.size();
        if (checked_size > head_limit)
            co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
        if (limits.max_line_bytes != 0) {
            while (line_start < checked_size) {
                const size_t scan_from = line_scanned > line_start ? line_scanned - 1 : line_start;
                const size_t crlf = received.find("\r\n", scan_from);
                if (crlf != std::string_view::npos && crlf + 2 <= checked_size) {
                    if (crlf - line_start > limits.max_line_bytes)
                        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
                    line_start = line_scanned = crlf + 2;
                } else {
                    const size_t partial = checked_size - line_start;
                    if (partial > limits.max_line_bytes &&
                        (partial - limits.max_line_bytes != 1 || received[checked_size - 1] != '\r'))
                        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
                    line_scanned = checked_size;
                    break;
                }
            }
        }
        if (end != std::string_view::npos) {
            head.header_end = checked_size;
            co_return tl::expected<void, common::ErrorCode>{};
        }
        scanned = head.size;
        if (head.size >= head_limit)
            co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
        if (head.extended_storage.empty() && head.size < capacity) {
            const size_t want = std::min(capacity - head.size, head_limit - head.size);
            const size_t n = co_await stream.AsyncRead(net::buffer(data + head.size, want));
            if (n == 0) co_return tl::unexpected(common::ErrorCode::SOCKET_EOF);
            head.size += n;
        } else {
            if (head.extended_storage.empty())
                head.extended_storage.assign(reinterpret_cast<const char*>(data), head.size);
            const size_t want = std::min(capacity, head_limit - head.size);
            const size_t n = co_await stream.AsyncRead(net::buffer(data, want));
            if (n == 0) co_return tl::unexpected(common::ErrorCode::SOCKET_EOF);
            head.extended_storage.append(reinterpret_cast<const char*>(data), n);
            head.size += n;
            head.bytes = reinterpret_cast<const uint8_t*>(head.extended_storage.data());
        }
    }
}

}  // namespace

net::awaitable<tl::expected<void, common::ErrorCode>> ReadHttp1ResponseHead(
    AsyncStream& stream, Http1ResponseHead& response, Http1HeadReadLimits limits) {
    return ReadHttp1Response(stream, response, limits, false);
}

namespace {

// Keeps the transport's tolerant space-delimited line parsing; callers still
// apply their own method and target constraints.
Http1RequestLine ParseHttp1RequestLine(std::string_view request_line) {
    Http1RequestLine line;
    const size_t first_space = request_line.find(' ');
    if (first_space == std::string_view::npos) {
        return line;
    }
    line.method = request_line.substr(0, first_space);
    const size_t start = request_line.find_first_not_of(' ', first_space + 1);
    if (start == std::string_view::npos) {
        return line;
    }
    const size_t end = request_line.find(' ', start);
    if (end == std::string_view::npos) {
        return line;
    }
    line.target = request_line.substr(start, end - start);
    const size_t version_start = request_line.find_first_not_of(' ', end + 1);
    if (version_start != std::string_view::npos) {
        const size_t version_end = request_line.find(' ', version_start);
        line.version = request_line.substr(version_start, version_end - version_start);
    }
    return line;
}

// Visits the value (leading whitespace removed) of each `name` field line in
// order until `visit` returns true; returns whether it did.
template <class Visit>
bool VisitHeaderValuesCI(std::string_view head, std::string_view name, Visit&& visit) {
    size_t line_start = 0;
    while (line_start < head.size()) {
        const size_t line_end = head.find("\r\n", line_start);
        if (line_end == std::string_view::npos || line_end == line_start) {
            break;
        }
        const std::string_view line = head.substr(line_start, line_end - line_start);
        if (const size_t colon = line.find(':');
            colon != std::string_view::npos &&
            common::EqualsAsciiCI(line.substr(0, colon), name)) {
            size_t value_start = colon + 1;
            while (value_start < line.size() &&
                   (line[value_start] == ' ' || line[value_start] == '\t')) {
                ++value_start;
            }
            if (visit(line.substr(value_start))) {
                return true;
            }
        }
        line_start = line_end + 2;
    }
    return false;
}

}  // namespace

std::string_view ExtractHeaderValueCI(std::string_view head, std::string_view name) {
    std::string_view first;
    (void)VisitHeaderValuesCI(head, name, [&first](std::string_view value) {
        first = value;
        return true;
    });
    return first;
}

size_t CountHeadersCI(std::string_view head, std::string_view name) {
    size_t count = 0;
    (void)VisitHeaderValuesCI(head, name, [&count](std::string_view) {
        ++count;
        return false;
    });
    return count;
}

namespace {

bool HeaderContainsTokenCI(std::string_view value, std::string_view token) {
    while (!value.empty()) {
        const size_t comma = value.find(',');
        if (common::EqualsAsciiCI(common::TrimAscii(value.substr(0, comma)), token)) {
            return true;
        }
        if (comma == std::string_view::npos) {
            break;
        }
        value.remove_prefix(comma + 1);
    }
    return false;
}

}  // namespace

void AppendRequestStart(HeaderBlockBuffer& request,
                        std::string_view method,
                        std::string_view path,
                        std::string_view host) {
    request.append(method);
    request.push_back(' ');
    request.append(path);
    request.append(" HTTP/1.1\r\n");
    request.append("Host: ");
    request.append(host);
    request.append("\r\n");
}

void AppendHeaderLine(HeaderBlockBuffer& out,
                      std::string_view name,
                      std::string_view value) {
    out.append(name);
    out.append(": ");
    out.append(value);
    out.append("\r\n");
}

bool HeaderListContainsTokenCI(std::string_view head,
                               std::string_view name,
                               std::string_view token) {
    return VisitHeaderValuesCI(head, name, [token](std::string_view value) {
        return HeaderContainsTokenCI(value, token);
    });
}

void RecordExtractedRealIp(std::string_view head,
                           std::string_view header_name,
                           InboundTransportMetadata* metadata) {
    if (!metadata || header_name.empty()) {
        return;
    }
    std::string_view val = ExtractHeaderValueCI(head, header_name);
    val = common::TrimAscii(val.substr(0, val.find(',')));
    if (!val.empty()) {
        metadata->real_ip.assign(val);
    }
}

std::string_view PublicHttpTargetForLog(std::string_view value) {
    constexpr std::string_view invalid = "[invalid HTTP target]";
    value = common::TrimAscii(value);
    value = value.substr(0, value.find_first_of("?#"));
    if (value.empty()) return "-";
    for (unsigned char ch : value) {
        if (ch <= ' ' || ch >= 0x7f || ch == '\\') return invalid;
    }
    // A single leading slash is an origin path, not an authority. In
    // particular, '@' in that path is not URL userinfo.
    if (value.starts_with('/') && !value.starts_with("//")) return value;
    if (value == "*") return value;

    size_t authority_start = 0;
    const auto scheme_end = value.find("://");
    if (scheme_end != std::string_view::npos) {
        const auto scheme = value.substr(0, scheme_end);
        const auto alpha = [](char ch) {
            return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
        };
        if (scheme.empty() || !alpha(scheme.front())) return invalid;
        for (char ch : scheme) {
            if (!alpha(ch) && !(ch >= '0' && ch <= '9') &&
                ch != '+' && ch != '-' && ch != '.') return invalid;
        }
        authority_start = scheme_end + 3;
    } else if (value.starts_with("//")) {
        authority_start = 2;
    }
    const auto authority_end = value.find('/', authority_start);
    auto authority = value.substr(authority_start, authority_end - authority_start);
    if (authority.empty()) return invalid;
    const auto at = authority.find('@');
    if (at != std::string_view::npos) {
        authority.remove_prefix(at + 1);
        if (authority.find('@') != std::string_view::npos) return invalid;
    }
    if (authority.empty()) return invalid;
    // Validate host/port boundaries before exposing any authority. This is
    // deliberately log-only: malformed URL spellings retain no raw bytes.
    std::string_view port;
    if (authority.starts_with('[')) {
        const auto close = authority.find(']');
        if (close == std::string_view::npos || close == 1) return invalid;
        for (char ch : authority.substr(1, close - 1)) {
            if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
                  (ch >= 'A' && ch <= 'F') || ch == ':' || ch == '.')) return invalid;
        }
        if (close + 1 < authority.size()) {
            if (authority[close + 1] != ':') return invalid;
            port = authority.substr(close + 2);
            if (port.empty()) return invalid;
        }
    } else {
        const auto colon = authority.find(':');
        const auto host = authority.substr(0, colon);
        if (host.empty()) return invalid;
        for (char ch : host) {
            if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9') || ch == '-' || ch == '.' ||
                  ch == '_')) return invalid;
        }
        if (colon != std::string_view::npos) {
            port = authority.substr(colon + 1);
            if (port.empty()) return invalid;
        }
    }
    for (char ch : port) {
        if (ch < '0' || ch > '9') return invalid;
    }
    if (at != std::string_view::npos) value.remove_prefix(authority_start + at + 1);
    return value;
}

std::string_view PublicHttpMethodForLog(std::string_view value) {
    if (value.empty()) return "[invalid method]";
    for (char ch : value) {
        // RFC 9110 token grammar. Do not echo arbitrary request-line tokens.
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') ||
              std::string_view("!#$%&'*+-.^_`|~").find(ch) != std::string_view::npos)) {
            return "[invalid method]";
        }
    }
    return value;
}

std::string SanitizeHttpRequestLineForLog(const Http1RequestLine& line) {
    const auto method = PublicHttpMethodForLog(line.method);
    const auto target = PublicHttpTargetForLog(line.target);
    // RFC 9112 HTTP-version is HTTP-name "/" DIGIT "." DIGIT. Neither
    // invalid versions nor ignored trailing tokens are safe diagnostic text.
    const auto version = line.version.size() == 8 && line.version.starts_with("HTTP/") &&
                         line.version[5] >= '0' && line.version[5] <= '9' &&
                         line.version[6] == '.' &&
                         line.version[7] >= '0' && line.version[7] <= '9'
        ? line.version : std::string_view("[invalid version]");
    constexpr size_t kLimit = 160;
    const size_t public_size = method.size() + target.size() + version.size() + 2;
    std::string out;
    out.reserve(std::min(public_size, kLimit) + 3);
    const auto append = [&out](std::string_view part) {
        for (unsigned char ch : part) {
            if (out.size() == kLimit) break;
            if (ch == '\r' || ch == '\n' || ch == '\t') {
                out.push_back(' ');
            } else {
                out.push_back(std::isprint(ch) ? static_cast<char>(ch) : '?');
            }
        }
    };
    append(method);
    append(" ");
    append(target);
    append(" ");
    append(version);
    if (public_size > kLimit) out.append("...");
    return out;
}


net::awaitable<tl::expected<Http1Request, common::ErrorCode>> ReadHttp1Request(
    AsyncStream& stream,
    std::string_view scope,
    uint64_t conn_id,
    std::span<const uint8_t> initial) {
    Http1Request request;
    if (auto read = co_await ReadHttp1MessageHead(stream, request.head, initial); !read) {
        LogHeadReadFailure(scope, conn_id, read.error());
        co_return tl::unexpected(read.error());
    }
    const std::string_view text = request.head.Text();
    request.start_line = ExtractStartLine(text);
    request.line = ParseHttp1RequestLine(request.start_line);
    const bool http11 = request.line.version == "HTTP/1.1";
    const auto fields = ParseHttp1Fields(text.substr(request.start_line.size() + 2),
        http11, true);
    if (fields) request.host = fields->host.value_or(std::string_view{});
    LOG_CONN_TRACE(conn_id,
        "{} request line='{}' method='{}' path='{}' host='{}' bytes={}",
        scope,
        SanitizeHttpRequestLineForLog(request.line),
        PublicHttpMethodForLog(request.line.method),
        PublicHttpTargetForLog(request.line.target),
        PublicHttpTargetForLog(request.host),
        request.head.size);
    const bool valid_line = (http11 || request.line.version == "HTTP/1.0") &&
        common::IsValidHttpHeaderName(request.line.method) &&
        common::IsValidHttpHeaderValue(request.start_line);
    if (!fields || !valid_line) {
        const bool unsupported = valid_line && fields.error() == Http1FieldError::UnsupportedCoding;
        constexpr std::string_view kBadRequest =
            "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        constexpr std::string_view kUnsupportedCoding =
            "HTTP/1.1 501 Not Implemented\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        if (!co_await WriteFullToStream(stream, unsupported ? kUnsupportedCoding : kBadRequest))
            co_return tl::unexpected(common::ErrorCode::SOCKET_WRITE_FAILED);
        co_return tl::unexpected(unsupported ? common::ErrorCode::PROTOCOL_UNSUPPORTED
                                            : common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }
    request.body_framing = fields->framing;
    request.keep_alive = http11 && !fields->connection_close;
    request.expect_100_continue = http11 && fields->expect_100_continue;
    request.has_websocket_upgrade = fields->HasWebSocketUpgrade();
    request.ws_key = fields->ws_key.value_or(std::string_view{});
    request.ws_version = fields->ws_version.value_or(std::string_view{});
    request.duplicate_ws_key = fields->duplicate_ws_key;
    request.duplicate_ws_version = fields->duplicate_ws_version;
    co_return std::move(request);
}

bool RejectHostMismatch(std::string_view scope,
                        uint64_t conn_id,
                        std::string_view expected_host,
                        std::string_view host) {
    if (expected_host.empty() || common::EqualsAsciiCI(host, expected_host)) {
        return false;
    }
    LOG_CONN_DEBUG(conn_id,
        "{} host mismatch expected='{}' actual='{}'",
        scope,
        PublicHttpTargetForLog(expected_host),
        PublicHttpTargetForLog(host));
    return true;
}

void MoveReadAhead(AsyncStream& stream, Http1MessageHead& head) {
    if (auto read_ahead = head.TakeReadAheadMultiBuffer(); !read_ahead.empty()) {
        stream.PrependReadMultiBuffer(std::move(read_ahead));
    }
}

net::awaitable<tl::expected<Http1MessageHead, common::ErrorCode>>
ExecuteHttp1UpgradeClientHandshake(
    AsyncStream& stream,
    std::string_view scope,
    uint64_t conn_id,
    std::string_view host,
    std::string_view path,
    const common::HttpHeaders* headers,
    std::string_view ws_key) {
    const std::string_view req_path = common::EffectiveHttpPath(path);
    {
        size_t reserve_size =
            (ws_key.empty() ? 96 : 160) + req_path.size() + host.size() + ws_key.size();
        if (headers) {
            for (const auto& [key, value] : *headers) {
                if (!key.empty() && !IsReservedUpgradeHeader(key)) {
                    reserve_size += key.size() + value.size() + 4;
                }
            }
        }
        HeaderBlockBuffer request;
        request.reserve(reserve_size);
        AppendRequestStart(request, "GET", req_path, host);
        request.append("Upgrade: websocket\r\n");
        request.append("Connection: Upgrade\r\n");
        if (!ws_key.empty()) {
            AppendHeaderLine(request, "Sec-WebSocket-Key", ws_key);
            request.append("Sec-WebSocket-Version: 13\r\n");
        }
        if (headers) {
            for (const auto& [key, value] : *headers) {
                if (!key.empty() && !IsReservedUpgradeHeader(key)) {
                    AppendHeaderLine(request, key, value);
                }
            }
        }
        request.append("\r\n");
        const auto view = request.View();
        const net::const_buffer buffer(view.data(), view.size());
        try {
            co_await stream.WriteBuffers(std::span<const net::const_buffer>{&buffer, 1});
        } catch (...) {
            LOG_CONN_DEBUG(conn_id, "{} client failed to send upgrade request", scope);
            co_return tl::unexpected(common::ErrorCode::SOCKET_WRITE_FAILED);
        }
    }
    Http1ResponseHead parsed;
    if (auto read = co_await ReadHttp1Response(stream, parsed, {}, true); !read) {
        LogHeadReadFailure(scope, conn_id, read.error());
        co_return tl::unexpected(read.error());
    }
    if (parsed.status != 101) {
        LOG_CONN_DEBUG(conn_id, "{} client upgrade rejected", scope);
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }
    if (!parsed.has_websocket_upgrade) {
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }
    co_return std::move(parsed.head);
}

net::awaitable<bool> WriteFullToStream(AsyncStream& stream, std::string_view bytes) {
    if (bytes.empty()) {
        co_return true;
    }
    const net::const_buffer buffer{bytes.data(), bytes.size()};
    try {
        co_await stream.WriteBuffers(std::span<const net::const_buffer>{&buffer, 1});
    } catch (...) {
        co_return false;
    }
    co_return true;
}


std::unique_ptr<AsyncStream> MakeHttp1BodyStream(
    std::unique_ptr<AsyncStream> inner,
    Http1ReadFraming read_framing,
    bool write_chunked,
    common::MultiBuffer&& read_ahead,
    Http1BodyReadOptions read_options) {
    auto body = std::make_unique<Http1BodyStream>(
        std::move(inner), read_framing, write_chunked, read_options);
    body->SetPendingMultiBuffer(std::move(read_ahead));
    return body;
}

namespace {

void LogPathMismatch(std::string_view scope,
                     uint64_t conn_id,
                     std::string_view configured_path,
                     std::string_view target) {
    LOG_CONN_DEBUG(conn_id,
        "{} path mismatch expected='{}' actual='{}'",
        scope,
        PublicHttpTargetForLog(common::EffectiveHttpPath(configured_path)),
        PublicHttpTargetForLog(target));
}

}  // namespace

net::awaitable<TransportBuildResult> DoHttp1ServerHandshake(
    std::unique_ptr<AsyncStream> stream,
    const HttpConfig& cfg,
    uint64_t conn_id,
    InboundTransportMetadata* transport_metadata,
    std::span<const uint8_t> initial) {
    constexpr std::string_view kScope = "HTTP server";
    auto request = co_await ReadHttp1Request(*stream, kScope, conn_id, initial);
    if (!request) {
        co_return tl::unexpected(request.error());
    }
    const Http1RequestLine& line = request->line;
    if (line.method.empty() || !common::PathPrefixMatchesSegment(cfg.path, line.target)) {
        LogPathMismatch(kScope, conn_id, cfg.path, line.target);
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }
    if (!cfg.method.empty() && !common::EqualsAsciiCI(line.method, cfg.method)) {
        LOG_CONN_DEBUG(conn_id,
            "HTTP server method mismatch expected='{}' actual='{}'",
            PublicHttpMethodForLog(cfg.method),
            PublicHttpMethodForLog(line.method));
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }
    if (RejectHostMismatch(kScope, conn_id,
                           common::ResolveConfiguredHttpHost(cfg.host, &cfg.headers),
                           request->host)) {
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }

    RecordExtractedRealIp(request->head.Text(), cfg.real_ip_header, transport_metadata);

    constexpr std::string_view kDefaultOkResponse =
        "HTTP/1.1 200 OK\r\n"
        "Cache-Control: no-store\r\n\r\n";
    bool wrote = false;
    if (cfg.headers.empty()) {
        wrote = co_await WriteFullToStream(*stream, kDefaultOkResponse);
    } else {
        HeaderBlockBuffer response;
        response.reserve(96 + cfg.headers.size() * 32);
        response.append("HTTP/1.1 200 OK\r\nCache-Control: no-store\r\n");
        for (const auto& [key, value] : cfg.headers) {
            if (!key.empty()) {
                AppendHeaderLine(response, key, value);
            }
        }
        response.append("\r\n");
        wrote = co_await WriteFullToStream(*stream, response.View());
    }
    if (!wrote) {
        LOG_CONN_DEBUG(conn_id, "HTTP server failed to send 200 response");
        co_return tl::unexpected(common::ErrorCode::SOCKET_WRITE_FAILED);
    }

    MoveReadAhead(*stream, request->head);
    LOG_CONN_DEBUG(conn_id, "HTTP server handshake completed (path={})",
                   PublicHttpTargetForLog(common::EffectiveHttpPath(cfg.path)));
    co_return std::move(stream);
}

net::awaitable<TransportBuildResult> DoHttp1ClientHandshake(
    std::unique_ptr<AsyncStream> stream,
    const HttpConfig& cfg,
    std::string_view host,
    uint64_t conn_id) {
    const std::string_view req_path = common::EffectiveHttpPath(cfg.path);
    const std::string_view method = cfg.method.empty()
        ? std::string_view("PUT") : std::string_view(cfg.method);
    {
        size_t reserve_size = 64 + method.size() + req_path.size() + host.size();
        for (const auto& [key, value] : cfg.headers) {
            if (!key.empty() && !common::EqualsAsciiCI(key, "Host")) {
                reserve_size += key.size() + value.size() + 4;
            }
        }
        HeaderBlockBuffer request;
        request.reserve(reserve_size);
        AppendRequestStart(request, method, req_path, host);
        for (const auto& [key, value] : cfg.headers) {
            if (!key.empty() && !common::EqualsAsciiCI(key, "Host")) {
                AppendHeaderLine(request, key, value);
            }
        }
        request.append("\r\n");
        const auto view = request.View();
        const net::const_buffer buffer(view.data(), view.size());
        try {
            co_await stream->WriteBuffers(std::span<const net::const_buffer>{&buffer, 1});
        } catch (...) {
            LOG_CONN_DEBUG(conn_id, "HTTP client failed to send request");
            co_return tl::unexpected(common::ErrorCode::SOCKET_WRITE_FAILED);
        }
    }
    {
        Http1ResponseHead response;
        if (auto read = co_await ReadHttp1ResponseHead(*stream, response); !read) {
            LogHeadReadFailure("HTTP", conn_id, read.error());
            co_return tl::unexpected(read.error());
        }
        if (response.status != 200) {
            LOG_CONN_DEBUG(conn_id, "HTTP client request rejected");
            co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
        }
        MoveReadAhead(*stream, response.head);
    }
    LOG_CONN_DEBUG(conn_id, "HTTP client handshake completed (host={} path={})",
                   PublicHttpTargetForLog(host), PublicHttpTargetForLog(req_path));
    co_return std::move(stream);
}

net::awaitable<TransportBuildResult> DoHttpUpgradeServerHandshake(
    std::unique_ptr<AsyncStream> stream,
    const HttpUpgradeConfig& cfg,
    uint64_t conn_id,
    InboundTransportMetadata* transport_metadata) {
    constexpr std::string_view kScope = "HTTPUpgrade server";
    auto request = co_await ReadHttp1Request(*stream, kScope, conn_id);
    if (!request) {
        co_return tl::unexpected(request.error());
    }
    if (!request->start_line.starts_with("GET ") ||
        !common::PathMatchesExactly(cfg.path, request->line.target)) {
        LogPathMismatch(kScope, conn_id, cfg.path, request->line.target);
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }
    if (!request->has_websocket_upgrade) {
        LOG_CONN_DEBUG(conn_id, "HTTPUpgrade server received invalid upgrade headers");
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }
    // The switch cannot interrupt an HTTP request body (RFC 9110 7.8).
    if (request->MayHaveBody()) {
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_UNSUPPORTED);
    }
    if (RejectHostMismatch(kScope, conn_id,
                           common::ResolveConfiguredHttpHost(cfg.host, &cfg.headers),
                           request->host)) {
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }

    RecordExtractedRealIp(request->head.Text(), cfg.real_ip_header, transport_metadata);

    if (!co_await WriteFullToStream(*stream, kSwitchingProtocolsResponse)) {
        LOG_CONN_DEBUG(conn_id, "HTTPUpgrade server failed to send 101 response");
        co_return tl::unexpected(common::ErrorCode::SOCKET_WRITE_FAILED);
    }

    MoveReadAhead(*stream, request->head);
    LOG_CONN_DEBUG(conn_id, "HTTPUpgrade server handshake completed (path={})",
                   PublicHttpTargetForLog(common::EffectiveHttpPath(cfg.path)));
    co_return std::move(stream);
}

net::awaitable<TransportBuildResult> DoHttpUpgradeClientHandshake(
    std::unique_ptr<AsyncStream> stream,
    const HttpUpgradeConfig& cfg,
    std::string_view host,
    uint64_t conn_id) {
    const std::string_view req_path = common::EffectiveHttpPath(cfg.path);
    const std::string_view effective_host =
        common::ResolveConfiguredHttpHost(cfg.host, &cfg.headers, host);
    auto head = co_await ExecuteHttp1UpgradeClientHandshake(
        *stream, "HTTPUpgrade", conn_id, effective_host, req_path, &cfg.headers);
    if (!head) {
        co_return tl::unexpected(head.error());
    }
    MoveReadAhead(*stream, *head);
    LOG_CONN_DEBUG(conn_id, "HTTPUpgrade client handshake completed (host={} path={})",
                   PublicHttpTargetForLog(effective_host), PublicHttpTargetForLog(req_path));
    co_return std::move(stream);
}

// 路径语义与 HTTPUpgrade 及 Xray websocket hub 一致：忽略 query 后与配置路径
// （未配置即 "/"）严格相等，根路径不放行其他路径。
net::awaitable<TransportBuildResult> DoWsServerHandshake(
    std::unique_ptr<AsyncStream> stream,
    const WsConfig& ws_cfg,
    uint64_t conn_id,
    InboundTransportMetadata* transport_metadata) {
    constexpr std::string_view kScope = "WebSocket server";
    auto request = co_await ReadHttp1Request(*stream, kScope, conn_id);
    if (!request) {
        co_return tl::unexpected(request.error());
    }
    const std::string_view text = request->head.Text();
    if (!request->has_websocket_upgrade) {
        LOG_CONN_DEBUG(conn_id, "WebSocket server missing 'Upgrade: websocket' header");
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }
    if (!request->start_line.starts_with("GET ") ||
        !request->start_line.ends_with(" HTTP/1.1") ||
        request->duplicate_ws_version ||
        request->ws_version != "13") {
        LOG_CONN_DEBUG(conn_id, "WebSocket server received invalid upgrade request");
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }
    if (request->MayHaveBody()) {
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_UNSUPPORTED);
    }
    if (!common::PathMatchesExactly(ws_cfg.path, request->line.target)) {
        LogPathMismatch(kScope, conn_id, ws_cfg.path, request->line.target);
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }
    if (RejectHostMismatch(kScope, conn_id,
                           common::ResolveConfiguredHttpHost({}, &ws_cfg.headers),
                           request->host)) {
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }

    // RFC 6455 4.2.1: the key is a singleton base64-encoded 16-byte nonce.
    const std::string_view ws_key = request->ws_key;
    std::array<uint8_t, 18> decoded_key;
    if (request->duplicate_ws_key || ws_key.size() != 24 ||
        ws_key[22] != '=' || ws_key[23] != '=' ||
        EVP_DecodeBlock(decoded_key.data(),
            reinterpret_cast<const uint8_t*>(ws_key.data()), 24) != 18) {
        LOG_CONN_DEBUG(conn_id, "WebSocket server received invalid Sec-WebSocket-Key header");
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }

    RecordExtractedRealIp(text, ws_cfg.real_ip_header, transport_metadata);

    const auto ws_accept = EncodeWsAccept(ws_key);
    constexpr std::string_view kAcceptPrefix = "Sec-WebSocket-Accept: ";
    constexpr std::string_view kHeaderEnd = "\r\n\r\n";
    std::array<char,
               kSwitchingProtocolsFields.size() + kAcceptPrefix.size() + 28 + kHeaderEnd.size()>
        response{};
    size_t pos = 0;
    std::memcpy(response.data() + pos, kSwitchingProtocolsFields.data(), kSwitchingProtocolsFields.size());
    pos += kSwitchingProtocolsFields.size();
    std::memcpy(response.data() + pos, kAcceptPrefix.data(), kAcceptPrefix.size());
    pos += kAcceptPrefix.size();
    std::memcpy(response.data() + pos, ws_accept.data(), ws_accept.size());
    pos += ws_accept.size();
    std::memcpy(response.data() + pos, kHeaderEnd.data(), kHeaderEnd.size());
    pos += kHeaderEnd.size();
    if (!co_await WriteFullToStream(*stream, std::string_view(response.data(), pos))) {
        LOG_CONN_DEBUG(conn_id, "WebSocket server failed to send 101 response");
        co_return tl::unexpected(common::ErrorCode::SOCKET_WRITE_FAILED);
    }

    // Bytes read past the request head belong to the WebSocket frame stream.
    auto ws = std::make_unique<BaseWsStream>(std::move(stream), false);
    const size_t pending_bytes = request->head.ReadAhead().size();
    if (auto read_ahead = request->head.TakeReadAheadMultiBuffer(); !read_ahead.empty()) {
        ws->SetPendingMultiBuffer(std::move(read_ahead));
    }
    LOG_CONN_DEBUG(conn_id, "WebSocket server handshake completed (path={} pending={})",
                   PublicHttpTargetForLog(common::EffectiveHttpPath(ws_cfg.path)),
                   pending_bytes);
    co_return std::unique_ptr<AsyncStream>(std::move(ws));
}

}  // namespace transport
