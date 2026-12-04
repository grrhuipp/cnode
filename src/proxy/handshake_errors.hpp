#pragma once

#include "common/asio_types.hpp"
#include "common/error.hpp"
#include "transport/async_stream.hpp"
#include "transport/buffered_stream_reader.hpp"
#include "transport/link.hpp"

#include <tl/expected.hpp>

#include <cstddef>
#include <cstdint>
#include <exception>
#include <new>
#include <span>

// 握手阶段读写的超时、取消与异常分类，入站与出站共用；不含任何准入语义。
namespace proxy {

[[nodiscard]] inline bool ConsumeStreamDeadline(
    transport::AsyncStream& stream) noexcept {
    return stream.ConsumePhaseDeadline() || stream.ConsumeIdleTimeout();
}

[[nodiscard]] inline bool ConsumeStreamWriteTimeout(
    transport::AsyncStream& stream) noexcept {
    return ConsumeStreamDeadline(stream) || stream.ConsumeWriteTimeout();
}
[[nodiscard]] inline common::ErrorCode ResolveHandshakeReadFailure(
    transport::AsyncStream& stream,
    common::ErrorCode fallback = common::ErrorCode::SOCKET_READ_FAILED) noexcept {
    return ConsumeStreamDeadline(stream) ? common::ErrorCode::TIMEOUT : fallback;
}

[[nodiscard]] inline common::ErrorCode ClassifyHandshakeReadException(
    transport::AsyncStream& stream,
    const IoSystemError& error) noexcept {
    if (ConsumeStreamDeadline(stream) || error.code() == io_error::timed_out) {
        return common::ErrorCode::TIMEOUT;
    }
    if (error.code() == io_error::operation_aborted) {
        return common::ErrorCode::CANCELLED;
    }
    return common::ErrorCode::SOCKET_READ_FAILED;
}

// 入站握手响应写失败的分类：写超时与阶段截止期归为 TIMEOUT，不计作读失败。
[[nodiscard]] inline common::ErrorCode ClassifyHandshakeWriteException(
    transport::AsyncStream& stream,
    const IoSystemError& error) noexcept {
    if (ConsumeStreamWriteTimeout(stream) || error.code() == io_error::timed_out) {
        return common::ErrorCode::TIMEOUT;
    }
    if (error.code() == io_error::operation_aborted) {
        return common::ErrorCode::CANCELLED;
    }
    return common::ErrorCode::SOCKET_WRITE_FAILED;
}

// 本次握手在这次读之前是否已经收到过字节，决定 EOF 的含义。
enum class HandshakeProgress : uint8_t {
    NotStarted,
    Started,
};

[[nodiscard]] inline common::ErrorCode ClassifyExactReadEof(
    transport::AsyncStream& stream,
    bool started) noexcept {
    return ResolveHandshakeReadFailure(
        stream,
        started ? common::ErrorCode::PROTOCOL_DECODE_FAILED
                : common::ErrorCode::SOCKET_EOF);
}

[[nodiscard]] inline common::ErrorCode ClassifyExactReadException(
    transport::AsyncStream& stream,
    const IoSystemError& error,
    bool started) noexcept {
    if (error.code() == io_error::eof) {
        return ClassifyExactReadEof(stream, started);
    }
    return ClassifyHandshakeReadException(stream, error);
}

// 唯一的握手精确读：填满 `out` 才返回成功。
// 握手首字节前 EOF 是对端正常关闭 → SOCKET_EOF；收到任何握手字节后 EOF 是
// 异常截断 → PROTOCOL_DECODE_FAILED；已触发的空闲或阶段超时优先归为 TIMEOUT。
[[nodiscard]] inline net::awaitable<tl::expected<void, common::ErrorCode>> ReadHandshakeExact(
    transport::AsyncStream& stream,
    std::span<uint8_t> out,
    HandshakeProgress progress) {
    bool started = progress == HandshakeProgress::Started;
    while (!out.empty()) {
        size_t n = 0;
        try {
            n = co_await stream.AsyncRead(net::buffer(out.data(), out.size()));
        } catch (const IoSystemError& error) {
            co_return tl::unexpected(ClassifyExactReadException(stream, error, started));
        } catch (const std::bad_alloc&) {
            co_return tl::unexpected(common::ErrorCode::RESOURCE_EXHAUSTED);
        }
        if (n == 0) {
            co_return tl::unexpected(ClassifyExactReadEof(stream, started));
        }
        started = true;
        out = out.subspan(n);
    }
    co_return tl::expected<void, common::ErrorCode>{};
}

[[nodiscard]] inline net::awaitable<tl::expected<void, common::ErrorCode>>
ReadBufferedHandshakeExact(
    transport::BufferedStreamReader& reader,
    transport::AsyncStream& stream,
    std::span<uint8_t> out,
    HandshakeProgress progress) {
    size_t step_read = 0;
    if (reader.ReadBuffered(out.data(), out.size(), step_read)) {
        co_return tl::expected<void, common::ErrorCode>{};
    }
    const bool previously_started = progress == HandshakeProgress::Started;
    bool read_ok = false;
    try {
        read_ok = co_await reader.ReadExact(out.data(), out.size(), &step_read);
    } catch (const IoSystemError& error) {
        co_return tl::unexpected(
            ClassifyExactReadException(stream, error, previously_started || step_read != 0));
    } catch (const std::bad_alloc&) {
        co_return tl::unexpected(common::ErrorCode::RESOURCE_EXHAUSTED);
    }
    if (!read_ok) {
        co_return tl::unexpected(
            ClassifyExactReadEof(stream, previously_started || step_read != 0));
    }
    co_return tl::expected<void, common::ErrorCode>{};
}

[[nodiscard]] inline bool ConsumeOutboundHandshakeTimeout(
    transport::AsyncStream& stream,
    const transport::PhaseDeadlineToken& deadline) noexcept {
    return deadline.Expired() || ConsumeStreamDeadline(stream) ||
           stream.ConsumeWriteTimeout();
}

// 出站握手异常分类：只能在 catch 块内调用。类型分类交给
// transport::ClassifyFailure，本函数只叠加握手截止期语义。
[[nodiscard]] inline common::ErrorCode ClassifyOutboundHandshakeException(
    transport::AsyncStream& stream,
    const transport::PhaseDeadlineToken& deadline,
    common::ErrorCode fallback = common::ErrorCode::SOCKET_WRITE_FAILED) noexcept {
    const common::ErrorCode code = transport::ClassifyFailure(std::current_exception(), fallback);
    if (code == common::ErrorCode::RESOURCE_EXHAUSTED) return code;
    return ConsumeOutboundHandshakeTimeout(stream, deadline) || code == common::ErrorCode::TIMEOUT
        ? common::ErrorCode::TIMEOUT
        : code;
}

}  // namespace proxy
