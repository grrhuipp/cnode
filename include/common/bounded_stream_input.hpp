#pragma once

#include "common/asio_types.hpp"
#include "common/error.hpp"
#include "common/multi_buffer.hpp"

#include <asio/as_tuple.hpp>
#include <asio/use_awaitable.hpp>
#include <tl/expected.hpp>

#include <cstddef>
#include <optional>
#include <utility>

namespace common {

// Single-threaded bounded logical stream input queue with reader/writer
// backpressure. Owned by one Worker executor; zero locks, zero virtuals,
// and zero SignalChannel heap allocations until a coroutine actually suspends.
class BoundedStreamInput final {
public:
    BoundedStreamInput(net::any_io_executor executor, size_t max_bytes) noexcept
        : executor_(std::move(executor))
        , max_bytes_(max_bytes) {}

    BoundedStreamInput(const BoundedStreamInput&) = delete;
    BoundedStreamInput& operator=(const BoundedStreamInput&) = delete;

    [[nodiscard]] bool HasQueued() const noexcept { return !queued_.empty(); }
    [[nodiscard]] size_t QueuedBytes() const noexcept { return queued_.byte_size(); }
    [[nodiscard]] size_t MaxBytes() const noexcept { return max_bytes_; }
    [[nodiscard]] bool Closed() const noexcept { return closed_; }
    [[nodiscard]] ErrorCode Error() const noexcept { return error_; }

    // Non-blocking push. Returns true if consumed (or dropped due to empty /
    // closed / oversized single chunk); returns false if backpressured.
    [[nodiscard]] bool TryPush(MultiBuffer& mb, bool drop_oversized = false) {
        const size_t bytes = mb.byte_size();
        if (bytes == 0 || closed_ || (drop_oversized && bytes > max_bytes_)) {
            mb.clear();
            return true;
        }
        if (queued_.byte_size() + bytes > max_bytes_) {
            return false;
        }
        mb.MoveTo(queued_, true);
        WakeReader();
        return true;
    }

    // Appends unconditionally when budget is tracked externally (e.g. Mux).
    void PushUnchecked(MultiBuffer& mb) {
        const size_t bytes = mb.byte_size();
        if (bytes == 0 || closed_) {
            mb.clear();
            return;
        }
        mb.MoveTo(queued_, true);
        WakeReader();
    }

    // Backpressured push: waits until space is available or the pipe closes.
    net::awaitable<void> PushSlow(MultiBuffer mb) {
        const size_t bytes = mb.byte_size();
        while (!closed_ && queued_.byte_size() + bytes > max_bytes_) {
            if (!space_signal_) {
                space_signal_.emplace(executor_, 1);
            }
            auto [ec] = co_await space_signal_->async_receive(
                net::as_tuple(net::use_awaitable));
            if (ec) {
                mb.clear();
                co_return;
            }
        }
        if (closed_) {
            mb.clear();
            co_return;
        }
        mb.MoveTo(queued_, true);
        WakeReader();
    }

    // Non-blocking read fast path. Returns true when payload was popped.
    [[nodiscard]] bool TryRead(MultiBuffer& out) noexcept {
        if (error_ != ErrorCode::OK || queued_.empty()) {
            return false;
        }
        out = std::move(queued_);
        WakeWriter();
        return true;
    }

    // Awaits the next chunk, clean EOF (empty MultiBuffer), or terminal error.
    [[nodiscard]] net::awaitable<tl::expected<MultiBuffer, ErrorCode>> Read() {
        while (error_ == ErrorCode::OK && queued_.empty() && !closed_) {
            if (!read_signal_) {
                read_signal_.emplace(executor_, 1);
            }
            auto [ec] = co_await read_signal_->async_receive(
                net::as_tuple(net::use_awaitable));
            if (ec) {
                co_return tl::unexpected(ErrorCode::CANCELLED);
            }
        }
        if (error_ != ErrorCode::OK) {
            queued_.clear();
            co_return tl::unexpected(error_);
        }
        if (!queued_.empty()) {
            auto payload = std::move(queued_);
            WakeWriter();
            co_return payload;
        }
        co_return MultiBuffer{};
    }

    // Discards unread bytes and wakes any backpressured writer without setting an error.
    void ClearQueued() noexcept {
        queued_.clear();
        WakeWriter();
    }

    // Clean remote EOF: retains unread bytes until drained by reader.
    void CloseEof() noexcept {
        if (closed_) return;
        closed_ = true;
        WakeReader();
        WakeWriter();
    }

    // Terminal error/cancellation: first non-OK error wins, drops unread bytes.
    // Returns true if this call transitioned error_ from OK to non-OK.
    bool Abort(ErrorCode error) noexcept {
        if (error == ErrorCode::OK) {
            CloseEof();
            return false;
        }
        const bool first_error = (error_ == ErrorCode::OK);
        if (!first_error) return false;
        closed_ = true;
        error_ = error;
        queued_.clear();
        WakeReader();
        WakeWriter();
        return true;
    }

private:
    void WakeReader() noexcept {
        if (read_signal_) (void)read_signal_->try_send(IoErrorCode{});
    }
    void WakeWriter() noexcept {
        if (space_signal_) (void)space_signal_->try_send(IoErrorCode{});
    }

    net::any_io_executor executor_;
    std::optional<SignalChannel> read_signal_;
    std::optional<SignalChannel> space_signal_;
    MultiBuffer queued_;
    size_t max_bytes_ = 0;
    ErrorCode error_ = ErrorCode::OK;
    bool closed_ = false;
};

}  // namespace common
