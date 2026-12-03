#pragma once

#include "common/allocator.hpp"

#include <asio/awaitable.hpp>
#include <asio/cancellation_state.hpp>
#include <asio/experimental/channel.hpp>
#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/ip/udp.hpp>
#include <asio/this_coro.hpp>

#include <atomic>
#include <cstdint>
#include <system_error>
#include <type_traits>


namespace net = asio;
namespace io_error = asio::error;

using tcp = net::ip::tcp;
using udp = net::ip::udp;
using IoErrorCode = std::error_code;
using IoSystemError = std::system_error;

// asio's default channel traits store queued values in std::deque; using RingDeque
// releases heap capacity back to mimalloc when the overflow queue drains.
namespace common {

template <typename... Signatures>
struct ChannelTraits {
    template <typename... NewSignatures>
    struct rebind {
        using other = ChannelTraits<NewSignatures...>;
    };
};

template <typename R, typename... Args, typename... Signatures>
struct ChannelTraits<R(asio::error_code, Args...), Signatures...> {
    template <typename... NewSignatures>
    struct rebind {
        using other = ChannelTraits<NewSignatures...>;
    };

    template <typename Element>
    struct container {
        using type = RingDeque<Element>;
    };

    using receive_cancelled_signature = R(asio::error_code, Args...);

    template <typename F>
    static void invoke_receive_cancelled(F f) {
        const asio::error_code e = asio::experimental::error::channel_cancelled;
        static_cast<F&&>(f)(e, std::decay_t<Args>()...);
    }

    using receive_closed_signature = R(asio::error_code, Args...);

    template <typename F>
    static void invoke_receive_closed(F f) {
        const asio::error_code e = asio::experimental::error::channel_closed;
        static_cast<F&&>(f)(e, std::decay_t<Args>()...);
    }
};

using SignalChannel = net::experimental::basic_channel<
    net::any_io_executor,
    ChannelTraits<>,
    void(IoErrorCode)>;

inline void TrySendNoexcept(SignalChannel& channel, IoErrorCode ec = {}) noexcept {
    try { (void)channel.try_send(ec); } catch (...) {}
}

inline void CloseNoexcept(SignalChannel& channel) noexcept {
    try { channel.close(); } catch (...) {}
}


// 读到 EOF 时区分对端关闭与本端取消：调用协程已被取消则抛出 operation_aborted。
// `cancellation` 取自调用协程的 net::this_coro::cancellation_state。
inline void ThrowIfCancelledOnEof(const net::cancellation_state& cancellation,
                                  const char* cancel_what = nullptr) {
    if (cancellation.cancelled() == net::cancellation_type::none) return;
    if (cancel_what) throw IoSystemError(io_error::operation_aborted, cancel_what);
    throw IoSystemError(io_error::operation_aborted);
}

// Lock-free thread-local fast path for per-Worker execution_context::service
// lookup without locking Asio's internal service_registry mutex on hot paths.
//
// Atomic & ABA proof:
// - `Epoch()` is a per-Service 64-bit monotonic generation incremented with
//   `acq_rel` on cold lifecycle transitions (`Invalidate()` in service install,
//   `shutdown()`, and destructor). Steady-state traffic never writes `Epoch()`.
// - Even if an `execution_context` is destroyed on another thread and a new
//   context reuses the exact same address (`&context`), the old service's
//   `shutdown()` / destructor strictly happens-before freeing `context` and
//   advances `Epoch()`, preventing stale/ABA pointer reuse without dereferencing
//   freed service memory.
template <typename Service>
struct ExecutionServiceCache {
    struct Slot {
        net::execution_context* context = nullptr;
        Service* service = nullptr;
        uint64_t epoch = 0;
    };

    static std::atomic<uint64_t>& Epoch() noexcept {
        static std::atomic<uint64_t> epoch{1};
        return epoch;
    }

    static Slot& LocalSlot() noexcept {
        static thread_local Slot slot;
        return slot;
    }

    static void Invalidate() noexcept {
        Epoch().fetch_add(1, std::memory_order_acq_rel);
        LocalSlot() = {};
    }

    [[nodiscard]] static Service& Use(net::execution_context& context) {
        auto& slot = LocalSlot();
        const uint64_t current = Epoch().load(std::memory_order_acquire);
        if (slot.context == &context && slot.epoch == current && slot.service != nullptr) [[likely]] {
            return *slot.service;
        }
        auto& service = net::use_service<Service>(context);
        slot.context = &context;
        slot.service = &service;
        slot.epoch = Epoch().load(std::memory_order_acquire);
        return service;
    }

    [[nodiscard]] static Service* FindOptional(net::execution_context& context) noexcept {
        auto& slot = LocalSlot();
        const uint64_t current = Epoch().load(std::memory_order_acquire);
        if (slot.context == &context && slot.epoch == current) [[likely]] {
            return slot.service;
        }
        Service* service = net::has_service<Service>(context)
            ? &net::use_service<Service>(context)
            : nullptr;
        slot.context = &context;
        slot.service = service;
        slot.epoch = Epoch().load(std::memory_order_acquire);
        return service;
    }
};
}  // namespace common
