#pragma once

#include "common/cancellation.hpp"
#include "common/error.hpp"
#include "transport/link.hpp"
#include "transport/timeout_scheduler.hpp"
#include <asio/as_tuple.hpp>
#include <asio/bind_cancellation_slot.hpp>
#include <asio/cancellation_signal.hpp>
#include <asio/use_awaitable.hpp>
#include <chrono>
#include <algorithm>
#include <cstdint>
#include <new>
#include <stdexcept>

namespace transport {

// Stream/socket aggregate deadlines on the owning Worker's timeout scheduler.
template<class Owner>
class ConnectionTimeouts final : private TimeoutEvent {
public:
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;

    ConnectionTimeouts(net::io_context& io_context, Owner& owner)
        : TimeoutEvent(io_context), owner_(owner) {}
    ConnectionTimeouts(const ConnectionTimeouts&) = delete;
    ConnectionTimeouts& operator=(const ConnectionTimeouts&) = delete;
    ~ConnectionTimeouts() noexcept { Stop(); }

    void SetIdleTimeout(std::chrono::seconds timeout) {
        if (stopped_) return;
        idle_enabled_ = timeout > std::chrono::seconds::zero();
        idle_timeout_ = idle_enabled_ ? timeout : std::chrono::seconds::zero();
        idle_expired_ = false;
        idle_deadline_ = idle_enabled_ ? Deadline(timeout) : kNone;
        Reconcile();
    }

    void SetWriteTimeout(std::chrono::seconds timeout) {
        if (stopped_) return;
        write_timeout_ = timeout > std::chrono::seconds::zero() ? timeout : std::chrono::seconds::zero();
        write_expired_ = false;
        if (write_pending_) write_deadline_ = MakeDeadline(write_timeout_);
        Reconcile();
    }

    [[nodiscard]] PhaseDeadlineToken StartPhaseDeadline(std::chrono::seconds timeout) {
        ++phase_generation_;
        phase_expired_ = false;
        UpdateFlags();
        if (stopped_ || timeout <= std::chrono::seconds::zero()) {
            phase_deadline_ = kNone;
            ReconcileNoThrow();
            return {};
        }
        phase_deadline_ = Deadline(timeout);
        armed_deadline_ = kNone;
        try {
            Reconcile();
        } catch (...) {
            phase_deadline_ = kNone;
            ReconcileNoThrow();
            throw;
        }
        return {&flags_, kPhaseMask, &phase_generation_, phase_generation_};
    }

    void ClearPhaseDeadline() noexcept {
        ++phase_generation_;
        phase_deadline_ = kNone;
        phase_expired_ = false;
        UpdateFlags();
        ReconcileNoThrow();
    }

    [[nodiscard]] bool ConsumeIdleTimeout() noexcept { return Consume(idle_expired_); }
    [[nodiscard]] bool ConsumeWriteTimeout() noexcept { return Consume(write_expired_); }
    [[nodiscard]] bool ConsumePhaseDeadline() noexcept { return Consume(phase_expired_); }

    [[nodiscard]] bool IsPending(bool is_read) const noexcept {
        return is_read ? read_pending_ : write_pending_;
    }
    [[nodiscard]] bool HasWriteTimeout() const noexcept {
        return write_timeout_ > std::chrono::seconds::zero();
    }
    [[nodiscard]] bool Stopped() const noexcept { return stopped_; }
    void CheckCanBeginRead() const { CheckCanBegin(read_pending_); }
    void CheckCanBeginWrite() const { CheckCanBegin(write_pending_); }
    void BeginRead() {
        CheckCanBegin(read_pending_);
        read_pending_ = true;
        try { Reconcile(); }
        catch (...) { read_pending_ = false; throw; }
    }
    void EndRead() noexcept { read_pending_ = false; ReconcileNoThrow(); }

    void BeginWrite() {
        CheckCanBegin(write_pending_);
        write_pending_ = true;
        write_expired_ = false;
        write_deadline_ = MakeDeadline(write_timeout_);
        try { Reconcile(); }
        catch (...) { write_pending_ = false; write_deadline_ = kNone; throw; }
    }
    void EndWrite() noexcept { write_pending_ = false; write_deadline_ = kNone; ReconcileNoThrow(); }

    void TouchActivity() noexcept {
        if (stopped_ || !idle_enabled_) return;
        idle_deadline_ = Deadline(idle_timeout_);
        idle_expired_ = false;
        ReconcileNoThrow();
    }

    void Stop() noexcept {
        if (stopped_) return;
        stopped_ = true;
        idle_enabled_ = false;
        read_pending_ = write_pending_ = false;
        idle_deadline_ = write_deadline_ = phase_deadline_ = kNone;
        Cancel();
        armed_deadline_ = kNone;
    }

private:
    static constexpr uint8_t kIdleMask = 1u << 0;
    static constexpr uint8_t kWriteMask = 1u << 2;
    static constexpr uint8_t kPhaseMask = 1u << 3;
    // 无截止期哨兵：Deadline() 饱和到 max 与"未设置"在 Earliest/OnTimeout 中本就等价，
    // armed_deadline_ 只记录 < max 的已调度时刻。
    static constexpr TimePoint kNone = TimePoint::max();

    static TimePoint Deadline(std::chrono::seconds timeout) noexcept {
        const auto now = Clock::now();
        const auto remaining = TimePoint::max() - now;
        if (timeout >= std::chrono::duration_cast<std::chrono::seconds>(remaining)) return TimePoint::max();
        return now + std::chrono::duration_cast<Clock::duration>(timeout);
    }
    static TimePoint MakeDeadline(std::chrono::seconds timeout) noexcept {
        if (timeout <= std::chrono::seconds::zero()) return kNone;
        return Deadline(timeout);
    }
    static std::chrono::milliseconds DelayUntil(TimePoint deadline) noexcept {
        const auto now = Clock::now();
        if (deadline <= now) return std::chrono::milliseconds::zero();
        return std::chrono::ceil<std::chrono::milliseconds>(deadline - now);
    }
    void CheckCanBegin(bool pending) const {
        if (stopped_) throw std::logic_error("connection timeouts stopped");
        if (pending) throw std::logic_error("connection permits one operation per direction");
    }
    bool Consume(bool& expired) noexcept {
        const bool result = expired;
        expired = false;
        UpdateFlags();
        return result;
    }
    void UpdateFlags() noexcept {
        flags_ = (idle_expired_ ? kIdleMask : 0) | (write_expired_ ? kWriteMask : 0) |
                 (phase_expired_ ? kPhaseMask : 0);
    }
    [[nodiscard]] TimePoint Earliest() const noexcept {
        return std::min({idle_deadline_, write_deadline_, phase_deadline_});
    }
    void Reconcile() {
        if (stopped_) return;
        const auto first = Earliest();
        if (first == kNone) {
            Cancel();
            armed_deadline_ = kNone;
            return;
        }
        // Earlier waits can safely wake later deadlines; avoid churn when idle
        // activity moves its deadline forward.
        if (Valid() && armed_deadline_ <= first) return;
        armed_deadline_ = kNone;
        if (!ScheduleAfter(DelayUntil(first))) {
            Cancel();
            return;
        }
        armed_deadline_ = first;
    }
    void ReconcileNoThrow() noexcept {
        try { Reconcile(); }
        catch (const std::bad_alloc&) { Fail(common::ErrorCode::RESOURCE_EXHAUSTED); }
        catch (...) { Fail(common::ErrorCode::INTERNAL); }
    }
    void OnTimeout() noexcept override {
        armed_deadline_ = kNone;
        if (stopped_) return;
        const auto now = Clock::now();
        if (idle_deadline_ <= now) idle_expired_ = true;
        if (write_deadline_ <= now) write_expired_ = true;
        if (phase_deadline_ <= now) phase_expired_ = true;
        UpdateFlags();
        if (idle_expired_ || write_expired_ || phase_expired_) {
            Stop();
            owner_.OnTimeout(common::ErrorCode::CANCELLED);
            return;
        }
        ReconcileNoThrow();
    }
    void Fail(common::ErrorCode reason) noexcept {
        Stop();
        owner_.OnTimeout(reason);
    }

    Owner& owner_;
    TimePoint idle_deadline_ = kNone, write_deadline_ = kNone, phase_deadline_ = kNone;
    TimePoint armed_deadline_ = kNone;
    std::chrono::seconds idle_timeout_{0}, write_timeout_{0};
    uint32_t phase_generation_ = 0;
    uint8_t flags_ = 0;
    bool idle_enabled_ = false, read_pending_ = false, write_pending_ = false, stopped_ = false;
    bool idle_expired_ = false, write_expired_ = false, phase_expired_ = false;
};

// Holds one direction's operation slot for the scope of a wait. With
// `adopt_existing` an operation already pending in that direction keeps it.
template<class Timeouts, bool IsRead>
struct OperationTimeoutScope {
    explicit OperationTimeoutScope(Timeouts& timeouts, bool adopt_existing = false)
        : timeouts(timeouts)
        , owns(!adopt_existing || !timeouts.IsPending(IsRead)) {
        if (owns) {
            if constexpr (IsRead) timeouts.BeginRead();
            else timeouts.BeginWrite();
        }
    }
    OperationTimeoutScope(const OperationTimeoutScope&) = delete;
    OperationTimeoutScope& operator=(const OperationTimeoutScope&) = delete;
    ~OperationTimeoutScope() noexcept {
        if (owns) {
            if constexpr (IsRead) timeouts.EndRead();
            else timeouts.EndWrite();
        }
    }
    Timeouts& timeouts;
    bool owns = true;
};

// Explicit cancellation also covers a successful readiness notification that
// was queued before Cancel. Only the owning Worker touches payload.
class WriteCompletion final : private common::CancellationSubscription {
public:
    explicit WriteCompletion(common::CancellationSource& source) noexcept {
        Resubscribe(source);
    }

    bool Cancelled() const noexcept { return cancelled_; }

private:
    void OnCancellation(common::Cancellation) noexcept override { cancelled_ = true; }
    bool cancelled_ = false;
};

template <class Socket>
net::awaitable<IoErrorCode> WaitSocket(
    Socket& socket,
    typename Socket::wait_type type,
    net::cancellation_slot cancellation,
    const std::uint64_t& cancellation_epoch) {
    struct State {
        net::cancellation_signal native;
        bool cancelled = false;
    } state;
    struct Subscription {
        net::cancellation_slot slot;
        ~Subscription() { if (slot.is_connected()) slot.clear(); }
    } subscription{cancellation};
    const auto cancelled_at = cancellation_epoch;
    if (cancellation.is_connected()) {
        cancellation.assign([&state](net::cancellation_type kind) {
            if (kind == net::cancellation_type::none) return;
            state.cancelled = true;
            state.native.emit(kind);
        });
    }
    auto [error] = co_await socket.async_wait(
        type,
        net::bind_cancellation_slot(
            state.native.slot(),
            net::as_tuple(net::use_awaitable)));
    state.native.slot().clear();
    if (state.cancelled || cancelled_at != cancellation_epoch)
        co_return IoErrorCode(io_error::operation_aborted);
    co_return error;
}

}  // namespace transport
