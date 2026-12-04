#include "transport/async_stream.hpp"
#include "transport/tcp_stream.hpp"
#include <new>


namespace transport {

StreamPhaseDeadline::StreamPhaseDeadline(net::io_context& io_context, AsyncStream& owner)
    : TimeoutEvent(io_context), owner_(owner) {}

StreamPhaseDeadline::~StreamPhaseDeadline() noexcept {
    Clear();
}

StreamPhaseDeadline::TimePoint StreamPhaseDeadline::Deadline(std::chrono::seconds timeout) noexcept {
    const auto now = Clock::now();
    const auto remaining = kMaxArmed - now;
    if (timeout >= std::chrono::duration_cast<std::chrono::seconds>(remaining)) {
        return kMaxArmed;
    }
    return now + std::chrono::duration_cast<Clock::duration>(timeout);
}

StreamPhaseDeadline::TimePoint StreamPhaseDeadline::MakeDeadline(std::chrono::seconds timeout) noexcept {
    if (timeout <= std::chrono::seconds::zero()) return kNone;
    return Deadline(timeout);
}

StreamPhaseDeadline::TimePoint StreamPhaseDeadline::Earliest() const noexcept {
    return std::min({idle_deadline_, write_deadline_, phase_deadline_});
}

void StreamPhaseDeadline::UpdateFlags() noexcept {
    flags_ = (idle_expired_ ? kIdleMask : 0) |
             (write_expired_ ? kWriteMask : 0) |
             (phase_expired_ ? kPhaseMask : 0);
}

bool StreamPhaseDeadline::ConsumeFlag(bool& expired) noexcept {
    const bool result = std::exchange(expired, false);
    UpdateFlags();
    return result;
}

bool StreamPhaseDeadline::Reconcile() {
    const auto first = Earliest();
    if (first == kNone) {
        TimeoutEvent::Cancel();
        armed_deadline_ = kNone;
        return true;
    }
    if (Valid() && armed_deadline_ <= first) {
        return true;
    }
    armed_deadline_ = kNone;
    if (!ScheduleAt(first)) {
        TimeoutEvent::Cancel();
        return false;
    }
    armed_deadline_ = first;
    return true;
}

void StreamPhaseDeadline::ReconcileNoThrow() noexcept {
    try {
        (void)Reconcile();
    } catch (const std::bad_alloc&) {
        Fail(common::ErrorCode::RESOURCE_EXHAUSTED);
    } catch (...) {
        Fail(common::ErrorCode::INTERNAL);
    }
}

void StreamPhaseDeadline::Fail(common::ErrorCode reason) noexcept {
    idle_enabled_ = false;
    write_depth_ = 0;
    idle_deadline_ = write_deadline_ = phase_deadline_ = kNone;
    armed_deadline_ = kNone;
    TimeoutEvent::Cancel();
    owner_.Cancellation().Stop(reason);
    owner_.Cancel();
}

void StreamPhaseDeadline::SetIdleTimeout(std::chrono::seconds timeout) noexcept {
    idle_expired_ = false;
    UpdateFlags();
    if (timeout <= std::chrono::seconds::zero() || !owner_.IsOpen()) {
        idle_enabled_ = false;
        idle_timeout_ = std::chrono::seconds::zero();
        idle_deadline_ = kNone;
        ReconcileNoThrow();
        return;
    }
    idle_enabled_ = true;
    idle_timeout_ = timeout;
    idle_deadline_ = Deadline(timeout);
    ReconcileNoThrow();
}

void StreamPhaseDeadline::SetWriteTimeout(std::chrono::seconds timeout) noexcept {
    write_expired_ = false;
    UpdateFlags();
    if (timeout <= std::chrono::seconds::zero() || !owner_.IsOpen()) {
        write_timeout_ = std::chrono::seconds::zero();
        write_deadline_ = kNone;
        ReconcileNoThrow();
        return;
    }
    write_timeout_ = timeout;
    if (write_depth_ != 0) {
        write_deadline_ = MakeDeadline(write_timeout_);
    }
    ReconcileNoThrow();
}

PhaseDeadlineToken StreamPhaseDeadline::Start(std::chrono::seconds timeout) {
    ++phase_generation_;
    phase_expired_ = false;
    UpdateFlags();
    if (timeout <= std::chrono::seconds::zero() || !owner_.IsOpen()) {
        phase_deadline_ = kNone;
        ReconcileNoThrow();
        return {};
    }
    phase_deadline_ = Deadline(timeout);
    try {
        if (!Reconcile()) {
            phase_deadline_ = kNone;
            ReconcileNoThrow();
            return {};
        }
    } catch (...) {
        phase_deadline_ = kNone;
        ReconcileNoThrow();
        throw;
    }
    return {&flags_, kPhaseMask, &phase_generation_, phase_generation_};
}

void StreamPhaseDeadline::ClearPhase() noexcept {
    ++phase_generation_;
    phase_deadline_ = kNone;
    phase_expired_ = false;
    UpdateFlags();
    ReconcileNoThrow();
}

void StreamPhaseDeadline::Clear() noexcept {
    TimeoutEvent::Cancel();
    armed_deadline_ = kNone;
    idle_enabled_ = false;
    write_depth_ = 0;
    idle_deadline_ = write_deadline_ = phase_deadline_ = kNone;
    ++phase_generation_;
    idle_expired_ = write_expired_ = phase_expired_ = false;
    flags_ = 0;
}

bool StreamPhaseDeadline::ConsumeIdleTimeout() noexcept {
    return ConsumeFlag(idle_expired_);
}

bool StreamPhaseDeadline::ConsumeWriteTimeout() noexcept {
    return ConsumeFlag(write_expired_);
}

bool StreamPhaseDeadline::Consume() noexcept {
    return ConsumeFlag(phase_expired_);
}

void StreamPhaseDeadline::BeginWrite() noexcept {
    if (!owner_.IsOpen()) return;
    if (write_depth_++ == 0) {
        write_expired_ = false;
        UpdateFlags();
        write_deadline_ = MakeDeadline(write_timeout_);
        ReconcileNoThrow();
    }
}

void StreamPhaseDeadline::EndWrite() noexcept {
    if (write_depth_ == 0) return;
    if (--write_depth_ == 0) {
        write_deadline_ = kNone;
        ReconcileNoThrow();
    }
}

void StreamPhaseDeadline::TouchActivity() noexcept {
    if (!idle_enabled_ || !owner_.IsOpen()) return;
    idle_deadline_ = Deadline(idle_timeout_);
    idle_expired_ = false;
    UpdateFlags();
    ReconcileNoThrow();
}

void StreamPhaseDeadline::OnTimeout() noexcept {
    armed_deadline_ = kNone;
    const auto now = Clock::now();
    bool fired = false;
    if (idle_deadline_ <= now) {
        idle_deadline_ = kNone;
        idle_expired_ = true;
        fired = true;
    }
    if (write_deadline_ <= now) {
        write_deadline_ = kNone;
        write_expired_ = true;
        fired = true;
    }
    if (phase_deadline_ <= now) {
        phase_deadline_ = kNone;
        phase_expired_ = true;
        fired = true;
    }
    UpdateFlags();
    ReconcileNoThrow();
    if (fired) {
        // Do not touch this owner after cancellation: its callback may close or destroy it.
        owner_.Cancel();
    }
}

// ============================================================================
// AsyncStream::WriteMultiBuffer - 默认实现
//
// 将 MultiBuffer 展开为 const_buffer 视图序列转发至 WriteBuffers，完成后释放。
// ============================================================================
net::awaitable<void> AsyncStream::WriteMultiBuffer(common::MultiBuffer mb) {
    if (mb.byte_size() == 0) {
        mb.clear();
        co_return;
    }
    const auto bytes = mb.FrontSpan();
    const net::const_buffer buffer(bytes.data(), bytes.size());
    try {
        co_await WriteBuffers({&buffer, 1});
    } catch (...) {
        mb.clear();
        throw;
    }
    mb.clear();
}

void AsyncStream::SetIdleTimeout(std::chrono::seconds timeout) {
    if (auto* deadline = LogicalPhaseDeadline()) {
        deadline->SetIdleTimeout(timeout);
        return;
    }
    if (auto* tcp = BaseTcpStream()) {
        tcp->SetIdleTimeout(timeout);
    }
}

void AsyncStream::SetWriteTimeout(std::chrono::seconds timeout) {
    if (auto* deadline = LogicalPhaseDeadline()) {
        deadline->SetWriteTimeout(timeout);
        return;
    }
    if (auto* tcp = BaseTcpStream()) {
        tcp->SetWriteTimeout(timeout);
    }
}

void AsyncStream::TouchActivity() noexcept {
    if (auto* deadline = LogicalPhaseDeadline()) {
        deadline->TouchActivity();
        return;
    }
    if (auto* tcp = BaseTcpStream()) {
        tcp->TouchActivity();
    }
}


void AsyncStream::SetAbortiveClose(bool enable) noexcept {
    if (LogicalPhaseDeadline()) return;
    if (auto* tcp = BaseTcpStream()) {
        tcp->SetAbortiveClose(enable);
    }
}

bool AsyncStream::DeferWriteCancellation() noexcept {
    if (LogicalPhaseDeadline()) return false;
    if (auto* tcp = BaseTcpStream()) {
        tcp->SetWriteCancellationDeferred();
        return true;
    }
    return false;
}

void AsyncStream::CloseAbortive() {
    SetAbortiveClose(true);
    Close();
}
void AsyncStream::PrependReadBytes(std::span<const uint8_t> data) {
    if (data.empty()) {
        return;
    }
    throw IoSystemError(
        io_error::operation_not_supported,
        "HTTP handshake requires a TCP or TLS byte stream");
}

void AsyncStream::PrependReadMultiBuffer(common::MultiBuffer&& mb) {
    if (mb.byte_size() == 0) {
        mb.clear();
        return;
    }
    mb.clear();
    throw IoSystemError(
        io_error::operation_not_supported,
        "HTTP handshake requires a TCP or TLS byte stream");
}

}  // namespace transport

common::CancellationSource& transport::AsyncStream::Cancellation() noexcept {
    if (LogicalPhaseDeadline()) return cancellation_;
    if (auto* tcp = BaseTcpStream(); tcp && static_cast<transport::AsyncStream*>(tcp) != this)
        return tcp->Cancellation();
    return cancellation_;
}

namespace transport {

bool AsyncStream::ConsumeIdleTimeout() noexcept {
    if (auto* deadline = LogicalPhaseDeadline()) {
        return deadline->ConsumeIdleTimeout();
    }
    auto* tcp = BaseTcpStream();
    return tcp && tcp->ConsumeIdleTimeout();
}

bool AsyncStream::ConsumeWriteTimeout() noexcept {
    if (auto* deadline = LogicalPhaseDeadline()) {
        return deadline->ConsumeWriteTimeout();
    }
    auto* tcp = BaseTcpStream();
    return tcp && tcp->ConsumeWriteTimeout();
}

bool AsyncStream::ConsumeTimeout() noexcept {
    bool expired = ConsumeWriteTimeout();
    expired = ConsumeIdleTimeout() || expired;
    expired = ConsumePhaseDeadline() || expired;
    return expired;
}

PhaseDeadlineToken AsyncStream::StartPhaseDeadline(std::chrono::seconds timeout) {
    if (auto* deadline = LogicalPhaseDeadline()) {
        return deadline->Start(timeout);
    }
    if (auto* tcp = BaseTcpStream()) {
        return tcp->StartPhaseDeadline(timeout);
    }
    return {};
}

void AsyncStream::ClearPhaseDeadline() noexcept {
    if (auto* deadline = LogicalPhaseDeadline()) {
        deadline->ClearPhase();
        return;
    }
    if (auto* tcp = BaseTcpStream()) {
        tcp->ClearPhaseDeadline();
    }
}

bool AsyncStream::ConsumePhaseDeadline() noexcept {
    if (auto* deadline = LogicalPhaseDeadline()) {
        return deadline->Consume();
    }
    auto* tcp = BaseTcpStream();
    return tcp && tcp->ConsumePhaseDeadline();
}

std::optional<tcp::endpoint> AsyncStream::LocalEndpoint() const {
    if (auto* tcp = BaseTcpStream()) {
        return tcp->LocalEndpoint();
    }
    return std::nullopt;
}

std::optional<tcp::endpoint> AsyncStream::RemoteEndpoint() const {
    if (auto* tcp = BaseTcpStream()) {
        return tcp->RemoteEndpoint();
    }
    return std::nullopt;
}

TcpStream* AsyncStream::AsDirectTcpStream() noexcept {
    auto* tcp = BaseTcpStream();
    return static_cast<AsyncStream*>(tcp) == this ? tcp : nullptr;
}

}  // namespace transport

