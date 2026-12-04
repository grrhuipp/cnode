#include "udp_reclaimer.hpp"
#include "common/error.hpp"

#include <algorithm>
#include <utility>

namespace app {

namespace {
// Rows inspected per wake; further due rows wait for the next event-loop turn.
constexpr std::size_t kMaxChecks = 64;
}  // namespace

UdpReclaimHook::TimePoint UdpAssociationExpiry(
    UdpReclaimHook::TimePoint last_active, std::chrono::seconds idle_timeout) noexcept {
    using TimePoint = UdpReclaimHook::TimePoint;
    if (idle_timeout <= std::chrono::seconds::zero()) return TimePoint::max();
    // Saturate instead of overflowing the clock: such a row never expires.
    if (idle_timeout >= std::chrono::duration_cast<std::chrono::seconds>(
            TimePoint::max() - last_active)) {
        return TimePoint::max();
    }
    return last_active + idle_timeout;
}

UdpAssociationReclaimer::UdpAssociationReclaimer(
    transport::TimeoutScheduler& scheduler,
    void* failure_context,
    FailureCallback on_failure) noexcept
    : scheduler_(scheduler)
    , failure_context_(failure_context)
    , on_failure_(on_failure) {}

UdpAssociationReclaimer::~UdpAssociationReclaimer() noexcept { Stop(); }

void UdpAssociationReclaimer::ReserveRow() {
    if (heap_.size() < heap_.capacity()) return;
    heap_.reserve(std::max<std::size_t>(4, heap_.capacity() * 2));
}

void UdpAssociationReclaimer::Register(
    UdpReclaimHook& hook, TimePoint deadline, UdpReclaimHook::Reclaim reclaim) noexcept {
    if (stopped_) {
        common::FailRuntime("udp-maintenance", "row registered after reclaimer stop");
    }
    if (hook.reclaim) {
        common::FailRuntime("udp-maintenance", "reclaimer hook registered twice");
    }
    if (heap_.size() == heap_.capacity()) {
        common::FailRuntime("udp-maintenance", "row registered without reserved capacity");
    }
    hook.reclaim = reclaim;
    hook.deadline = deadline;
    heap_.push_back(&hook);
    SiftUp(heap_.size() - 1);
    Schedule();
}

void UdpAssociationReclaimer::Rearm(UdpReclaimHook& hook, TimePoint deadline) noexcept {
    if (!hook.reclaim) return;
    hook.deadline = deadline;
    Repair(hook.heap_index);
    Schedule();
}

void UdpAssociationReclaimer::Unregister(UdpReclaimHook& hook) noexcept {
    if (!hook.reclaim) return;
    const auto index = hook.heap_index;
    auto* last = heap_.back();
    heap_.pop_back();
    if (index != heap_.size()) {
        Place(index, last);
        Repair(index);
    }
    hook = {};
    if (heap_.empty()) {
        scheduler_.Cancel(*this);
        // Idle Workers release the index storage.
        decltype(heap_){}.swap(heap_);
    } else {
        Schedule();
    }
}

void UdpAssociationReclaimer::Stop() noexcept {
    if (stopped_) return;
    stopped_ = true;
    scheduler_.Cancel(*this);
}

void UdpAssociationReclaimer::OnTimeout() noexcept {
    if (stopped_) return;
    const auto now = std::chrono::steady_clock::now();
    running_batch_ = true;
    // Re-read the head each time: reclaiming may synchronously unlink other rows.
    // The callback either unlinks its row or re-arms it no earlier than `now`.
    for (std::size_t checks = 0;
         checks < kMaxChecks && !heap_.empty() && heap_.front()->deadline < now; ++checks) {
        auto& row = *heap_.front();
        row.reclaim(row, now);
    }
    running_batch_ = false;
    // Defer any remaining due batch past `TimeoutScheduler::OnTimer`'s current
    // `now` so the event loop yields between bounded 64-row wakes.
    Schedule(std::chrono::steady_clock::now() + std::chrono::nanoseconds(1));
}

void UdpAssociationReclaimer::Schedule(TimePoint min_deadline) noexcept {
    if (stopped_ || failed_ || running_batch_) return;
    if (heap_.empty() || heap_.front()->deadline == TimePoint::max()) {
        scheduler_.Cancel(*this);
        return;
    }
    const auto deadline = std::max(heap_.front()->deadline, min_deadline);
    // A pending wake at or before the head is kept: a wake that finds nothing
    // due only re-arms, so the event is moved earlier, never pushed back.
    if (Valid() && armed_deadline_ <= deadline) return;
    try {
        if (!scheduler_.ScheduleAt(deadline, *this))
            common::FailRuntime("udp-maintenance", "association schedule refused after release");
        armed_deadline_ = deadline;
    } catch (...) {
        failed_ = true;
        if (on_failure_) on_failure_(failure_context_, std::current_exception());
    }
}

void UdpAssociationReclaimer::Place(std::size_t index, UdpReclaimHook* hook) noexcept {
    heap_[index] = hook;
    hook->heap_index = index;
}

void UdpAssociationReclaimer::SiftUp(std::size_t index) noexcept {
    auto* hook = heap_[index];
    while (index != 0) {
        const auto parent = (index - 1) / 2;
        if (!(hook->deadline < heap_[parent]->deadline)) break;
        Place(index, heap_[parent]);
        index = parent;
    }
    Place(index, hook);
}

void UdpAssociationReclaimer::SiftDown(std::size_t index) noexcept {
    auto* hook = heap_[index];
    const auto size = heap_.size();
    for (;;) {
        auto child = index * 2 + 1;
        if (child >= size) break;
        if (child + 1 < size && heap_[child + 1]->deadline < heap_[child]->deadline) ++child;
        if (!(heap_[child]->deadline < hook->deadline)) break;
        Place(index, heap_[child]);
        index = child;
    }
    Place(index, hook);
}

void UdpAssociationReclaimer::Repair(std::size_t index) noexcept {
    if (index != 0 && heap_[index]->deadline < heap_[(index - 1) / 2]->deadline) {
        SiftUp(index);
    } else {
        SiftDown(index);
    }
}

}  // namespace app
