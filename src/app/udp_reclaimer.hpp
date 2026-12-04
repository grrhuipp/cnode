#pragma once

#include "transport/timeout_scheduler.hpp"

#include <chrono>
#include <cstddef>
#include <exception>
#include <vector>

namespace app {

// Embedded in a stable association or remote-route row.
struct UdpReclaimHook {
    using TimePoint = std::chrono::steady_clock::time_point;
    using Reclaim = void (*)(UdpReclaimHook&, TimePoint) noexcept;
    TimePoint deadline{};
    std::size_t heap_index = 0;
    Reclaim reclaim = nullptr;
};

// Idle expiry of a row last active at `last_active`; max() when disabled.
[[nodiscard]] UdpReclaimHook::TimePoint UdpAssociationExpiry(
    UdpReclaimHook::TimePoint last_active, std::chrono::seconds idle_timeout) noexcept;

// Worker-local min-heap over association and remote-route rows. One event
// sleeps until the nearest deadline and reclaims a bounded batch per wake.
class UdpAssociationReclaimer final : private transport::TimeoutEvent {
public:
    using FailureCallback = void (*)(void*, std::exception_ptr);
    using TimePoint = UdpReclaimHook::TimePoint;

    UdpAssociationReclaimer(transport::TimeoutScheduler& scheduler,
                            void* failure_context,
                            FailureCallback on_failure) noexcept;
    ~UdpAssociationReclaimer() noexcept;
    UdpAssociationReclaimer(const UdpAssociationReclaimer&) = delete;
    UdpAssociationReclaimer& operator=(const UdpAssociationReclaimer&) = delete;

    // The only allocating step: call before inserting a row so Register
    // cannot fail once the row exists.
    void ReserveRow();
    void Register(UdpReclaimHook& hook, TimePoint deadline, UdpReclaimHook::Reclaim reclaim) noexcept;
    // Moves a registered row to a new deadline; unregistered hooks are ignored.
    void Rearm(UdpReclaimHook& hook, TimePoint deadline) noexcept;
    void Unregister(UdpReclaimHook& hook) noexcept;
    void Stop() noexcept;

private:
    void OnTimeout() noexcept override;
    void Schedule(TimePoint min_deadline = TimePoint::min()) noexcept;
    void Place(std::size_t index, UdpReclaimHook* hook) noexcept;
    void SiftUp(std::size_t index) noexcept;
    void SiftDown(std::size_t index) noexcept;
    void Repair(std::size_t index) noexcept;

    transport::TimeoutScheduler& scheduler_;
    void* failure_context_ = nullptr;
    FailureCallback on_failure_ = nullptr;
    std::vector<UdpReclaimHook*> heap_;
    TimePoint armed_deadline_{};
    bool stopped_ = false;
    bool failed_ = false;
    bool running_batch_ = false;
};

}  // namespace app
