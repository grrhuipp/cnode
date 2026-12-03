#pragma once

#include "common/asio_types.hpp"
#include "app/worker_mailbox.hpp"
#include "transport/xhttp_coordinator.hpp"

#include <atomic>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <type_traits>
#include <utility>
#include <vector>

namespace app {

class ConnectionLimiter;

// Base for coordinator-owned services whose lifetime is bound to
// GroupCoordinator::ReleaseServices(). Accessed strictly on the coordinator's
// io_context thread (no mutex, no empty net::execution_context service lookup).
struct CoordinatorService {
    virtual ~CoordinatorService() noexcept = default;
};

namespace detail {

inline size_t NextCoordinatorServiceSlot() noexcept {
    static std::atomic<size_t> next{0};
    return next.fetch_add(1, std::memory_order_relaxed);
}

template <typename Service>
[[nodiscard]] size_t CoordinatorServiceSlot() noexcept {
    static const size_t slot = NextCoordinatorServiceSlot();
    return slot;
}

}  // namespace detail

class GroupCoordinator
    : public std::enable_shared_from_this<GroupCoordinator>
    , public transport::XHttpSessionCoordinator {
public:
    explicit GroupCoordinator(net::io_context& io, size_t capacity = 1024);
    ~GroupCoordinator() override;
    void Start();
    // Record fixed Worker count before request admission starts.
    void RegisterWorker() noexcept;
    [[nodiscard]] uint32_t WorkerCount() const noexcept;

    using ReservedOperation = transport::XHttpSessionCoordinator::ReservedCleanup;
    template <typename Op>
        requires std::derived_from<Op, ReservedOperation>
    void PostReserved(std::unique_ptr<Op> operation) noexcept {
        operation->ReservedOperation::complete = +[](ReservedOperation* base) noexcept {
            std::unique_ptr<Op> owned(static_cast<Op*>(base));
            owned->Invoke();
        };
        PostReservedNode(operation.release());
    }
    template<class Function> auto PostCall(Function function) {
        return mailbox_.PostCall([this, function = std::move(function)]() mutable
            -> std::invoke_result_t<Function&> {
            EnsureStarted();
            DrainReserved();
            return std::invoke(function);
        });
    }
    [[nodiscard]] net::io_context& Reactor() noexcept { return reactor_; }
    [[nodiscard]] bool AdmissionClosed() const noexcept { return mailbox_.IsClosed(); }
    [[nodiscard]] bool HasServices() const noexcept override { return services_active_; }
    [[nodiscard]] DirectoryService* FindOrCreateXHttpDirectory(
        std::unique_ptr<DirectoryService> (*create)()) override;
    net::awaitable<void> RunOnCoordinator(Operation& op) override;
    void PostReservedCleanup(ReservedCleanup* node) noexcept override;

    // Coordinator-thread only: O(1) indexed access to a typed coordinator-owned service.
    template <typename Service>
        requires std::derived_from<Service, CoordinatorService>
    [[nodiscard]] Service& ServiceOf() {
        const size_t slot = detail::CoordinatorServiceSlot<Service>();
        if (slot >= services_.size()) services_.resize(slot + 1);
        if (!services_[slot]) services_[slot] = std::make_unique<Service>();
        return static_cast<Service&>(*services_[slot]);
    }

    // Cold-path worker startup publication for the single process-wide
    // ConnectionLimiter attached to this coordinator.
    template <typename Factory>
    [[nodiscard]] std::shared_ptr<ConnectionLimiter> AcquireConnectionLimiter(Factory&& create) {
        const std::lock_guard lock(limiter_mutex_);
        if (auto existing = connection_limiter_.lock()) return existing;
        auto limiter = std::invoke(std::forward<Factory>(create));
        connection_limiter_ = limiter;
        return limiter;
    }

    void CloseAdmission() noexcept { mailbox_.CloseAdmission(); }
    net::awaitable<void> AsyncJoin();
    net::awaitable<void> Finalize();
    // After admission closes and accepted controls join, on the coordinator.
    void ReleaseServices() noexcept;
private:
    struct ReservedState;
    void PostReservedNode(ReservedOperation* node) noexcept;
    void EnsureStarted();
    void ArmReserved();
    void DrainReserved() noexcept;
    net::io_context& reactor_;
    WorkerMailbox mailbox_;
    std::unique_ptr<ReservedState> reserved_;
    std::mutex limiter_mutex_;
    std::weak_ptr<ConnectionLimiter> connection_limiter_;
    bool services_active_ = true;
    std::unique_ptr<DirectoryService> xhttp_directory_;
    std::vector<std::unique_ptr<CoordinatorService>> services_;
};

}  // namespace app
