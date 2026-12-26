#pragma once

#include "app/session_owner_directory.hpp"
#include "app/user_online_tracker.hpp"
#include "app/worker_mailbox.hpp"
#include "common/asio_types.hpp"
#include "common/coordinator_channel.hpp"
#include "infra/runtime_config_types.hpp"
#include "proxy/register_builtins.hpp"
#include "transport/xhttp_coordinator.hpp"

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <type_traits>
#include <utility>

namespace app {

class ConnectionLimiter;

struct RateLimitConfig {
    uint32_t max_connections = 0;  // 0 = unlimited
    uint32_t max_conn_per_ip = 0;
    infra::AuthFailureLimitConfig ip_ban{};
};

struct CoordinatorConfig {
    size_t capacity = 1024;
    size_t session_capacity = SessionOwnerDirectory::kDefaultCapacity;
    RateLimitConfig limits{};
    // A control-only owner needs no proxy state. Protocol admission supplies
    // the entire set up front, before publishing the owner to any Worker.
    proxy::CoordinatorServicesPtr protocols{nullptr, nullptr};
};

class GroupCoordinator
    : public std::enable_shared_from_this<GroupCoordinator>
    , public transport::XHttpSessionCoordinator {
public:
    explicit GroupCoordinator(net::io_context& io, CoordinatorConfig config = {});
    ~GroupCoordinator() override;
    void Start();
    // Record fixed Worker count before request admission starts.
    void RegisterWorker() noexcept;
    [[nodiscard]] uint32_t WorkerCount() const noexcept;

    using ReservedOperation = common::CoordinatorChannel::ReservedCleanup;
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
    [[nodiscard]] bool AdmissionClosed() const noexcept { return mailbox_.IsClosed(); }

    // Workers borrow the limiter facade until they join. All mutable state,
    // including the remaining service accessors, belongs to the admission executor.
    [[nodiscard]] ConnectionLimiter& Limiter() noexcept;
    [[nodiscard]] bool HasServices() const noexcept { return services_ != nullptr; }
    [[nodiscard]] OnlineDeviceCounts& DeviceCounts() noexcept;
    [[nodiscard]] SessionOwnerDirectory& SessionOwners() noexcept;
    [[nodiscard]] proxy::CoordinatorServices& Protocols();
    [[nodiscard]] transport::XHttpSessionDirectory* XHttpDirectory() noexcept override;
    net::awaitable<void> RunOnCoordinator(Operation& op) override;
    void PostReservedCleanup(ReservedCleanup* node) noexcept override;

    void CloseAdmission() noexcept { mailbox_.CloseAdmission(); }
    net::awaitable<void> AsyncJoin();
    // After admission closes and Workers join, drain all remaining reserved
    // returns before releasing the entire service set on the admission executor.
    net::awaitable<void> Finalize();
private:
    struct ReservedState;
    struct Services;
    void PostReservedNode(ReservedOperation* node) noexcept;
    void EnsureStarted();
    void ArmReserved();
    void DrainReserved() noexcept;
    net::io_context& reactor_;
    WorkerMailbox mailbox_;
    std::unique_ptr<ReservedState> reserved_;
    std::unique_ptr<Services> services_;
};

}  // namespace app
