#include <gtest/gtest.h>

#include "app/group_coordinator.hpp"
#include "app/rate_limiter.hpp"
#include "proxy/register_builtins.hpp"
#include "proxy/vmess/body.hpp"

#include <asio/co_spawn.hpp>
#include <asio/executor_work_guard.hpp>
#include <asio/post.hpp>
#include <asio/steady_timer.hpp>
#include <asio/use_future.hpp>

#include <array>
#include <future>
#include <stdexcept>
#include <thread>

namespace {

TEST(GroupCoordinator, FinalizeDrainsLateReturnsBeforeReleasingServices) {
    net::io_context io;
    app::GroupCoordinator coordinator(io, {.limits = {.max_connections = 1}});
    struct Return final : app::GroupCoordinator::ReservedOperation {
        app::GroupCoordinator& owner;
        unsigned& completed;
        Return(app::GroupCoordinator& owner, unsigned& completed)
            : owner(owner), completed(completed) {}
        void Invoke() noexcept {
            EXPECT_NE(owner.XHttpDirectory(), nullptr);
            ++completed;
        }
    };
    unsigned completed = 0;
    auto run = [&]() -> net::awaitable<void> {
        auto pending = coordinator.Limiter().TryReserve({
            .scope = app::ConnectionLimiter::ReservationScope::Physical});
        if (!pending) throw std::logic_error("connection quota was not configured");
        auto admission = co_await std::move(*pending);
        EXPECT_EQ(admission.reason, app::ConnectionLimiter::RejectReason::NONE);
        std::weak_ptr<app::ConnectionFamily> lease = admission.reservation.FamilyLease();
        coordinator.CloseAdmission();
        co_await coordinator.AsyncJoin();
        admission.reservation = {};
        coordinator.PostReserved(std::make_unique<Return>(coordinator, completed));
        co_await coordinator.Finalize();
        EXPECT_TRUE(lease.expired());
        EXPECT_FALSE(coordinator.HasServices());
        EXPECT_EQ(coordinator.XHttpDirectory(), nullptr);
        co_await coordinator.Finalize();
    };
    auto done = net::co_spawn(io, run(), net::use_future);
    io.run();
    done.get();
    EXPECT_EQ(completed, 1u);
}

TEST(GroupCoordinator, ControlOnlyOwnerRejectsUnpreparedProtocolAdmission) {
    net::io_context io;
    app::GroupCoordinator coordinator(io);
    app::UserStore::VmessCredential user{};
    std::array<uint8_t, 16> key{}, iv{};
    auto run = [&]() -> net::awaitable<void> {
        try {
            (void)co_await proxy::RegisterSessionIfNew(coordinator, user, key, iv);
            ADD_FAILURE() << "unconfigured owner created a replay history on demand";
        } catch (const std::logic_error&) {
        }
        coordinator.CloseAdmission();
        co_await coordinator.AsyncJoin();
        co_await coordinator.Finalize();
    };
    auto done = net::co_spawn(io, run(), net::use_future);
    io.run();
    done.get();
}

TEST(GroupCoordinator, VmessReplayStateIsPerOwnerEvenOnOneExecutor) {
    net::io_context io;
    app::GroupCoordinator first(io, {.protocols = proxy::PrepareCoordinatorServices()});
    app::GroupCoordinator second(io, {.protocols = proxy::PrepareCoordinatorServices()});
    app::UserStore::VmessCredential user{};
    std::array<uint8_t, 16> key{}, iv{};
    auto run = [&]() -> net::awaitable<void> {
        EXPECT_TRUE(co_await proxy::RegisterSessionIfNew(first, user, key, iv));
        EXPECT_FALSE(co_await proxy::RegisterSessionIfNew(first, user, key, iv));
        EXPECT_TRUE(co_await proxy::RegisterSessionIfNew(second, user, key, iv));
        first.CloseAdmission();
        co_await first.AsyncJoin();
        co_await first.Finalize();
        EXPECT_FALSE(co_await proxy::RegisterSessionIfNew(second, user, key, iv));
        ++iv.back();
        EXPECT_TRUE(co_await proxy::RegisterSessionIfNew(second, user, key, iv));
        second.CloseAdmission();
        co_await second.AsyncJoin();
        co_await second.Finalize();
    };
    auto done = net::co_spawn(io, run(), net::use_future);
    io.run();
    done.get();
}

TEST(GroupCoordinator, RoutesWorkerCallsAndReservedOperationsToControlExecutor) {
    net::io_context control, first, second;
    auto control_work = net::make_work_guard(control);
    auto first_work = net::make_work_guard(first);
    auto second_work = net::make_work_guard(second);

    auto coordinator = std::make_shared<app::GroupCoordinator>(
        control, app::CoordinatorConfig{.capacity = 2});
    coordinator->RegisterWorker();
    coordinator->RegisterWorker();

    EXPECT_EQ(coordinator->WorkerCount(), 2u);

    std::thread control_thread([&] { control.run(); });
    std::thread first_thread([&] { first.run(); });
    std::thread second_thread([&] { second.run(); });

    std::exception_ptr failure;
    try {
        const auto control_tid = net::co_spawn(
            first,
            coordinator->PostCall([] { return std::this_thread::get_id(); }),
            net::use_future).get();
        EXPECT_EQ(control_tid, control_thread.get_id());

        std::promise<void> reserved_done;
        auto reserved_fut = reserved_done.get_future();
        struct Returned final : app::GroupCoordinator::ReservedOperation {
            std::promise<void>& complete;
            explicit Returned(std::promise<void>& value) : complete(value) {}
            void Invoke() noexcept { complete.set_value(); }
        };
        coordinator->PostReserved(std::make_unique<Returned>(reserved_done));
        reserved_fut.get();
    } catch (...) {
        failure = std::current_exception();
    }

    coordinator->CloseAdmission();
    auto finalize = net::co_spawn(
        control,
        [coordinator]() -> net::awaitable<void> {
            co_await coordinator->AsyncJoin();
            co_await coordinator->Finalize();
        },
        net::use_future);
    finalize.get();
    coordinator.reset();

    control_work.reset();
    first_work.reset();
    second_work.reset();
    control_thread.join();
    first_thread.join();
    second_thread.join();
    if (failure) std::rethrow_exception(failure);
}

}  // namespace
