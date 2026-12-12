#include <gtest/gtest.h>

#include "app/user_online_tracker.hpp"
#include "transport_coordinator_fixture.hpp"

#include <asio/co_spawn.hpp>
#include <asio/use_future.hpp>

namespace {
std::optional<app::UserOnlineSessionGuard> RunDeviceAdmission(
    net::io_context& worker, net::awaitable<std::optional<app::UserOnlineSessionGuard>> task) {
    worker.restart();
    auto result = net::co_spawn(worker, std::move(task), net::use_future);
    worker.run();
    return result.get();
}

TEST(UserOnlineTracker, ExplicitCoordinatorSharesDeviceQuotaAndReturnsReservationsAcrossWorkers) {
    net::io_context first, second;
    TransportCoordinatorFixture control(first);
    control.Coordinator().RegisterWorker();
    app::UserOnlineTracker first_users(control.Coordinator()), second_users(control.Coordinator());
    auto first_lease = RunDeviceAdmission(first, first_users.TryConnectSession("tag", 42, "192.0.2.1", 1));
    ASSERT_TRUE(first_lease);
    auto same_device = RunDeviceAdmission(second, second_users.TryConnectSession("tag", 42, "192.0.2.1", 1));
    ASSERT_TRUE(same_device);
    EXPECT_FALSE(RunDeviceAdmission(second, second_users.TryConnectSession("tag", 42, "192.0.2.2", 1)));
    EXPECT_EQ(first_users.OnlineDeviceCount("tag", 42), 1u);
    EXPECT_EQ(second_users.OnlineDeviceCount("tag", 42), 1u);
    first_lease.reset();
    EXPECT_FALSE(RunDeviceAdmission(first, first_users.TryConnectSession("tag", 42, "192.0.2.2", 1)));
    same_device.reset();
    auto new_device = RunDeviceAdmission(second, second_users.TryConnectSession("tag", 42, "192.0.2.2", 1));
    EXPECT_TRUE(new_device);
    EXPECT_EQ(first_users.OnlineDeviceCount("tag", 42), 0u);
    EXPECT_EQ(second_users.GetOnlineDevices("tag"), (std::vector<app::OnlineDevice>{{42, "192.0.2.2"}}));
}

TEST(UserOnlineTracker, ClosedCoordinatorDoesNotBecomeDeviceLimitRejection) {
    net::io_context worker;
    TransportCoordinatorFixture control(worker);
    app::UserOnlineTracker users(control.Coordinator());
    control.Coordinator().CloseAdmission();
    try {
        (void)RunDeviceAdmission(worker, users.TryConnectSession("tag", 42, "192.0.2.1", 1));
        ADD_FAILURE() << "closed coordinator admitted a tracked session";
    } catch (const IoSystemError& error) {
        EXPECT_EQ(error.code(), net::error::operation_aborted);
    }
    EXPECT_EQ(users.OnlineDeviceCount("tag", 42), 0u);
}

TEST(UserOnlineTracker, ExistingUnlimitedLeaseNeedsNoAllocationAndSurvivesRehash) {
    net::io_context io;
    auto coordinator = std::make_shared<app::GroupCoordinator>(io);
    app::UserOnlineTracker tracker(*coordinator);
    const std::string key = "panel/long-stable-reporting-key/42/";
    auto first = tracker.TryConnectSessionSync(key, 7, "192.0.2.10", 0);
    ASSERT_TRUE(first);
    auto second = [&] {
        common::ScopedOperatorNewProcessFault injection;
        struct Reset {
            bool previous = std::exchange(common::reject_next_process_allocation, true);
            size_t rejections = common::rejected_process_allocations;
            ~Reset() {
                common::reject_next_process_allocation = previous;
                common::rejected_process_allocations = rejections;
            }
        } reset;
        return tracker.TryConnectSessionSync(key, 7, "192.0.2.10", 0);
    }();
    ASSERT_TRUE(second);
    first.reset();
    std::vector<app::UserOnlineSessionGuard> others;
    for (int i = 0; i < 128; ++i) {
        auto lease = tracker.TryConnectSessionSync(std::to_string(i), 7, "192.0.2.10", 0);
        ASSERT_TRUE(lease);
        others.push_back(std::move(*lease));
    }
    others.clear();
    EXPECT_EQ(tracker.OnlineDeviceCount(key, 7), 1u);
    second.reset();
    EXPECT_TRUE(tracker.GetOnlineDevices(key).empty());
}

TEST(UserOnlineTracker, UnlimitedDeviceLimitShortCircuitsLocallyWithoutCoordinatorHop) {
    net::io_context worker, coordinator_io;
    auto coordinator = std::make_shared<app::GroupCoordinator>(coordinator_io);
    app::UserOnlineTracker users(*coordinator);
    // coordinator_io is never driven: device_limit == 0 must complete locally.
    auto lease_a = RunDeviceAdmission(worker, users.TryConnectSession("tag", 7, "192.0.2.10", 0));
    ASSERT_TRUE(lease_a);
    auto lease_b = RunDeviceAdmission(worker, users.TryConnectSession("tag", 7, "192.0.2.11", 0));
    ASSERT_TRUE(lease_b);
    EXPECT_EQ(users.OnlineDeviceCount("tag", 7), 2u);
    auto devices = users.GetOnlineDevices("tag");
    EXPECT_EQ(devices.size(), 2u);
    lease_a.reset();
    EXPECT_EQ(users.OnlineDeviceCount("tag", 7), 1u);
    lease_b.reset();
    EXPECT_EQ(users.OnlineDeviceCount("tag", 7), 0u);
    EXPECT_TRUE(users.GetOnlineDevices("tag").empty());
    coordinator->CloseAdmission();
    try {
        (void)RunDeviceAdmission(worker, users.TryConnectSession("tag", 7, "192.0.2.10", 0));
        ADD_FAILURE() << "closed coordinator admitted unlimited session";
    } catch (const IoSystemError& error) {
        EXPECT_EQ(error.code(), net::error::operation_aborted);
    }
}
}  // namespace
