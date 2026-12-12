#include "app/udp_ingress.hpp"
#include "proxy/mux/xudp.hpp"
#include "worker_coordinator_fixture.hpp"

#include <gtest/gtest.h>
#include <asio/bind_cancellation_slot.hpp>
#include <asio/co_spawn.hpp>
#include <asio/post.hpp>
#include <asio/use_future.hpp>

#include <array>
#include <barrier>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <new>
#include <optional>
#include <thread>
#include <utility>
#include <variant>

namespace {

using namespace std::chrono_literals;

TEST(SessionOwnerDirectory, RacingWorkersShareOneOwnerEvenAtCapacity) {
    net::io_context control, first, second;
    WorkerCoordinatorFixture fixture(control, {}, 1);
    auto& coordinator = *fixture.Get();
    coordinator.RegisterWorker();
    coordinator.RegisterWorker();
    const app::SessionOwnerKey key{1};
    const app::SessionOwner left{0, 11}, right{1, 22};
    auto a = net::co_spawn(first, app::ClaimSessionOwner(coordinator, key, left), net::use_future);
    auto b = net::co_spawn(second, app::ClaimSessionOwner(coordinator, key, right), net::use_future);

    // Neither Worker can observe an answer before both claims have been sent.
    std::barrier phase(3);
    const auto worker = [&phase](net::io_context& io) {
        phase.arrive_and_wait();
        io.poll();
        phase.arrive_and_wait();
        io.run();
    };
    {
        std::jthread first_thread(worker, std::ref(first));
        std::jthread second_thread(worker, std::ref(second));
        phase.arrive_and_wait();
        phase.arrive_and_wait();
        control.poll();
    }
    auto first_result = a.get();
    auto second_result = b.get();
    const bool first_won = std::holds_alternative<app::SessionOwnership>(first_result);
    auto& winner = first_won ? first_result : second_result;
    auto& other = first_won ? second_result : first_result;
    ASSERT_TRUE(std::holds_alternative<app::SessionOwnership>(winner));
    ASSERT_TRUE(std::holds_alternative<app::SessionOwner>(other));
    EXPECT_EQ(std::get<app::SessionOwner>(other), first_won ? left : right);

    const auto claim = [&](app::SessionOwnerKey id, app::SessionOwner owner) {
        auto answer = net::co_spawn(control,
            app::ClaimSessionOwner(coordinator, id, owner), net::use_future);
        control.poll();
        return answer.get();
    };
    const auto same = claim(key, first_won ? left : right);
    EXPECT_TRUE(std::holds_alternative<app::SessionOwner>(same));
    const app::SessionOwnerKey next{2};
    EXPECT_EQ(std::get<app::SessionClaimRejection>(claim(next, right)),
              app::SessionClaimRejection::DirectoryFull);
    winner = app::SessionClaimRejection::Cancelled;
    EXPECT_TRUE(std::holds_alternative<app::SessionOwnership>(claim(next, right)));
}

TEST(SessionOwnerDirectory, CancellationAfterRegistrationReturnsTheUndeliveredLease) {
    net::io_context control, worker;
    WorkerCoordinatorFixture fixture(control);
    auto& coordinator = *fixture.Get();
    const app::SessionOwnerKey key{3};
    const app::SessionOwner owner{0, 7};
    net::cancellation_signal cancellation;
    std::optional<app::SessionClaim> result;
    net::co_spawn(worker, app::ClaimSessionOwner(coordinator, key, owner),
        net::bind_cancellation_slot(cancellation.slot(),
            [&](std::exception_ptr error, app::SessionClaim answer) {
                EXPECT_FALSE(error);
                result.emplace(std::move(answer));
            }));
    worker.poll();
    // The cancellation runs on the caller after registration but ahead of
    // the result the coordinator is about to enqueue behind it.
    net::post(worker, [&cancellation] { cancellation.emit(net::cancellation_type::terminal); });
    control.poll();
    worker.poll();
    ASSERT_TRUE(result);
    EXPECT_EQ(std::get<app::SessionClaimRejection>(*result),
              app::SessionClaimRejection::Cancelled);
    auto retry = net::co_spawn(control,
        app::ClaimSessionOwner(coordinator, key, owner), net::use_future);
    control.poll();
    EXPECT_TRUE(std::holds_alternative<app::SessionOwnership>(retry.get()));
}

TEST(SessionOwnerDirectory, FailedRegistrationDoesNotOccupyTheKeyOrHideTheError) {
    net::io_context control, worker;
    WorkerCoordinatorFixture fixture(control);
    auto& coordinator = *fixture.Get();
    coordinator.Start();
    control.poll();
    const app::SessionOwnerKey key{4};
    const app::SessionOwner owner{0, 9};
    auto result = net::co_spawn(worker, app::ClaimSessionOwner(coordinator, key, owner),
                                net::use_future);
    worker.poll();
    {
        common::ScopedOperatorNewProcessFault fault;
        common::reject_next_process_allocation = true;
        control.poll();
        common::reject_next_process_allocation = false;
    }
    worker.poll();
    auto failure = result.get();
    ASSERT_TRUE(std::holds_alternative<std::exception_ptr>(failure));
    EXPECT_THROW(std::rethrow_exception(std::get<std::exception_ptr>(failure)), std::bad_alloc);
    auto retry = net::co_spawn(control,
        app::ClaimSessionOwner(coordinator, key, owner), net::use_future);
    control.poll();
    EXPECT_TRUE(std::holds_alternative<app::SessionOwnership>(retry.get()));
}

// Two Workers' io_contexts driven on the test thread. The second one is
// not polled while a test floods it: its rings fill, so every further
// message waits in the first Worker's backlog toward it.
template <class Subsystem>
struct WorkerPair {
    net::io_context first;
    net::io_context second;

    WorkerPair() {
        const std::array<net::io_context*, 2> workers{&first, &second};
        common::InstallWorkerMesh<Subsystem>(workers);
    }
    ~WorkerPair() {
        common::StopWorkerMesh<Subsystem>(first);
        common::StopWorkerMesh<Subsystem>(second);
        Poll();
    }
    Subsystem& First() { return *common::FindWorkerMesh<Subsystem>(first); }
    Subsystem& Second() { return *common::FindWorkerMesh<Subsystem>(second); }
    void Poll() {
        // Draining the destination can wake the producer to flush the next batch.
        size_t ready;
        do {
            ready = 0;
            for (auto* io : {&first, &second}) {
                if (io->stopped()) io->restart();
                ready += io->poll();
            }
        } while (ready != 0);
    }
};

TEST(WorkerRelayBacklog, DroppedGoneRetiresRemoteRoutesInBoundedBatches) {
    using Clock = std::chrono::steady_clock;
    WorkerPair<app::UdpSessionRelay> workers;
    auto& scheduler = transport::TimeoutScheduler::ForIoContext(workers.second);
    app::UdpAssociationReclaimer reclaimer{scheduler, nullptr,
        [](void*, std::exception_ptr) { std::terminate(); }};
    app::UdpResourceBudget budget;
    app::UdpIngress ingress{"relay", {}, reclaimer, budget, workers.second};
    const auto socket = ingress.AttachSocket(app::UdpIngress::MakeSocket(workers.second));
    ASSERT_TRUE(socket);
    const app::BuildRequest settings{
        .tag = {}, .protocol = {}, .settings = std::make_shared<app::PreparedInboundSettings>()};
    proxy::InboundDatagramOwner authenticated;
    ASSERT_TRUE(authenticated.Assign(std::array<uint8_t, 1>{0x42}));
    const auto key = [&](uint64_t token) -> app::ClientSessionKey {
        return {authenticated, token, {}, settings.settings.get()};
    };

    // More than two timer batches of already due routes. No subsequent
    // datagrams arrive, and their Gone messages are behind the drop limit.
    constexpr uint64_t expired = 130;
    const auto now = Clock::now();
    for (uint64_t token = 1; token <= expired; ++token) {
        workers.Second().AddRoute(*socket, key(token), settings, {0, token}, now - 1s);
    }
    constexpr uint64_t live = expired + 1;
    workers.Second().AddRoute(*socket, key(live), settings, {0, live}, now + 1h);
    ASSERT_EQ(socket->remote_routes.size(), expired + 1);
    for (uint64_t token = 10000; token < 14096; ++token) workers.First().SendGone(1, token);
    for (uint64_t token = 1; token <= live; ++token) workers.First().SendGone(1, token);

    size_t reclaim_turns = 0;
    while (socket->remote_routes.size() > 1) {
        const auto before = socket->remote_routes.size();
        ASSERT_EQ(workers.second.poll_one(), 1u);
        const auto reclaimed = before - socket->remote_routes.size();
        if (reclaimed != 0) {
            ++reclaim_turns;
            EXPECT_LE(reclaimed, 64u);
        }
    }
    EXPECT_GE(reclaim_turns, 3u);
    workers.Poll();
    // The live route's Gone was dropped by the very same backlog.
    ASSERT_TRUE(socket->remote_routes.contains(key(live)));

    constexpr uint64_t replacement = live + 1;
    workers.Second().AddRoute(*socket, key(live), settings, {0, replacement}, now + 1h);
    workers.First().SendGone(1, live);
    workers.Poll();
    ASSERT_TRUE(socket->remote_routes.contains(key(live)));
    EXPECT_EQ(socket->remote_routes.at(key(live)).owner.token, replacement);
    workers.First().SendGone(1, replacement);
    workers.Poll();
    EXPECT_TRUE(socket->remote_routes.empty());
    EXPECT_EQ(scheduler.GetResourceStats().active_events, 0u);
}

struct IdleClient final : proxy::XudpClient {};

void FloodXudp(proxy::XudpRelay& relay, const proxy::XudpRelay::Attachment& attachment) {
    const std::array<uint8_t, 1> bytes{0x42};
    for (size_t i = 0; i < 4096; ++i) {
        common::MultiBuffer datagram;
        ASSERT_TRUE(datagram.AppendSpan(bytes));
        relay.SendUplink(attachment, std::move(datagram));
    }
}

// Closed slots wait for their acknowledgement, so stalled peers force
// backpressure even when clients churn without ever waiting for Attached.
size_t ExhaustXudp(proxy::XudpRelay& relay, uint32_t owner, IdleClient& client) {
    for (size_t count = 0; count < 4096; ++count) {
        try {
            relay.Close(relay.Open(owner, 7, client));
        } catch (const IoSystemError& error) {
            EXPECT_EQ(error.code(), io_error::no_buffer_space);
            return count;
        }
    }
    ADD_FAILURE() << "no backpressure with a stalled peer";
    return 4096;
}

TEST(WorkerRelayBacklog, XudpReclaimsAllClosedSlotsUnderDuplexPressure) {
    WorkerPair<proxy::XudpRelay> workers;
    IdleClient client;
    auto& first = workers.First();
    auto& second = workers.Second();
    const auto uplink = first.Open(1, 7, client);
    const auto downlink = second.Open(0, 7, client);
    FloodXudp(first, uplink);
    FloodXudp(second, downlink);
    first.Close(uplink);
    second.Close(downlink);
    const size_t first_window = 1 + ExhaustXudp(first, 1, client);
    const size_t second_window = 1 + ExhaustXudp(second, 0, client);
    workers.Poll();
    EXPECT_EQ(ExhaustXudp(first, 1, client), first_window);
    EXPECT_EQ(ExhaustXudp(second, 0, client), second_window);
    workers.Poll();
}

TEST(WorkerRelayBacklog, XudpAcknowledgementsSurviveSaturatedDataAndAllocationFailure) {
    WorkerPair<proxy::XudpRelay> workers;
    IdleClient client;
    auto& first = workers.First();
    auto& second = workers.Second();
    const auto uplink = first.Open(1, 7, client);
    const auto downlink = second.Open(0, 7, client);
    FloodXudp(first, uplink);
    FloodXudp(second, downlink);
    {
        struct AllocationFailure {
            std::ptrdiff_t old_budget = std::exchange(common::process_allocation_budget, 0);
            ~AllocationFailure() { common::process_allocation_budget = old_budget; }
        } reject_queue_allocations;
        first.Close(uplink);
        second.Close(downlink);
        workers.Poll();
    }
    const auto next_up = first.Open(1, 7, client);
    const auto next_down = second.Open(0, 7, client);
    EXPECT_EQ(next_up.slot, uplink.slot);
    EXPECT_EQ(next_down.slot, downlink.slot);
    first.Close(next_up);
    second.Close(next_down);
    workers.Poll();
}

TEST(WorkerRelayBacklog, XudpStaleDetachedCannotFreeReusedSlot) {
    WorkerPair<proxy::XudpRelay> workers;
    IdleClient client;
    auto& first = workers.First();
    const auto old = first.Open(1, 7, client);
    first.Close(old);
    workers.Poll();

    const auto current = first.Open(1, 7, client);
    ASSERT_EQ(current.slot, old.slot);
    ASSERT_NE(current.generation, old.generation);
    first.Close(current);
    const auto window = 1 + ExhaustXudp(first, 1, client);
    workers.Second().SendDetached(0, old.slot, old.generation);
    // Only consume the injected old acknowledgement; this generation's
    // real acknowledgement cannot arrive while the remote Worker stalls.
    workers.first.poll();
    EXPECT_THROW((void)first.Open(1, 7, client), IoSystemError);
    workers.Poll();
    EXPECT_EQ(ExhaustXudp(first, 1, client), window);
    workers.Poll();
}

TEST(WorkerRelayBacklog, XudpOwnerStopWakesClientWaitingForAttachment) {
    WorkerPair<proxy::XudpRelay> workers;
    IdleClient client;
    common::CancellationSource cancellation;
    auto& first = workers.First();
    const auto attachment = first.Open(1, 7, client);
    std::optional<bool> attached;
    net::co_spawn(workers.first, first.AwaitAttached(attachment, cancellation),
        [&](std::exception_ptr failure, bool accepted) {
            if (!failure) attached = accepted;
        });
    workers.first.poll();
    workers.Second().Stop();
    workers.first.poll();
    const auto result = attached;
    cancellation.Stop();
    workers.first.poll();
    first.Close(attachment);
    EXPECT_EQ(result, std::optional{false});
}

}  // namespace
