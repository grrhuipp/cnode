#include <gtest/gtest.h>

#include "common/session.hpp"
#include "controller/node_transaction.hpp"
#include "proxy/register_builtins.hpp"
#include <asio/co_spawn.hpp>
#include <asio/bind_cancellation_slot.hpp>
#include <asio/cancellation_signal.hpp>
#include <asio/post.hpp>
#include <asio/steady_timer.hpp>
#include <asio/use_awaitable.hpp>
#include <asio/use_future.hpp>

#include <chrono>
#include <future>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace ::controller;
using ::api::NodeInfo;

std::string Tag(const NodeInfo& config) {
    return config.NodeType + ':' + std::to_string(config.Port);
}

std::shared_ptr<const NodeSnapshot> Snapshot(uint16_t port, size_t version = 1) {
    auto snapshot = std::make_shared<NodeSnapshot>();
    snapshot->config.NodeType = "vmess";
    snapshot->user_protocol = app::UserProtocol::Vmess;
    snapshot->config.Port = port;
    snapshot->config.Path = std::to_string(version);
    snapshot->tag = Tag(snapshot->config);
    snapshot->users = std::make_shared<const std::vector<::api::UserInfo>>(version);
    snapshot->users_etag = "users-" + std::to_string(version);
    snapshot->config_etag = "config-" + std::to_string(version);
    snapshot->rules = std::make_shared<const std::vector<::common::DetectRule>>(version);
    ::transport::StreamSettings stream;
    stream.EnsureWs().path = snapshot->config.Path;
    snapshot->inbound = std::make_shared<const ::app::PreparedInbound>(::app::PreparedInbound{
        .binding = {.port = port, .protocol = snapshot->config.NodeType, .tag = snapshot->tag, .listen = {}},
        .receiver = ::app::MakeReceiverSettings(
            snapshot->tag, {}, snapshot->config.NodeType, std::move(stream), {},
            ::transport::ProxyProtocolMode::Auto, ::routing::RouteWithFallback(snapshot->tag), {}),
        .build_request = {},
        .users = {},
    });
    snapshot->outbound = std::make_shared<const ::app::PreparedOutboundConfig>(
        ::app::PreparedOutboundConfig{
            .tag = snapshot->tag, .protocol = snapshot->config.NodeType,
            .sender = {}, .create = {{}, nullptr}});
    return snapshot;
}

NodeCandidate Candidate(const NodeState& state, std::shared_ptr<const NodeSnapshot> next) {
    app::UserStore::PreparedTagUsers index;
    if (!state.committed || next->users != state.committed->users ||
        next->inbound != state.committed->inbound) {
        app::PreparedVmessUsers users(next->users->size());
        for (size_t i = 0; i < users.size(); ++i) users[i].uuid_bytes[0] = static_cast<uint8_t>(i);
        index = app::UserStore::BuildTagUsers(std::move(users));
    }
    return {.snapshot = std::move(next), .users = std::move(index)};
}

struct Resources {
    bool inbound = false;
    bool outbound = false;
    size_t users = 0;
    size_t rules = 0;
    std::string path;
};

struct Fault {
    std::string operation;
    int occurrence = 1;
    bool after = false;
};

struct MutationFailure : std::runtime_error {
    explicit MutationFailure(const std::string& operation) : std::runtime_error(operation) {}
};

struct Runtime {
    std::map<std::string, Resources> resources;
    std::vector<Fault> faults;
    std::map<std::string, int> counts;
    std::vector<std::string> calls;
    net::steady_timer* prepare_wait = nullptr;
    net::steady_timer* finish_wait = nullptr;
    PanelPushSchedule* push_schedule = nullptr;
    std::map<const PendingNodePublication*, Resources> staged;
    bool closed = false;

    [[nodiscard]] bool IsStopping() const noexcept { return closed; }

    void NotifyPushSchedule() noexcept {
        if (push_schedule) push_schedule->Notify();
    }

    [[nodiscard]] Resources Visible(const std::string& tag) const {
        for (const auto& [publication, candidate] : staged) {
            if (!publication->gate->Committed()) continue;
            if (tag == publication->candidate->tag) return candidate;
            if (publication->previous && tag == publication->previous->tag) return {};
        }
        const auto it = resources.find(tag);
        return it == resources.end() ? Resources{} : it->second;
    }

    template <typename Mutate>
    void Step(std::string operation, Mutate mutate) {
        calls.push_back(operation);
        const int occurrence = ++counts[operation];
        const auto fault = std::ranges::find_if(faults, [&](const auto& value) {
            return value.operation == operation && value.occurrence == occurrence;
        });
        if (fault != faults.end() && !fault->after) throw MutationFailure(operation);
        mutate();
        if (fault != faults.end()) throw MutationFailure(operation);
    }

    net::awaitable<app::UserStore::PublishedSnapshot> Prepare(
        PendingNodePublication& publication, const app::WorkerPublication& plan,
        const app::UserStore::PreparedTagUsers& index) {
        const auto& next = *publication.candidate;
        auto& candidate = staged.emplace(&publication, Visible(next.tag)).first->second;
        if (plan.outbound) Step("outbound", [&] { candidate.outbound = true; });
        if (index) Step("users", [&] {
            const auto* users = std::get_if<std::shared_ptr<const app::UserStore::VmessUserMap>>(
                &index.payload);
            candidate.users = users ? (*users)->size() : 0;
        });
        if (plan.rules) Step("rules", [&] { candidate.rules = (*plan.rules)->size(); });
        if (plan.inbound) Step("inbound", [&] {
            candidate.inbound = true;
            candidate.path = next.config.Path;
        });
        if (prepare_wait) {
            (void)co_await prepare_wait->async_wait(net::as_tuple(net::use_awaitable));
        }
        co_return app::UserStore::PublishedSnapshot{};
    }

    net::awaitable<void> Finish(const PendingNodePublication& publication) {
        if (finish_wait) co_await finish_wait->async_wait(net::use_awaitable);
        const bool commit = publication.gate->Committed();
        Step(commit ? "retire" : "rollback", [&] {
            auto entry = staged.extract(&publication);
            if (!entry || !commit) return;
            if (publication.previous && publication.previous->tag != publication.candidate->tag) {
                resources.erase(publication.previous->tag);
            }
            resources[publication.candidate->tag] = std::move(entry.mapped());
        });
    }
};

net::awaitable<void> Publish(Runtime& runtime, NodeState& state, std::shared_ptr<const NodeSnapshot> next) {
    NodeMutationGate gate;
    NodeMutationGate::Participant node(gate, co_await net::this_coro::executor);
    gate.Seal();
    co_await ApplyNodeChange(runtime, state, Candidate(state, std::move(next)), co_await gate.Acquire(node));
}

std::exception_ptr RunNodeRuntimeOperation(net::awaitable<void> task) {
    net::io_context io;
    auto result = net::co_spawn(io, std::move(task), net::use_future);
    io.run();
    try { result.get(); }
    catch (...) { return std::current_exception(); }
    return {};
}

void Seed(Runtime& runtime, NodeState& state, const std::shared_ptr<const NodeSnapshot>& snapshot) {
    state.committed = snapshot;
    runtime.resources[snapshot->tag] = {
        true, true, snapshot->users->size(), snapshot->rules->size(), snapshot->config.Path};
}

void ExpectMatches(const Runtime& runtime, const NodeSnapshot& snapshot) {
    const auto actual = runtime.Visible(snapshot.tag);
    EXPECT_TRUE(actual.inbound);
    EXPECT_TRUE(actual.outbound);
    EXPECT_EQ(actual.users, snapshot.users->size());
    EXPECT_EQ(actual.rules, snapshot.rules->size());
    EXPECT_EQ(actual.path, snapshot.config.Path);
}

void ExpectEmpty(const Runtime& runtime, const std::string& tag) {
    const auto actual = runtime.Visible(tag);
    EXPECT_FALSE(actual.inbound) << tag;
    EXPECT_FALSE(actual.outbound) << tag;
    EXPECT_EQ(actual.users, 0u) << tag;
    EXPECT_EQ(actual.rules, 0u) << tag;
}

TEST(NodeTransaction, CandidateRemainsInvisibleUntilEveryResourceIsPrepared) {
    Runtime runtime;
    NodeState state;
    const auto old = Snapshot(1000);
    const auto next = Snapshot(2000, 2);
    Seed(runtime, state, old);
    net::io_context io;
    net::steady_timer prepare(io, net::steady_timer::time_point::max());
    runtime.prepare_wait = &prepare;
    auto result = net::co_spawn(io, Publish(runtime, state, next), net::use_future);
    io.poll();
    EXPECT_TRUE(state.HasPendingCleanup());
    EXPECT_EQ(state.committed, old);
    EXPECT_TRUE(state.ConflictsWithEndpoint(old->inbound->binding.Claim()));
    EXPECT_TRUE(state.ConflictsWithEndpoint(next->inbound->binding.Claim()));
    ExpectMatches(runtime, *old);
    ExpectEmpty(runtime, next->tag);

    prepare.cancel();
    io.restart();
    io.run();
    EXPECT_NO_THROW(result.get());
    EXPECT_EQ(state.committed, next);
    EXPECT_FALSE(state.HasPendingCleanup());
    ExpectMatches(runtime, *next);
    ExpectEmpty(runtime, old->tag);
}

TEST(NodeTransaction, CommittedResourcesAreVisibleWhileRetirementIsPending) {
    Runtime runtime;
    NodeState state;
    const auto old = Snapshot(1000);
    const auto next = Snapshot(2000, 2);
    Seed(runtime, state, old);
    net::io_context io;
    net::steady_timer finish(io, net::steady_timer::time_point::max());
    runtime.finish_wait = &finish;
    auto result = net::co_spawn(io, Publish(runtime, state, next), net::use_future);
    io.poll();
    EXPECT_TRUE(state.HasPendingCleanup());
    EXPECT_EQ(state.committed, next);
    EXPECT_EQ(state.committed->users_etag, "users-2");
    EXPECT_EQ(state.committed->config_etag, "config-2");
    ExpectMatches(runtime, *next);
    ExpectEmpty(runtime, old->tag);
    EXPECT_TRUE(state.ConflictsWithEndpoint(old->inbound->binding.Claim()));
    finish.cancel();
    io.restart();
    io.run();
    EXPECT_THROW(result.get(), std::system_error);
    EXPECT_EQ(state.committed, next);
    runtime.finish_wait = nullptr;
    EXPECT_FALSE(RunNodeRuntimeOperation(CleanPendingNodeRuntime(runtime, state)));
    EXPECT_FALSE(state.HasPendingCleanup());
    EXPECT_FALSE(state.ConflictsWithEndpoint(old->inbound->binding.Claim()));
    ExpectMatches(runtime, *next);
}

TEST(NodeTransaction, FirstCommitAndShorterIntervalWakePushBeforeRetirementFinishes) {
    using namespace std::chrono_literals;
    net::io_context io;
    PanelPushSchedule schedule(io.get_executor());
    Runtime runtime;
    runtime.push_schedule = &schedule;
    NodeState state;
    auto due = net::co_spawn(io, schedule.Wait(state), net::use_future);
    io.poll();
    EXPECT_EQ(due.wait_for(0s), std::future_status::timeout);

    auto first = net::co_spawn(io, Publish(runtime, state, Snapshot(1000)), net::use_future);
    io.poll();
    ASSERT_EQ(first.wait_for(0s), std::future_status::ready);
    first.get();
    EXPECT_EQ(due.wait_for(0s), std::future_status::timeout);

    auto shorter = std::make_shared<NodeSnapshot>(*state.committed);
    shorter->config.PushInterval = 1;
    auto changed = net::co_spawn(io, Publish(runtime, state, shorter), net::use_future);
    io.poll();
    ASSERT_EQ(changed.wait_for(0s), std::future_status::ready);
    changed.get();
    net::steady_timer finish(io, net::steady_timer::time_point::max());
    runtime.finish_wait = &finish;
    auto rollover = net::co_spawn(io, Publish(runtime, state, Snapshot(2000)), net::use_future);
    io.poll();
    ASSERT_TRUE(state.HasPendingCleanup());
    ASSERT_EQ(state.committed->config.Port, 2000);
    EXPECT_EQ(due.wait_for(0s), std::future_status::timeout);
    // The first deadline was shortened, then the interval grew while a new
    // endpoint was retiring. The deadline must neither move back nor park.
    const auto limit = std::chrono::steady_clock::now() + 3s;
    while (due.wait_for(0s) != std::future_status::ready && io.run_one_until(limit)) {}
    ASSERT_EQ(due.wait_for(0s), std::future_status::ready);
    EXPECT_NO_THROW(due.get());
    EXPECT_TRUE(state.HasPendingCleanup());
    finish.cancel();
    io.run();
    EXPECT_THROW(rollover.get(), std::system_error);
}

TEST(NodeTransaction, FirstReportUsesLiveConfigurationWhileReplacementIsPreparing) {
    using namespace std::chrono_literals;
    net::io_context io;
    PanelPushSchedule schedule(io.get_executor());
    Runtime runtime;
    runtime.push_schedule = &schedule;
    NodeState state;
    auto due = net::co_spawn(io, schedule.Wait(state), net::use_future);
    io.poll();
    auto initial = std::make_shared<NodeSnapshot>(*Snapshot(1000));
    initial->config.PushInterval = 1;
    auto first = net::co_spawn(io, Publish(runtime, state, initial), net::use_future);
    io.poll();
    ASSERT_EQ(first.wait_for(0s), std::future_status::ready);
    first.get();

    net::steady_timer prepare(io, net::steady_timer::time_point::max());
    runtime.prepare_wait = &prepare;
    auto replacement = net::co_spawn(io, Publish(runtime, state, Snapshot(2000)), net::use_future);
    io.poll();
    ASSERT_TRUE(state.HasPendingCleanup());
    const auto limit = std::chrono::steady_clock::now() + 3s;
    while (due.wait_for(0s) != std::future_status::ready && io.run_one_until(limit)) {}
    ASSERT_EQ(due.wait_for(0s), std::future_status::ready);
    EXPECT_NO_THROW(due.get());
    EXPECT_EQ(state.committed, initial);
    prepare.cancel();
    io.run();
    EXPECT_NO_THROW(replacement.get());
    EXPECT_EQ(state.committed->config.Port, 2000);
}

TEST(NodeTransaction, PushWaitStopsEvenWhenNoConfigurationHasCommitted) {
    net::io_context io;
    PanelPushSchedule schedule(io.get_executor());
    NodeState state;
    net::cancellation_signal stop;
    auto waiting = net::co_spawn(io, schedule.Wait(state),
        net::bind_cancellation_slot(stop.slot(), net::use_future));
    io.poll();
    stop.emit(net::cancellation_type::terminal);
    io.run_for(std::chrono::seconds(1));
    ASSERT_EQ(waiting.wait_for(std::chrono::seconds::zero()), std::future_status::ready);
    EXPECT_THROW(waiting.get(), IoSystemError);
}

TEST(NodeTransaction, RefreshDoesNotRebuildTheListenerOrOutbound) {
    Runtime runtime;
    NodeState state;
    const auto old = Snapshot(1000);
    Seed(runtime, state, old);
    auto next = std::make_shared<NodeSnapshot>(*old);
    next->users = std::make_shared<const std::vector<api::UserInfo>>(2);
    next->rules = std::make_shared<const std::vector<common::DetectRule>>();
    runtime.faults = {{"inbound"}, {"outbound"}};
    EXPECT_FALSE(RunNodeRuntimeOperation(Publish(runtime, state, next)));
    EXPECT_EQ(state.committed, next);
    ExpectMatches(runtime, *next);

    runtime.calls.clear();
    auto validators = std::make_shared<NodeSnapshot>(*next);
    validators->config_etag = "metadata-only";
    EXPECT_FALSE(RunNodeRuntimeOperation(Publish(runtime, state, validators)));
    EXPECT_EQ(state.committed, validators);
    EXPECT_TRUE(runtime.calls.empty());
}

class NodePreparationFailure : public testing::TestWithParam<const char*> {};

TEST_P(NodePreparationFailure, KeepsServiceAndValidatorsEvenAfterPartialPreparation) {
    for (const uint16_t port : {1000, 2000}) {
        SCOPED_TRACE(port);
        Runtime runtime;
        NodeState state;
        const auto old = Snapshot(1000);
        const auto next = Snapshot(port, 2);
        Seed(runtime, state, old);
        runtime.faults = {{GetParam(), 1, true}};
        EXPECT_TRUE(RunNodeRuntimeOperation(Publish(runtime, state, next)));
        EXPECT_FALSE(state.HasPendingCleanup());
        EXPECT_EQ(state.committed, old);
        EXPECT_EQ(state.committed->users_etag, "users-1");
        EXPECT_EQ(state.committed->config_etag, "config-1");
        ExpectMatches(runtime, *old);
        if (old->tag != next->tag) ExpectEmpty(runtime, next->tag);
    }
}

INSTANTIATE_TEST_SUITE_P(EveryResource, NodePreparationFailure,
    testing::Values("users", "rules", "outbound", "inbound"));

TEST(NodeTransaction, FailedRollbackOnlyDiscardsCandidateOnRetry) {
    Runtime runtime;
    NodeState state;
    const auto old = Snapshot(1000);
    const auto next = Snapshot(2000, 2);
    Seed(runtime, state, old);
    runtime.faults = {{"inbound", 1, true}, {"rollback"}};
    EXPECT_TRUE(RunNodeRuntimeOperation(Publish(runtime, state, next)));
    ASSERT_TRUE(state.HasPendingCleanup());
    EXPECT_EQ(state.committed, old);
    ExpectMatches(runtime, *old);
    ExpectEmpty(runtime, next->tag);
    EXPECT_FALSE(RunNodeRuntimeOperation(CleanPendingNodeRuntime(runtime, state)));
    EXPECT_FALSE(state.HasPendingCleanup());
    EXPECT_FALSE(state.ConflictsWithEndpoint(next->inbound->binding.Claim()));
    ExpectMatches(runtime, *old);
    ExpectEmpty(runtime, next->tag);
}

class NodeCancellation : public testing::TestWithParam<bool> {};

TEST_P(NodeCancellation, CancellationLeavesCommittedServiceUntouched) {
    Runtime runtime;
    NodeState state;
    const auto old = Snapshot(1000);
    const auto next = Snapshot(2000, 2);
    Seed(runtime, state, old);
    net::io_context io;
    net::steady_timer wait(io, net::steady_timer::time_point::max());
    runtime.prepare_wait = &wait;
    net::cancellation_signal cancellation;
    auto result = net::co_spawn(io, Publish(runtime, state, next),
        net::bind_cancellation_slot(cancellation.slot(), net::use_future));
    io.poll();
    EXPECT_TRUE(state.HasPendingCleanup());
    runtime.closed = GetParam();
    cancellation.emit(net::cancellation_type::terminal);
    io.restart();
    io.run();
    EXPECT_THROW(result.get(), std::system_error);
    EXPECT_EQ(state.HasPendingCleanup(), runtime.closed);
    EXPECT_EQ(state.committed, old);
    ExpectMatches(runtime, *old);
    ExpectEmpty(runtime, next->tag);
}

INSTANTIATE_TEST_SUITE_P(RuntimeAdmission, NodeCancellation, testing::Bool());

net::awaitable<void> RollbackThenWait(
    Runtime& runtime, NodeState& state, std::shared_ptr<const NodeSnapshot> next,
    net::steady_timer& wait) {
    try {
        co_await Publish(runtime, state, std::move(next));
        ADD_FAILURE() << "candidate preparation unexpectedly succeeded";
    } catch (const MutationFailure&) {
        EXPECT_FALSE(state.HasPendingCleanup());
    }
    co_await wait.async_wait(net::use_awaitable);
}

TEST(NodeTransaction, RollbackDoesNotDisableFutureStop) {
    Runtime runtime;
    NodeState state;
    Seed(runtime, state, Snapshot(1000));
    runtime.faults = {{"inbound"}};
    net::io_context io;
    net::steady_timer wait(io, net::steady_timer::time_point::max());
    net::cancellation_signal cancellation;
    auto result = net::co_spawn(io, RollbackThenWait(runtime, state, Snapshot(2000), wait),
        net::bind_cancellation_slot(cancellation.slot(), net::use_future));
    io.poll();
    EXPECT_EQ(result.wait_for(std::chrono::seconds::zero()), std::future_status::timeout);
    cancellation.emit(net::cancellation_type::terminal);
    io.restart();
    io.poll();
    EXPECT_EQ(result.wait_for(std::chrono::seconds::zero()), std::future_status::ready);
    wait.cancel();
    io.restart();
    io.run();
    EXPECT_THROW(result.get(), std::system_error);
}

TEST(NodeTransaction, IncompleteCandidatePreservesLiveService) {
    Runtime runtime;
    NodeState state;
    const auto old = Snapshot(1000);
    Seed(runtime, state, old);
    auto next = std::make_shared<NodeSnapshot>(*Snapshot(1000, 2));
    next->inbound.reset();
    EXPECT_TRUE(RunNodeRuntimeOperation(Publish(runtime, state, next)));
    EXPECT_TRUE(runtime.calls.empty());
    EXPECT_EQ(state.committed, old);
    ExpectMatches(runtime, *old);
}

net::awaitable<void> GatedChange(
    NodeMutationGate& gate, NodeMutationGate::Participant& participant,
    Runtime& runtime, NodeState& state, std::shared_ptr<const NodeSnapshot> next,
    std::vector<int>& committed, int panel, net::steady_timer* hold = nullptr) {
    auto lease = co_await gate.Acquire(participant);
    if (hold) {
        (void)co_await hold->async_wait(net::as_tuple(net::use_awaitable));
    }
    co_await ApplyNodeChange(runtime, state, Candidate(state, std::move(next)), std::move(lease));
    committed.push_back(panel);
}

net::awaitable<void> TwoGatedChanges(
    NodeMutationGate& gate, NodeMutationGate::Participant& participant,
    Runtime& runtime, NodeState& state, std::vector<int>& committed,
    net::steady_timer& hold) {
    co_await GatedChange(gate, participant, runtime, state, Snapshot(1000), committed, 1, &hold);
    co_await GatedChange(gate, participant, runtime, state, Snapshot(1000, 2), committed, 1);
}

void ExpectCancelled(std::future<void>& result) {
    EXPECT_THROW({
        try { result.get(); }
        catch (const std::system_error& error) {
            EXPECT_EQ(error.code(), net::error::operation_aborted);
            throw;
        }
    }, std::system_error);
}

void JoinGatedChanges(net::io_context& io, NodeMutationGate& gate) {
    io.restart();
    io.poll();
    // Drain normally first, then join any admission stranded by a failed change.
    gate.Close();
    io.restart();
    io.run();
}

TEST(NodeTransaction, WaitingPanelsCommitInFairOrder) {
    net::io_context io;
    NodeMutationGate gate;
    NodeState first, second, third;
    NodeMutationGate::Participant one(gate, io.get_executor());
    NodeMutationGate::Participant two(gate, io.get_executor());
    NodeMutationGate::Participant three(gate, io.get_executor());
    gate.Seal();
    Runtime runtime;
    std::vector<int> committed;
    net::steady_timer hold(io, net::steady_timer::time_point::max());
    auto first_done = net::co_spawn(io,
        TwoGatedChanges(gate, one, runtime, first, committed, hold), net::use_future);
    io.poll();
    auto second_done = net::co_spawn(io,
        GatedChange(gate, two, runtime, second, Snapshot(2000), committed, 2), net::use_future);
    auto third_done = net::co_spawn(io,
        GatedChange(gate, three, runtime, third, Snapshot(3000), committed, 3), net::use_future);
    io.poll();
    EXPECT_TRUE(runtime.calls.empty());
    EXPECT_FALSE(first.committed);
    EXPECT_FALSE(second.committed);
    EXPECT_FALSE(third.committed);
    hold.cancel();
    JoinGatedChanges(io, gate);
    EXPECT_NO_THROW(first_done.get());
    EXPECT_NO_THROW(second_done.get());
    EXPECT_NO_THROW(third_done.get());
    EXPECT_EQ(committed, std::vector<int>({1, 2, 3, 1}));
    ASSERT_TRUE(first.committed);
    ASSERT_TRUE(second.committed);
    ASSERT_TRUE(third.committed);
    ExpectMatches(runtime, *first.committed);
    ExpectMatches(runtime, *second.committed);
    ExpectMatches(runtime, *third.committed);
    EXPECT_EQ(first.committed->config_etag, "config-2");
}

TEST(NodeTransaction, RejectsDuplicatePendingAdmission) {
    net::io_context io;
    NodeMutationGate gate;
    NodeState first, second;
    NodeMutationGate::Participant one(gate, io.get_executor());
    NodeMutationGate::Participant two(gate, io.get_executor());
    gate.Seal();
    Runtime runtime;
    std::vector<int> committed;
    net::steady_timer hold(io, net::steady_timer::time_point::max());
    auto first_done = net::co_spawn(io,
        GatedChange(gate, one, runtime, first, Snapshot(1000), committed, 1, &hold), net::use_future);
    io.poll();
    auto second_done = net::co_spawn(io,
        GatedChange(gate, two, runtime, second, Snapshot(2000), committed, 2), net::use_future);
    auto duplicate = net::co_spawn(io,
        GatedChange(gate, two, runtime, second, Snapshot(4000), committed, 4), net::use_future);
    io.poll();
    EXPECT_EQ(duplicate.wait_for(std::chrono::seconds::zero()), std::future_status::ready);
    hold.cancel();
    JoinGatedChanges(io, gate);
    EXPECT_THROW(duplicate.get(), std::logic_error);
    EXPECT_NO_THROW(first_done.get());
    EXPECT_NO_THROW(second_done.get());
}

TEST(NodeTransaction, CancelledPanelRejoinsBehindExistingWaiters) {
    net::io_context io;
    NodeMutationGate gate;
    NodeState first, second, third;
    NodeMutationGate::Participant one(gate, io.get_executor());
    NodeMutationGate::Participant two(gate, io.get_executor());
    NodeMutationGate::Participant three(gate, io.get_executor());
    gate.Seal();
    Runtime runtime;
    std::vector<int> committed;
    net::steady_timer hold(io, net::steady_timer::time_point::max());
    auto first_done = net::co_spawn(io,
        GatedChange(gate, one, runtime, first, Snapshot(1000), committed, 1, &hold), net::use_future);
    io.poll();
    net::cancellation_signal cancellation;
    auto cancelled = net::co_spawn(io,
        GatedChange(gate, two, runtime, second, Snapshot(2000), committed, 2),
        net::bind_cancellation_slot(cancellation.slot(), net::use_future));
    auto third_done = net::co_spawn(io,
        GatedChange(gate, three, runtime, third, Snapshot(3000), committed, 3), net::use_future);
    io.poll();
    cancellation.emit(net::cancellation_type::terminal);
    io.poll();
    EXPECT_EQ(cancelled.wait_for(std::chrono::seconds::zero()), std::future_status::ready);
    auto retried = net::co_spawn(io,
        GatedChange(gate, two, runtime, second, Snapshot(2000), committed, 2), net::use_future);
    io.poll();
    hold.cancel();
    JoinGatedChanges(io, gate);
    ExpectCancelled(cancelled);
    EXPECT_NO_THROW(first_done.get());
    EXPECT_NO_THROW(third_done.get());
    EXPECT_NO_THROW(retried.get());
    EXPECT_EQ(committed, std::vector<int>({1, 3, 2}));
}

TEST(NodeTransaction, FailedCleanupReservesOnlyAffectedEndpointsAndCannotRevertCompanion) {
    for (bool rollback : {true, false}) {
        SCOPED_TRACE(rollback);
        net::io_context io;
        NodeMutationGate gate;
        NodeState owner, companion;
        NodeMutationGate::Participant one(gate, io.get_executor());
        NodeMutationGate::Participant two(gate, io.get_executor());
        gate.Seal();
        Runtime runtime;
        const auto old = Snapshot(1000);
        const auto next = Snapshot(2000, 2);
        const auto healthy = Snapshot(3000);
        Seed(runtime, owner, old);
        const std::string cleanup = rollback ? "rollback" : "retire";
        if (rollback) runtime.faults.push_back({"inbound", 1, true});
        runtime.faults.push_back({cleanup});
        std::vector<int> committed;
        net::steady_timer hold(io, net::steady_timer::time_point::max());
        auto failed = net::co_spawn(io,
            GatedChange(gate, one, runtime, owner, next, committed, 1, &hold), net::use_future);
        auto waiting = net::co_spawn(io,
            GatedChange(gate, two, runtime, companion, healthy, committed, 2), net::use_future);
        io.poll();
        hold.cancel();
        io.poll();
        ASSERT_EQ(failed.wait_for(std::chrono::seconds::zero()), std::future_status::ready);
        EXPECT_THROW(failed.get(), MutationFailure);
        ASSERT_TRUE(owner.HasPendingCleanup());
        EXPECT_TRUE(owner.ConflictsWithEndpoint(old->inbound->binding.Claim()));
        EXPECT_TRUE(owner.ConflictsWithEndpoint(next->inbound->binding.Claim()));
        EXPECT_FALSE(owner.ConflictsWithEndpoint(healthy->inbound->binding.Claim()));
        EXPECT_EQ(owner.committed, rollback ? old : next);
        EXPECT_EQ(owner.committed->users_etag, rollback ? "users-1" : "users-2");
        ASSERT_EQ(waiting.wait_for(std::chrono::seconds::zero()), std::future_status::ready);
        EXPECT_NO_THROW(waiting.get());
        EXPECT_EQ(companion.committed, healthy);
        ExpectMatches(runtime, *healthy);

        runtime.faults = {{cleanup, runtime.counts[cleanup] + 1}};
        EXPECT_TRUE(RunNodeRuntimeOperation(CleanPendingNodeRuntime(runtime, owner)));
        EXPECT_TRUE(owner.HasPendingCleanup());
        const auto refresh = Snapshot(3000, 2);
        io.restart();
        auto update = net::co_spawn(io,
            GatedChange(gate, two, runtime, companion, refresh, committed, 2), net::use_future);
        JoinGatedChanges(io, gate);
        EXPECT_NO_THROW(update.get());
        EXPECT_FALSE(RunNodeRuntimeOperation(CleanPendingNodeRuntime(runtime, owner)));
        EXPECT_FALSE(owner.HasPendingCleanup());
        EXPECT_FALSE(owner.ConflictsWithEndpoint((rollback ? next : old)->inbound->binding.Claim()));
        ExpectMatches(runtime, *owner.committed);
        ExpectMatches(runtime, *refresh);
        EXPECT_EQ(committed, std::vector<int>({2, 2}));
    }
}

TEST(NodeTransaction, SuspendedRetirementDoesNotOwnPublicationQueue) {
    net::io_context io;
    NodeMutationGate gate;
    NodeState owner, companion;
    NodeMutationGate::Participant one(gate, io.get_executor());
    NodeMutationGate::Participant two(gate, io.get_executor());
    gate.Seal();
    Runtime runtime;
    std::vector<int> committed;
    net::steady_timer join(io, net::steady_timer::time_point::max());
    runtime.finish_wait = &join;
    auto first = net::co_spawn(io,
        GatedChange(gate, one, runtime, owner, Snapshot(1000), committed, 1), net::use_future);
    io.poll();
    runtime.finish_wait = nullptr;
    auto second = net::co_spawn(io,
        GatedChange(gate, two, runtime, companion, Snapshot(2000), committed, 2), net::use_future);
    io.poll();
    EXPECT_TRUE(owner.HasPendingCleanup());
    EXPECT_EQ(committed, std::vector<int>({2}));
    join.cancel();
    JoinGatedChanges(io, gate);
    EXPECT_NO_THROW(second.get());
    EXPECT_THROW(first.get(), std::system_error);
    EXPECT_FALSE(RunNodeRuntimeOperation(CleanPendingNodeRuntime(runtime, owner)));
    ASSERT_TRUE(companion.committed);
    ExpectMatches(runtime, *companion.committed);
}

TEST(NodeTransaction, CloseCancelsQueuedPublicationBeforeAnyMutation) {
    net::io_context io;
    NodeMutationGate gate;
    NodeState owner, companion;
    NodeMutationGate::Participant one(gate, io.get_executor());
    NodeMutationGate::Participant two(gate, io.get_executor());
    gate.Seal();
    Runtime runtime;
    std::vector<int> committed;
    net::steady_timer hold(io, net::steady_timer::time_point::max());
    auto first = net::co_spawn(io,
        GatedChange(gate, one, runtime, owner, Snapshot(1000), committed, 1, &hold), net::use_future);
    auto waiting = net::co_spawn(io,
        GatedChange(gate, two, runtime, companion, Snapshot(2000), committed, 2), net::use_future);
    io.poll();
    gate.Close();
    hold.cancel();
    io.run();
    ExpectCancelled(waiting);
    EXPECT_NO_THROW(first.get());
    EXPECT_FALSE(companion.committed);
    ExpectEmpty(runtime, Snapshot(2000)->tag);
}

TEST(NodeTransaction, TrafficLedgerRetainsPartialAndUnsentDeltasUntilDelivery) {
    TrafficLedger ledger;
    auto partial = ledger.BeginCollection(2);
    partial[0].emplace(10, app::UserTraffic{100, 200});
    partial[0].emplace(20, app::UserTraffic{50, 0});
    partial[0].emplace(30, app::UserTraffic{0, 0});

    // Worker 1 could not return its counters last cycle.
    auto retry = ledger.BeginCollection(2);
    retry[0].emplace(10, app::UserTraffic{10, 20});
    retry[1].emplace(10, app::UserTraffic{30, 40});
    retry[1].emplace(20, app::UserTraffic{5, 15});

    const auto batch = ledger.PrepareReport();
    ASSERT_EQ(batch.size(), 2u);
    EXPECT_EQ(batch[0].UID, 10);
    EXPECT_EQ(batch[0].Upload, 140);
    EXPECT_EQ(batch[0].Download, 260);
    EXPECT_EQ(batch[1].UID, 20);
    EXPECT_EQ(batch[1].Upload, 55);
    EXPECT_EQ(batch[1].Download, 15);
    ledger.FinishReport(api::TrafficReportStatus::Unsent);
    auto next = ledger.BeginCollection(1);
    next[0].emplace(10, app::UserTraffic{3, 4});
    const auto merged = ledger.PrepareReport();
    ASSERT_EQ(merged.size(), 2u);
    EXPECT_EQ(merged[0].Upload, 143);
    EXPECT_EQ(merged[0].Download, 264);
    EXPECT_EQ(merged[1].Upload, 55);
    EXPECT_EQ(merged[1].Download, 15);
    ledger.FinishReport(api::TrafficReportStatus::Delivered);
    EXPECT_TRUE(ledger.PrepareReport().empty());
}

TEST(NodeTransaction, FailedCollectionOrMergeKeepsEveryDeltaExactlyOnce) {
    struct Budget {
        common::ScopedOperatorNewProcessFault injection;
        std::ptrdiff_t previous = common::process_allocation_budget;
        size_t rejections = common::rejected_process_allocations;
        ~Budget() {
            common::process_allocation_budget = previous;
            common::rejected_process_allocations = rejections;
        }
    };
    constexpr std::string_view key = "panel/report/1/";
    for (std::ptrdiff_t allowed = 0; allowed < 32; ++allowed) {
        TrafficLedger ledger;
        app::SessionTrackingState first, second;
        app::SessionTrackingState::ActiveSession a, b, c;
        common::Traffic left, right, completed;
        first.RegisterActiveSession(a, key, 10, left);
        second.RegisterActiveSession(b, key, 10, right);
        second.RegisterActiveSession(c, key, 20, completed);
        left.bytes_up = 100;
        left.bytes_down = 1;
        right.bytes_up = 30;
        right.bytes_down = 2;
        completed.bytes_up = 50;
        completed.bytes_down = UINT64_MAX;
        second.UnregisterActiveSession(c);

        auto collect = [&] {
            auto slots = ledger.BeginCollection(2);
            slots[0] = first.TakeTraffic(key);
            slots[1] = second.TakeTraffic(key);
            return ledger.PrepareReport();
        };
        std::vector<api::UserTraffic> batch;
        bool retried = false;
        try {
            Budget budget;
            common::process_allocation_budget = allowed;
            batch = collect();
        } catch (const std::bad_alloc&) {
            retried = true;
            right.bytes_up += 7;
            right.bytes_down += 4;
            batch = collect();
        }
        first.UnregisterActiveSession(a);
        second.UnregisterActiveSession(b);
        ASSERT_EQ(batch.size(), 2u);
        EXPECT_EQ(batch[0].UID, 10);
        EXPECT_EQ(batch[0].Upload, retried ? 137 : 130);
        EXPECT_EQ(batch[0].Download, retried ? 7 : 3);
        EXPECT_EQ(batch[1].UID, 20);
        EXPECT_EQ(batch[1].Upload, 50);
        EXPECT_EQ(batch[1].Download, INT64_MAX);
        ledger.FinishReport(api::TrafficReportStatus::IndeterminateAfterWrite);
        EXPECT_TRUE(collect().empty());
        if (!retried) {
            EXPECT_GT(allowed, 0);
            return;
        }
    }
    FAIL() << "small report never completed within the allocation sweep";
}

TEST(NodeTransaction, EmptyUserDeltaClearsUsersWithoutReplacingEndpointOrReplayingOnRulesChange) {
    Runtime runtime;
    NodeState state;
    const auto old = Snapshot(443);
    Seed(runtime, state, old);
    auto cleared = std::make_shared<NodeSnapshot>(*old);
    cleared->users = std::make_shared<const std::vector<api::UserInfo>>();
    EXPECT_FALSE(RunNodeRuntimeOperation(Publish(runtime, state, cleared)));
    ExpectMatches(runtime, *cleared);
    auto rules = std::make_shared<NodeSnapshot>(*cleared);
    rules->rules = std::make_shared<const std::vector<common::DetectRule>>(2);
    runtime.faults = {{"users", 2}, {"inbound"}};
    EXPECT_FALSE(RunNodeRuntimeOperation(Publish(runtime, state, rules)));
    ExpectMatches(runtime, *rules);

    proxy::EnsureBuiltinProtocolsRegistered();
    const transport::InboundListen wildcard;
    EXPECT_FALSE(state.ConflictsWithEndpoint(app::RegisteredListeners("hysteria2")->Claim(443, wildcard)));
    EXPECT_TRUE(state.ConflictsWithEndpoint(app::RegisteredListeners("trojan")->Claim(443, wildcard)));
    EXPECT_TRUE(state.ConflictsWithEndpoint(app::RegisteredListeners("shadowsocks")->Claim(443, wildcard)));
}

}  // namespace

