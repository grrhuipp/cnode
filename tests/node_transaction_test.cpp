#include <gtest/gtest.h>

#include "controller/node_transaction.hpp"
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
using ::app::UserSet;

std::string Tag(const NodeInfo& config) {
    return config.NodeType + ':' + std::to_string(config.Port);
}

std::shared_ptr<const NodeSnapshot> Snapshot(uint16_t port, size_t version = 1) {
    auto snapshot = std::make_shared<NodeSnapshot>();
    snapshot->config.Port = port;
    snapshot->config.Path = std::to_string(version);
    snapshot->tag = Tag(snapshot->config);
    snapshot->users = std::make_shared<const std::vector<::api::UserInfo>>(version);
    snapshot->users_etag = "users-" + std::to_string(version);
    snapshot->config_etag = "config-" + std::to_string(version);
    snapshot->rules = std::make_shared<const std::vector<::common::DetectRule>>(version);
    ::transport::StreamSettings stream;
    stream.ws.path = snapshot->config.Path;
    snapshot->inbound = std::make_shared<const ::app::PreparedInbound>(::app::PreparedInbound{
        .binding = {.port = port, .protocol = snapshot->config.NodeType, .tag = snapshot->tag, .listen = {}},
        .receiver = ::app::MakeReceiverSettings(
            snapshot->tag, {}, snapshot->config.NodeType, std::move(stream), {},
            ::transport::ProxyProtocolMode::Auto, ::routing::RouteWithFallback(snapshot->tag), {}),
        .build_request = {},
        .users = std::make_shared<const UserSet>(
            ::app::PreparedVmessUsers(version)),
    });
    snapshot->outbound = std::make_shared<const ::app::PreparedOutboundConfig>(
        ::app::PreparedOutboundConfig{
            .tag = snapshot->tag, .protocol = snapshot->config.NodeType,
            .sender = {}, .create = {{}, nullptr}});
    return snapshot;
}

// A users-only change keeps every prepared setting and replaces the users.
void ReplaceUsers(NodeSnapshot& snapshot, size_t count) {
    auto inbound = std::make_shared<::app::PreparedInbound>(*snapshot.inbound);
    inbound->users = std::make_shared<const UserSet>(
        ::app::PreparedVmessUsers(count));
    snapshot.inbound = std::move(inbound);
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
    const PendingNodePublication* staged = nullptr;
    Resources candidate;
    bool closed = false;
    size_t operations_started = 0;

    [[nodiscard]] bool IsStopping() const noexcept { return closed; }

    [[nodiscard]] Resources Visible(const std::string& tag) const {
        if (staged && staged->gate->Committed()) {
            if (tag == staged->candidate->tag) return candidate;
            if (staged->previous && tag == staged->previous->tag) return {};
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
        PendingNodePublication& publication, NodePublicationChange changed) {
        ++operations_started;
        const auto& next = *publication.candidate;
        candidate = Visible(next.tag);
        staged = &publication;
        if (changed.outbound) Step("outbound", [&] { candidate.outbound = true; });
        if (changed.users) Step("users", [&] { candidate.users = next.users->size(); });
        if (changed.rules) Step("rules", [&] { candidate.rules = next.rules->size(); });
        if (changed.inbound) Step("inbound", [&] {
            candidate.inbound = true;
            candidate.path = next.config.Path;
        });
        if (prepare_wait) {
            (void)co_await prepare_wait->async_wait(net::as_tuple(net::use_awaitable));
        }
        co_return app::UserStore::PublishedSnapshot{};
    }

    net::awaitable<void> Finish(const PendingNodePublication& publication) {
        ++operations_started;
        if (finish_wait) co_await finish_wait->async_wait(net::use_awaitable);
        const bool commit = publication.gate->Committed();
        Step(commit ? "retire" : "rollback", [&] {
            if (!staged) return;
            if (commit) {
                if (publication.previous && publication.previous->tag != publication.candidate->tag) {
                    resources.erase(publication.previous->tag);
                }
                resources[publication.candidate->tag] = candidate;
            }
            staged = nullptr;
        });
    }
};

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
    auto result = net::co_spawn(io, ApplyNodeChange(runtime, state, next), net::use_future);
    io.poll();
    EXPECT_TRUE(state.HasPendingCleanup());
    EXPECT_EQ(state.committed, old);
    EXPECT_TRUE(state.ReservesPort(old->config.Port));
    EXPECT_TRUE(state.ReservesPort(next->config.Port));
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
    auto result = net::co_spawn(io, ApplyNodeChange(runtime, state, next), net::use_future);
    io.poll();
    EXPECT_TRUE(state.HasPendingCleanup());
    EXPECT_EQ(state.committed, next);
    EXPECT_EQ(state.committed->users_etag, "users-2");
    EXPECT_EQ(state.committed->config_etag, "config-2");
    ExpectMatches(runtime, *next);
    ExpectEmpty(runtime, old->tag);
    EXPECT_TRUE(state.ReservesPort(old->config.Port));
    finish.cancel();
    io.restart();
    io.run();
    EXPECT_THROW(result.get(), std::system_error);
    EXPECT_EQ(state.committed, next);
    runtime.finish_wait = nullptr;
    EXPECT_FALSE(RunNodeRuntimeOperation(CleanPendingNodeRuntime(runtime, state)));
    EXPECT_FALSE(state.HasPendingCleanup());
    EXPECT_FALSE(state.ReservesPort(old->config.Port));
    ExpectMatches(runtime, *next);
}

TEST(NodeTransaction, RefreshDoesNotRebuildTheListenerOrOutbound) {
    Runtime runtime;
    NodeState state;
    const auto old = Snapshot(1000);
    Seed(runtime, state, old);
    auto next = std::make_shared<NodeSnapshot>(*old);
    next->users = std::make_shared<const std::vector<api::UserInfo>>(2);
    ReplaceUsers(*next, 2);
    next->rules = std::make_shared<const std::vector<common::DetectRule>>();
    runtime.faults = {{"inbound"}, {"outbound"}};
    EXPECT_FALSE(RunNodeRuntimeOperation(ApplyNodeChange(runtime, state, next)));
    EXPECT_EQ(state.committed, next);
    ExpectMatches(runtime, *next);

    runtime.calls.clear();
    auto validators = std::make_shared<NodeSnapshot>(*next);
    validators->config_etag = "metadata-only";
    EXPECT_FALSE(RunNodeRuntimeOperation(ApplyNodeChange(runtime, state, validators)));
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
        EXPECT_TRUE(RunNodeRuntimeOperation(ApplyNodeChange(runtime, state, next)));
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
    EXPECT_TRUE(RunNodeRuntimeOperation(ApplyNodeChange(runtime, state, next)));
    ASSERT_TRUE(state.HasPendingCleanup());
    EXPECT_EQ(state.committed, old);
    ExpectMatches(runtime, *old);
    ExpectEmpty(runtime, next->tag);
    EXPECT_FALSE(RunNodeRuntimeOperation(CleanPendingNodeRuntime(runtime, state)));
    EXPECT_FALSE(state.HasPendingCleanup());
    EXPECT_FALSE(state.ReservesPort(next->config.Port));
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
    auto result = net::co_spawn(io, ApplyNodeChange(runtime, state, next),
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
        co_await ApplyNodeChange(runtime, state, std::move(next));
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
    EXPECT_TRUE(RunNodeRuntimeOperation(ApplyNodeChange(runtime, state, next)));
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
    co_await ApplyNodeChange(runtime, state, std::move(next));
    committed.push_back(panel);
}

net::awaitable<void> TwoGatedChanges(
    NodeMutationGate& gate, NodeMutationGate::Participant& participant,
    Runtime& runtime, NodeState& state, std::vector<int>& committed,
    net::steady_timer& hold) {
    co_await GatedChange(gate, participant, runtime, state, Snapshot(1000), committed, 1, &hold);
    co_await GatedChange(gate, participant, runtime, state, Snapshot(1000, 2), committed, 1);
}

net::awaitable<void> GatedCleanup(
    NodeMutationGate& gate, NodeMutationGate::Participant& participant,
    Runtime& runtime, NodeState& state) {
    auto lease = co_await gate.Acquire(participant);
    co_await CleanPendingNodeRuntime(runtime, state);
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
    NodeMutationGate::Participant one(gate, io.get_executor(), first);
    NodeMutationGate::Participant two(gate, io.get_executor(), second);
    NodeMutationGate::Participant three(gate, io.get_executor(), third);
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
    NodeMutationGate::Participant one(gate, io.get_executor(), first);
    NodeMutationGate::Participant two(gate, io.get_executor(), second);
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
    NodeMutationGate::Participant one(gate, io.get_executor(), first);
    NodeMutationGate::Participant two(gate, io.get_executor(), second);
    NodeMutationGate::Participant three(gate, io.get_executor(), third);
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

class NodeRecoveryOwnership : public ::testing::TestWithParam<bool> {};

TEST_P(NodeRecoveryOwnership, BlocksCompanionsUntilCleanupOrShutdown) {
    const bool close_gate = GetParam();
    net::io_context io;
    NodeMutationGate gate;
    NodeState owner, companion;
    NodeMutationGate::Participant one(gate, io.get_executor(), owner);
    NodeMutationGate::Participant two(gate, io.get_executor(), companion);
    gate.Seal();
    Runtime runtime;
    const auto old = Snapshot(1000);
    const auto next = Snapshot(2000, 2);
    const auto companion_snapshot = Snapshot(3000);
    Seed(runtime, owner, old);
    runtime.faults = {{"inbound", 1, true}, {"rollback"}};
    std::vector<int> committed;
    net::steady_timer hold(io, net::steady_timer::time_point::max());
    auto failed = net::co_spawn(io,
        GatedChange(gate, one, runtime, owner, next, committed, 1, &hold), net::use_future);
    io.poll();
    auto waiting = net::co_spawn(io,
        GatedChange(gate, two, runtime, companion, companion_snapshot, committed, 2), net::use_future);
    io.poll();
    hold.cancel();
    io.poll();
    const bool failure_ready = failed.wait_for(std::chrono::seconds::zero()) == std::future_status::ready;
    EXPECT_TRUE(failure_ready);
    if (!failure_ready) {
        gate.Close();
        io.restart();
        io.run();
        EXPECT_THROW(failed.get(), std::exception);
        EXPECT_THROW(waiting.get(), std::exception);
        return;
    }
    EXPECT_THROW(failed.get(), MutationFailure);
    EXPECT_TRUE(owner.HasPendingCleanup());
    EXPECT_FALSE(companion.committed);
    EXPECT_EQ(runtime.resources.find(companion_snapshot->tag), runtime.resources.end());
    EXPECT_EQ(owner.committed, old);
    if (owner.committed) EXPECT_EQ(owner.committed->config_etag, "config-1");
    runtime.faults = {{"rollback", runtime.counts["rollback"] + 1}};
    auto retry_failed = net::co_spawn(io, GatedCleanup(gate, one, runtime, owner), net::use_future);
    io.poll();
    const bool retry_ready = retry_failed.wait_for(std::chrono::seconds::zero()) == std::future_status::ready;
    EXPECT_TRUE(retry_ready);
    if (!retry_ready) {
        gate.Close();
        io.restart();
        io.run();
        EXPECT_THROW(retry_failed.get(), std::exception);
        EXPECT_THROW(waiting.get(), std::exception);
        return;
    }
    EXPECT_THROW(retry_failed.get(), MutationFailure);
    EXPECT_TRUE(owner.HasPendingCleanup());
    EXPECT_FALSE(companion.committed);
    if (close_gate) {
        const auto started = runtime.operations_started;
        gate.Close();
        io.run();
        ExpectCancelled(waiting);
        EXPECT_EQ(runtime.operations_started, started);
        EXPECT_TRUE(owner.HasPendingCleanup());
        EXPECT_EQ(owner.committed, old);
        EXPECT_TRUE(committed.empty());
    } else {
        runtime.faults.clear();
        auto recovered = net::co_spawn(io, GatedCleanup(gate, one, runtime, owner), net::use_future);
        JoinGatedChanges(io, gate);
        EXPECT_NO_THROW(recovered.get());
        EXPECT_NO_THROW(waiting.get());
        EXPECT_FALSE(owner.HasPendingCleanup());
        ExpectMatches(runtime, *old);
        ExpectEmpty(runtime, next->tag);
        ASSERT_TRUE(companion.committed);
        ExpectMatches(runtime, *companion.committed);
        EXPECT_EQ(committed, std::vector<int>({2}));
    }
}

INSTANTIATE_TEST_SUITE_P(RecoveryCompletion, NodeRecoveryOwnership, ::testing::Bool(),
    [](const ::testing::TestParamInfo<bool>& info) {
        return info.param ? "Shutdown" : "Cleanup";
    });

TEST(NodeTransaction, OutOfBandCleanupOrAbandonUnblocksWaitingCompanions) {
    for (const bool abandon : {false, true}) {
        SCOPED_TRACE(abandon);
        net::io_context io;
        NodeMutationGate gate;
        NodeState owner, companion;
        NodeMutationGate::Participant one(gate, io.get_executor(), owner);
        NodeMutationGate::Participant two(gate, io.get_executor(), companion);
        gate.Seal();
        Runtime runtime;
        Seed(runtime, owner, Snapshot(1000));
        runtime.faults = {{"inbound", 1, true}, {"rollback"}};
        std::vector<int> committed;
        net::steady_timer hold(io, net::steady_timer::time_point::max());
        auto failed = net::co_spawn(io,
            GatedChange(gate, one, runtime, owner, Snapshot(2000, 2), committed, 1, &hold),
            net::use_future);
        io.poll();
        auto waiting = net::co_spawn(io,
            GatedChange(gate, two, runtime, companion, Snapshot(3000), committed, 2),
            net::use_future);
        io.poll();
        hold.cancel();
        io.poll();
        ASSERT_EQ(failed.wait_for(std::chrono::seconds::zero()), std::future_status::ready);
        EXPECT_THROW(failed.get(), MutationFailure);
        EXPECT_TRUE(owner.HasPendingCleanup());
        EXPECT_FALSE(companion.committed);

        runtime.faults.clear();
        if (abandon) {
            gate.Abandon(one);
        } else {
            auto cleaned = net::co_spawn(io, CleanPendingNodeRuntime(runtime, owner), net::use_future);
            io.restart();
            io.poll();
            EXPECT_NO_THROW(cleaned.get());
            EXPECT_FALSE(owner.HasPendingCleanup());
        }
        JoinGatedChanges(io, gate);
        EXPECT_NO_THROW(waiting.get());
        ASSERT_TRUE(companion.committed);
        ExpectMatches(runtime, *companion.committed);
        EXPECT_EQ(committed, std::vector<int>({2}));
    }
}

TEST(NodeTransaction, TrafficLedgerPreservesPartialDeltasUntilTakenForReport) {
    TrafficLedger ledger;
    EXPECT_TRUE(ledger.Empty());

    app::UserTrafficCounters worker0_partial;
    worker0_partial.users.emplace(10, app::UserTraffic{100, 200});
    worker0_partial.users.emplace(20, app::UserTraffic{50, 0});
    worker0_partial.users.emplace(30, app::UserTraffic{0, 0});
    ledger.MergeWorkerDelta(worker0_partial);
    EXPECT_FALSE(ledger.Empty());

    // Simulate a subsequent cycle after an interrupted multi-worker collection:
    // previously harvested deltas remain intact and accumulate with new deltas.
    app::UserTrafficCounters worker0_retry;
    worker0_retry.users.emplace(10, app::UserTraffic{10, 20});
    app::UserTrafficCounters worker1_retry;
    worker1_retry.users.emplace(10, app::UserTraffic{30, 40});
    worker1_retry.users.emplace(20, app::UserTraffic{5, 15});
    ledger.MergeWorkerDelta(worker0_retry);
    ledger.MergeWorkerDelta(worker1_retry);

    const auto batch = ledger.TakeForReport();
    EXPECT_TRUE(ledger.Empty());
    EXPECT_TRUE(ledger.TakeForReport().empty());
    ASSERT_EQ(batch.size(), 2u);
    EXPECT_EQ(batch[0].UID, 10);
    EXPECT_EQ(batch[0].Upload, 140);
    EXPECT_EQ(batch[0].Download, 260);
    EXPECT_EQ(batch[1].UID, 20);
    EXPECT_EQ(batch[1].Upload, 55);
    EXPECT_EQ(batch[1].Download, 15);
}

TEST(NodeTransaction, EndpointClaimCoexistsAcrossTcpAndQuicAndReleasesPreindexedUsersOnCommit) {
    Runtime runtime;
    NodeState state;
    auto tcp_node = std::make_shared<NodeSnapshot>(*Snapshot(443, 1));
    tcp_node->config.NodeType = "vless";
    tcp_node->user_protocol = ::app::UserProtocol::Vmess;
    tcp_node->preindexed_users = std::make_shared<const ::app::UserStore::PreparedTagUsers>(
        ::app::UserStore::BuildTagUsers(*tcp_node->inbound->users));
    auto slim_inbound = std::make_shared<::app::PreparedInbound>(*tcp_node->inbound);
    slim_inbound->users.reset();
    tcp_node->inbound = std::move(slim_inbound);
    tcp_node->has_preindexed_users = true;
    tcp_node->users_token = 42;

    EXPECT_FALSE(RunNodeRuntimeOperation(ApplyNodeChange(runtime, state, tcp_node)));
    ASSERT_TRUE(state.committed);
    EXPECT_EQ(state.committed->preindexed_users, nullptr);
    EXPECT_EQ(state.committed->inbound->users, nullptr);

    const ::transport::InboundListen wildcard;
    const auto quic_claim = ::transport::EndpointClaim::ForProtocol(443, wildcard, "hysteria2");
    const auto tcp_claim = ::transport::EndpointClaim::ForProtocol(443, wildcard, "trojan");
    const auto ss_claim = ::transport::EndpointClaim::ForProtocol(443, wildcard, "shadowsocks");
    EXPECT_FALSE(state.ConflictsWithEndpoint(wildcard, quic_claim));
    EXPECT_TRUE(state.ConflictsWithEndpoint(wildcard, tcp_claim));
    EXPECT_TRUE(state.ConflictsWithEndpoint(wildcard, ss_claim));
}

}  // namespace

