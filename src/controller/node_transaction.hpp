#pragma once

#include "api/api.hpp"
#include "app/prepared_inbound.hpp"
#include "app/outbound_handler.hpp"
#include "app/stats.hpp"
#include "app/user_online_tracker.hpp"
#include "common/constants.hpp"
#include "infra/config_types.hpp"
#include "infra/config.hpp"

#include <asio/as_tuple.hpp>
#include <asio/steady_timer.hpp>
#include <asio/this_coro.hpp>
#include <asio/use_awaitable.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>
namespace controller {
[[nodiscard]] inline bool ShouldEnableInboundTls(
    const infra::PanelNodeRuntimeConfig& panel_config,
    const api::NodeInfo& node_config) noexcept {
    if (!panel_config.tls.enabled) {
        return false;
    }

    // These protocols always terminate TLS; the panel switch declares that
    // this cnode instance owns a usable certificate or explicit selfSigned mode.
    return node_config.EnableTLS ||
        app::RegisteredProtocolTraits(node_config.NodeType).requires_tls;
}

// Panel configuration mapping: node and user records to the source-neutral
// InboundSpec consumed by the shared inbound builder. Throws
// std::invalid_argument when the node's stream settings are unsupported.
[[nodiscard]] infra::InboundSpec MapPanelInbound(
    const infra::PanelNodeRuntimeConfig& panel_config,
    const api::NodeInfo& node_config,
    std::span<const api::UserInfo> users);

[[nodiscard]] std::vector<infra::InboundUserSpec> MapPanelUsers(
    const api::NodeInfo& node_config,
    std::span<const api::UserInfo> users);


// Constructed before runtime mutations and immutable after publication.
// Refresh candidates retain the shared identity of unchanged payloads.
struct NodeSnapshot {
    api::NodeInfo config;
    std::shared_ptr<const std::vector<api::UserInfo>> users;
    std::string users_etag;
    std::string config_etag;
    std::shared_ptr<const std::vector<common::DetectRule>> rules;
    std::string tag;
    std::shared_ptr<const app::PreparedInbound> inbound;
    std::shared_ptr<const app::PreparedOutboundConfig> outbound;
    app::UserProtocol user_protocol;
};

struct NodeCandidate {
    std::shared_ptr<const NodeSnapshot> snapshot;
    // 未构建表示不修改；已构建的空索引表示清空。两者都不进入已提交快照。
    app::UserStore::PreparedTagUsers users;
};

struct PendingNodePublication {
    std::shared_ptr<const NodeSnapshot> previous;
    std::shared_ptr<const NodeSnapshot> candidate;
    std::shared_ptr<app::Publication> gate;
    uint8_t quic_families = 0;

    [[nodiscard]] bool InboundChanged() const noexcept {
        return !previous || previous->inbound != candidate->inbound;
    }
};

struct NodeState {
    std::shared_ptr<const NodeSnapshot> committed;
    std::optional<PendingNodePublication> pending;

    [[nodiscard]] bool HasPendingCleanup() const noexcept { return pending.has_value(); }

    [[nodiscard]] bool ConflictsWithEndpoint(
        const transport::EndpointClaim& candidate) const noexcept {
        // 直到本节点完成清理，未提交的候选或已退役的旧端点仍然保留。
        if (committed && committed->inbound->binding.Claim().ConflictsWith(candidate)) return true;
        if (!pending || !pending->InboundChanged()) return false;
        const auto& other = pending->candidate == committed ? pending->previous : pending->candidate;
        return other && other->inbound->binding.Claim().ConflictsWith(candidate);
    }
};

[[nodiscard]] inline bool NodeConfigChanged(
    const api::NodeInfo& current,
    const api::NodeInfo& candidate) noexcept {
    return current.Port != candidate.Port
        || current.NodeType != candidate.NodeType
        || current.TransportProtocol != candidate.TransportProtocol
        || current.Path != candidate.Path
        || current.Host != candidate.Host
        || current.EnableTLS != candidate.EnableTLS
        || current.EnableReality != candidate.EnableReality
        || current.Flow != candidate.Flow
        || current.ServiceName != candidate.ServiceName
        || current.Reality != candidate.Reality
        || current.TLSServerName != candidate.TLSServerName
        || current.CypherMethod != candidate.CypherMethod
        || current.ShadowsocksServerKey != candidate.ShadowsocksServerKey
        || (current.PaddingScheme != candidate.PaddingScheme &&
            (!current.PaddingScheme || !candidate.PaddingScheme ||
             current.PaddingScheme->Raw() != candidate.PaddingScheme->Raw()))
        || current.HysteriaUpMbps != candidate.HysteriaUpMbps
        || current.HysteriaDownMbps != candidate.HysteriaDownMbps;
}

[[nodiscard]] constexpr std::chrono::seconds PanelInterval(
    int configured_seconds,
    uint32_t fallback_seconds) noexcept {
    return std::chrono::seconds(
        configured_seconds > 0
            ? static_cast<uint32_t>(configured_seconds)
            : fallback_seconds);
}

// Both operations run on the control loop. Only the push coroutine owns the
// deadline. A notification merely prompts a re-read of the committed interval;
// neither preparation nor retirement can suspend reporting on a live node.
class PanelPushSchedule {
public:
    explicit PanelPushSchedule(net::any_io_executor executor) : timer_(std::move(executor)) {}
    PanelPushSchedule(const PanelPushSchedule&) = delete;
    PanelPushSchedule& operator=(const PanelPushSchedule&) = delete;

    void Notify() noexcept { timer_.cancel(); }

    net::awaitable<void> Wait(const NodeState& node) {
        using Clock = std::chrono::steady_clock;
        const auto cancellation = co_await net::this_coro::cancellation_state;
        auto due = Clock::time_point::max();
        for (;;) {
            if (node.committed) {
                const auto interval = PanelInterval(node.committed->config.PushInterval,
                                                    common::kPanelPushInterval);
                due = std::min(due, Clock::now() + interval);
            }
            timer_.expires_at(due);
            auto [error] = co_await timer_.async_wait(net::as_tuple(net::use_awaitable));
            if (!error) co_return;
            if (error != net::error::operation_aborted ||
                cancellation.cancelled() != net::cancellation_type::none) {
                throw IoSystemError(error);
            }
        }
    }

private:
    net::steady_timer timer_;
};

struct OnlineSnapshot {
    std::vector<api::OnlineUser> entries;
    size_t user_count = 0;
};

[[nodiscard]] inline OnlineSnapshot
BuildOnlineSnapshot(std::vector<app::OnlineDevice> devices) {
    std::erase_if(devices, [](const app::OnlineDevice& d) {
        return d.user_id <= 0 || d.ip.empty();
    });
    std::sort(devices.begin(), devices.end());
    devices.erase(std::unique(devices.begin(), devices.end()), devices.end());

    OnlineSnapshot result;
    result.entries.reserve(devices.size());
    std::optional<int64_t> last_user_id;
    for (auto& device : devices) {
        if (!last_user_id || *last_user_id != device.user_id) {
            ++result.user_count;
            last_user_id = device.user_id;
        }
        result.entries.push_back(api::OnlineUser{
            .UID = device.user_id,
            .IP = std::move(device.ip),
        });
    }
    return result;
}

// FIFO 只覆盖端点预留、合并最新用户快照、Worker 准备和发布决定。
// 每个节点由自己的 pull 循环收尾，失败重试不占用全局发布权。
class NodeMutationGate {
public:
    NodeMutationGate() = default;
    NodeMutationGate(const NodeMutationGate&) = delete;
    NodeMutationGate& operator=(const NodeMutationGate&) = delete;

    class Participant {
    public:
        Participant(NodeMutationGate& gate, net::any_io_executor executor)
            : gate_(gate), ready_(std::move(executor), net::steady_timer::time_point::max()) {
            if (gate_.sealed_) {
                throw std::logic_error("node mutation participants are fixed at startup");
            }
        }
        Participant(const Participant&) = delete;
        Participant& operator=(const Participant&) = delete;

    private:
        friend class NodeMutationGate;
        NodeMutationGate& gate_;
        net::steady_timer ready_;
        Participant* next_ = nullptr;
        bool queued_ = false;
    };

    class Lease {
    public:
        Lease(Lease&& other) noexcept
            : gate_(std::exchange(other.gate_, nullptr)),
              participant_(other.participant_) {}
        ~Lease() { Reset(); }
        void Reset() noexcept {
            if (auto* gate = std::exchange(gate_, nullptr)) gate->Release(*participant_);
        }
        Lease(const Lease&) = delete;
        Lease& operator=(const Lease&) = delete;
        Lease& operator=(Lease&&) = delete;

    private:
        friend class NodeMutationGate;
        Lease(NodeMutationGate& gate, Participant& participant) noexcept
            : gate_(&gate), participant_(&participant) {}
        NodeMutationGate* gate_;
        Participant* participant_;
    };

    void Seal() noexcept { sealed_ = true; }

    void Close() noexcept {
        closed_ = true;
        while (head_) {
            auto* participant = head_;
            head_ = participant->next_;
            participant->next_ = nullptr;
            participant->queued_ = false;
            Wake(*participant);
        }
        tail_ = nullptr;
    }

    net::awaitable<Lease> Acquire(Participant& participant) {
        if (&participant.gate_ != this || !sealed_ ||
            participant.queued_ || active_ == &participant) {
            throw std::logic_error("node mutation requires one request per registered panel");
        }
        if (closed_) throw IoSystemError(net::error::operation_aborted);
        participant.queued_ = true;
        if (tail_) tail_->next_ = &participant;
        else head_ = &participant;
        tail_ = &participant;
        Lease lease(*this, participant);
        GrantNext();
        while (active_ != &participant) {
            const auto [error] = co_await participant.ready_.async_wait(
                net::as_tuple(net::use_awaitable));
            const auto cancellation = co_await net::this_coro::cancellation_state;
            if (closed_ || cancellation.cancelled() != net::cancellation_type::none) {
                throw IoSystemError(net::error::operation_aborted);
            }
            if (error && error != net::error::operation_aborted) {
                throw IoSystemError(error);
            }
        }
        co_return std::move(lease);
    }

private:
    static void Wake(Participant& participant) noexcept {
        participant.ready_.cancel();
    }

    void Unqueue(Participant& participant) noexcept {
        Participant* previous = nullptr;
        for (auto* current = head_; current; current = current->next_) {
            if (current != &participant) {
                previous = current;
                continue;
            }
            if (previous) previous->next_ = current->next_;
            else head_ = current->next_;
            if (tail_ == current) tail_ = previous;
            current->next_ = nullptr;
            current->queued_ = false;
            return;
        }
    }

    void GrantNext() noexcept {
        if (closed_ || active_ || !head_) return;
        active_ = head_;
        Unqueue(*active_);
        Wake(*active_);
    }

    void Release(Participant& participant) noexcept {
        if (active_ == &participant) {
            active_ = nullptr;
        } else if (participant.queued_) {
            Unqueue(participant);
        }
        GrantNext();
    }

    Participant* head_ = nullptr;
    Participant* tail_ = nullptr;
    Participant* active_ = nullptr;
    bool sealed_ = false;
    bool closed_ = false;
};

template <typename Runtime>
net::awaitable<void> CleanPendingNodeRuntime(Runtime& runtime, NodeState& state) {
    if (!state.pending) co_return;
    co_await runtime.Finish(*state.pending);
    state.pending.reset();
}

// A node has one sequential push loop; shutdown joins it before the final
// collection. Keep ownership during HTTP so an unsent batch needs no rollback
// allocation and the next collection can merge into it exactly once.
class TrafficLedger {
public:
    [[nodiscard]] std::span<app::UserTrafficCounters> BeginCollection(size_t worker_count) {
        // Reconcile an interrupted collection before allowing any overwrite.
        MergeCollected();
        collected_.resize(worker_count);
        return collected_;
    }

    [[nodiscard]] std::vector<api::UserTraffic> PrepareReport() {
        MergeCollected();
        std::vector<api::UserTraffic> traffic;
        if (pending_.empty()) return traffic;
        traffic.reserve(pending_.size());
        for (const auto& [uid, value] : pending_) {
            (void)uid;
            traffic.push_back(value);
        }
        // The push body lists users in ascending uid, independent of hash order.
        std::ranges::sort(traffic, {}, &api::UserTraffic::UID);
        return traffic;
    }

    void FinishReport(api::TrafficReportStatus status) noexcept {
        if (status != api::TrafficReportStatus::Unsent) {
            std::unordered_map<int64_t, api::UserTraffic>{}.swap(pending_);
        }
    }

private:
    void MergeCollected() {
        for (auto& users : collected_) {
            while (!users.empty()) {
                const auto entry = users.begin();
                const auto& [uid, delta] = *entry;
                if (delta.upload || delta.download) {
                    // Allocation can fail only before this UID is credited.
                    auto& total = pending_[uid];
                    total.UID = uid;
                    AddClamped(total.Upload, delta.upload);
                    AddClamped(total.Download, delta.download);
                }
                users.erase(entry);
            }
        }
        collected_.clear();
    }

    static void AddClamped(int64_t& total, uint64_t delta) noexcept {
        constexpr auto kMax = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
        const auto current = static_cast<uint64_t>(total);
        total = static_cast<int64_t>(delta > kMax - current ? kMax : current + delta);
    }

    std::vector<app::UserTrafficCounters> collected_;
    std::unordered_map<int64_t, api::UserTraffic> pending_;
};

template <typename Runtime>
net::awaitable<void> ApplyNodeChange(
    Runtime& runtime, NodeState& state, NodeCandidate change, NodeMutationGate::Lease lease) {
    auto& next = change.snapshot;
    const auto& old = state.committed;
    if (state.pending || !next || !next->inbound || !next->outbound ||
        ((!old || old->inbound != next->inbound || old->users != next->users) && !change.users)) {
        throw std::logic_error("node change requires a complete candidate and no unfinished publication");
    }
    const auto cancellation = co_await net::this_coro::cancellation_state;
    if (runtime.IsStopping() || cancellation.cancelled() != net::cancellation_type::none) {
        throw IoSystemError(net::error::operation_aborted);
    }
    const bool different_tag = !old || old->tag != next->tag;
    const app::WorkerPublication plan{
        .tag = next->tag,
        .previous_tag = old ? std::string_view(old->tag) : std::string_view{},
        .inbound = !old || old->inbound != next->inbound ? next->inbound.get() : nullptr,
        .outbound = different_tag || old->outbound != next->outbound ? next->outbound.get() : nullptr,
        .rules = different_tag || old->rules != next->rules ? std::optional{next->rules} : std::nullopt,
    };
    const auto commit_snapshot = [&]() noexcept {
        const bool reschedule = !old || old->config.PushInterval != next->config.PushInterval;
        state.committed = std::move(next);
        if (reschedule) runtime.NotifyPushSchedule();
    };
    if (!plan.inbound && !plan.outbound && !change.users && !plan.rules) {
        commit_snapshot();
        co_return;
    }

    state.pending.emplace(PendingNodePublication{
        .previous = old,
        .candidate = next,
        .gate = std::make_shared<app::Publication>(),
    });
    std::exception_ptr failure;
    try {
        auto users = co_await runtime.Prepare(*state.pending, plan, change.users);
        if (runtime.IsStopping() || cancellation.cancelled() != net::cancellation_type::none) {
            throw IoSystemError(net::error::operation_aborted);
        }
        // No suspension or throwing operations split the data-plane gate and
        // the last committed panel snapshot, including both validators.
        state.pending->gate->Commit(std::move(users));
        commit_snapshot();
    } catch (...) {
        state.pending->gate->Rollback();
        failure = std::current_exception();
    }
    lease.Reset();
    change.users = {};

    if (!runtime.IsStopping()) {
        // Cancellation before the gate rolls back; after it, only retirement
        // remains. Neither is interrupted by the pull that triggered it.
        co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
        try {
            co_await CleanPendingNodeRuntime(runtime, state);
        } catch (...) {
            if (!failure) failure = std::current_exception();
        }
        co_await net::this_coro::reset_cancellation_state(net::enable_terminal_cancellation());
    }
    if (failure) std::rethrow_exception(failure);
}

}  // namespace controller
