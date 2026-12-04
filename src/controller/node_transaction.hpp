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
    const infra::PanelConfig& panel_config,
    const api::NodeInfo& node_config) noexcept {
    if (!panel_config.TLSEnable) {
        return false;
    }

    // These protocols always terminate TLS; the panel switch declares that
    // this cnode instance owns a usable certificate.
    return node_config.EnableTLS ||
        app::RegisteredProtocolTraits(node_config.NodeType).requires_tls;
}

// Panel configuration mapping: node and user records to the source-neutral
// InboundSpec consumed by the shared inbound builder. Throws
// std::invalid_argument when the node's stream settings are unsupported.
[[nodiscard]] infra::InboundSpec MapPanelInbound(
    const infra::PanelConfig& panel_config,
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
    // Prepared by the shared inbound builder; pre-indexed users release raw UserSet early.
    std::shared_ptr<const app::PreparedInbound> inbound;
    std::shared_ptr<const app::PreparedOutboundConfig> outbound;
    std::optional<app::UserProtocol> user_protocol;
    uint64_t users_token = 0;
    bool has_preindexed_users = false;
    mutable std::shared_ptr<const app::UserStore::PreparedTagUsers> preindexed_users;

    void ReleasePreindexedUsers() const noexcept {
        preindexed_users.reset();
    }
};

struct PendingNodePublication {
    std::shared_ptr<const NodeSnapshot> previous;
    std::shared_ptr<const NodeSnapshot> candidate;
    std::shared_ptr<app::Publication> gate;
    bool inbound_changed;
    uint8_t quic_families = 0;
};

class NodeMutationGate;

struct NodeState {
    std::shared_ptr<const NodeSnapshot> committed;
    std::optional<PendingNodePublication> pending;
    void (*on_cleaned)(void*) noexcept = nullptr;
    void* on_cleaned_ctx = nullptr;

    [[nodiscard]] bool HasPendingCleanup() const noexcept { return pending.has_value(); }

    void ClearPending() noexcept {
        pending.reset();
        if (on_cleaned) on_cleaned(on_cleaned_ctx);
    }

    [[nodiscard]] bool ReservesPort(uint16_t port) const noexcept {
        return (committed && committed->config.Port == port)
            || (pending && pending->inbound_changed &&
                (pending->candidate->config.Port == port ||
                 (pending->previous && pending->previous->config.Port == port)));
    }

    [[nodiscard]] bool ConflictsWithEndpoint(
        const transport::InboundListen& listen,
        const transport::EndpointClaim& candidate) const noexcept {
        const auto conflicts = [&](const std::shared_ptr<const NodeSnapshot>& snap) noexcept {
            if (!snap) return false;
            return transport::EndpointClaim::ForProtocol(
                snap->config.Port, listen, snap->config.NodeType).ConflictsWith(candidate);
        };
        return conflicts(committed) ||
            (pending && pending->inbound_changed &&
             (conflicts(pending->candidate) || conflicts(pending->previous)));
    }
};

struct NodePublicationChange {
    bool inbound;
    bool outbound;
    bool users;
    bool rules;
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
        || current.PaddingScheme != candidate.PaddingScheme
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

// Serialize the local publication and its finalization across all panels.
// An incomplete cleanup keeps its place ahead of new staging operations.
class NodeMutationGate {
public:
    NodeMutationGate() = default;
    NodeMutationGate(const NodeMutationGate&) = delete;
    NodeMutationGate& operator=(const NodeMutationGate&) = delete;

    class Participant {
    public:
        Participant(NodeMutationGate& gate, net::any_io_executor executor,
                    NodeState& state)
            : gate_(gate), state_(state),
              ready_(std::move(executor), net::steady_timer::time_point::max()) {
            if (gate_.sealed_) {
                throw std::logic_error("node mutation participants are fixed at startup");
            }
            state_.on_cleaned_ctx = this;
            state_.on_cleaned = +[](void* ctx) noexcept {
                auto* self = static_cast<Participant*>(ctx);
                self->gate_.NotifyCleaned(*self);
            };
        }
        ~Participant() noexcept {
            if (state_.on_cleaned_ctx == this) {
                state_.on_cleaned = nullptr;
                state_.on_cleaned_ctx = nullptr;
            }
            gate_.Abandon(*this);
        }
        Participant(const Participant&) = delete;
        Participant& operator=(const Participant&) = delete;

    private:
        friend class NodeMutationGate;
        NodeMutationGate& gate_;
        NodeState& state_;
        net::steady_timer ready_;
        Participant* next_ = nullptr;
        bool queued_ = false;
    };

    class Lease {
    public:
        Lease(Lease&& other) noexcept
            : gate_(std::exchange(other.gate_, nullptr)),
              participant_(other.participant_) {}
        ~Lease() {
            if (gate_) gate_->Release(*participant_);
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
        recovery_owner_ = nullptr;
        while (head_) {
            auto* participant = head_;
            head_ = participant->next_;
            participant->next_ = nullptr;
            participant->queued_ = false;
            Wake(*participant);
        }
        tail_ = nullptr;
    }

    void NotifyCleaned(Participant& participant) noexcept {
        if (recovery_owner_ == &participant && !participant.state_.HasPendingCleanup()) {
            recovery_owner_ = nullptr;
            GrantNext();
        }
    }

    void Abandon(Participant& participant) noexcept {
        if (participant.queued_) {
            Unqueue(participant);
        }
        if (active_ == &participant) {
            active_ = nullptr;
        }
        if (recovery_owner_ == &participant) {
            recovery_owner_ = nullptr;
        }
        GrantNext();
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
        if (recovery_owner_ && !recovery_owner_->state_.HasPendingCleanup()) {
            recovery_owner_ = nullptr;
        }
        auto* participant = recovery_owner_ ? recovery_owner_ : head_;
        if (!participant->queued_) return;
        Unqueue(*participant);
        active_ = participant;
        Wake(*participant);
    }

    void Release(Participant& participant) noexcept {
        if (active_ == &participant) {
            recovery_owner_ = participant.state_.HasPendingCleanup() ? &participant : nullptr;
            active_ = nullptr;
        } else if (participant.queued_) {
            Unqueue(participant);
        }
        GrantNext();
    }

    Participant* head_ = nullptr;
    Participant* tail_ = nullptr;
    Participant* active_ = nullptr;
    Participant* recovery_owner_ = nullptr;
    bool sealed_ = false;
    bool closed_ = false;
};

template <typename Runtime>
net::awaitable<void> CleanPendingNodeRuntime(Runtime& runtime, NodeState& state) {
    if (!state.pending) co_return;
    co_await runtime.Finish(*state.pending);
    state.ClearPending();
}

// Node-local staging ledger for destructive per-Worker traffic takes. Partial
// collection failures preserve already-taken Worker deltas here until the next
// push attempt; once TakeForReport() hands a batch to HTTP /push, any HTTP
// failure drops that batch per UniProxy additive push semantics.
class TrafficLedger {
public:
    void MergeWorkerDelta(const app::UserTrafficCounters& taken) {
        for (const auto& [uid, delta] : taken) {
            if (delta.upload == 0 && delta.download == 0) continue;
            auto& total = pending_[uid];
            total.UID = uid;
            AddClamped(total.Upload, delta.upload);
            AddClamped(total.Download, delta.download);
        }
    }

    [[nodiscard]] bool Empty() const noexcept { return pending_.empty(); }

    [[nodiscard]] std::vector<api::UserTraffic> TakeForReport() {
        std::vector<api::UserTraffic> traffic;
        if (pending_.empty()) return traffic;
        traffic.reserve(pending_.size());
        for (const auto& [uid, value] : pending_) {
            (void)uid;
            traffic.push_back(value);
        }
        std::unordered_map<int64_t, api::UserTraffic>{}.swap(pending_);
        // The push body lists users in ascending uid, independent of hash order.
        std::ranges::sort(traffic, {}, &api::UserTraffic::UID);
        return traffic;
    }

private:
    static void AddClamped(int64_t& total, uint64_t delta) noexcept {
        constexpr auto kMax = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
        const auto current = static_cast<uint64_t>(total);
        total = static_cast<int64_t>(delta > kMax - current ? kMax : current + delta);
    }

    std::unordered_map<int64_t, api::UserTraffic> pending_;
};

template <typename Runtime>
net::awaitable<void> ApplyNodeChange(
    Runtime& runtime, NodeState& state, std::shared_ptr<const NodeSnapshot> next) {
    co_await CleanPendingNodeRuntime(runtime, state);
    const auto old = state.committed;
    if (!next || !next->inbound || !next->outbound ||
        (!next->inbound->users && !next->has_preindexed_users)) {
        throw std::logic_error("node change requires complete prepared runtime snapshots");
    }
    const bool different_tag = !old || old->tag != next->tag;
    const bool users_changed = next->has_preindexed_users
        ? (!old || !old->has_preindexed_users || old->users_token != next->users_token)
        : (!old || old->inbound->users != next->inbound->users);
    const NodePublicationChange changed{
        .inbound = !old || NodeConfigChanged(old->config, next->config),
        .outbound = different_tag || old->outbound != next->outbound,
        .users = different_tag || users_changed,
        .rules = different_tag || old->rules != next->rules,
    };
    const auto cancellation = co_await net::this_coro::cancellation_state;
    if (runtime.IsStopping() || cancellation.cancelled() != net::cancellation_type::none) {
        throw IoSystemError(net::error::operation_aborted);
    }
    if (!changed.inbound && !changed.outbound && !changed.users && !changed.rules) {
        state.committed = std::move(next);
        co_return;
    }

    state.pending.emplace(PendingNodePublication{
        .previous = old,
        .candidate = next,
        .gate = std::make_shared<app::Publication>(),
        .inbound_changed = changed.inbound,
    });
    std::exception_ptr failure;
    try {
        auto users = co_await runtime.Prepare(*state.pending, changed);
        if (runtime.IsStopping() || cancellation.cancelled() != net::cancellation_type::none) {
            throw IoSystemError(net::error::operation_aborted);
        }
        // No suspension or throwing operations split the data-plane gate and
        // the last committed panel snapshot, including both validators.
        state.pending->gate->Commit(std::move(users));
        next->ReleasePreindexedUsers();
        state.committed = std::move(next);
    } catch (...) {
        failure = std::current_exception();
    }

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
