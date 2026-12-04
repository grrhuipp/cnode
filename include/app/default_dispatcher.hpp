#pragma once

#include "routing/dispatcher.hpp"
#include "app/relay.hpp"
#include "routing/router.hpp"

#include <cassert>
#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>
#include <variant>

namespace common {
class DetectRulePolicy;
}  // namespace common
namespace app {
class OutboundHandler;
class OutboundHandlerRegistry;
class SessionTrackingState;
class RequestLoadState;
class DNSWorker;
class Publication;

enum class SelectionSource : uint8_t {
    Forced,
    Rule,
    Fallback,
};

struct OutboundSelection {
    std::string_view outbound_tag;
    SelectionSource source = SelectionSource::Fallback;
};

[[nodiscard]] inline bool RequiresRouting(
    const routing::OutboundSelectionPolicy& policy) noexcept {
    return std::holds_alternative<routing::RouteWithFallback>(policy);
}

[[nodiscard]] inline OutboundSelection SelectOutbound(
    const routing::OutboundSelectionPolicy& policy,
    const routing::RouteDecision& rule = {}) noexcept {
    if (const auto* forced = std::get_if<routing::ForceOutbound>(&policy)) {
        return OutboundSelection{forced->outbound_tag, SelectionSource::Forced};
    }

    const auto* routed = std::get_if<routing::RouteWithFallback>(&policy);
    assert(routed != nullptr);
    if (rule.matched) {
        return OutboundSelection{rule.outbound_tag, SelectionSource::Rule};
    }
    return OutboundSelection{routed->outbound_tag, SelectionSource::Fallback};
}

// The result borrows an owning policy tag; reject temporaries and implicit
// ForceOutbound/RouteWithFallback-to-variant conversions at the call boundary.
OutboundSelection SelectOutbound(
    const routing::OutboundSelectionPolicy&&,
    const routing::RouteDecision& = {}) noexcept = delete;



// ============================================================================
// DefaultDispatcher - app/dispatcher implementation
//
// Stable session-domain orchestration: mutable request/tracking/outbound hosts
// share its executor; routing/policy snapshots are immutable control products.
// Hot dispatch consumes only the narrow DispatchPolicy.
// ============================================================================
class DefaultDispatcher final : public routing::Dispatcher {
public:
    DefaultDispatcher(
        const routing::Router& router,
        const OutboundHandlerRegistry& outbound_handlers,
        common::DetectRulePolicy& request_policy,
        app::SessionTrackingState& session_tracking,
        app::DNSWorker& dns_service,
        app::RequestLoadState& request_load) noexcept;

    void SetPublication(const Publication* publication) noexcept { publication_ = publication; }

    // Single-flow pipeline (sniff -> policy -> route -> outbound -> relay).
    // Invoked directly by Dispatch for TCP and SingleLink UDP, and
    // unidirectionally by the PerPacket UDP flow demuxer for each split flow.
    net::awaitable<void> DispatchFlow(
        net::io_context& io_context,
        const routing::DispatchPolicy& policy,
        routing::DispatchRequest request,
        common::Context& ctx,
        StatsShard& stats,
        const infra::TimeoutsConfig& timeouts,
        uint32_t pressure_idle_timeout,
        common::RelayResult& result,
        common::ErrorCode& cancellation_reason,
        SharedRelayRateBuckets* shared_rate_buckets = nullptr);

private:
    net::awaitable<common::RelayResult> Dispatch(
        net::io_context& io_context,
        const routing::DispatchPolicy& policy,
        routing::DispatchRequest request,
        common::Context& ctx,
        StatsShard& stats,
        const infra::TimeoutsConfig& timeouts) override;

    struct RouteResult {
        std::shared_ptr<OutboundHandler> handler;
        common::ErrorCode error;
    };

    [[nodiscard]] OutboundSelection SelectRoute(
        common::Context& ctx,
        const routing::DispatchPolicy& policy) const;
    [[nodiscard]] RouteResult FinishRoute(
        common::Context& ctx,
        const OutboundSelection& selection) const;
    [[nodiscard]] net::awaitable<RouteResult> RouteAsync(
        common::Context& ctx,
        const routing::DispatchPolicy& policy,
        std::optional<OutboundSelection> initial_selection);

    const routing::Router& router_;
    const OutboundHandlerRegistry& outbound_handlers_;
    common::DetectRulePolicy& request_policy_;
    app::SessionTrackingState& session_tracking_;
    app::DNSWorker& dns_service_;
    app::RequestLoadState& request_load_;
    const Publication* publication_ = nullptr;
};

}  // namespace app
