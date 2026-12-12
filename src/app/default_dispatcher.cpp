#include "app/default_dispatcher.hpp"
#include "app/prepared_inbound.hpp"
#include "udp_flow_dispatcher.hpp"
#include "app/relay.hpp"
#include "app/stats.hpp"
#include "app/request_load.hpp"
#include "app/dns.hpp"
#include "common/session.hpp"
#include "common/rule.hpp"
#include "app/outbound_handler.hpp"
#include "infra/runtime_config_types.hpp"
#include "infra/log.hpp"
#include "routing/router.hpp"
#include "sniff/sniffer.hpp"
#include "transport/link.hpp"
#include "transport/async_stream.hpp"
#include "common/multi_buffer.hpp"
#include <algorithm>
#include <asio/bind_cancellation_slot.hpp>
#include <asio/co_spawn.hpp>
#include <asio/deferred.hpp>
#include <asio/experimental/awaitable_operators.hpp>
#include "transport/async_delay.hpp"
#include <asio/this_coro.hpp>
#include <chrono>
#include <string>
#include <vector>

namespace app {

namespace {

void ApplySniffOverride(
    common::Context& ctx,
    const routing::SniffConfig& sniffing,
    sniff::SniffResult&& result) {
    if (!result.success) {
        return;
    }
    ctx.content.protocol.assign(result.protocol);
    if (result.domain.empty()) {
        return;
    }
    const std::string_view sniff_domain(result.domain.data(), result.domain.size());
    LOG_CONN_DEBUG(ctx, "sniffed protocol={} domain={}",
                   result.protocol, sniff_domain);
    if (sniffing.IsDomainExcluded(sniff_domain) ||
        !sniffing.MatchesDestOverride(result.protocol)) {
        return;
    }
    const uint16_t final_port = result.port > 0
        ? result.port
        : ctx.outbound.target.port;
    common::TargetAddress sniffed(std::move(result.domain), final_port);
    if (!sniffed.IsValid() || !sniffed.IsDomain()) {
        return;
    }
    if (sniffing.route_only) {
        ctx.outbound.route_target = std::move(sniffed);
    } else {
        ctx.outbound.route_target = {};
        ctx.outbound.original_target = std::move(ctx.outbound.target);
        ctx.outbound.target = std::move(sniffed);
    }
}

[[nodiscard]] common::RelayResult MakeRelayError(common::ErrorCode error) noexcept {
    common::RelayResult result;
    result.error = error;
    return result;
}

// Dispatch 顶层唯一的异常收尾，必须在 catch 处理块内调用。
common::RelayResult DispatchFailure(
    common::Context& ctx, StatsShard& stats, const char* detail) noexcept {
    const auto error = transport::ClassifyFailure(
        std::current_exception(), common::ErrorCode::INTERNAL);
    stats.OnError();
    if (error != common::ErrorCode::CANCELLED && error != common::ErrorCode::SOCKET_EOF) {
        try { LOG_CONN_WARN(ctx, "failed to process outbound traffic > {}", detail); }
        catch (...) {} // 日志不得越过分配失败边界。
    }
    return MakeRelayError(error);
}

RelayConfig MakeRelayConfig(
    common::Context& ctx, const infra::TimeoutsConfig& timeouts,
    uint32_t pressure_idle_timeout) {
    auto idle = timeouts.IdleTimeout();
    if (pressure_idle_timeout > 0 && std::chrono::seconds(pressure_idle_timeout) < idle) {
        LOG_CONN_DEBUG(ctx, "pressure mode reduced relay idle timeout from {}s to {}s",
                       idle.count(), pressure_idle_timeout);
        idle = std::chrono::seconds(pressure_idle_timeout);
    }
    return RelayConfig{
        .uplink_only = timeouts.UplinkOnlyTimeout(),
        .downlink_only = timeouts.DownlinkOnlyTimeout(),
        .idle_timeout = idle,
        .write_timeout = std::min(timeouts.WriteTimeout(), idle),
        .speed_limit = ctx.content.speed_limit,
    };
}

struct SniffStageState {
    sniff::Sniffer sniffer;
    common::MultiBuffer payload;
    size_t cached_bytes = 0;
    size_t cached_datagrams = 0;
    int no_clue_attempts = 0;
};

// Synchronous fast path when `first_packet` is already present: avoids
// allocating a SniffRemainingPayload coroutine frame or arming AsyncDelay when
// the initial packet completes TLS/HTTP/BitTorrent/QUIC sniffing immediately.
[[nodiscard]] bool TryFinishFirstPacketSniff(
    const routing::SniffConfig& sniffing,
    transport::MultiBufferReader& inbound_reader,
    const net::cancellation_state& sniff_cancellation,
    common::InitialPayload& first_packet,
    SniffStageState& stage,
    common::Context& ctx,
    common::MultiBufferBatch& outbound_first_payload) {
    if (first_packet.empty() &&
        sniff_cancellation.cancelled() == net::cancellation_type::none) {
        common::MultiBuffer sync_first;
        if (inbound_reader.TryReadMultiBuffer(sync_first) && !sync_first.empty()) {
            first_packet = common::InitialPayload(std::move(sync_first));
        }
    }
    if (first_packet.empty()) {
        return false;
    }
    const bool datagram = ctx.content.network == common::Network::UDP;
    const size_t sniff_byte_limit = datagram ? 64 * 1024 : 4096;
    stage.payload = std::move(first_packet).MoveToMultiBuffer();
    stage.cached_bytes = stage.payload.byte_size();
    stage.cached_datagrams = 1;
    const size_t want = std::min(stage.cached_bytes, sniff_byte_limit);
    auto sniffed = want != 0
        ? stage.sniffer.Sniff(stage.payload.PrefixSpan(want), ctx.content.network)
        : sniff::SniffResult{};
    if (datagram) {
        // Keep each original read result intact. Only decrypted handshake
        // fragments are combined inside the sniffer.
        outbound_first_payload.Push(std::move(stage.payload));
    }
    if (sniffed.success) {
        ApplySniffOverride(ctx, sniffing, std::move(sniffed));
        if (!stage.payload.empty()) {
            outbound_first_payload.Push(std::move(stage.payload));
        }
        return true;
    }
    if ((datagram && !sniffed.need_more) || stage.cached_bytes >= sniff_byte_limit) {
        if (!stage.payload.empty()) {
            outbound_first_payload.Push(std::move(stage.payload));
        }
        return true;
    }
    if (!sniffed.need_more) {
        stage.no_clue_attempts = 1;
    }
    return false;
}

net::awaitable<common::ErrorCode> SniffRemainingPayload(
    net::io_context& io_context,
    const routing::SniffConfig& sniffing,
    transport::Link inbound,
    SniffStageState stage,
    common::Context& ctx,
    common::MultiBufferBatch& outbound_first_payload,
    const net::cancellation_state& sniff_cancellation) {
    using net::experimental::awaitable_operators::operator||;
    const bool datagram = ctx.content.network == common::Network::UDP;
    const size_t sniff_byte_limit = datagram ? 64 * 1024 : 4096;
    static constexpr size_t kSniffMaxDatagrams = 64;
    static constexpr auto kSniffWindow = std::chrono::milliseconds(200);

    auto sniff_cached = [&]() {
        const size_t want = std::min(stage.payload.byte_size(), sniff_byte_limit);
        const auto sniff_data = stage.payload.PrefixSpan(want);
        if (sniff_data.empty()) {
            return sniff::SniffResult{};
        }
        return stage.sniffer.Sniff(sniff_data, ctx.content.network);
    };

    bool read_timed_out = false;
    auto consume_inbound_timeout = [&]() noexcept {
        return ConsumeLinkTimeout(inbound.control);
    };
    try {
        struct ReadResult {
            bool received = false;
            std::exception_ptr error;
        } read;
        // One frame per sniff read: the read, its EOF/timeout classification
        // and the capture of its failure for the timer race below.
        auto read_more = [&]() -> net::awaitable<void> {
            try {
                common::MultiBuffer payload;
                try {
                    payload = co_await inbound.reader->ReadMultiBuffer();
                } catch (const IoSystemError& e) {
                    if (e.code() == net::error::eof && stage.cached_bytes > 0) {
                        co_return;
                    }
                    throw;
                }
                if (payload.empty()) {
                    if (consume_inbound_timeout()) {
                        read_timed_out = true;
                        throw IoSystemError(net::error::timed_out);
                    }
                    co_return;
                }
                stage.cached_bytes += payload.byte_size();
                ++stage.cached_datagrams;
                if (datagram) {
                    stage.payload = std::move(payload);
                } else {
                    payload.MoveTo(stage.payload);
                }
                read.received = true;
            } catch (...) {
                read.error = std::current_exception();
            }
        };
        const auto sniff_started = std::chrono::steady_clock::now();
        for (;;) {
            const auto remaining = kSniffWindow -
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - sniff_started);
            if (remaining <= std::chrono::milliseconds::zero()) {
                break;
            }
            read = {};
            transport::AsyncDelay delay(io_context);
            auto next = co_await (read_more() || delay.WaitFor(remaining));
            if (sniff_cancellation.cancelled() != net::cancellation_type::none) {
                throw IoSystemError(net::error::operation_aborted);
            }
            if (read.error) {
                if (next.index() == 0) std::rethrow_exception(read.error);
                try {
                    std::rethrow_exception(read.error);
                } catch (const IoSystemError& e) {
                    if (consume_inbound_timeout()) {
                        read_timed_out = true;
                        throw;
                    }
                    if (e.code() != net::error::operation_aborted) throw;
                }
            }
            if (!read.received) break;
            if (!stage.payload.empty()) {
                auto sniffed = sniff_cached();
                if (datagram) {
                    outbound_first_payload.Push(std::move(stage.payload));
                }
                if (sniffed.success) {
                    ApplySniffOverride(ctx, sniffing, std::move(sniffed));
                    break;
                }
                if (datagram && !sniffed.need_more) {
                    break;
                }
                if (!sniffed.need_more) {
                    ++stage.no_clue_attempts;
                    if (stage.no_clue_attempts >= 2) {
                        break;
                    }
                }
                // Stop before another read once the inspection budget is
                // exhausted. Preserve an already-read final datagram even
                // when it crosses the byte limit (at most one UDP packet).
                if (stage.cached_bytes >= sniff_byte_limit ||
                    (datagram && stage.cached_datagrams >= kSniffMaxDatagrams)) {
                    break;
                }
            }
        }
        if (!stage.payload.empty()) {
            outbound_first_payload.Push(std::move(stage.payload));
        }
    } catch (...) {
        // 分配失败交给 Dispatch 的统一收尾；其余失败经唯一分类入口取得错误码，
        // 再叠加本阶段的超时与请求取消语义。
        common::ErrorCode error = transport::ClassifyFailure(
            std::current_exception(), common::ErrorCode::SOCKET_READ_FAILED);
        if (error == common::ErrorCode::RESOURCE_EXHAUSTED) throw;
        if (read_timed_out || consume_inbound_timeout()) {
            error = common::ErrorCode::TIMEOUT;
        } else if (error == common::ErrorCode::CANCELLED &&
                   sniff_cancellation.cancelled() != net::cancellation_type::none) {
            throw;
        }
        co_return error;
    }
    co_return common::ErrorCode::OK;
}

struct ActiveSessionScope {
    app::SessionTrackingState& session_tracking;
    app::SessionTrackingState::ActiveSession node{};

    ActiveSessionScope(common::Context& session_ctx,
                       app::SessionTrackingState& tracking)
        : session_tracking(tracking) {
        if (session_ctx.inbound.user_id > 0) {
            session_tracking.RegisterActiveSession(
                node,
                session_ctx.inbound.accounting_key,
                session_ctx.inbound.user_id,
                session_ctx.traffic);
        }
    }

    ~ActiveSessionScope() noexcept {
        session_tracking.UnregisterActiveSession(node);
    }
};

}  // namespace

DefaultDispatcher::DefaultDispatcher(
    const routing::Router& router,
    const OutboundHandlerRegistry& outbound_handlers,
    common::DetectRulePolicy& request_policy,
    app::SessionTrackingState& session_tracking,
    app::DNSWorker& dns_service,
    app::RequestLoadState& request_load,
    common::QuicBlockMode block_quic) noexcept
    : router_(router)
    , outbound_handlers_(outbound_handlers)
    , request_policy_(request_policy)
    , session_tracking_(session_tracking)
    , dns_service_(dns_service)
    , request_load_(request_load)
    , block_quic_(block_quic) {}

net::awaitable<common::RelayResult> DefaultDispatcher::Dispatch(
    net::io_context& io_context,
    const routing::DispatchPolicy& policy,
    routing::DispatchRequest request,
    common::Context& ctx,
    StatsShard& stats,
    const infra::TimeoutsConfig& timeouts) {
    app::RequestLoadState::DispatchScope load_scope(request_load_);
    common::RelayResult result;
    std::optional<transport::CancellationBridge> cancellation;

    try {
        const auto parent_cancellation = co_await net::this_coro::cancellation_state;
        if (parent_cancellation.cancelled() != net::cancellation_type::none) {
            throw IoSystemError(net::error::operation_aborted);
        }
        const transport::Link inbound_link = request.Endpoints();
        if (!inbound_link.Valid()) {
            stats.OnError();
            co_return MakeRelayError(common::ErrorCode::PROTOCOL_DECODE_FAILED);
        }
        ClearLinkPhaseDeadline(inbound_link.control);
        if (!ctx.outbound.target.IsValid()) {
            stats.OnError();
            LOG_CONN_DEBUG(ctx, "rejected outbound request > invalid target");
            co_return MakeRelayError(common::ErrorCode::PROTOCOL_DECODE_FAILED);
        }
        LOG_CONN_DEBUG(ctx, "protocol authenticated target={} email={}",
                       ctx.outbound.target, ctx.inbound.user_email);

        auto& bridge = cancellation.emplace(
            parent_cancellation.slot(), inbound_link.reader->Cancellation());
        if (bridge.Cancelled()) {
            stats.OnError();
            co_return MakeRelayError(bridge.Reason());
        }

        const auto relay_config = MakeRelayConfig(ctx, timeouts, request_load_.PressureIdleTimeout());
        const auto plan = policy.PlanUdp(request.udp_carrier, block_quic_);
        const bool inspect_udp = ctx.content.network == common::Network::UDP &&
            (plan.block_quic || plan.mode == routing::UdpFlowMode::TargetAndQuicCid);
        auto task = inspect_udp
            ? DispatchUdpFlows(*this, io_context, policy, plan, inbound_link,
                               std::move(request.first_payload), ctx, stats, timeouts, relay_config)
            : DispatchFlow(io_context, policy, inbound_link,
                           std::move(request.first_payload), ctx, stats, timeouts, relay_config);

        // 直接 co_await 会与调用者共享取消状态：每个等待都会覆盖父槽，
        // 且子任务收尾可能禁用父级取消。只在请求边界建立一个独立取消域；
        // Dispatch 保活真实读端，直到子任务完成、bridge 解订后才释放流。
        result = co_await net::co_spawn(
            co_await net::this_coro::executor, std::move(task),
            net::bind_cancellation_slot(bridge.Slot(), net::deferred));
        if (result.error == common::ErrorCode::OK) {
            if (parent_cancellation.cancelled() != net::cancellation_type::none) {
                throw IoSystemError(net::error::operation_aborted);
            }
            // UDP 关联排空时取消可能只唤醒 join；直达 relay 则会主动关闭读端。
            if (inspect_udp) result.error = bridge.Reason();
        }
    } catch (const std::exception& e) {
        result = DispatchFailure(ctx, stats, e.what());
    } catch (...) {
        result = DispatchFailure(ctx, stats, "unknown error");
    }
    if (result.error == common::ErrorCode::CANCELLED && cancellation && cancellation->Cancelled()) {
        result.error = cancellation->Reason();
    }
    co_return result;
}

net::awaitable<common::RelayResult> DefaultDispatcher::DispatchFlow(
    net::io_context& io_context,
    const routing::DispatchPolicy& policy,
    transport::Link inbound_link,
    common::InitialPayload first_packet,
    common::Context& ctx,
    StatsShard& stats,
    const infra::TimeoutsConfig& timeouts,
    const RelayConfig& relay_config) {
    common::MultiBufferBatch outbound_first_payload;
    const auto cancellation = co_await net::this_coro::cancellation_state;
    if (const auto* sniffing = policy.Sniffing()) {
        SniffStageState sniff_stage;
        if (!TryFinishFirstPacketSniff(
                *sniffing, *inbound_link.reader, cancellation, first_packet, sniff_stage,
                ctx, outbound_first_payload)) {
            const auto error = co_await SniffRemainingPayload(
                io_context, *sniffing, inbound_link, std::move(sniff_stage),
                ctx, outbound_first_payload, cancellation);
            if (error != common::ErrorCode::OK) {
                stats.OnError();
                co_return MakeRelayError(error);
            }
        }
    }
    if (cancellation.cancelled() != net::cancellation_type::none) {
        throw IoSystemError(net::error::operation_aborted);
    }

    const common::TargetAddress& route_target = ctx.outbound.route_target.IsValid()
        ? ctx.outbound.route_target
        : ctx.outbound.target;
    // Only an unresolved domain under a resolving strategy can need DNS, and
    // IPIfNonMatch needs it only after the domain itself matched no rule.
    const auto strategy =
        RequiresRouting(policy.Outbound()) && route_target.IsDomain() &&
                !route_target.resolved_addr
            ? router_.DomainStrategy()
            : routing::DomainStrategy::AsIs;
    std::optional<OutboundSelection> selection;
    if (strategy != routing::DomainStrategy::IPOnDemand) {
        selection = SelectRoute(ctx, policy);
    }
    RouteResult dispatch =
        (selection && (strategy == routing::DomainStrategy::AsIs ||
                       selection->source != SelectionSource::Fallback))
            ? FinishRoute(ctx, *selection)
            : co_await RouteAsync(ctx, policy, selection);
    auto outbound_handler = std::move(dispatch.handler);
    if (!outbound_handler) {
        if (dispatch.error == common::ErrorCode::BLOCKED) {
            LOG_CONN_WARN(ctx, "destination rejected source={}:{} target={} email={} > policy blocked",
                          ctx.inbound.source_ip, ctx.inbound.source_port,
                          ctx.outbound.target, ctx.inbound.user_email);
            if (ctx.inbound.user_id > 0) {
                LOG_ACCESS(common::FormatAccessLog(ctx, common::AccessStatus::Rejected, "policy blocked"));
            }
        } else {
            LOG_CONN_WARN(ctx, "failed to find outbound handler source={}:{} target={}",
                          ctx.inbound.source_ip, ctx.inbound.source_port, ctx.outbound.target);
        }
        stats.OnError();
        co_return MakeRelayError(dispatch.error);
    }

    // UDP 与 TCP 共用主链路：dispatcher.Dispatch -> Handler.Dispatch ->
    // proxy::Outbound::Process（唯一一次动态分派）-> relay。

    // The handler's dialer reads the inbound local address from the session
    // (Xray: inbound connection local address); fill it from the control
    // stream when the ingress did not record one.
    if (!ctx.inbound.local_endpoint && inbound_link.control) {
        ctx.inbound.local_endpoint = inbound_link.control->LocalEndpoint();
    }
    SetRelayTimeouts(inbound_link.control, relay_config);

    if (outbound_first_payload.empty() && !first_packet.empty()) {
        outbound_first_payload.Push(std::move(first_packet).MoveToMultiBuffer());
    }
    const size_t relay_payload_size = outbound_first_payload.byte_size();

    LOG_CONN_DEBUG(ctx, "relay started source={}:{} target={} payload={}B",
                   ctx.inbound.source_ip, ctx.inbound.source_port,
                   ctx.outbound.target, relay_payload_size);

    ActiveSessionScope relay_scope{ctx, session_tracking_};
    auto outbound_process = co_await outbound_handler->Dispatch(
        ctx,
        inbound_link,
        timeouts,
        stats,
        relay_config,
        std::move(outbound_first_payload));
    if (!outbound_process) {
        common::ErrorCode process_error = outbound_process.error();
        if (process_error == common::ErrorCode::OK) {
            process_error = common::ErrorCode::PROTOCOL_AUTH_FAILED;
        }
        if (process_error != common::ErrorCode::CANCELLED && process_error != common::ErrorCode::SOCKET_EOF &&
            process_error != common::ErrorCode::SOCKET_CLOSED && process_error != common::ErrorCode::CONNECTION_CLOSED) {
            LOG_CONN_WARN(ctx, "failed to process outbound traffic source={}:{} target={} > {}",
                          ctx.inbound.source_ip, ctx.inbound.source_port,
                          ctx.outbound.target, common::ErrorCodeToLogReason(process_error));
        }
        stats.OnError();
        co_return MakeRelayError(process_error);
    }
    common::RelayResult relay_result = std::move(*outbound_process);

    if (relay_result.error != common::ErrorCode::OK) {
        LOG_CONN_DEBUG(ctx, "relay ended > {} up={}B down={}B closer={} target={}",
                       common::ErrorCodeToString(relay_result.error),
                       ctx.traffic.bytes_up, ctx.traffic.bytes_down,
                       relay_result.client_closed_first ? "client" : "target",
                       ctx.outbound.target);
    } else {
        LOG_CONN_DEBUG(ctx, "relay completed up={}B down={}B target={}",
                       ctx.traffic.bytes_up, ctx.traffic.bytes_down,
                       ctx.outbound.target);
    }
    co_return relay_result;
}

DefaultDispatcher::RouteResult DefaultDispatcher::FinishRoute(
    common::Context& ctx,
    const OutboundSelection& selection) const {
    ctx.outbound.tag = selection.outbound_tag;
    if (selection.source == SelectionSource::Forced) {
        LOG_CONN_DEBUG(ctx, "selected fixed route target={}", ctx.outbound.target);
    } else {
        LOG_CONN_DEBUG(ctx, "selected route target={}", ctx.outbound.target);
    }
    // Rules and the outbound registry consume one observation of the gate.
    const bool committed = publication_ && publication_->Committed();

    if (request_policy_.Blocked(ctx, committed)) {
        return RouteResult{
            .handler = {},
            .error = common::ErrorCode::BLOCKED,
        };
    }

    auto handler = outbound_handlers_.GetHandler(
        selection.outbound_tag, committed, ctx.inbound.tag);
    if (!handler) {
        return RouteResult{
            .handler = {},
            .error = common::ErrorCode::ROUTER_OUTBOUND_NOT_FOUND,
        };
    }

    return RouteResult{
        .handler = std::move(handler),
        .error = common::ErrorCode::OK,
    };
}

OutboundSelection DefaultDispatcher::SelectRoute(
    common::Context& ctx,
    const routing::DispatchPolicy& policy) const {
    routing::RouteDecision decision;
    if (RequiresRouting(policy.Outbound())) {
        decision = router_.Route(ctx);
    }

    return SelectOutbound(policy.Outbound(), decision);
}

// Entered only for an unresolved domain whose strategy needs DNS: IPOnDemand
// (no initial selection) or IPIfNonMatch after the domain fell back.
net::awaitable<DefaultDispatcher::RouteResult> DefaultDispatcher::RouteAsync(
    common::Context& ctx,
    const routing::DispatchPolicy& policy,
    std::optional<OutboundSelection> initial_selection) {
    common::TargetAddress& route_target = ctx.outbound.route_target.IsValid()
        ? ctx.outbound.route_target
        : ctx.outbound.target;
    const bool sync_dial_target =
        &route_target == &ctx.outbound.target ||
        (ctx.outbound.target.IsDomain() &&
         common::DnsHostnamesEqual(ctx.outbound.target.host, route_target.host));

    auto set_resolved_address = [&](const net::ip::address& addr) {
        route_target.resolved_addr = addr;
        if (sync_dial_target) {
            ctx.outbound.target.resolved_addr = addr;
        }
    };

    auto select_with_addresses =
        [&](const std::vector<net::ip::address>& addresses) -> OutboundSelection {
            auto select_address = [&](const net::ip::address& addr) {
                set_resolved_address(addr);
                return SelectRoute(ctx, policy);
            };

            auto address = addresses.begin();
            auto last = select_address(*address);
            if (last.source != SelectionSource::Fallback) {
                return last;
            }
            for (++address; address != addresses.end(); ++address) {
                auto selection = select_address(*address);
                last = selection;
                if (selection.source != SelectionSource::Fallback) {
                    return selection;
                }
            }
            set_resolved_address(addresses.front());
            return last;
        };

    auto sync_dns = dns_service_.TryResolveSync(route_target.host);
    auto dns_result = sync_dns
        ? std::move(*sync_dns)
        : co_await dns_service_.Resolve(route_target.host);
    // DNS may return a failed result after cancellation. Do not publish that
    // result into the request or continue to route/outbound lookup.
    const auto cancellation = co_await net::this_coro::cancellation_state;
    if (cancellation.cancelled() != net::cancellation_type::none)
        throw IoSystemError(net::error::operation_aborted);
    if (!dns_result.Ok()) {
        LOG_CONN_DEBUG(ctx, "routing DNS lookup failed target={} > {}: {}",
                       route_target.host, common::ErrorCodeToString(dns_result.error), dns_result.error_msg);
    } else if (!dns_result.addresses.empty()) {
        co_return FinishRoute(ctx, select_with_addresses(dns_result.addresses));
    }
    co_return FinishRoute(
        ctx,
        initial_selection ? *initial_selection : SelectRoute(ctx, policy));
}

}  // namespace app
