#include "app/inbound_handler.hpp"
#include "app/dns.hpp"
#include "app/inbound_admission.hpp"
#include "app/rate_limiter.hpp"
#include "app/request_load.hpp"
#include "transport/quic_listener.hpp"
#include "app/stats.hpp"
#include "common/allocator.hpp"
#include "common/ip_address.hpp"
#include "common/session.hpp"
#include "infra/config_types.hpp"
#include "infra/log.hpp"
#include "proxy/inbound.hpp"
#include "transport/proxy_protocol.hpp"
#include "transport/transport_stack.hpp"
#include <exception>
#include <map>
#include <new>
#include <stdexcept>
#include <type_traits>
#include <variant>
#include <string>
namespace app {

namespace {

void ApplyHttpRealIp(
    common::Context& ctx,
    std::string_view real_ip) {
    if (real_ip.empty()) return;
    const auto literal = common::ParseLiteral(real_ip);
    if (!literal) return;
    const auto address = common::NormalizeAddress(*literal);
    const auto normalized_ip = common::AddressText(address);
    LOG_CONN_DEBUG(
        ctx,
        "HTTP transport client address overridden by header: {} -> {}",
        ctx.inbound.source_ip,
        normalized_ip.View());
    ctx.inbound.source_addr = address;
    ctx.inbound.source_ip = normalized_ip.View();
    // Forwarded address headers do not reliably carry the original client
    // port. Zero is explicit unknown; retaining the CDN port is a false tuple.
    ctx.inbound.source_port = 0;
    // The header-derived address replaces any PROXY protocol address.
    ctx.inbound.client_ip_from_proxy_protocol = false;
}

void ApplyProxyProtocolResult(
    common::Context& ctx,
    const transport::ProxyProtocolResult& result) {
    if (!result.success() || !result.src_addr) {
        return;
    }

    const auto normalized_addr = common::NormalizeAddress(*result.src_addr);
    const auto normalized_ip = common::AddressText(normalized_addr);
    LOG_CONN_DEBUG(
        ctx,
        "PROXY protocol applied proxy={} real_ip={}:{}",
        ctx.inbound.source_ip,
        normalized_ip.View(),
        result.src_port);
    ctx.inbound.source_addr = normalized_addr;
    ctx.inbound.source_ip = normalized_ip.View();
    ctx.inbound.source_port = result.src_port;
    ctx.inbound.client_ip_from_proxy_protocol = true;
}

// 物理连接与逻辑子流共用的协议处理收尾：Process 自身已分类上报结果，
// 这里只把逃逸的异常收敛为一次错误统计，非预期异常额外记录。
// 只能在 catch 块内调用。
void CountEscapedInboundFailure(const common::Context& ctx, app::StatsShard& stats) {
    try {
        throw;
    } catch (const transport::LinkError&) {
    } catch (const std::bad_alloc&) {
    } catch (const IoSystemError&) {
    } catch (const std::exception& e) {
        LOG_CONN_WARN(ctx, "inbound processing failed > {}", e.what());
    } catch (...) {
        LOG_CONN_WARN(ctx, "inbound processing failed > unknown error");
    }
    stats.OnError();
}

// 只有配置了真实 IP 头的 WS/HTTPUpgrade/HTTP 传输会在握手后替换客户端地址
// （ApplyHttpRealIp）；gRPC、XHTTP 与 raw 的握手前地址即最终客户端地址。
[[nodiscard]] bool TransportForwardsClientIp(const transport::StreamSettings& settings) noexcept {
    return (settings.IsWs() && !settings.ws.real_ip_header.empty()) ||
           (settings.IsHttpUpgrade() && !settings.http_upgrade.real_ip_header.empty()) ||
           (settings.IsHttp() && !settings.http.real_ip_header.empty());
}

}  // namespace

class InboundHandler::LogicalTransportStreamSink final
    : public transport::InboundTransportStreamHandler {
public:
    LogicalTransportStreamSink(std::shared_ptr<InboundHandler> handler,
                               net::io_context& io_context,
                               routing::Dispatcher& dispatcher,
                               app::StatsShard& stats,
                               app::RequestLoadState& request_load,
                               const infra::TimeoutsConfig& timeouts,
                               std::shared_ptr<const common::Context> base_ctx)
        : handler_(std::move(handler))
        , io_context_(io_context)
        , dispatcher_(dispatcher)
        , stats_(stats)
        , request_load_(request_load)
        , timeouts_(timeouts)
        , base_ctx_(std::move(base_ctx)) {}
    void OnInboundTransportReady(transport::AsyncStream& stream) override {
        if (stream.ConsumePhaseDeadline()) {
            throw transport::LinkError(common::ErrorCode::TIMEOUT);
        }
        stream.ClearPhaseDeadline();
        stream.SetIdleTimeout(timeouts_.IdleTimeout());
    }

    void OnInboundTransportRequest(transport::AsyncStream& stream) override {
        stream.SetIdleTimeout(timeouts_.HandshakeTimeout());
        (void)stream.StartPhaseDeadline(timeouts_.HandshakeTimeout());
    }

    net::awaitable<void> OnInboundTransportStream(
        std::unique_ptr<transport::AsyncStream> stream,
        transport::InboundTransportMetadata metadata) override {
        return handler_->ProcessLogicalStream(
            io_context_, dispatcher_, stats_, request_load_, timeouts_,
            std::move(stream), *base_ctx_, std::move(metadata));
    }

    net::awaitable<void> OnInboundMessageChannel(
        std::unique_ptr<transport::InboundMessageChannel> channel,
        transport::InboundTransportMetadata metadata) override {
        return handler_->ProcessLogicalMessageChannel(
            io_context_, dispatcher_, stats_, timeouts_,
            std::move(channel), *base_ctx_, std::move(metadata));
    }

private:
    std::shared_ptr<InboundHandler> handler_;
    net::io_context& io_context_;
    routing::Dispatcher& dispatcher_;
    app::StatsShard& stats_;
    app::RequestLoadState& request_load_;
    infra::TimeoutsConfig timeouts_;
    std::shared_ptr<const common::Context> base_ctx_;
};

InboundHandler::InboundHandler(app::ReceiverSettings receiver, std::unique_ptr<proxy::Inbound> proxy,
                               const AdmissionEnvironment& environment)
    : receiver_(std::move(receiver))
    , protocol_settings_{
          receiver_.dispatch_policy,
          receiver_.stream_settings.network_mode == transport::NetworkMode::Tcp,
          receiver_.stream_settings.IsTlsLike(), this}
    , security_(receiver_.stream_settings, transport::StreamEndpointRole::Inbound)
    , proxy_(std::move(proxy))
    , environment_(environment)
    , transport_forwards_client_ip_(TransportForwardsClientIp(receiver_.stream_settings)) {
    if (!proxy_) throw std::logic_error("inbound handler has no protocol");
}
std::shared_ptr<transport::InboundTransportStreamHandler> InboundHandler::NewAuthenticatedStreamSink(
    net::io_context& io_context,
    routing::Dispatcher& dispatcher,
    app::StatsShard& stats,
    app::RequestLoadState& request_load,
    const infra::TimeoutsConfig& timeouts,
    std::shared_ptr<const common::Context> session_ctx) {
    return std::make_shared<LogicalTransportStreamSink>(
        shared_from_this(), io_context, dispatcher, stats, request_load, timeouts,
        std::move(session_ctx));
}

struct InboundHandler::AcceptedTcpTransport {
    std::unique_ptr<transport::AsyncStream> stream;
    app::ConnectionLimiter::Reservation connection_limit;
    app::ConnectionLimiter::Reservation ip_limit;
};

net::awaitable<std::optional<InboundHandler::AcceptedTcpTransport>>
InboundHandler::PrepareAcceptedTCP(
    net::io_context& io_context,
    routing::Dispatcher& dispatcher,
    app::StatsShard& stats,
    app::RequestLoadState& request_load,
    const infra::TimeoutsConfig& timeouts,
    std::unique_ptr<transport::AsyncStream> raw_conn,
    common::Context& ctx,
    app::DNSWorker* dns_service) {
    const app::ReceiverSettings& listener = receiver_;

    ctx.inbound.accounting_key.assign(listener.accounting_key);

    if (!raw_conn) {
        stats.OnError();
        co_return std::nullopt;
    }
    // 物理连接先占全局额度（读 PROXY 头期间的静默连接同样计入 maxConnections）。
    // 按 IP 额度只按客户端地址计：未启用 PROXY protocol 且传输不会替换地址时，
    // socket 地址即最终地址，随全局额度一并占用；启用时 socket 对端是可信负载
    // 均衡器，读头后按 PROXY 提供的地址补占；可被真实 IP 头替换地址的传输在握手
    // 后按转发地址补占。三者都是同一物理连接族的底座，同地址子流沿用而不重复计数。
    const bool reads_proxy_protocol = listener.proxy_protocol != transport::ProxyProtocolMode::Off;
    const auto physical_scope = reads_proxy_protocol || transport_forwards_client_ip_
        ? app::ConnectionLimiter::ReservationScope::Physical
        : app::ConnectionLimiter::ReservationScope::PhysicalClientIp;
    app::ConnectionLimiter::Admission physical_admission;
    if (auto pending = ReserveInboundConnection(environment_, physical_scope, ctx)) {
        physical_admission = co_await std::move(*pending);
    }
    auto reject = physical_admission.reason;
    if (reject != app::ConnectionLimiter::RejectReason::NONE) {
        RejectInboundAdmission(ctx, stats, reject);
        co_return std::nullopt;
    }
    auto connection_limit = std::move(physical_admission.reservation);
    ctx.inbound.connection_family = connection_limit.FamilyLease();

    app::ConnectionLimiter::Reservation ip_limit;
    if (reads_proxy_protocol) {
        auto proxy_read = co_await transport::ReadInboundProxyProtocol(
            *raw_conn,
            timeouts.HandshakeTimeout());
        if (!proxy_read.ok()) {
            switch (proxy_read.status) {
                case transport::ProxyProtocolReadStatus::TimedOut:
                    LOG_CONN_WARN(
                        ctx,
                        "failed to read PROXY protocol client={} > i/o timeout",
                        ctx.inbound.source_ip);
                    break;
                case transport::ProxyProtocolReadStatus::Truncated:
                    if (proxy_read.result.status == transport::ProxyProtocolParseStatus::NotProxy) {
                        LOG_CONN_DEBUG(ctx, "connection ended before PROXY protocol header from {}:{}",
                                       ctx.inbound.source_ip, ctx.inbound.source_port);
                    } else {
                        LOG_CONN_WARN(ctx, "failed to read PROXY protocol from {}:{} > truncated header",
                                      ctx.inbound.source_ip, ctx.inbound.source_port);
                    }
                    break;
                case transport::ProxyProtocolReadStatus::TooLarge:
                    LOG_CONN_WARN(
                        ctx,
                        "failed to read PROXY protocol > header too large limit={}B",
                        transport::kProxyHeaderMaxBytes);
                    break;
                case transport::ProxyProtocolReadStatus::Invalid:
                    LOG_CONN_WARN(ctx, "failed to read PROXY protocol > invalid header");
                    break;
                case transport::ProxyProtocolReadStatus::Ok:
                    break;
            }
            stats.OnError();
            raw_conn->CloseAbortive();
            co_return std::nullopt;
        }

        if (listener.proxy_protocol == transport::ProxyProtocolMode::On &&
            !proxy_read.result.success()) {
            LOG_CONN_WARN(
                ctx,
                "failed to read PROXY protocol client={} > required header missing",
                ctx.inbound.source_ip);
            stats.OnError();
            raw_conn->CloseAbortive();
            co_return std::nullopt;
        }

        ApplyProxyProtocolResult(ctx, proxy_read.result);

        // TLS/REALITY 握手前按 PROXY 提供的地址（无地址时为 socket 地址）补占
        // 按 IP 额度并检查封禁；转发型传输只检查封禁，额度留到握手后。
        if (!transport_forwards_client_ip_) {
            app::ConnectionLimiter::Admission ip_admission;
            if (auto pending = ReserveInboundConnection(
                    environment_, app::ConnectionLimiter::ReservationScope::ClientIp, ctx)) {
                ip_admission = co_await std::move(*pending);
            }
            reject = ip_admission.reason;
            ip_limit = std::move(ip_admission.reservation);
        } else if (environment_.limiter.TracksAuthBan() && ctx.inbound.HasProxyProtocolClientIP() &&
                   co_await environment_.limiter.IsBanned(ctx.inbound.tag, ctx.inbound.source_ip)) {
            reject = app::ConnectionLimiter::RejectReason::IP_BANNED;
        }
        if (reject != app::ConnectionLimiter::RejectReason::NONE) {
            RejectInboundAdmission(ctx, stats, reject);
            co_return std::nullopt;
        }
    }

    raw_conn->SetIdleTimeout(timeouts.HandshakeTimeout());
    (void)raw_conn->StartPhaseDeadline(timeouts.HandshakeTimeout());

    LOG_CONN_DEBUG(ctx, "building transport security={} network={}",
                   transport::SecurityModeName(listener.stream_settings.security_mode),
                   listener.stream_settings.NetworkName());

    transport::InboundTransportMetadata local_metadata;
    std::shared_ptr<LogicalTransportStreamSink> logical_stream_handler;
    if (listener.stream_settings.IsGrpc() ||
        listener.stream_settings.IsHttp() ||
        listener.stream_settings.IsXHttp()) {
        auto child_ctx = std::make_shared<common::Context>();
        child_ctx->InitSubstreamFrom(ctx);
        child_ctx->conn_id = ctx.conn_id;
        child_ctx->inbound.connection_family = connection_limit.FamilyLease();
        child_ctx->inbound.user_id = 0;
        child_ctx->inbound.user_email.clear();
        logical_stream_handler = std::make_shared<LogicalTransportStreamSink>(
            shared_from_this(),
            io_context,
            dispatcher,
            stats,
            request_load,
            timeouts,
            std::move(child_ctx));
    }
    // The physical reservation above stays held while a REALITY fallback runs
    // inside the transport build.
    struct RealityFallbackContext final : transport::InboundFallbackContext {
        app::StatsShard& stats;
        RealityFallbackContext(common::Context& session_ctx,
                               const infra::TimeoutsConfig& session_timeouts,
                               transport::DnsResolver* resolver,
                               app::StatsShard& shard) noexcept
            : InboundFallbackContext(session_ctx, session_timeouts, resolver)
            , stats(shard) {}

        net::awaitable<void> Relay(
            net::io_context& relay_io,
            transport::Link inbound_link,
            transport::Link outbound_link,
            common::MultiBuffer first_payload) const override {
            (void)co_await app::DoRelayLink(
                relay_io, inbound_link, outbound_link, ctx, stats,
                app::RelayConfig{
                    .uplink_only = timeouts.UplinkOnlyTimeout(),
                    .downlink_only = timeouts.DownlinkOnlyTimeout(),
                },
                common::MultiBufferBatch(std::move(first_payload)));
        }
    };
    const RealityFallbackContext fallback{ctx, timeouts, dns_service, stats};
    auto build_result = co_await transport::BuildInboundTransport(
        environment_.coordinator,
        io_context,
        std::move(raw_conn),
        listener.stream_settings,
        security_.Context(),
        ctx.conn_id,
        std::move(logical_stream_handler),
        &local_metadata,
        &fallback);
    if (!build_result) {
        LOG_CONN_DEBUG(ctx, "transport handshake failed security={} network={}",
                       transport::SecurityModeName(listener.stream_settings.security_mode),
                       listener.stream_settings.NetworkName());
        stats.OnError();
        co_return std::nullopt;
    }
    auto* ready_stream = std::get_if<std::unique_ptr<transport::AsyncStream>>(&*build_result);
    if (!ready_stream || !*ready_stream) {
        LOG_CONN_DEBUG(ctx, "transport consumed connection security={} network={}",
                       transport::SecurityModeName(listener.stream_settings.security_mode),
                       listener.stream_settings.NetworkName());
        co_return std::nullopt;
    }
    auto stream = std::move(*ready_stream);

    if (transport_forwards_client_ip_) {
        ApplyHttpRealIp(ctx, local_metadata.real_ip);
        app::ConnectionLimiter::Admission ip_admission;
        if (auto pending = ReserveInboundConnection(environment_, app::ConnectionLimiter::ReservationScope::ClientIp, ctx)) {
            ip_admission = co_await std::move(*pending);
        }
        reject = ip_admission.reason;
        if (reject != app::ConnectionLimiter::RejectReason::NONE) {
            RejectInboundAdmission(ctx, stats, reject);
            co_return std::nullopt;
        }
        ip_limit = std::move(ip_admission.reservation);
    }
    local_metadata = {};

    LOG_CONN_DEBUG(ctx, "transport ready security={} network={}",
                   transport::SecurityModeName(listener.stream_settings.security_mode),
                   listener.stream_settings.NetworkName());
    co_return AcceptedTcpTransport{
        .stream = std::move(stream),
        .connection_limit = std::move(connection_limit),
        .ip_limit = std::move(ip_limit),
    };
}

net::awaitable<std::optional<ConnectionLimiter::Reservation>>
InboundHandler::ReservePhysicalCarrier(common::Context& ctx) {
    ConnectionLimiter::Admission admission;
    if (auto pending = ReserveInboundConnection(
            environment_, ConnectionLimiter::ReservationScope::Physical, ctx)) {
        admission = co_await std::move(*pending);
    }
    if (admission.reason != ConnectionLimiter::RejectReason::NONE) {
        RejectInboundAdmission(ctx, environment_.stats, admission.reason);
        co_return std::nullopt;
    }
    co_return std::move(admission.reservation);
}

net::awaitable<PreAuthenticatedCarrierResult>
InboundHandler::AdmitHysteriaCarrier(
    net::io_context& io_context,
    routing::Dispatcher& dispatcher,
    app::RequestLoadState& request_load,
    const infra::TimeoutsConfig& timeouts,
    std::shared_ptr<common::Context> session_ctx,
    const std::array<uint8_t, 32>& credential_hash,
    const ConnectionLimiter::Reservation& physical_reservation) {
    auto make_rejected = [](PreAuthenticatedCarrierStatus status) noexcept {
        PreAuthenticatedCarrierResult result;
        result.status = status;
        return result;
    };
    auto count_error = [&](common::ErrorCode error) noexcept {
        if (error != common::ErrorCode::CANCELLED && error != common::ErrorCode::SOCKET_EOF) {
            environment_.stats.OnError();
        }
    };
    auto authentication = TryBeginInboundAuthenticationSync(environment_, *session_ctx);
    if (!authentication) {
        authentication.emplace(co_await BeginInboundAuthentication(environment_, *session_ctx));
    }
    if (!*authentication) {
        count_error(authentication->error());
        co_return make_rejected(PreAuthenticatedCarrierStatus::Limited);
    }
    const app::KeyedInboundCredential keyed{UserProtocol::Hysteria, credential_hash};
    auto credential_check = (*authentication)->TryVerifyCredentialSync(keyed);
    if (!credential_check) {
        credential_check.emplace(co_await (*authentication)->VerifyCredential(keyed));
    }
    if (*credential_check != common::ErrorCode::OK) {
        count_error(*credential_check);
        co_return make_rejected(PreAuthenticatedCarrierStatus::Limited);
    }
    const auto* user = UserStore::FindHysteriaUserBorrowed(receiver_.inbound_tag, credential_hash);
    const auto profile = user ? std::optional<common::UserProfile>(user->profile) : std::nullopt;
    if (!profile) {
        const auto error = co_await (*authentication)->RejectCredential("no matching credential");
        count_error(error);
        co_return make_rejected(
            error == common::ErrorCode::PROTOCOL_AUTH_FAILED
                ? PreAuthenticatedCarrierStatus::AuthFailed
                : PreAuthenticatedCarrierStatus::Limited);
    }
    auto bound = std::move(**authentication).Bind(*profile, std::nullopt);
    auto session = bound.TryAdmitSync();
    if (!session) {
        session.emplace(co_await std::move(bound).Admit());
    }
    if (!*session) {
        count_error(session->error());
        auto status = PreAuthenticatedCarrierStatus::Limited;
        if (session->error() == common::ErrorCode::PROTOCOL_AUTH_FAILED) {
            status = PreAuthenticatedCarrierStatus::AuthFailed;
        } else if (session->error() == common::ErrorCode::PERMISSION_DENIED) {
            status = PreAuthenticatedCarrierStatus::DeviceLimited;
        }
        co_return make_rejected(status);
    }
    session_ctx->inbound.connection_family = physical_reservation.FamilyLease();
    auto sink = NewAuthenticatedStreamSink(
        io_context, dispatcher, environment_.stats, request_load, timeouts, session_ctx);
    co_return PreAuthenticatedCarrierResult{
        .status = PreAuthenticatedCarrierStatus::Admitted,
        .online_session = std::move(**session),
        .stream_sink = std::move(sink),
    };
}

net::awaitable<void> InboundHandler::DispatchNativeAssociation(
    net::io_context& io_context,
    routing::Dispatcher& dispatcher,
    const routing::DispatchPolicy& policy,
    const AdmissionEnvironment& admission,
    app::RequestLoadState& request_load,
    const infra::TimeoutsConfig& timeouts,
    common::UserProfile profile,
    transport::Link association_link,
    common::Context& ctx) {
    app::RequestLoadState::PhysicalConnectionScope physical(request_load);
    ConnectionStatsScope connection_stats(admission.stats);
    std::optional<NativeAssociationAdmission> admitted;
    try {
        auto authentication = TryBeginInboundAuthenticationSync(admission, ctx);
        if (!authentication) {
            authentication.emplace(co_await BeginInboundAuthentication(admission, ctx));
        }
        if (!*authentication) {
            admission.stats.OnError();
            co_return;
        }
        auto bound = std::move(**authentication).Bind(profile, std::nullopt);
        profile = {};
        admitted = co_await NativeAssociationAdmission::Admit(admission, ctx, std::move(bound));
        if (!admitted || !association_link.Valid() ||
            association_link.reader->Cancellation().Stopped()) {
            co_return;
        }
        // Every native datagram names its destination.
        routing::DispatchRequest dispatch{association_link};
        dispatch.udp_addressing = routing::UdpAddressing::PerPacket;
        const common::RelayResult result = co_await DispatchAuthenticatedInbound(
            dispatcher, io_context, policy, std::move(dispatch),
            ctx, admission.stats, timeouts);
        if (result.error != common::ErrorCode::OK) {
            LOG_CONN_DEBUG(ctx,
                "UDP dispatcher ended > {} up={}B down={}B",
                common::ErrorCodeToString(result.error), result.bytes_up,
                result.bytes_down);
        }
    } catch (const IoSystemError& error) {
        if (error.code() != net::error::operation_aborted && error.code() != net::error::eof) {
            LOG_CONN_ERROR(ctx, "UDP dispatcher failed worker={} > {}",
                           ctx.worker_id, error.what());
        }
    } catch (const std::exception& e) {
        LOG_CONN_ERROR(ctx, "UDP dispatcher coroutine failed worker={} > {}",
                       ctx.worker_id, e.what());
    } catch (...) {
        LOG_CONN_ERROR(ctx, "UDP dispatcher coroutine failed worker={} > unknown error",
                       ctx.worker_id);
    }
}

net::awaitable<void> InboundHandler::ProcessAcceptedTCP(
    net::io_context& io_context,
    routing::Dispatcher& dispatcher,
    app::StatsShard& stats,
    app::RequestLoadState& request_load,
    const infra::TimeoutsConfig& timeouts,
    std::unique_ptr<transport::AsyncStream> raw_conn,
    common::Context& ctx,
    app::DNSWorker* dns_service) {
    app::ConnectionStatsScope accounting(stats);
    std::optional<AcceptedTcpTransport> prepared;
    try {
        prepared = co_await PrepareAcceptedTCP(
            io_context, dispatcher, stats, request_load, timeouts,
            std::move(raw_conn), ctx, dns_service);
        if (!prepared) co_return;
        (void)co_await proxy_->Process(
            std::move(prepared->stream), dispatcher, protocol_settings_, io_context, ctx, timeouts,
            request_load.PressureIdleTimeout());
    } catch (...) {
        CountEscapedInboundFailure(ctx, stats);
    }
}

net::awaitable<void> InboundHandler::ProcessLogicalStream(
    net::io_context& io_context,
    routing::Dispatcher& dispatcher,
    app::StatsShard& stats,
    app::RequestLoadState& request_load,
    const infra::TimeoutsConfig& timeouts,
    std::unique_ptr<transport::AsyncStream> stream,
    const common::Context& parent_ctx,
    transport::InboundTransportMetadata metadata) {
    if (!stream) co_return;
    common::Context ctx;
    ctx.InitSubstreamFrom(parent_ctx);
    ApplyHttpRealIp(ctx, metadata.real_ip);
    if (metadata.udp_session_target) {
        ctx.content.network = common::Network::UDP;
        ctx.outbound.target = std::move(*metadata.udp_session_target);
    }
    metadata = {};

    InboundSubstreamAdmission accounting(stats);
    try {
        if (auto pending = InboundSubstreamAdmission::Reserve(environment_, ctx);
            pending && !accounting.Hold(co_await std::move(*pending), ctx, stats)) {
            co_return;
        }
        (void)stream->StartPhaseDeadline(timeouts.HandshakeTimeout());
        LOG_CONN_DEBUG(ctx, "logical transport stream ready security={} network={}",
                       transport::SecurityModeName(receiver_.stream_settings.security_mode),
                       receiver_.stream_settings.NetworkName());
        (void)co_await proxy_->Process(
            std::move(stream), dispatcher, protocol_settings_, io_context, ctx, timeouts,
            request_load.PressureIdleTimeout());
    } catch (...) {
        CountEscapedInboundFailure(ctx, stats);
    }
}

net::awaitable<void> InboundHandler::ProcessLogicalMessageChannel(
    net::io_context& io_context,
    routing::Dispatcher& dispatcher,
    app::StatsShard& stats,
    const infra::TimeoutsConfig& timeouts,
    std::unique_ptr<transport::InboundMessageChannel> channel,
    const common::Context& parent_ctx,
    transport::InboundTransportMetadata metadata) {
    if (!channel) co_return;
    common::Context ctx;
    ctx.InitSubstreamFrom(parent_ctx);
    ApplyHttpRealIp(ctx, metadata.real_ip);
    if (metadata.udp_session_target) {
        ctx.content.network = common::Network::UDP;
        ctx.outbound.target = std::move(*metadata.udp_session_target);
    }
    metadata = {};

    try {
        routing::DispatchRequest request{channel->AsLink()};
        request.udp_addressing = routing::UdpAddressing::PerPacket;
        (void)co_await DispatchAdmittedSubstream(
            environment_, dispatcher, io_context, receiver_.dispatch_policy,
            std::move(request), ctx, stats, timeouts);
    } catch (...) {
        CountEscapedInboundFailure(ctx, stats);
    }
    channel->Close();
}

// ============================================================================
// Inbound Factory Registration
// ============================================================================

namespace {

using RegistrationMap = std::map<std::string, ProxyRegistration, std::less<>>;

RegistrationMap& Registrations() noexcept {
    static RegistrationMap registrations;
    return registrations;
}

// 注册表在静态初始化后只读；所有按协议名的查询都经此唯一入口。
[[nodiscard]] const ProxyRegistration* FindRegistration(std::string_view protocol) noexcept {
    auto& registrations = Registrations();
    const auto it = registrations.find(protocol);
    return it == registrations.end() ? nullptr : &it->second;
}

}  // namespace

void RegisterProxy(
    std::string_view protocol,
    ProxyRegistration registration) {
    const bool has_user_builders = registration.build_users != nullptr;
    const bool has_tcp = registration.create_tcp_handler != nullptr;
    const bool has_packet_datagrams =
        registration.create_datagram_handler != nullptr;
    const bool transport_consistent =
        (registration.datagram_transport == DatagramTransport::Packet) ==
            has_packet_datagrams;
    const bool has_quic = registration.create_quic_listener != nullptr;
    const bool tcp_mode_consistent =
        registration.datagram_transport == DatagramTransport::Quic
            ? registration.tcp_listener != TcpListenerMode::Required
            : registration.tcp_listener == TcpListenerMode::Required;
    if (protocol.empty() || !has_tcp ||
        !transport_consistent || !tcp_mode_consistent ||
        (registration.datagram_transport == DatagramTransport::Quic) != has_quic ||
        has_user_builders != registration.user_protocol.has_value()) {
        throw std::invalid_argument(
            "invalid inbound protocol registration for '" +
            std::string(protocol) + "'");
    }
    if (!Registrations().try_emplace(
            std::string(protocol), std::move(registration)).second) {
        throw std::logic_error(
            "duplicate inbound protocol registration for '" +
            std::string(protocol) + "'");
    }
}

bool HasProxy(std::string_view protocol) {
    return FindRegistration(protocol) != nullptr;
}

std::optional<UserProtocol> RegisteredUserProtocol(
    std::string_view protocol) {
    const auto* registration = FindRegistration(protocol);
    return registration ? registration->user_protocol : std::nullopt;
}

DatagramTransport RegisteredDatagramTransport(
    std::string_view protocol) {
    const auto* registration = FindRegistration(protocol);
    return registration ? registration->datagram_transport : DatagramTransport::None;
}

TcpListenerMode RegisteredTcpListenerMode(
    std::string_view protocol) {
    const auto* registration = FindRegistration(protocol);
    return registration ? registration->tcp_listener : TcpListenerMode::Required;
}

InboundProtocolTraits RegisteredProtocolTraits(std::string_view protocol) {
    const auto* registration = FindRegistration(protocol);
    return registration ? registration->traits : InboundProtocolTraits{};
}

std::unique_ptr<transport::QuicListener> NewQuicListener(
    std::string_view protocol, uint32_t worker_id, uint32_t worker_count,
    net::io_context& io, app::DatagramSessionEnvironment environment) {
    const auto* registration = FindRegistration(protocol);
    if (!registration || !registration->create_quic_listener) return nullptr;
    if (worker_count == 0 || worker_id >= worker_count)
        throw std::invalid_argument("invalid QUIC worker topology");
    return registration->create_quic_listener(worker_id, worker_count, io, std::move(environment));
}

namespace {

struct QuicPhysicalCarrierLease final : transport::QuicCarrierLease {
    explicit QuicPhysicalCarrierLease(ConnectionLimiter::Reservation value) noexcept
        : reservation(std::move(value)) {}
    ConnectionLimiter::Reservation reservation;
};

struct QuicOnlineSessionLease final : transport::QuicAuthenticatedSessionLease {
    explicit QuicOnlineSessionLease(UserOnlineSessionGuard value) noexcept
        : guard(std::move(value)) {}
    UserOnlineSessionGuard guard;
};

class InboundQuicCarrierHost final : public transport::QuicCarrierHost {
public:
    explicit InboundQuicCarrierHost(DatagramSessionEnvironment value)
        : environment_(std::move(value)) {
        if (!environment_.admission || !environment_.prepared || !environment_.handler ||
            !environment_.dispatcher || !environment_.request_load) {
            throw std::invalid_argument("incomplete Hysteria listener environment");
        }
        settings_ = environment_.prepared->settings
            ? std::get_if<transport::HysteriaSettings>(environment_.prepared->settings.get())
            : nullptr;
        if (!settings_) throw std::invalid_argument("missing Hysteria settings");
        const auto& security = environment_.handler->ReceiverSettings().stream_settings.prepared_security;
        ssl_context_ = security ? security->Context() : nullptr;
        if (!ssl_context_) throw std::invalid_argument("missing prepared Hysteria TLS context");
    }

    const transport::HysteriaSettings& Settings() const noexcept override { return *settings_; }
    const transport::SslContext& ServerSslContext() const noexcept override { return *ssl_context_; }
    std::chrono::seconds HandshakeTimeout() const noexcept override {
        return environment_.timeouts.HandshakeTimeout();
    }
    std::chrono::seconds IdleTimeout() const noexcept override {
        return environment_.timeouts.IdleTimeout();
    }

    void PopulateInboundContext(common::Context& ctx) const override {
        const auto& receiver = environment_.handler->ReceiverSettings();
        ctx.inbound.tag = receiver.inbound_tag;
        ctx.inbound.accounting_key = receiver.accounting_key;
        if (const auto* route_tags = receiver.RouteInboundTags()) {
            ctx.inbound.tags.reserve(route_tags->size());
            for (const auto& tag : *route_tags) ctx.inbound.tags.emplace_back(tag);
        }
    }

    void OnConnectionAccepted() const noexcept override {
        environment_.admission->stats.OnConnectionAccepted();
    }
    void OnConnectionClosed() const noexcept override {
        environment_.admission->stats.OnConnectionClosed();
    }
    void OnPhysicalConnectionOpened() const noexcept override {
        environment_.request_load->OnPhysicalConnectionOpened();
    }
    void OnPhysicalConnectionClosed() const noexcept override {
        environment_.request_load->OnPhysicalConnectionClosed();
    }
    void OnError() const noexcept override {
        environment_.admission->stats.OnError();
    }

    net::awaitable<std::unique_ptr<transport::QuicCarrierLease>>
    ReserveCarrier(common::Context& ctx) const override {
        auto reservation = co_await environment_.handler->ReservePhysicalCarrier(ctx);
        if (!reservation) co_return nullptr;
        co_return std::make_unique<QuicPhysicalCarrierLease>(std::move(*reservation));
    }

    net::awaitable<transport::QuicAuthResult> AuthenticateCarrier(
        net::io_context& io_context,
        std::shared_ptr<common::Context> session_ctx,
        const std::array<uint8_t, 32>& credential_hash,
        const transport::QuicCarrierLease& carrier_lease) const override {
        const auto& physical = static_cast<const QuicPhysicalCarrierLease&>(carrier_lease);
        auto admitted = co_await environment_.handler->AdmitHysteriaCarrier(
            io_context, *environment_.dispatcher, *environment_.request_load,
            environment_.timeouts, std::move(session_ctx), credential_hash,
            physical.reservation);
        transport::QuicAuthResult result;
        switch (admitted.status) {
            case PreAuthenticatedCarrierStatus::Admitted:
                result.status = transport::QuicAuthStatus::Admitted;
                if (admitted.online_session) {
                    result.session_lease = std::make_unique<QuicOnlineSessionLease>(
                        std::move(*admitted.online_session));
                }
                result.stream_sink = std::move(admitted.stream_sink);
                break;
            case PreAuthenticatedCarrierStatus::AuthFailed:
                result.status = transport::QuicAuthStatus::AuthFailed;
                break;
            case PreAuthenticatedCarrierStatus::DeviceLimited:
                result.status = transport::QuicAuthStatus::DeviceLimited;
                break;
            case PreAuthenticatedCarrierStatus::Limited:
                result.status = transport::QuicAuthStatus::Limited;
                break;
        }
        co_return result;
    }

private:
    DatagramSessionEnvironment environment_;
    const transport::HysteriaSettings* settings_ = nullptr;
    const transport::SslContext* ssl_context_ = nullptr;
};

}  // namespace

std::shared_ptr<const transport::QuicCarrierHost> MakeQuicCarrierHost(
    DatagramSessionEnvironment environment) {
    return std::make_shared<const InboundQuicCarrierHost>(std::move(environment));
}

std::optional<BuildRequest> PrepareBuildRequest(
    std::string_view protocol,
    std::string_view tag,
    const ::infra::InboundProtocolSettings& settings,
    transport::StreamSettings& stream_settings) {
    const auto* registration = FindRegistration(protocol);
    if (!registration) {
        return std::nullopt;
    }

    BuildRequest request{
        .tag = std::string(tag),
        .protocol = std::string(protocol),
        .settings = {},
    };
    if (registration->prepare_settings) {
        auto prepared = registration->prepare_settings(tag, settings, stream_settings);
        if (!prepared) {
            return std::nullopt;
        }
        request.settings = std::move(*prepared);
    }
    return request;
}

std::optional<UserSet> BuildUsers(
    const BuildRequest& req,
    std::span<const ::infra::InboundUserSpec> users) {
    const auto* registration = FindRegistration(req.protocol);
    if (!registration || !registration->build_users) {
        return std::nullopt;
    }
    auto result = registration->build_users(req, users);
    if (result && UserProtocolOf(*result) != *registration->user_protocol) {
        return std::nullopt;
    }
    return result;
}

// ============================================================================
// HandlerRegistry
// ============================================================================

InboundHandlerRegistry::InboundHandlerRegistry(const AdmissionEnvironment& environment)
    : environment_(environment) {}

InboundHandlerRegistry::~InboundHandlerRegistry() noexcept = default;

std::unique_ptr<::proxy::Inbound> InboundHandlerRegistry::NewHandler(
    const BuildRequest& req) {
    const auto* registration = FindRegistration(req.protocol);
    if (!registration) return nullptr;
    return registration->create_tcp_handler(environment_, req);
}

DatagramHandlerBuildResult InboundHandlerRegistry::NewDatagramHandler(
    const BuildRequest& req) {
    const auto* registration = FindRegistration(req.protocol);
    if (!registration) return {DatagramHandlerBuildStatus::Failed, nullptr};
    if (!registration->create_datagram_handler) {
        return {DatagramHandlerBuildStatus::Unsupported, nullptr};
    }
    auto handler = registration->create_datagram_handler(
        environment_, req);
    if (!handler) {
        return {DatagramHandlerBuildStatus::Failed, nullptr};
    }
    return {DatagramHandlerBuildStatus::Ready, std::move(handler)};
}

}  // namespace app
