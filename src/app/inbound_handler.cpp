#include "app/inbound_handler.hpp"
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
#include "proxy/inbound_admission.hpp"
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

struct InboundHandler::AcceptedStreamRequest {
    std::unique_ptr<transport::AsyncStream> stream;
    common::Context& context;
};

struct InboundHandler::LogicalStreamRequest {
    std::unique_ptr<transport::AsyncStream> stream;
    const common::Context& context;
    transport::InboundTransportMetadata metadata;
};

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
        return handler_->ProcessStream(
            io_context_, dispatcher_, stats_, request_load_, timeouts_,
            LogicalStreamRequest{std::move(stream), *base_ctx_, std::move(metadata)},
            nullptr);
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
          receiver_.stream_settings.IsTlsLike()}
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
    if (auto pending = proxy::ReserveInboundConnection(environment_, physical_scope, ctx)) {
        physical_admission = co_await std::move(*pending);
    }
    auto reject = physical_admission.reason;
    if (reject != app::ConnectionLimiter::RejectReason::NONE) {
        proxy::RejectInboundAdmission(ctx, stats, reject);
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
            if (auto pending = proxy::ReserveInboundConnection(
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
            proxy::RejectInboundAdmission(ctx, stats, reject);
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
    const transport::InboundFallbackContext fallback{
        .ctx = ctx, .stats = stats, .timeouts = timeouts, .dns_service = dns_service};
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
    auto stream = std::move(*build_result);
    if (!stream) {
        LOG_CONN_DEBUG(ctx, "transport consumed connection security={} network={}",
                       transport::SecurityModeName(listener.stream_settings.security_mode),
                       listener.stream_settings.NetworkName());
        co_return std::nullopt;
    }

    if (transport_forwards_client_ip_) {
        ApplyHttpRealIp(ctx, local_metadata.real_ip);
        app::ConnectionLimiter::Admission ip_admission;
        if (auto pending = proxy::ReserveInboundConnection(environment_, app::ConnectionLimiter::ReservationScope::ClientIp, ctx)) {
            ip_admission = co_await std::move(*pending);
        }
        reject = ip_admission.reason;
        if (reject != app::ConnectionLimiter::RejectReason::NONE) {
            proxy::RejectInboundAdmission(ctx, stats, reject);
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

net::awaitable<void> InboundHandler::ProcessAcceptedTCP(
    net::io_context& io_context,
    routing::Dispatcher& dispatcher,
    app::StatsShard& stats,
    app::RequestLoadState& request_load,
    const infra::TimeoutsConfig& timeouts,
    std::unique_ptr<transport::AsyncStream> raw_conn,
    common::Context& ctx,
    app::DNSWorker* dns_service) {
    return ProcessStream(
        io_context, dispatcher, stats, request_load, timeouts,
        AcceptedStreamRequest{std::move(raw_conn), ctx}, dns_service);
}

template <typename Request>
net::awaitable<void> InboundHandler::ProcessStream(
    net::io_context& io_context,
    routing::Dispatcher& dispatcher,
    app::StatsShard& stats,
    app::RequestLoadState& request_load,
    const infra::TimeoutsConfig& timeouts,
    Request request,
    app::DNSWorker* dns_service) {
    static constexpr bool logical = std::is_same_v<Request, LogicalStreamRequest>;
    if constexpr (logical) {
        if (!request.stream) co_return;
    }

    // Physical requests borrow their caller's context; only logical requests
    // construct a child in this frame, with no move after it becomes visible.
    std::conditional_t<logical, common::Context, std::monostate> child_context;
    const common::Context* context = nullptr;
    if constexpr (logical) {
        child_context.InitSubstreamFrom(request.context);
        ApplyHttpRealIp(child_context, request.metadata.real_ip);
        if (request.metadata.udp_session_target) {
            child_context.content.network = common::Network::UDP;
            child_context.outbound.target = std::move(*request.metadata.udp_session_target);
        }
        request.metadata = {};
        context = &child_context;
    } else {
        context = &request.context;
    }
    auto& ctx = const_cast<common::Context&>(*context);

    std::conditional_t<logical, proxy::InboundSubstreamAdmission,
                       app::ConnectionStatsScope> accounting(stats);
    std::conditional_t<logical, std::monostate,
                       std::optional<AcceptedTcpTransport>> prepared;
    // 准入、传输构建与协议处理共用一个异常边界：逃逸的异常只计一次错误。
    try {
        if constexpr (logical) {
            if (auto pending = proxy::InboundSubstreamAdmission::Reserve(environment_, ctx);
                pending && !accounting.Hold(co_await std::move(*pending), ctx, stats)) {
                co_return;
            }
            (void)request.stream->StartPhaseDeadline(timeouts.HandshakeTimeout());
            LOG_CONN_DEBUG(ctx, "logical transport stream ready security={} network={}",
                           transport::SecurityModeName(receiver_.stream_settings.security_mode),
                           receiver_.stream_settings.NetworkName());
        } else {
            prepared = co_await PrepareAcceptedTCP(
                io_context, dispatcher, stats, request_load, timeouts,
                std::move(request.stream), ctx, dns_service);
            if (!prepared) co_return;
            request.stream = std::move(prepared->stream);
        }
        (void)co_await proxy_->Process(
            std::move(request.stream), dispatcher, protocol_settings_, io_context, ctx, timeouts,
            request_load.PressureIdleTimeout());
    } catch (...) {
        CountEscapedInboundFailure(ctx, stats);
    }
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

InboundHandlerRegistry::HandlerPtr InboundHandlerRegistry::GetHandler(std::string_view tag) noexcept {
    auto it = handlers_.find(tag);
    return it == handlers_.end() ? nullptr : it->second;
}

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


InboundHandlerRegistry::HandlerPtr InboundHandlerRegistry::ReplaceHandler(std::unique_ptr<InboundHandler> handler) {
    if (!handler) {
        return nullptr;
    }

    std::string tag(handler->Tag());
    auto shared_handler = std::shared_ptr<InboundHandler>(std::move(handler));
    return handlers_.insert_or_assign(
        std::move(tag), std::move(shared_handler)).first->second;
}

void InboundHandlerRegistry::RemoveHandler(std::string_view tag) {
    auto it = handlers_.find(tag);
    if (it == handlers_.end()) {
        return;
    }

    handlers_.erase(it);
    common::MaybeShrinkHashContainer(handlers_, 8);
}

}  // namespace app
