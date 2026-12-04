#pragma once

#include "common/hash.hpp"
#include "app/rate_limiter.hpp"
#include "app/user_online_tracker.hpp"
#include "app/user_store.hpp"
#include "routing/dispatcher.hpp"
#include "infra/runtime_config_types.hpp"
#include "proxy/inbound.hpp"
#include "proxy/packet_inbound.hpp"
#include "transport/proxy_protocol.hpp"
#include "transport/stream_settings.hpp"
#include "transport/transport_security.hpp"
#include <algorithm>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <unordered_map>

namespace infra {

struct InboundProtocolSettings;
struct InboundUserSpec;

}  // namespace infra
namespace transport {

struct InboundTransportMetadata;
class InboundMessageChannel;
class InboundTransportStreamHandler;
class AsyncStream;
class QuicCarrierHost;
class QuicListener;

}  // namespace transport

namespace app {
class RequestLoadState;
struct StatsShard;
class UserOnlineTracker;

class DNSWorker;

// All authenticated stream, child-stream and native datagram requests cross
// this boundary. It returns the actual dispatcher coroutine, without a frame.
inline net::awaitable<common::RelayResult> DispatchAuthenticatedInbound(
    routing::Dispatcher& dispatcher, net::io_context& io,
    const routing::DispatchPolicy& policy, routing::DispatchRequest request,
    common::Context& ctx, app::StatsShard& stats,
    const infra::TimeoutsConfig& timeouts) {
    return dispatcher.Dispatch(io, policy, std::move(request), ctx, stats, timeouts);
}

// ============================================================================
// ReceiverSettings - xray-style proxyman receiver settings
//
// 对齐 xray-core app/proxyman ReceiverConfig 的职责：监听、传输、嗅探、
// 出站选择策略这些 receiver 语义。冷路径构建；inbound Handler
// 热路径只读，Dispatcher 只接收其中的窄 DispatchPolicy。
// ============================================================================
struct ReceiverSettings {
    std::string      inbound_tag;             // 主标签（map key）
    std::vector<std::string> inbound_tags;   // 所有标签（路由匹配任一）
    std::string      protocol;          // "vmess" / "trojan" 等协议名
    std::string      accounting_key{};  // Opaque stable reporting identity; empty disables per-user reporting.
    transport::StreamSettings   stream_settings;  // 传输层配置（network/security）
    routing::DispatchPolicy dispatch_policy;
    transport::ProxyProtocolMode proxy_protocol = transport::ProxyProtocolMode::Auto;

    [[nodiscard]] const std::vector<std::string>* RouteInboundTags() const noexcept {
        return inbound_tags.empty() ? nullptr : &inbound_tags;
    }
};

[[nodiscard]] inline ReceiverSettings MakeReceiverSettings(
    std::string inbound_tag,
    std::vector<std::string> inbound_tags,
    std::string protocol,
    transport::StreamSettings stream_settings,
    routing::SniffConfig sniff_config,
    transport::ProxyProtocolMode proxy_protocol,
    routing::OutboundSelectionPolicy outbound_policy,
    std::string accounting_key) {
    std::erase(inbound_tags, inbound_tag);
    return ReceiverSettings{
        .inbound_tag = std::move(inbound_tag),
        .inbound_tags = std::move(inbound_tags),
        .protocol = std::move(protocol),
        .accounting_key = std::move(accounting_key),
        .stream_settings = std::move(stream_settings),
        .dispatch_policy = {
            .sniffing = std::move(sniff_config),
            .outbound = std::move(outbound_policy),
        },
        .proxy_protocol = proxy_protocol,
    };
}

enum class DatagramHandlerBuildStatus : uint8_t {
    Unsupported,
    Failed,
    Ready,
};

enum class DatagramTransport : uint8_t {
    None,
    Packet,
    Quic,
};

enum class TcpListenerMode : uint8_t {
    Required,
    None,
    AcceptClose,
};

struct DatagramHandlerBuildResult {
    DatagramHandlerBuildStatus status =
        DatagramHandlerBuildStatus::Unsupported;
    std::unique_ptr<::proxy::PacketInbound> handler;
};

// Worker-owned capabilities, borrowed by every inbound entry point.
struct AdmissionEnvironment final {
    app::GroupCoordinator& coordinator;
    app::ConnectionLimiter& limiter;
    UserOnlineTracker& online_users;
    app::StatsShard& stats;
};

enum class PreAuthenticatedCarrierStatus : uint8_t {
    Admitted,
    AuthFailed,
    DeviceLimited,
    Limited,
};

struct PreAuthenticatedCarrierResult final {
    PreAuthenticatedCarrierStatus status = PreAuthenticatedCarrierStatus::Limited;
    std::optional<UserOnlineSessionGuard> online_session;
    std::shared_ptr<transport::InboundTransportStreamHandler> stream_sink;
};

class InboundHandler;

// 原生 UDP 与 QUIC 入口共同借用的 Worker 本地能力，不携带接收器配置。
struct DatagramSessionEnvironment final {
    infra::TimeoutsConfig timeouts;
    routing::Dispatcher* dispatcher = nullptr;
    const AdmissionEnvironment* admission = nullptr;
    RequestLoadState* request_load = nullptr;
    std::shared_ptr<InboundHandler> handler{};
    std::shared_ptr<const BuildRequest> prepared{};
};

struct InboundProtocolTraits final {
    bool mailbox_email_defaults_to_tag = false;
    bool requires_tls = false;
};


// ============================================================================
// ProxyRegistration - 入站协议注册项
// ============================================================================
struct ProxyRegistration {
    // Required when either user builder is present. This maps arbitrary
    // registration names to one concrete UserStore partition.
    std::optional<UserProtocol> user_protocol;
    DatagramTransport datagram_transport = DatagramTransport::None;
    TcpListenerMode tcp_listener = TcpListenerMode::Required;

    InboundProtocolTraits traits{};

    // 创建 TCP 入站处理器（必须）
    std::unique_ptr<::proxy::Inbound> (*create_tcp_handler)(
        const AdmissionEnvironment& environment,
        const BuildRequest& req) = nullptr;

    // 创建 UDP 入站处理器（可选）
    std::unique_ptr<::proxy::PacketInbound> (*create_datagram_handler)(
        const AdmissionEnvironment& environment,
        const BuildRequest& req) = nullptr;
    std::unique_ptr<transport::QuicListener> (*create_quic_listener)(
        uint32_t worker_id, uint32_t worker_count, net::io_context& io,
        app::DatagramSessionEnvironment environment) = nullptr;

    // Prepare protocol-specific immutable settings and, for a QUIC
    // transport, its server security before publishing the receiver.
    std::optional<std::shared_ptr<const PreparedInboundSettings>>
    (*prepare_settings)(
        std::string_view tag,
        const ::infra::InboundProtocolSettings& settings,
        transport::StreamSettings& stream_settings) = nullptr;

    // 用户构建属于冷路径，结果发布到进程级只读 UserStore 快照。所有来源共用；
    // 来源间的凭据差异只存在于 InboundProtocolSettings / InboundUserSpec 数据中。
    std::optional<UserSet> (*build_users)(
        const BuildRequest& req,
        std::span<const ::infra::InboundUserSpec> users) = nullptr;
};

// Registration errors are programming errors during static initialization and
// therefore fail fast instead of returning an ignorable status.
void RegisterProxy(std::string_view protocol, ProxyRegistration registration);

[[nodiscard]] bool HasProxy(std::string_view protocol);

[[nodiscard]] std::optional<UserProtocol> RegisteredUserProtocol(
    std::string_view protocol);

[[nodiscard]] DatagramTransport RegisteredDatagramTransport(
    std::string_view protocol);

[[nodiscard]] TcpListenerMode RegisteredTcpListenerMode(
    std::string_view protocol);

[[nodiscard]] InboundProtocolTraits RegisteredProtocolTraits(std::string_view protocol);
[[nodiscard]] std::unique_ptr<transport::QuicListener> NewQuicListener(
    std::string_view protocol, uint32_t worker_id, uint32_t worker_count,
    net::io_context& io, app::DatagramSessionEnvironment environment);

[[nodiscard]] std::shared_ptr<const transport::QuicCarrierHost> MakeQuicCarrierHost(
    DatagramSessionEnvironment environment);

[[nodiscard]] std::optional<BuildRequest> PrepareBuildRequest(
    std::string_view protocol,
    std::string_view tag,
    const ::infra::InboundProtocolSettings& settings,
    transport::StreamSettings& stream_settings);

[[nodiscard]] std::optional<UserSet> BuildUsers(
    const BuildRequest& req,
    std::span<const ::infra::InboundUserSpec> users);

// ============================================================================
// Handler - address-stable Worker inbound transport host.
// Listener descriptors may use an eagerly prepared protocol; Workers create
// protocol state only when a real logical request reaches the proxy.
// Either way each request crosses exactly one virtual Inbound::Process.
// ============================================================================
class InboundHandler final : public std::enable_shared_from_this<InboundHandler> {
public:
    // Prepared TransportSecurity is shared; SSL contexts are never rebuilt for
    // each short HTTP packet upload.
    InboundHandler(app::ReceiverSettings receiver, std::unique_ptr<proxy::Inbound> proxy,
                   const AdmissionEnvironment& environment);
    ~InboundHandler() noexcept {
        if (retired_) retired_(retirement_owner_, Tag());
    }

    // A retired tag's routing dependencies live until the last local session
    // releases its physical inbound handler.
    void MarkRetiring(void* owner, void (*released)(void*, std::string_view) noexcept) noexcept {
        retirement_owner_ = owner;
        retired_ = released;
    }

    InboundHandler(const InboundHandler&) = delete;
    InboundHandler& operator=(const InboundHandler&) = delete;
    InboundHandler(InboundHandler&&) = delete;
    InboundHandler& operator=(InboundHandler&&) = delete;

    [[nodiscard]] std::string_view Tag() const noexcept {
        return receiver_.inbound_tag;
    }

    [[nodiscard]] const app::ReceiverSettings& ReceiverSettings() const noexcept {
        return receiver_;
    }
    net::awaitable<void> ProcessAcceptedTCP(
        net::io_context& io_context,
        routing::Dispatcher& dispatcher,
        app::StatsShard& stats,
        app::RequestLoadState& request_load,
        const infra::TimeoutsConfig& timeouts,
        std::unique_ptr<transport::AsyncStream> raw_conn,
        common::Context& ctx,
        app::DNSWorker* dns_service = nullptr);

    // Logical-stream sink for a transport session that authenticated its
    // client itself (Hysteria QUIC, as Xray's hysteria hub). Each delivered
    // stream runs the inbound protocol with a child of |session_ctx|
    // that inherits the session's identity, endpoint, and connection_family.
    [[nodiscard]] std::shared_ptr<transport::InboundTransportStreamHandler>
    NewAuthenticatedStreamSink(
        net::io_context& io_context,
        routing::Dispatcher& dispatcher,
        app::StatsShard& stats,
        app::RequestLoadState& request_load,
        const infra::TimeoutsConfig& timeouts,
        std::shared_ptr<const common::Context> session_ctx);

    // Physical-carrier admission delegated by transport-level QUIC listeners
    // (Hysteria). Keeps limiter/user-store/online-device/stats ownership in app.
    [[nodiscard]] net::awaitable<std::optional<ConnectionLimiter::Reservation>>
    ReservePhysicalCarrier(common::Context& ctx);

    [[nodiscard]] net::awaitable<PreAuthenticatedCarrierResult>
    AdmitHysteriaCarrier(
        net::io_context& io_context,
        routing::Dispatcher& dispatcher,
        app::RequestLoadState& request_load,
        const infra::TimeoutsConfig& timeouts,
        std::shared_ptr<common::Context> session_ctx,
        const std::array<uint8_t, 32>& credential_hash,
        const ConnectionLimiter::Reservation& physical_reservation);

    // Unified admission + dispatch boundary for native UDP associations
    // (Shadowsocks UDP). Keeps carrier admission and exception accounting in
    // proxyman instead of duplicating it in UdpIngress.
    static net::awaitable<void> DispatchNativeAssociation(
        net::io_context& io_context,
        routing::Dispatcher& dispatcher,
        const routing::DispatchPolicy& policy,
        const AdmissionEnvironment& admission,
        app::RequestLoadState& request_load,
        const infra::TimeoutsConfig& timeouts,
        common::UserProfile profile,
        transport::Link association_link,
        common::Context& ctx);

private:
    class LogicalTransportStreamSink;
    struct AcceptedTcpTransport;

    net::awaitable<void> ProcessLogicalStream(
        net::io_context& io_context,
        routing::Dispatcher& dispatcher,
        app::StatsShard& stats,
        app::RequestLoadState& request_load,
        const infra::TimeoutsConfig& timeouts,
        std::unique_ptr<transport::AsyncStream> stream,
        const common::Context& parent_ctx,
        transport::InboundTransportMetadata metadata);

    net::awaitable<void> ProcessLogicalMessageChannel(
        net::io_context& io_context,
        routing::Dispatcher& dispatcher,
        app::StatsShard& stats,
        const infra::TimeoutsConfig& timeouts,
        std::unique_ptr<transport::InboundMessageChannel> channel,
        const common::Context& parent_ctx,
        transport::InboundTransportMetadata metadata);

    net::awaitable<std::optional<AcceptedTcpTransport>> PrepareAcceptedTCP(
        net::io_context& io_context,
        routing::Dispatcher& dispatcher,
        app::StatsShard& stats,
        app::RequestLoadState& request_load,
        const infra::TimeoutsConfig& timeouts,
        std::unique_ptr<transport::AsyncStream> raw_conn,
        common::Context& ctx,
        app::DNSWorker* dns_service);

    const app::ReceiverSettings receiver_;
    const proxy::InboundSettings protocol_settings_;
    transport::TransportSecurity security_;
    std::unique_ptr<proxy::Inbound> proxy_;
    const AdmissionEnvironment& environment_;
    // 传输握手可能以真实 IP 头替换客户端地址；否则握手前的地址即最终客户端地址。
    const bool transport_forwards_client_ip_;
    void* retirement_owner_ = nullptr;
    void (*retired_)(void*, std::string_view) noexcept = nullptr;
};

// ============================================================================
// Worker-local protocol handler construction from checked registration.
// ============================================================================
class InboundHandlerRegistry final {
public:
    explicit InboundHandlerRegistry(const AdmissionEnvironment& environment);
    ~InboundHandlerRegistry() noexcept;

    InboundHandlerRegistry(const InboundHandlerRegistry&) = delete;
    InboundHandlerRegistry& operator=(const InboundHandlerRegistry&) = delete;

    [[nodiscard]] std::unique_ptr<::proxy::Inbound> NewHandler(
        const BuildRequest& req);

    [[nodiscard]] DatagramHandlerBuildResult NewDatagramHandler(
        const BuildRequest& req);

private:
    const AdmissionEnvironment& environment_;
};

}  // namespace app

