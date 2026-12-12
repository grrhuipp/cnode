#pragma once

#include "common/error.hpp"
#include "common/http_headers.hpp"
#include "common/target_address.hpp"
#include "transport/async_stream.hpp"
#include "transport/link.hpp"
#include "transport/proxy_protocol.hpp"
#include "transport/stream_settings.hpp"

#include <tl/expected.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>

namespace infra {

struct TimeoutsConfig;

}  // namespace infra
namespace common {
struct Context;
}  // namespace common

namespace transport {

// Outbound / single-stream transport build result: always a non-null stream on success.
using TransportBuildResult = tl::expected<std::unique_ptr<AsyncStream>, common::ErrorCode>;

// Explicit inbound transport build outcomes: never uses a null stream pointer
// to signal that a multiplexer or fallback consumed the connection.
struct InboundTransportMultiplexed {};
struct InboundTransportFallbackCompleted {};
using InboundTransportOutcome = std::variant<
    std::unique_ptr<AsyncStream>,
    InboundTransportMultiplexed,
    InboundTransportFallbackCompleted>;
using InboundTransportBuildResult = tl::expected<InboundTransportOutcome, common::ErrorCode>;

// 入站传输握手期间从请求中提取、随逻辑流交给入站处理的元数据。
struct InboundTransportMetadata {
    std::string real_ip;
    // 传输层已识别的原生 UDP 会话的首个目标；有值即该逻辑流是 UDP 会话（Network::UDP）。
    std::optional<common::TargetAddress> udp_session_target;
};

class DnsResolver;
class SslContext;
class XHttpSessionCoordinator;

class InboundTransportStreamHandler {
public:
    virtual ~InboundTransportStreamHandler() noexcept = default;
    virtual net::awaitable<void> OnInboundTransportStream(
        std::unique_ptr<AsyncStream> stream, InboundTransportMetadata metadata) = 0;
    // Message/datagram sessions (e.g. Hysteria UDP) enter directly as a
    // symmetric transport::Link instead of pretending to be AsyncStream.
    virtual net::awaitable<void> OnInboundMessageChannel(
        std::unique_ptr<InboundMessageChannel> channel, InboundTransportMetadata metadata) {
        (void)channel;
        (void)metadata;
        co_return;
    }
    virtual void OnInboundTransportReady(AsyncStream&) {}
    // A persistent HTTP/1 connection began its next request, which gets a
    // fresh transport handshake budget; OnInboundTransportReady ends it.
    virtual void OnInboundTransportRequest(AsyncStream&) {}
};

// REALITY dest fallback stays in the transport layer (as in Xray) while
// delegating steady-state Link relay and stats accounting through this narrow
// callback without pulling app/* into transport.
struct InboundFallbackContext {
    common::Context& ctx;
    const infra::TimeoutsConfig& timeouts;
    DnsResolver* dns_service = nullptr;

    InboundFallbackContext(common::Context& session_ctx,
                           const infra::TimeoutsConfig& session_timeouts,
                           DnsResolver* resolver = nullptr) noexcept
        : ctx(session_ctx), timeouts(session_timeouts), dns_service(resolver) {}
    virtual ~InboundFallbackContext() noexcept = default;
    virtual net::awaitable<void> Relay(
        net::io_context& io_context,
        Link inbound,
        Link outbound,
        common::MultiBuffer first_payload) const = 0;
};

// Detect and consume a PROXY v1/v2 prefix, preserving ordinary application
// bytes. The caller decides whether an absent header is allowed (auto) or
// rejected (on); malformed headers and incomplete reads fail in either mode.
net::awaitable<ProxyProtocolReadResult> ReadInboundProxyProtocol(
    AsyncStream& raw,
    std::chrono::seconds timeout);

// 根据 StreamSettings 将原始 TCP 流包装成最终传输流。|security_context| is
// the owning handler's TransportSecurity::Context(): borrowed for the call,
// required exactly when the settings use TLS or REALITY. |fallback| is
// required for REALITY with dest; an unauthenticated ClientHello is then
// relayed to dest and the call yields InboundTransportFallbackCompleted.
// Multiplexed transports (H2/gRPC/XHTTP) yield InboundTransportMultiplexed.
net::awaitable<InboundTransportBuildResult> BuildInboundTransport(
    XHttpSessionCoordinator& coordinator,
    net::io_context& io_context,
    std::unique_ptr<AsyncStream> raw,
    const StreamSettings& s,
    SslContext* security_context,
    uint64_t trace_conn_id = 0,
    std::shared_ptr<InboundTransportStreamHandler> stream_handler = nullptr,
    InboundTransportMetadata* metadata = nullptr,
    const InboundFallbackContext* fallback = nullptr);

net::awaitable<TransportBuildResult> BuildOutboundTransport(
    std::unique_ptr<AsyncStream> raw,
    const StreamSettings& s,
    SslContext* security_context,
    std::string_view tls_server_name = {},
    std::string_view ws_host = {},
    uint64_t trace_conn_id = 0);

enum class XHttpClientRequestKind {
    Downlink,
    StreamUp,
    PacketUp,
};

// Owned narrow XHTTP outbound settings captured at dial time so split-HTTP
// client streams never borrow a raw StreamSettings pointer across async I/O.
struct XHttpOutboundRequestSpec {
    SecurityMode security_mode = SecurityMode::None;
    bool use_http2 = false;
    bool valid = false;
    XHttpConfig xhttp;
    std::optional<RealityConfig> reality;

    [[nodiscard]] static XHttpOutboundRequestSpec FromStreamSettings(const StreamSettings& s);
    [[nodiscard]] bool IsTlsLike() const noexcept {
        return security_mode == SecurityMode::Tls || security_mode == SecurityMode::Reality;
    }
    [[nodiscard]] bool IsReality() const noexcept {
        return security_mode == SecurityMode::Reality && reality.has_value();
    }
    [[nodiscard]] std::string_view EffectiveSni(std::string_view tls_server_name) const noexcept;
    [[nodiscard]] std::string_view EffectiveAuthority(
        std::string_view tls_server_name,
        std::string_view host,
        std::string_view configured_request_host,
        const common::HttpHeaders* request_headers) const noexcept;
};

net::awaitable<TransportBuildResult> ConnectOutboundXHttpSecurity(
    std::unique_ptr<AsyncStream> raw,
    const XHttpOutboundRequestSpec& spec,
    SslContext* security_context,
    std::string_view tls_server_name,
    uint64_t trace_conn_id = 0);

net::awaitable<TransportBuildResult> BuildOutboundXHttpClientRequest(
    std::unique_ptr<AsyncStream> raw,
    const XHttpOutboundRequestSpec& spec,
    SslContext* security_context,
    std::string_view tls_server_name,
    std::string_view host,
    std::string_view path,
    XHttpClientRequestKind kind,
    std::span<const net::const_buffer> initial_payload = {},
    uint64_t trace_conn_id = 0);

// Explicit cross-Worker XHTTP lifecycle hooks mounted by app::WorkerExtension.
void InstallXHttpWorkerMesh(std::span<net::io_context*> contexts);
void StopXHttpWorkerMesh(net::io_context& io_context) noexcept;
net::awaitable<void> JoinXHttpWorkerTasks(net::io_context& io_context);

}  // namespace transport
