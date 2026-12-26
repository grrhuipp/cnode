#include "transport/transport_stack.hpp"

#include "transport/http1_handshake.hpp"
#include "http2_session.hpp"
#include "reality_tls.hpp"
#include "xhttp_session.hpp"
#include "common/session.hpp"
#include "infra/log.hpp"
#include "infra/runtime_config_types.hpp"
#include "common/http_headers.hpp"
#include "transport/outbound_target_builder.hpp"
#include "transport/tcp_stream.hpp"
#include "tls_stream.hpp"
#include "transport/ws_stream.hpp"
#include <algorithm>
#include <array>
#include <memory>
#include <span>
#include <string_view>
#include <vector>


namespace transport {

net::awaitable<ProxyProtocolReadResult> ReadInboundProxyProtocol(
    AsyncStream& raw,
    std::chrono::seconds timeout) {
    if (auto* tcp = raw.AsDirectTcpStream()) {
        return tcp->ReadProxyProtocolHeader(timeout);
    }
    return []() -> net::awaitable<ProxyProtocolReadResult> {
        ProxyProtocolReadResult result;
        result.status = ProxyProtocolReadStatus::Invalid;
        result.result.status = ProxyProtocolParseStatus::Invalid;
        co_return result;
    }();
}

namespace {


[[nodiscard]] bool ReceivesSupportedReality(const StreamSettings& s) {
    return !s.IsReality() ||
           s.IsTcp() ||
           s.IsGrpc() ||
           s.IsXHttp();
}

std::unique_ptr<TcpStream> TakeOwnedTcpStream(std::unique_ptr<AsyncStream>& stream) {
    auto* tcp_raw = stream ? stream->AsDirectTcpStream() : nullptr;
    if (!tcp_raw) {
        return nullptr;
    }
    (void)stream.release();
    return std::unique_ptr<TcpStream>(tcp_raw);
}

// HTTP-based client layers name this authority when neither the transport
// config nor the dial target supplies one.
constexpr std::string_view kDefaultHttpAuthority = "www.example.com";

[[nodiscard]] bool OffersHttp2(const StreamSettings& s) {
    const auto alpn = s.ConfiguredAlpn();
    return !(alpn.size() == 1 && common::EqualsAsciiCI(alpn.front(), "http/1.1"));
}

[[nodiscard]] bool ShouldUseHttp2ForXHttp(const StreamSettings& s) {
    if (const auto* reality = s.FindReality()) {
        return std::ranges::find(reality->alpn, "h2") != reality->alpn.end();
    }
    return s.IsTlsLike() && OffersHttp2(s);
}

[[nodiscard]] bool ShouldUseHttp2ForHttp(const StreamSettings& s) {
    const auto* http = s.FindHttp();
    return (http && http->force_http2) || (s.IsTlsLike() && OffersHttp2(s));
}

// Xray keeps REALITY dest fallback in the transport layer. It dials dest through
// the shared outbound target builder/dialer and forwards with the shared relay
// (stats, timeouts, half-close, cancellation). The unauthenticated session never
// enters dispatch, routing or user accounting; the caller's physical admission
// reservation outlives BuildInboundTransport and so covers this whole relay.
net::awaitable<void> RunRealityFallbackProxy(
    net::io_context& io_context,
    const InboundFallbackContext& fallback,
    std::unique_ptr<TcpStream> client_tcp,
    const RealityConfig& reality,
    common::MultiBuffer initial_wire) {
    common::Context& ctx = fallback.ctx;
    const infra::TimeoutsConfig& timeouts = fallback.timeouts;

    // A plain TCP dest; no send-through binding, as in Xray's dest dial.
    static const StreamSettings kRawTcp{};
    std::unique_ptr<AsyncStream> dest_stream;
    auto dest_target = co_await BuildOutboundTransportTarget(OutboundTargetOptions{
        .dns_service = fallback.dns_service,
        .address = reality.dest_host,
        .port = reality.dest_port,
        .stream_settings = &kRawTcp,
        .timeout = timeouts.DialTimeout(),
    });
    if (dest_target) {
        auto dial = co_await DialOutboundTransport(io_context, ctx, *dest_target);
        if (dial.Ok()) {
            dest_stream = std::move(dial.stream);
        } else {
            LOG_CONN_DEBUG(ctx, "REALITY fallback dial {}:{} failed > {}",
                           reality.dest_host, reality.dest_port, dial.error_msg);
        }
    } else {
        LOG_CONN_DEBUG(ctx, "REALITY fallback target {}:{} failed > {}",
                       reality.dest_host, reality.dest_port,
                       common::ErrorCodeToString(dest_target.error()));
    }

    if (!dest_stream || !client_tcp->IsOpen()) {
        initial_wire.clear();
        if (dest_stream) dest_stream->CloseAbortive();
        client_tcp->CloseAbortive();
        co_return;
    }

    // The PROXY header and the sniffed ClientHello leave as the relay's first
    // upload write, so dest receives them in one gathered write as before.
    common::MultiBuffer first;
    bool first_ok = true;
    if (reality.xver == 1 || reality.xver == 2) {
        std::array<uint8_t, kProxyProtocolMaxHeaderSize> proxy_header{};
        const size_t proxy_header_len = EncodeProxyProtocolHeader(
            reality.xver,
            client_tcp->RemoteEndpoint(),
            client_tcp->LocalEndpoint().value_or(tcp::endpoint{}),
            proxy_header);
        first_ok = first.AppendSpan(std::span<const uint8_t>(proxy_header.data(), proxy_header_len));
        if (first_ok) {
            try {
                initial_wire.MoveTo(first);
            } catch (...) {
                first_ok = false;
            }
        }
        initial_wire.clear();
    } else {
        first = std::move(initial_wire);
    }
    if (!first_ok) {
        dest_stream->CloseAbortive();
        client_tcp->CloseAbortive();
        co_return;
    }

    const auto idle_timeout = timeouts.IdleTimeout();
    const auto write_timeout = std::min(timeouts.WriteTimeout(), idle_timeout);
    client_tcp->ClearPhaseDeadline();
    for (AsyncStream* stream : {static_cast<AsyncStream*>(client_tcp.get()), dest_stream.get()}) {
        stream->SetIdleTimeout(idle_timeout);
        stream->SetWriteTimeout(write_timeout);
    }

    AsyncStream& client = *client_tcp;
    co_await fallback.Relay(
        io_context,
        transport::Link{&client, &client, &client},
        transport::Link{dest_stream.get(), dest_stream.get(), dest_stream.get()},
        std::move(first));
}

// Server TLS or REALITY layer. A REALITY ClientHello that fails
// authentication is relayed to the configured dest and yields
// InboundTransportFallbackCompleted.
net::awaitable<InboundTransportBuildResult> AcceptInboundSecurity(
    net::io_context& io_context,
    std::unique_ptr<AsyncStream> stream,
    const StreamSettings& s,
    SslContext* ctx,
    const InboundFallbackContext* fallback,
    uint64_t conn_id) {
    if (!ctx) {
        LOG_CONN_ERROR(conn_id, "{} inbound security requires a Worker-owned server context",
                  s.IsReality() ? "REALITY" : "TLS");
        co_return tl::unexpected(common::ErrorCode::INVALID_ARGUMENT);
    }

    auto tcp = TakeOwnedTcpStream(stream);
    if (!tcp) {
        LOG_CONN_ERROR(conn_id, "inbound TLS security requires a TCP base stream");
        co_return tl::unexpected(common::ErrorCode::INVALID_ARGUMENT);
    }
    std::unique_ptr<RealityServerConnState> reality_conn_state;
    const auto* reality = s.FindReality();
    if (reality && reality->HasDest()) {
        if (!fallback) {
            LOG_CONN_ERROR(conn_id, "REALITY dest fallback requires an inbound fallback context");
            co_return tl::unexpected(common::ErrorCode::INVALID_ARGUMENT);
        }
        common::MultiBuffer fallback_wire;
        {
            // The caller's absolute phase deadline covers sniffing and SSL_accept;
            // never restart it when another record/fragment arrives.
            RealityClientHelloReader reader;
            common::MultiBuffer pending;
            size_t consumed = 0;
            try {
                while (reader.State() == RealityClientHelloReader::Status::Reading) {
                    if (consumed == pending.byte_size()) {
                        auto next = co_await tcp->ReadMultiBuffer();
                        if (next.empty()) {
                            co_return tl::unexpected(common::ErrorCode::SOCKET_EOF);
                        }
                        next.MoveTo(pending);
                    }
                    consumed += reader.ConsumeHandshake(
                        pending.FrontSpan().subspan(consumed));
                }
                if (reader.State() == RealityClientHelloReader::Status::Complete) {
                    reality_conn_state = VerifyRealityClientHello(
                        reader.TakeHello(), *ctx);
                }
                if (reality_conn_state) {
                    tcp->PrependReadMultiBuffer(std::move(pending));
                } else {
                    fallback_wire = std::move(pending);
                }
            } catch (...) {
                co_return tl::unexpected(common::ErrorCode::TLS_HANDSHAKE_FAILED);
            }
        }
        if (!reality_conn_state) {
            LOG_CONN_DEBUG(conn_id,
                "REALITY server handshake unauthenticated; falling back to {}:{}",
                reality->dest_host,
                reality->dest_port);
            co_await RunRealityFallbackProxy(
                io_context,
                *fallback,
                std::move(tcp),
                *reality,
                std::move(fallback_wire));
            co_return InboundTransportFallbackCompleted{};
        }
    }
    std::unique_ptr<TlsStream> tls;
    if (reality_conn_state) {
        tls = std::make_unique<TlsStream>(std::move(tcp), *ctx, true, s.allow_raw_read);
        if (!tls->SetRealityServerPreverified(std::move(reality_conn_state))) {
            co_return tl::unexpected(common::ErrorCode::TLS_HANDSHAKE_FAILED);
        }
        if (!co_await tls->Handshake()) {
            tls.reset();
        }
    } else {
        tls = co_await WrapTlsServer(std::move(tcp), *ctx, s.allow_raw_read);
    }
    if (!tls) {
        LOG_CONN_DEBUG(conn_id, "{} server handshake failed",
                      s.IsReality() ? "REALITY" : "TLS");
        co_return tl::unexpected(common::ErrorCode::TLS_HANDSHAKE_FAILED);
    }
    LOG_CONN_DEBUG(conn_id, "{} server handshake completed",
                  s.IsReality() ? "REALITY" : "TLS");
    co_return std::unique_ptr<AsyncStream>(std::move(tls));
}

// Client TLS or REALITY layer shared by stream and XHTTP request builders.
net::awaitable<TransportBuildResult> ConnectOutboundSecurity(
    std::unique_ptr<AsyncStream> stream,
    const StreamSettings& s,
    SslContext* ctx,
    std::string_view sni,
    uint64_t conn_id) {
    if (!ctx) {
        LOG_CONN_ERROR(conn_id, "{} outbound security requires a Worker-owned client context",
                  s.IsReality() ? "REALITY" : "TLS");
        co_return tl::unexpected(common::ErrorCode::INVALID_ARGUMENT);
    }

    auto tcp = TakeOwnedTcpStream(stream);
    if (!tcp) {
        LOG_CONN_ERROR(conn_id, "outbound TLS security requires a TCP base stream");
        co_return tl::unexpected(common::ErrorCode::INVALID_ARGUMENT);
    }
    auto tls = s.IsReality()
        ? co_await WrapRealityClient(std::move(tcp), *ctx, s.Reality(), sni, s.allow_raw_read)
        : co_await WrapTlsClient(std::move(tcp), *ctx, sni, s.allow_raw_read);
    if (!tls) {
        LOG_CONN_DEBUG(conn_id, "{} client handshake failed (sni={})",
                      s.IsReality() ? "REALITY" : "TLS",
                      sni);
        co_return tl::unexpected(common::ErrorCode::TLS_HANDSHAKE_FAILED);
    }
    const std::string_view alpn = tls->NegotiatedAlpn();
    LOG_CONN_DEBUG(conn_id, "{} client handshake completed (sni={} alpn={})",
                  s.IsReality() ? "REALITY" : "TLS",
                  sni,
                  alpn.empty() ? std::string_view("-") : alpn);
    co_return std::unique_ptr<AsyncStream>(std::move(tls));
}

// HTTP/2 prior knowledge is recognized by the full client preface; anything
// else is served as HTTP/1 with the sniffed bytes as the start of the request.
// `request_handshake_timeout` bounds each HTTP/2 XHTTP upload (zero: unbounded);
// HTTP/1 requests use the connection's own handshake deadline.
net::awaitable<InboundTransportBuildResult> DoHttpServerHandshake(
    XHttpSessionCoordinator& coordinator,
    std::unique_ptr<AsyncStream> stream,
    const HttpConfig* cfg,
    net::io_context& io_context,
    std::shared_ptr<InboundTransportStreamHandler> stream_handler,
    uint64_t conn_id,
    InboundTransportMetadata* transport_metadata,
    const XHttpConfig* xhttp_config,
    std::chrono::seconds request_handshake_timeout) {

    std::array<uint8_t, kHttp2ClientPreface.size()> first{};
    size_t total = 0;
    while (total < first.size()) {
        const size_t n = co_await stream->AsyncRead(
            net::buffer(first.data() + total, first.size() - total));
        if (n == 0) {
            co_return tl::unexpected(common::ErrorCode::SOCKET_EOF);
        }
        total += n;
        if (!kHttp2ClientPreface.starts_with(std::string_view(
                reinterpret_cast<const char*>(first.data()), total))) {
            break;
        }
    }

    if (std::string_view(reinterpret_cast<const char*>(first.data()), total) ==
        kHttp2ClientPreface) {
        co_return co_await RunHttp2ServerSession(
            xhttp_config ? &coordinator : nullptr,
            std::move(stream),
            cfg,
            xhttp_config,
            io_context,
            std::move(stream_handler),
            conn_id,
            request_handshake_timeout);
    }

    const std::span<const uint8_t> initial(first.data(), total);
    if (xhttp_config) {
        co_return co_await DoXHttp1ServerHandshake(coordinator,
            io_context,
            std::move(stream),
            *xhttp_config,
            conn_id,
            transport_metadata,
            initial,
            stream_handler);
    }
    auto http1 = co_await DoHttp1ServerHandshake(
        std::move(stream), *cfg, conn_id, transport_metadata, initial);
    if (!http1) {
        co_return tl::unexpected(http1.error());
    }
    co_return InboundTransportOutcome{std::move(*http1)};
}

void LogLayerFailure(uint64_t conn_id, std::string_view layer, common::ErrorCode error) {
    LOG_CONN_DEBUG(conn_id, "{} failed > {}", layer, common::ErrorCodeToString(error));
}


net::awaitable<TransportBuildResult> BuildOutboundXHttpStreamOne(
    std::unique_ptr<AsyncStream> stream,
    const StreamSettings& s,
    std::string_view authority_fallback,
    uint64_t conn_id) {
    if (const XHttpMode mode = ResolveXHttpOutboundMode(s); mode != XHttpMode::StreamOne) {
        LOG_CONN_ERROR(conn_id, "XHTTP client {} requires the split dialer",
                  XHttpModeName(mode));
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_UNSUPPORTED);
    }
    const auto& xhttp = s.XHttp();
    XHttpRefererScratch referer_scratch;
    const HttpClientRequestView req = MakeXHttpClientRequestView(
        xhttp,
        xhttp.normalized_path,
        "POST",
        true,
        XHttpClientRequestKind::StreamUp,
        referer_scratch);
    co_return co_await DoHttp2ClientHandshake(
        std::move(stream),
        req,
        common::ResolveConfiguredHttpHost(req.host, req.headers, authority_fallback),
        s.IsTlsLike(),
        conn_id);
}
}  // namespace

net::awaitable<InboundTransportBuildResult> BuildInboundTransport(
    XHttpSessionCoordinator& coordinator,
    net::io_context& io_context,
    std::unique_ptr<AsyncStream> raw,
    const StreamSettings& s,
    SslContext* security_context,
    uint64_t trace_conn_id,
    std::shared_ptr<InboundTransportStreamHandler> stream_handler,
    InboundTransportMetadata* metadata,
    const InboundFallbackContext* fallback)
{
    std::unique_ptr<AsyncStream> stream = std::move(raw);
    const uint64_t conn_id = trace_conn_id;

    if (!ReceivesSupportedReality(s)) {
        LOG_CONN_ERROR(conn_id, "unsupported inbound transport combination network={} security={}",
                  s.NetworkName(),
                  SecurityModeName(s.security_mode()));
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_UNSUPPORTED);
    }

    // 1. TLS / REALITY 层（服务端）
    if (s.IsTlsLike()) {
        auto secured = co_await AcceptInboundSecurity(
            io_context, std::move(stream), s, security_context, fallback, conn_id);
        if (!secured) {
            co_return tl::unexpected(secured.error());
        }
        auto* ready_stream = std::get_if<std::unique_ptr<AsyncStream>>(&*secured);
        if (!ready_stream) {
            co_return std::move(*secured);
        }
        stream = std::move(*ready_stream);
    }

    // 2. gRPC 层（服务端）
    if (const auto* grpc = s.FindGrpc()) {
        auto grpc_result = co_await DoGrpcServerHandshake(
            std::move(stream),
            *grpc,
            io_context,
            std::move(stream_handler),
            conn_id);
        if (!grpc_result) {
            LogLayerFailure(conn_id, "gRPC server handshake", grpc_result.error());
            co_return tl::unexpected(grpc_result.error());
        }
        auto* ready_stream = std::get_if<std::unique_ptr<AsyncStream>>(&*grpc_result);
        if (!ready_stream) {
            co_return std::move(*grpc_result);
        }
        stream = std::move(*ready_stream);
    }

    // 3. HTTP / h2 层（服务端）
    if (const auto* http = s.FindHttp()) {
        auto http_result = co_await DoHttpServerHandshake(coordinator,
            std::move(stream),
            http,
            io_context,
            std::move(stream_handler),
            conn_id,
            metadata,
            nullptr,
            std::chrono::seconds{0});
        if (!http_result) {
            LogLayerFailure(conn_id, "HTTP server handshake", http_result.error());
            co_return tl::unexpected(http_result.error());
        }
        auto* ready_stream = std::get_if<std::unique_ptr<AsyncStream>>(&*http_result);
        if (!ready_stream) {
            co_return std::move(*http_result);
        }
        stream = std::move(*ready_stream);
    }

    // 4. XHTTP 层（服务端：H2 stream-one 或 H1 packet-up）
    if (const auto* xhttp = s.FindXHttp()) {
        // HTTP/2 上传沿用入站连接的握手期限（README：先于下行到达的上传在请求握手期限内等待下行）。
        const auto request_handshake_timeout = fallback
            ? fallback->timeouts.HandshakeTimeout() : std::chrono::seconds{0};
        auto xhttp_result = co_await DoHttpServerHandshake(
            coordinator, std::move(stream), nullptr, io_context,
            std::move(stream_handler), conn_id, metadata, xhttp,
            request_handshake_timeout);
        if (!xhttp_result) {
            LogLayerFailure(conn_id, "XHTTP server handshake", xhttp_result.error());
            co_return tl::unexpected(xhttp_result.error());
        }
        auto* ready_stream = std::get_if<std::unique_ptr<AsyncStream>>(&*xhttp_result);
        if (!ready_stream) {
            co_return std::move(*xhttp_result);
        }
        stream = std::move(*ready_stream);
    }

    // 5. WebSocket 层（服务端）
    if (const auto* ws = s.FindWs()) {
        auto ws_result = co_await DoWsServerHandshake(
            std::move(stream), *ws, conn_id, metadata);
        if (!ws_result) {
            LogLayerFailure(conn_id, "WebSocket server handshake", ws_result.error());
            co_return tl::unexpected(ws_result.error());
        }
        stream = std::move(*ws_result);
    }

    // 6. HTTPUpgrade 层（服务端）
    if (const auto* http_upgrade = s.FindHttpUpgrade()) {
        auto http_upgrade_result = co_await DoHttpUpgradeServerHandshake(
            std::move(stream), *http_upgrade, conn_id, metadata);
        if (!http_upgrade_result) {
            LogLayerFailure(conn_id, "HTTPUpgrade server handshake",
                            http_upgrade_result.error());
            co_return tl::unexpected(http_upgrade_result.error());
        }
        stream = std::move(*http_upgrade_result);
    }

    co_return std::move(stream);
}

net::awaitable<TransportBuildResult> BuildOutboundTransport(
    std::unique_ptr<AsyncStream> raw,
    const StreamSettings& s,
    SslContext* security_context,
    std::string_view tls_server_name,
    std::string_view ws_host,
    uint64_t trace_conn_id)
{
    std::unique_ptr<AsyncStream> stream = std::move(raw);
    const uint64_t conn_id = trace_conn_id;

    if (!ReceivesSupportedReality(s)) {
        LOG_CONN_ERROR(conn_id, "unsupported outbound transport combination network={} security={}",
                  s.NetworkName(),
                  SecurityModeName(s.security_mode()));
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_UNSUPPORTED);
    }

    const std::string_view sni = tls_server_name.empty()
        ? ResolveOutboundTlsServerName(s, {})
        : tls_server_name;
    // Host for HTTP-based layers unless the transport config names one.
    const std::string_view dial_host = ws_host.empty() ? sni : ws_host;
    // A configured Host wins over the dial-derived authority.
    const std::string_view authority_fallback =
        dial_host.empty() ? kDefaultHttpAuthority : dial_host;

    // 1. TLS / REALITY 层（客户端）
    if (s.IsTlsLike()) {
        auto secured = co_await ConnectOutboundSecurity(
            std::move(stream), s, security_context, sni, conn_id);
        if (!secured) {
            co_return secured;
        }
        stream = std::move(*secured);
    }

    // 2. gRPC 层（客户端）
    if (const auto* grpc = s.FindGrpc()) {
        std::string_view authority;
        if (!grpc->authority.empty()) {
            authority = grpc->authority;
        } else if (!s.IsReality()) {
            authority = dial_host;
        }
        auto grpc_result = co_await DoGrpcClientHandshake(
            std::move(stream), *grpc, authority, s.IsTlsLike(), conn_id);
        if (!grpc_result) {
            LogLayerFailure(conn_id, "gRPC client handshake", grpc_result.error());
            co_return tl::unexpected(grpc_result.error());
        }
        stream = std::move(*grpc_result);
    }

    // 3. HTTP / h2 层（客户端）
    if (const auto* http = s.FindHttp()) {
        const std::string_view host = common::ResolveConfiguredHttpHost(
            http->host, &http->headers, authority_fallback);
        auto http_result = ShouldUseHttp2ForHttp(s)
            ? co_await DoHttp2ClientHandshake(
                  std::move(stream), HttpClientRequestView::FromConfig(*http), host, s.IsTlsLike(), conn_id)
            : co_await DoHttp1ClientHandshake(
                  std::move(stream), *http, host, conn_id);
        if (!http_result) {
            LogLayerFailure(conn_id, "HTTP client handshake", http_result.error());
            co_return tl::unexpected(http_result.error());
        }
        stream = std::move(*http_result);
    }

    // 4. XHTTP stream-one 层（客户端，HTTP/2 raw body/response）
    if (s.IsXHttp()) {
        auto xhttp_result = co_await BuildOutboundXHttpStreamOne(
            std::move(stream), s, authority_fallback, conn_id);
        if (!xhttp_result) {
            LogLayerFailure(conn_id, "XHTTP client handshake", xhttp_result.error());
            co_return tl::unexpected(xhttp_result.error());
        }
        stream = std::move(*xhttp_result);
    }

    // 5. WebSocket 层（客户端）
    if (const auto* ws_cfg = s.FindWs()) {
        auto ws = std::make_unique<BaseWsStream>(std::move(stream), true);
        auto ws_result = co_await ws->Handshake(
            dial_host,
            ws_cfg->path.empty() ? "/" : ws_cfg->path,
            &ws_cfg->headers,
            conn_id);
        if (!ws_result) {
            LogLayerFailure(conn_id, "WebSocket client handshake", ws_result.error());
            co_return tl::unexpected(ws_result.error());
        }
        stream = std::move(ws);
    }

    // 6. HTTPUpgrade 层（客户端）
    if (const auto* http_upgrade = s.FindHttpUpgrade()) {
        auto http_upgrade_result = co_await DoHttpUpgradeClientHandshake(
            std::move(stream), *http_upgrade, dial_host, conn_id);
        if (!http_upgrade_result) {
            LogLayerFailure(conn_id, "HTTPUpgrade client handshake",
                            http_upgrade_result.error());
            co_return tl::unexpected(http_upgrade_result.error());
        }
        stream = std::move(*http_upgrade_result);
    }

    co_return stream;
}

XHttpOutboundRequestSpec XHttpOutboundRequestSpec::FromStreamSettings(const StreamSettings& s) {
    XHttpOutboundRequestSpec spec;
    spec.security_mode = s.security_mode();
    spec.use_http2 = ShouldUseHttp2ForXHttp(s);
    spec.valid = s.IsXHttp();
    if (const auto* xhttp = s.FindXHttp()) {
        spec.xhttp = *xhttp;
    }
    if (const auto* reality = s.FindReality()) {
        spec.reality = *reality;
    }
    return spec;
}

std::string_view XHttpOutboundRequestSpec::EffectiveSni(
    std::string_view tls_server_name) const noexcept {
    if (!tls_server_name.empty()) {
        return tls_server_name;
    }
    if (IsReality() && !reality->server_name.empty()) {
        return reality->server_name;
    }
    return {};
}

std::string_view XHttpOutboundRequestSpec::EffectiveAuthority(
    std::string_view tls_server_name,
    std::string_view host,
    std::string_view configured_request_host,
    const common::HttpHeaders* request_headers) const noexcept {
    const std::string_view sni = EffectiveSni(tls_server_name);
    std::string_view dial_host = host;
    if (dial_host.empty()) {
        dial_host = IsReality() && !reality->server_name.empty()
            ? std::string_view(reality->server_name)
            : sni;
    }
    return common::ResolveConfiguredHttpHost(
        configured_request_host,
        request_headers,
        dial_host.empty() ? kDefaultHttpAuthority : dial_host);
}

net::awaitable<TransportBuildResult> ConnectOutboundXHttpSecurity(
    std::unique_ptr<AsyncStream> raw,
    const XHttpOutboundRequestSpec& spec,
    SslContext* security_context,
    std::string_view tls_server_name,
    uint64_t trace_conn_id) {
    if (!raw || !spec.valid) {
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_UNSUPPORTED);
    }
    if (!spec.IsTlsLike()) {
        co_return std::move(raw);
    }
    if (!security_context) {
        LOG_CONN_ERROR(trace_conn_id, "{} outbound security requires a Worker-owned client context",
                  spec.IsReality() ? "REALITY" : "TLS");
        co_return tl::unexpected(common::ErrorCode::INVALID_ARGUMENT);
    }
    auto tcp = TakeOwnedTcpStream(raw);
    if (!tcp) {
        LOG_CONN_ERROR(trace_conn_id, "outbound TLS security requires a TCP base stream");
        co_return tl::unexpected(common::ErrorCode::INVALID_ARGUMENT);
    }
    const std::string_view sni = spec.EffectiveSni(tls_server_name);
    auto tls = spec.IsReality()
        ? co_await WrapRealityClient(std::move(tcp), *security_context, *spec.reality, sni)
        : co_await WrapTlsClient(std::move(tcp), *security_context, sni);
    if (!tls) {
        LOG_CONN_DEBUG(trace_conn_id, "{} client handshake failed (sni={})",
                      spec.IsReality() ? "REALITY" : "TLS",
                      sni);
        co_return tl::unexpected(common::ErrorCode::TLS_HANDSHAKE_FAILED);
    }
    const std::string_view alpn = tls->NegotiatedAlpn();
    LOG_CONN_DEBUG(trace_conn_id, "{} client handshake completed (sni={} alpn={})",
                  spec.IsReality() ? "REALITY" : "TLS",
                  sni,
                  alpn.empty() ? std::string_view("-") : alpn);
    co_return std::unique_ptr<AsyncStream>(std::move(tls));
}

net::awaitable<TransportBuildResult> BuildOutboundXHttpClientRequest(
    std::unique_ptr<AsyncStream> raw,
    const XHttpOutboundRequestSpec& spec,
    SslContext* security_context,
    std::string_view tls_server_name,
    std::string_view host,
    std::string_view path,
    XHttpClientRequestKind kind,
    std::span<const net::const_buffer> initial_payload,
    uint64_t trace_conn_id) {
    if (!raw || !spec.valid || kind == XHttpClientRequestKind::PacketUp) {
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_UNSUPPORTED);
    }

    auto secured = co_await ConnectOutboundXHttpSecurity(
        std::move(raw), spec, security_context, tls_server_name, trace_conn_id);
    if (!secured) {
        co_return secured;
    }
    std::unique_ptr<AsyncStream> stream = std::move(*secured);

    XHttpRefererScratch referer_scratch;
    const HttpClientRequestView http = MakeXHttpClientRequestView(
        spec.xhttp,
        path,
        kind == XHttpClientRequestKind::Downlink ? "GET" : "POST",
        spec.IsTlsLike(),
        kind,
        referer_scratch);
    const std::string_view authority = spec.EffectiveAuthority(
        tls_server_name, host, http.host, http.headers);

    if (!spec.use_http2) {
        co_return co_await DoXHttp1ClientRequest(
            std::move(stream), http, authority, kind, initial_payload, trace_conn_id);
    }
    auto http2_result = co_await DoHttp2ClientHandshake(
        std::move(stream), http, authority, spec.IsTlsLike(), trace_conn_id);
    if (http2_result && kind == XHttpClientRequestKind::StreamUp && !initial_payload.empty()) {
        try {
            co_await (*http2_result)->WriteBuffers(initial_payload);
        } catch (...) {
            (*http2_result)->CloseAbortive();
            co_return tl::unexpected(common::ErrorCode::SOCKET_WRITE_FAILED);
        }
    }
    co_return http2_result;
}

}  // namespace transport

