#include "transport/stream_settings.hpp"
#include "common/constants.hpp"
#include <algorithm>
#include <atomic>
#include <utility>


namespace transport {

std::string XHttpConfig::NormalizedPath() const {
    std::string normalized = path.empty()
        ? std::string(common::kRootPath)
        : path;
    const size_t query_pos = normalized.find('?');
    if (query_pos != std::string::npos) {
        normalized.erase(query_pos);
    }
    if (normalized.empty() || normalized.front() != '/') {
        normalized.insert(normalized.begin(), '/');
    }
    if (normalized.back() != '/') {
        normalized.push_back('/');
    }
    return normalized;
}

std::string GrpcConfig::RequestPath() const {
    if (!service_name.empty() && service_name.front() == '/') {
        return service_name;
    }
    std::string path;
    path.reserve(service_name.size() + 10);
    path.push_back('/');
    path.append(service_name);
    path.append(multi_mode ? "/TunMulti" : "/Tun");
    return path;
}

namespace {

// Explicit host precedence per layer: dedicated field, then a configured
// Host header. gRPC has no Host header; its :authority comes from `authority`.
[[nodiscard]] std::string ConfiguredHttpHost(const StreamSettings& settings) {
    if (const auto* ws = settings.FindWs()) {
        return std::string(common::ResolveConfiguredHttpHost({}, &ws->headers));
    }
    if (const auto* upgrade = settings.FindHttpUpgrade()) {
        return std::string(common::ResolveConfiguredHttpHost(upgrade->host, &upgrade->headers));
    }
    if (const auto* http = settings.FindHttp()) {
        return std::string(common::ResolveConfiguredHttpHost(http->host, &http->headers));
    }
    if (const auto* grpc = settings.FindGrpc()) {
        return grpc->authority;
    }
    if (const auto* xhttp = settings.FindXHttp()) {
        return std::string(common::ResolveConfiguredHttpHost(xhttp->host, &xhttp->headers));
    }
    return {};
}

void NormalizeInPlace(StreamSettings& settings) {
    // 仅初始化/配置更新时调用，热路径不再做字符串比较
    settings.prepared_security.reset();

    auto* grpc = std::get_if<GrpcConfig>(&settings.transport);
    auto* xhttp = settings.MutableXHttp();
    const auto* http = settings.FindHttp();
    auto* tls = settings.MutableTls();
    auto* reality = settings.MutableReality();
    auto* alpn = tls ? &tls->alpn : reality ? &reality->alpn : nullptr;
    // REALITY XHTTP stream-one uses HTTP/1 by default. The browser ALPN
    // offered by a REALITY client is selected by its own TLS context.
    if (alpn && (grpc || (http && http->force_http2) ||
                 (tls && (http || xhttp) && alpn->empty())) &&
        std::ranges::find(*alpn, "h2") == alpn->end()) {
        alpn->insert(alpn->begin(), "h2");
    }
    if (grpc) {
        grpc->request_path = grpc->RequestPath();
    }
    if (xhttp) {
        xhttp->normalized_path = xhttp->NormalizedPath();
        if (xhttp->session_namespace.empty()) {
            static std::atomic<uint64_t> next_namespace{1};
            xhttp->session_namespace =
                std::to_string(next_namespace.fetch_add(1, std::memory_order_relaxed));
        }
    }
    settings.configured_http_host = ConfiguredHttpHost(settings);
}

}  // namespace

NetworkMode ParseNetworkMode(std::string_view network) noexcept {
    if (common::EqualsAsciiCI(network, common::kTcp)) return NetworkMode::Tcp;
    if (common::EqualsAsciiCI(network, common::kWs)) return NetworkMode::Ws;
    if (common::EqualsAsciiCI(network, common::kHttpUpgrade)) return NetworkMode::HttpUpgrade;
    if (common::EqualsAsciiCI(network, common::kGrpc)) return NetworkMode::Grpc;
    if (common::EqualsAsciiCI(network, common::kHttp) || common::EqualsAsciiCI(network, "h2")) {
        return NetworkMode::Http;
    }
    if (common::EqualsAsciiCI(network, common::kXHttp)) return NetworkMode::XHttp;
    return NetworkMode::Unsupported;
}

SecurityMode ParseSecurityMode(std::string_view security) noexcept {
    if (common::EqualsAsciiCI(security, common::kNone)) return SecurityMode::None;
    if (common::EqualsAsciiCI(security, common::kTls)) return SecurityMode::Tls;
    if (common::EqualsAsciiCI(security, common::kReality)) return SecurityMode::Reality;
    return SecurityMode::Unsupported;
}

std::string_view NetworkModeName(NetworkMode mode) noexcept {
    switch (mode) {
        case NetworkMode::Tcp: return "tcp";
        case NetworkMode::Ws: return "ws";
        case NetworkMode::HttpUpgrade: return "httpupgrade";
        case NetworkMode::Grpc: return "grpc";
        case NetworkMode::Http: return "http";
        case NetworkMode::XHttp: return "xhttp";
        case NetworkMode::Unsupported: return "unsupported";
    }
    return "unsupported";
}

std::string_view SecurityModeName(SecurityMode mode) noexcept {
    switch (mode) {
        case SecurityMode::None: return "none";
        case SecurityMode::Tls: return "tls";
        case SecurityMode::Reality: return "reality";
        case SecurityMode::Unsupported: return "unsupported";
    }
    return "unsupported";
}

XHttpMode ResolveXHttpOutboundMode(const StreamSettings& settings) noexcept {
    const auto& cfg = settings.XHttp();
    if (cfg.mode != XHttpMode::Auto) {
        return cfg.mode;
    }
    if (cfg.download_settings) {
        return XHttpMode::StreamUp;
    }
    if (settings.IsReality()) {
        return XHttpMode::StreamOne;
    }
    const auto alpn = settings.ConfiguredAlpn();
    const bool http11_only = alpn.size() == 1 && alpn.front() == "http/1.1";
    if (settings.IsTls() && !http11_only) {
        return XHttpMode::StreamUp;
    }
    return XHttpMode::PacketUp;
}

StreamSettings NormalizeStreamSettings(StreamSettings settings) {
    NormalizeInPlace(settings);
    return settings;
}

StreamSettings NormalizeOutboundStreamSettings(
    const StreamSettings& source, const OutboundStreamDefaults& defaults) {
    auto settings = source;
    if (defaults.require_tls) {
        if (settings.IsReality()) throw std::invalid_argument("outbound requires TLS, not REALITY");
        settings.SetSecurityMode(SecurityMode::Tls);
    }
    NormalizeInPlace(settings);
    if (auto* tls = settings.MutableTls()) {
        if (tls->server_name.empty() && !defaults.fallback_server_name.empty()) {
            tls->server_name = defaults.fallback_server_name;
        }
    }
    return settings;
}

}  // namespace transport

