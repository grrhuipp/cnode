#include <gtest/gtest.h>

#include "transport/stream_settings.hpp"
#include "transport/tls_stream.hpp"
#include "transport/transport_security.hpp"
#include <openssl/ssl.h>
#include <memory>
#include <string>
#include <vector>

TEST(StreamSettings, ParsesSupportedNetworkAndSecurityNames) {
    struct NetworkCase { const char* name; transport::NetworkMode mode; };
    for (const auto& item : {
            NetworkCase{"TCP", transport::NetworkMode::Tcp}, {"WS", transport::NetworkMode::Ws},
            {"HTTPUpgrade", transport::NetworkMode::HttpUpgrade}, {"gRPC", transport::NetworkMode::Grpc},
            {"HTTP", transport::NetworkMode::Http}, {"h2", transport::NetworkMode::Http},
            {"XHTTP", transport::NetworkMode::XHttp}}) {
        EXPECT_EQ(transport::ParseNetworkMode(item.name), item.mode) << item.name;
    }
    for (const auto* name : {"", "raw", "WebSocket", "splithttp", "unknown"}) {
        EXPECT_EQ(transport::ParseNetworkMode(name), transport::NetworkMode::Unsupported) << name;
    }
    EXPECT_EQ(transport::ParseSecurityMode("NONE"), transport::SecurityMode::None);
    EXPECT_EQ(transport::ParseSecurityMode("TLS"), transport::SecurityMode::Tls);
    EXPECT_EQ(transport::ParseSecurityMode("Reality"), transport::SecurityMode::Reality);
    EXPECT_EQ(transport::ParseSecurityMode(""), transport::SecurityMode::Unsupported);
    EXPECT_EQ(transport::ParseSecurityMode("unknown"), transport::SecurityMode::Unsupported);
}

TEST(StreamSettings, AlpnSelectionFollowsTransportAndSecurityRequirements) {
    struct AlpnCase {
        transport::NetworkMode network;
        transport::SecurityMode security;
        transport::XHttpMode mode;
        bool force_http2;
        bool h2;
    };
    for (const auto& item : {
            AlpnCase{transport::NetworkMode::Grpc, transport::SecurityMode::Tls, transport::XHttpMode::Auto, false, true},
            {transport::NetworkMode::Grpc, transport::SecurityMode::Reality, transport::XHttpMode::Auto, false, true},
            {transport::NetworkMode::Grpc, transport::SecurityMode::None, transport::XHttpMode::Auto, false, false},
            {transport::NetworkMode::Http, transport::SecurityMode::None, transport::XHttpMode::Auto, true, false},
            {transport::NetworkMode::Http, transport::SecurityMode::None, transport::XHttpMode::Auto, false, false},
            {transport::NetworkMode::Http, transport::SecurityMode::Tls, transport::XHttpMode::Auto, false, true},
            {transport::NetworkMode::XHttp, transport::SecurityMode::None, transport::XHttpMode::Auto, false, false},
            {transport::NetworkMode::XHttp, transport::SecurityMode::None, transport::XHttpMode::PacketUp, false, false},
            {transport::NetworkMode::XHttp, transport::SecurityMode::Tls, transport::XHttpMode::PacketUp, false, true},
            {transport::NetworkMode::XHttp, transport::SecurityMode::Reality, transport::XHttpMode::Auto, false, false}}) {
        transport::StreamSettings source;
        source.SetNetworkMode(item.network);
        source.SetSecurityMode(item.security);
        if (source.IsHttp()) source.EnsureHttp().force_http2 = item.force_http2;
        if (source.IsXHttp()) source.EnsureXHttp().mode = item.mode;
        const auto result = transport::NormalizeStreamSettings(source);
        EXPECT_EQ(result.security_mode(), item.security);
        const auto alpn = result.ConfiguredAlpn();
        if (item.h2) {
            ASSERT_EQ(alpn.size(), 1u);
            EXPECT_EQ(alpn.front(), "h2");
        } else {
            EXPECT_TRUE(alpn.empty());
        }
        // 明文 h2 和 XHTTP stream-one 不依赖 TLS 的 ALPN 协商。
        if (item.network == transport::NetworkMode::Http) {
            EXPECT_EQ(result.NetworkName(), item.force_http2 ? "h2" : "http");
        } else if (item.network == transport::NetworkMode::XHttp) {
            EXPECT_EQ(result.XHttp().AcceptsStreamOne(), item.mode == transport::XHttpMode::Auto);
        }
    }
}

TEST(StreamSettings, GrpcAddsRequiredH2WhileHttpPreservesExplicitAlpn) {
    transport::StreamSettings source;
    source.SetNetworkMode(transport::NetworkMode::Grpc);
    source.EnsureTls().alpn = {"http/1.1"};
    EXPECT_EQ(transport::NormalizeStreamSettings(source).Tls().alpn,
              (std::vector<std::string>{"h2", "http/1.1"}));
    source.SetNetworkMode(transport::NetworkMode::Http);
    EXPECT_EQ(transport::NormalizeStreamSettings(source).Tls().alpn, source.Tls().alpn);
}

TEST(StreamSettings, OutboundFallbackCannotReplaceExplicitTlsIdentityOrAlpn) {
    const transport::OutboundStreamDefaults defaults{
        .require_tls = true, .fallback_server_name = "fallback.example"};
    transport::StreamSettings source;
    source.SetNetworkMode(transport::NetworkMode::Grpc);
    const auto grpc = transport::NormalizeOutboundStreamSettings(source, defaults);
    ASSERT_TRUE(grpc.IsTls());
    EXPECT_EQ(grpc.Tls().server_name, "fallback.example");
    EXPECT_EQ(grpc.Tls().alpn, (std::vector<std::string>{"h2"}));
    source.SetNetworkMode(transport::NetworkMode::Tcp);
    auto& tls = source.EnsureTls();
    tls.server_name = "explicit.example";
    tls.alpn = {"explicit"};
    const auto result = transport::NormalizeOutboundStreamSettings(source, defaults);
    EXPECT_EQ(result.Tls().server_name, "explicit.example");
    EXPECT_EQ(result.Tls().alpn, (std::vector<std::string>{"explicit"}));
    source.SetSecurityMode(transport::SecurityMode::Reality);
    EXPECT_THROW((void)transport::NormalizeOutboundStreamSettings(source, defaults), std::invalid_argument);
}

TEST(StreamSettings, RealityConstrainsTlsTo13) {
    transport::StreamSettings source;
    source.EnsureTls().max_version = transport::TlsVersion::V1_2;
    auto& reality = source.EnsureReality();
    reality.public_key = transport::RealityKey{9};
    reality.fingerprint = "chrome";
    reality.server_name = "example.com";
    const auto result = transport::NormalizeStreamSettings(source);
    const transport::TransportSecurity security(result, transport::StreamEndpointRole::Outbound);
    ASSERT_NE(security.Context(), nullptr);
    const auto* context = security.Context()->Native();
    ASSERT_NE(context, nullptr);
    EXPECT_EQ(SSL_CTX_get_min_proto_version(context), TLS1_3_VERSION);
    EXPECT_EQ(SSL_CTX_get_max_proto_version(context), TLS1_3_VERSION);
}

TEST(StreamSettings, ProtocolRequestPathsIncludeOnlyTheirWireComponents) {
    transport::XHttpConfig xhttp;
    xhttp.path = "demo?x=1";
    EXPECT_EQ(xhttp.NormalizedPath(), "/demo/");
    transport::GrpcConfig grpc;
    grpc.service_name = "service";
    EXPECT_EQ(grpc.RequestPath(), "/service/Tun");
    grpc.multi_mode = true;
    EXPECT_EQ(grpc.RequestPath(), "/service/TunMulti");
}

TEST(StreamSettings, ExplicitHttpUpgradeHostOverridesHeader) {
    transport::StreamSettings source;
    auto& upgrade = source.EnsureHttpUpgrade();
    upgrade.headers.emplace("Host", "header.example");
    EXPECT_EQ(transport::NormalizeStreamSettings(source).configured_http_host, "header.example");
    upgrade.host = "field.example";
    EXPECT_EQ(transport::NormalizeStreamSettings(source).configured_http_host, "field.example");
}

TEST(StreamSettings, XHttpAutoModeUsesSecurityAndSeparateDownload) {
    struct ModeCase { transport::SecurityMode security; bool download; transport::XHttpMode expected; };
    for (const auto& item : {
            ModeCase{transport::SecurityMode::None, false, transport::XHttpMode::PacketUp},
            {transport::SecurityMode::Tls, false, transport::XHttpMode::StreamUp},
            {transport::SecurityMode::Reality, false, transport::XHttpMode::StreamOne},
            {transport::SecurityMode::Reality, true, transport::XHttpMode::StreamUp}}) {
        transport::StreamSettings source;
        source.SetSecurityMode(item.security);
        auto& xhttp = source.EnsureXHttp();
        if (item.download) xhttp.download_settings = std::make_shared<transport::XHttpDownloadSettings>();
        EXPECT_EQ(transport::ResolveXHttpOutboundMode(transport::NormalizeStreamSettings(source)), item.expected);
    }
}
