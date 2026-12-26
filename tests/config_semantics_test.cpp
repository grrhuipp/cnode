#include <gtest/gtest.h>

#include "app/inbound_handler.hpp"
#include "infra/config.hpp"
#include "infra/json.hpp"
#include "common/constants.hpp"
#include "common/defaults.hpp"
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <sys/stat.h>
#include <utility>
#include <variant>
#include <vector>

namespace {

::infra::OutboundSourceConfig Outbound(const char* tag) {
    ::infra::OutboundSourceConfig outbound;
    outbound.tag = tag;
    outbound.protocol = "test";
    return outbound;
}

::infra::RouteRuleConfig Rule(const char* tag) {
    ::infra::RouteRuleConfig rule;
    rule.domain_suffix.push_back("example.com");
    rule.outbound_tag = tag;
    return rule;
}

::infra::StaticInboundConfig Inbound(
    const char* tag, const char* listen, uint16_t port) {
    ::infra::StaticInboundConfig inbound;
    inbound.tags.push_back(tag);
    inbound.protocol = "vmess";
    inbound.listen = *::transport::InboundListen::Parse(listen);
    inbound.port = port;
    return inbound;
}

}  // namespace

TEST(ConfigSemantics, RequiresAtLeastOneOutbound) {
    EXPECT_EQ(infra::ValidateOutboundSelectionSemantics({}, {}, {}).error,
              infra::ConfigSemanticError::NoOutbounds);
}

TEST(ConfigSemantics, RejectsEmptyOutboundTag) {
    const std::vector outbounds{Outbound("")};
    const auto result = infra::ValidateOutboundSelectionSemantics(outbounds, {}, {});
    EXPECT_EQ(result.error, infra::ConfigSemanticError::EmptyOutboundTag);
    EXPECT_EQ(result.index, 0U);
}

TEST(ConfigSemantics, ReportsBothIdentityAndPositionOfDuplicateOutbound) {
    const std::vector outbounds{Outbound("direct"), Outbound("direct")};
    const auto result = infra::ValidateOutboundSelectionSemantics(outbounds, {}, {});
    EXPECT_EQ(result.error, infra::ConfigSemanticError::DuplicateOutboundTag);
    EXPECT_EQ(result.index, 1U);
    EXPECT_EQ(result.tag, "direct");
}

TEST(ConfigSemantics, RejectsEmptyRouteOutboundTag) {
    const std::vector outbounds{Outbound("direct")};
    const std::vector rules{Rule("")};
    const auto result = infra::ValidateOutboundSelectionSemantics(outbounds, rules, {});
    EXPECT_EQ(result.error, infra::ConfigSemanticError::EmptyRouteOutboundTag);
    EXPECT_EQ(result.index, 0U);
}

TEST(ConfigSemantics, ReportsFirstUnresolvedRouteWithoutSkippingValidRules) {
    const std::vector outbounds{Outbound("direct"), Outbound("blackhole")};
    const std::vector rules{Rule("direct"), Rule("missing"), Rule("other-missing")};
    const auto result = infra::ValidateOutboundSelectionSemantics(outbounds, rules, {});
    EXPECT_EQ(result.error, infra::ConfigSemanticError::UnknownRouteOutboundTag);
    EXPECT_EQ(result.index, 1U);
    EXPECT_EQ(result.tag, "missing");
}

TEST(ConfigSemantics, AcceptsRoutesReferencingConfiguredOutbounds) {
    const std::vector outbounds{Outbound("direct"), Outbound("blackhole")};
    const std::vector rules{Rule("direct"), Rule("blackhole")};
    EXPECT_TRUE(infra::ValidateOutboundSelectionSemantics(outbounds, rules, {}).Ok());
}

TEST(ConfigSemantics, RejectsZeroInboundPort) {
    const std::vector inbounds{Inbound("first", "127.0.0.1", 0)};
    const auto result = infra::ValidateStaticInboundSemantics(inbounds, app::RegisteredListeners);
    EXPECT_EQ(result.error, infra::StaticInboundSemanticError::InvalidPort);
    EXPECT_EQ(result.index, 0U);
}

TEST(ConfigSemantics, RejectsEmptyInboundTag) {
    const std::vector inbounds{Inbound("", "127.0.0.1", 12001)};
    const auto result = infra::ValidateStaticInboundSemantics(inbounds, app::RegisteredListeners);
    EXPECT_EQ(result.error, infra::StaticInboundSemanticError::EmptyTag);
    EXPECT_EQ(result.index, 0U);
}

TEST(ConfigSemantics, DuplicateInboundTagsConflictAcrossDistinctEndpoints) {
    const std::vector inbounds{
        Inbound("same", "127.0.0.1", 12001),
        Inbound("same", "127.0.0.2", 12001)};
    const auto result = infra::ValidateStaticInboundSemantics(inbounds, app::RegisteredListeners);
    EXPECT_EQ(result.error, infra::StaticInboundSemanticError::DuplicateTag);
    EXPECT_EQ(result.index, 1U);
    EXPECT_EQ(result.conflicting_index, 0U);
    EXPECT_EQ(result.detail, "same");
}

namespace {
struct InboundEndpointCase {
    const char* name;
    const char* first;
    uint16_t first_port;
    const char* second;
    uint16_t second_port;
    bool conflicts;
};
class InboundEndpointSemantics : public testing::TestWithParam<InboundEndpointCase> {};
}  // namespace

TEST_P(InboundEndpointSemantics, DetectsOverlapIndependentlyOfDeclarationOrder) {
    const auto& test = GetParam();
    for (bool reverse : {false, true}) {
        SCOPED_TRACE(reverse);
        std::vector inbounds{
            Inbound("first", test.first, test.first_port),
            Inbound("second", test.second, test.second_port)};
        if (reverse) std::swap(inbounds[0], inbounds[1]);
        const auto result = infra::ValidateStaticInboundSemantics(inbounds, app::RegisteredListeners);
        if (test.conflicts) {
            EXPECT_EQ(result.error, infra::StaticInboundSemanticError::DuplicateEndpoint);
            EXPECT_EQ(result.index, 1U);
            EXPECT_EQ(result.conflicting_index, 0U);
        } else {
            EXPECT_TRUE(result.Ok());
        }
    }
}

INSTANTIATE_TEST_SUITE_P(
    ListenBoundaries, InboundEndpointSemantics,
    testing::Values(
        InboundEndpointCase{"SameAddress", "127.0.0.1", 12001, "127.0.0.1", 12001, true},
        InboundEndpointCase{"AutoAndWildcard", "auto", 12001, "0.0.0.0", 12001, true},
        InboundEndpointCase{"AutoAndSpecific", "auto", 12001, "127.0.0.1", 12001, true},
        InboundEndpointCase{"WildcardAndSpecific", "0.0.0.0", 12001, "127.0.0.1", 12001, true},
        InboundEndpointCase{"DistinctAddresses", "127.0.0.1", 12001, "127.0.0.2", 12001, false},
        InboundEndpointCase{"Ipv6OnlyAndIpv4", "::", 12001, "127.0.0.1", 12001, false},
        InboundEndpointCase{"DistinctPorts", "auto", 12002, "127.0.0.1", 12001, false}),
    [](const testing::TestParamInfo<InboundEndpointCase>& test) { return test.param.name; });

TEST(ConfigSemantics, AllowsTcpAndQuicCoexistenceOnSamePortWhileRejectingUdpOverlap) {
    auto vless_tcp = Inbound("vless-tcp", "0.0.0.0", 443);
    vless_tcp.protocol = "vless";
    auto hy2_quic = Inbound("hy2-quic", "0.0.0.0", 443);
    hy2_quic.protocol = "hysteria2";
    const std::vector coexist{vless_tcp, hy2_quic};
    EXPECT_TRUE(infra::ValidateStaticInboundSemantics(coexist, app::RegisteredListeners).Ok());

    auto ss_both = Inbound("ss-both", "0.0.0.0", 443);
    ss_both.protocol = "shadowsocks";
    const std::vector udp_conflict{hy2_quic, ss_both};
    const auto conflict_result = infra::ValidateStaticInboundSemantics(udp_conflict, app::RegisteredListeners);
    EXPECT_EQ(conflict_result.error, infra::StaticInboundSemanticError::DuplicateEndpoint);
    EXPECT_EQ(conflict_result.index, 1U);
    EXPECT_EQ(conflict_result.conflicting_index, 0U);
}

TEST(ConfigSemantics, PanelTagsDistinguishPanelAndNodeIdentity) {
    const auto first = common::BuildPanelNodeTag("same-panel", 1, "vmess", 12001);
    EXPECT_NE(first, common::BuildPanelNodeTag("same-panel", 2, "vmess", 12001));
    EXPECT_NE(first, common::BuildPanelNodeTag("other-panel", 1, "vmess", 12001));
}

TEST(ConfigSemantics, StaticInboundCannotClaimPanelNamespace) {
    auto inbound = Inbound("first", "127.0.0.1", 12001);
    inbound.tags[0] = common::BuildPanelNodeTag("same-panel", 1, "vmess", 12001);
    const std::vector inbounds{inbound};
    const auto result = infra::ValidateStaticInboundSemantics(inbounds, app::RegisteredListeners);
    EXPECT_EQ(result.error, infra::StaticInboundSemanticError::ReservedTag);
    EXPECT_EQ(result.detail, inbound.tags[0]);
}

TEST(ConfigSemantics, StaticOutboundCannotClaimPanelNamespace) {
    auto outbound = Outbound("direct");
    outbound.tag = common::BuildPanelNodeTag("same-panel", 1, "vmess", 12001);
    const std::vector outbounds{outbound};
    const auto result = infra::ValidateOutboundSelectionSemantics(outbounds, {}, {});
    EXPECT_EQ(result.error, infra::ConfigSemanticError::ReservedOutboundTag);
    EXPECT_EQ(result.tag, outbound.tag);
}

TEST(ConfigSemantics, ResolvesBothForcedAndFallbackTagsCaseSensitively) {
    const std::vector outbounds{Outbound("direct"), Outbound("Proxy")};
    const auto inbound = [](const infra::value& outbound) {
        return infra::StaticInboundConfig::FromJson(
            {{"protocol", "vmess"}, {"port", 12001}, {"outbound", outbound},
             {"settings", infra::object{{"clients", infra::array{}}}}});
    };
    const std::vector valid{inbound("Proxy"), inbound(infra::object{{"fallback", "Proxy"}}),
                            inbound(infra::object{})};
    EXPECT_TRUE(infra::ValidateOutboundSelectionSemantics(outbounds, {}, valid).Ok());
    for (const auto& missing : {inbound("proxy"), inbound(infra::object{{"fallback", "proxy"}})}) {
        const std::vector inbounds{valid.front(), missing};
        const auto result = infra::ValidateOutboundSelectionSemantics(outbounds, {}, inbounds);
        EXPECT_EQ(result.error, infra::ConfigSemanticError::UnknownStaticInboundOutboundTag);
        EXPECT_EQ(result.index, 1U);
        EXPECT_EQ(result.tag, "proxy");
    }
}

TEST(ConfigSemantics, RejectsEmptyOrAmbiguousStaticOutboundDeclarations) {
    for (const auto fields : {R"({"outbound":""})", R"({"outbound":{"fallback":""}})",
                              R"({"outbound":{"fallback":false}})", R"({"outbound":null})",
                              R"({"outbound":true})", R"({"outbound":[]})",
                              R"({"outbound":{"tag":"direct"}})", R"({"outboundTag":"direct"})",
                              R"({"routingEnabled":true})", R"({"outbound":"direct","routing":true})"}) {
        auto source = infra::parse(fields);
        source.as_object()["protocol"] = "vmess";
        source.as_object()["port"] = 12001;
        source.as_object()["settings"] = infra::object{{"clients", infra::array{}}};
        EXPECT_THROW(infra::StaticInboundConfig::FromJson(source.as_object()),
                     std::invalid_argument) << fields;
    }
}

TEST(ConfigSemantics, BlockQuicDefaultsToAutoAndHonorsExplicitModes) {
    using Mode = common::QuicBlockMode;
    const auto parse = [](std::string_view json) {
        return infra::ParseConfig(infra::parse(json).as_object());
    };
    const auto expect_mode = [&](std::string_view json, Mode expected) {
        const auto config = parse(json);
        ASSERT_TRUE(config) << json;
        EXPECT_EQ(config->block_quic, expected) << json;
    };
    expect_mode("{}", Mode::Auto);
    expect_mode(R"({"blockQuic":"AuTo"})", Mode::Auto);
    expect_mode(R"({"blockQuic":"ON"})", Mode::On);
    expect_mode(R"({"blockQuic":"off"})", Mode::Off);
    for (auto invalid : {R"({"blockQuic":true})", R"({"blockQuic":false})", R"({"BLOCKquic":"on"})",
                         R"({"blockQuic":1})", R"({"blockQuic":"true"})", R"({"blockQuic":null})",
                         R"({"blockQuic":"other"})", R"({"blockQuic":""})", R"({"blockQuic":[]})"}) {
        EXPECT_FALSE(parse(invalid)) << invalid;
    }
}

TEST(ConfigSemantics, NormalizesEnumeratedValuesButRequiresExactCamelCaseKeys) {
    const auto source = infra::parse(R"({
        "log":{"logLevel":"WARNING"},"timeouts":{"connIdle":17},
        "limits":{"maxConnectionsPerIp":9},"dns":{"minTtl":2,"maxTtl":8}
    })");
    const auto config = infra::ParseConfig(source.as_object());
    ASSERT_TRUE(config);
    EXPECT_EQ(config->log.level, infra::LogLevel::WARN);
    EXPECT_EQ(config->timeouts.IdleTimeout(), std::chrono::seconds(17));
    EXPECT_EQ(config->limits.max_connections_per_ip, 9U);
    EXPECT_EQ(config->dns.min_ttl, 2U);
    EXPECT_EQ(config->dns.max_ttl, 8U);
}

TEST(ConfigSemantics, RejectsUnknownKeysAndAliasesAtEachSchemaBoundary) {
    for (const auto text : {
             R"({"worker":64})", R"({"workers":1,"Workers":2})",
             R"({"log":{"loglevel":"info"}})", R"({"log":{"logLevel":"warn"}})",
             R"({"timeouts":{"connIdel":17}})", R"({"timeouts":{"idle":17}})",
             R"({"dns":{"cacheSzie":64}})", R"({"dns":{"minTTL":60}})",
             R"({"dns":{"maxTTL":3600}})", R"({"limits":{"maxConnectionsPerIP":1}})",
             R"({"limits":{"ipBan":{"enable":true}}})",
             R"({"panels":[{"api_host":"https://panel.example"}]})",
             R"({"panels":[{"nodes":[{"nodeIds":[1],"nodeType":"vmess","proxy_protocol":"auto"}]}]})",
             R"({"inbounds":[{"port":1080,"protocol":"vmess","settings":{"client":[],"clients":[]}}]})",
             R"({"outbounds":[{"tag":"direct","protocol":"freedom","unknown":1}]})",
             R"({"routing":{"domainstrategy":"AsIs"}})",
             R"({"routing":{"rules":[{"type":"field","network":"tcp","outboundTag":"direct"}]}})"}) {
        EXPECT_FALSE(infra::ParseConfig(infra::parse(text).as_object())) << text;
    }
}

TEST(ConfigSemantics, StreamBlocksMustMatchTransportAndSecurity) {
    for (const auto text : {
             R"({"network":""})", R"({"network":"websocket"})", R"({"network":"raw"})",
             R"({"network":"tcp","wsSettings":{}})", R"({"network":"ws","grpcSettings":{}})",
             R"({"security":"none","tlsSettings":{}})", R"({"security":"tls","realitySettings":{}})",
             R"({"network":"xhttp","xhttpSettings":{"mode":""}})",
             R"({"network":"xhttp","xhttpSettings":{"extra":{"noGrpcHeader":true}}})",
             R"({"network":"ws","wsSettings":{"headers":{"Host":"example.com","host":"example.com"}}})",
             R"({"network":"ws","wsSettings":{"headers":{"X-Test":"one","x-test":"two"}}})"}) {
        EXPECT_THROW((void)infra::ParseStreamSettings(
                         infra::parse(text).as_object(), transport::StreamEndpointRole::Outbound),
                     std::invalid_argument) << text;
    }
}

TEST(ConfigSemantics, DownloadEndpointKeysOnlyApplyInsideDownloadSettings) {
    const auto ordinary = infra::parse(R"({"network":"xhttp","address":"example.com","port":443})");
    EXPECT_THROW((void)infra::ParseStreamSettings(
                     ordinary.as_object(), transport::StreamEndpointRole::Outbound),
                 std::invalid_argument);
    const auto split = infra::parse(
        R"({"network":"xhttp","xhttpSettings":{"mode":"stream-up","downloadSettings":{
            "address":"example.com","port":443,"network":"xhttp",
            "xhttpSettings":{"path":"/download","mode":"stream-up"}}}})");
    const auto settings = infra::ParseStreamSettings(split.as_object(), transport::StreamEndpointRole::Outbound);
    const auto& download = settings.XHttp().download_settings;
    ASSERT_TRUE(download);
    EXPECT_EQ(download->address, "example.com");
    EXPECT_EQ(download->port, 443);
    ASSERT_TRUE(download->stream_settings.IsXHttp());
    EXPECT_EQ(download->stream_settings.XHttp().normalized_path, "/download/");
}

TEST(ConfigSemantics, InboundTlsRequiresExactlyOneExplicitIdentity) {
    for (const auto text : {
             R"({"security":"tls"})", R"({"security":"tls","tlsSettings":{}})",
             R"({"security":"tls","tlsSettings":{"selfSigned":false}})",
             R"({"security":"tls","tlsSettings":{"selfSigned":"true"}})",
             R"({"security":"tls","tlsSettings":{"selfSigned":true,"allowInsecure":false}})",
             R"({"security":"tls","tlsSettings":{"selfSigned":true,"caFile":""}})",
             R"({"security":"tls","tlsSettings":{"certFile":"cert.pem"}})",
             R"({"security":"tls","tlsSettings":{"selfSigned":true,"keyFile":"key.pem","certFile":"cert.pem"}})"}) {
        EXPECT_THROW((void)infra::ParseStreamSettings(
                         infra::parse(text).as_object(), transport::StreamEndpointRole::Inbound),
                     std::invalid_argument) << text;
    }
    EXPECT_THROW((void)infra::ParseStreamSettings(
                     infra::parse(R"({"security":"tls","tlsSettings":{"selfSigned":false}})").as_object(),
                     transport::StreamEndpointRole::Outbound),
                 std::invalid_argument);
    for (const auto protocol : {"hysteria", "hysteria2"}) {
        SCOPED_TRACE(protocol);
        infra::object inbound{{"protocol", protocol}, {"port", 443},
                              {"settings", infra::parse(R"({"clients":[{"password":"secret"}]})")}};
        EXPECT_THROW(infra::StaticInboundConfig::FromJson(inbound), std::invalid_argument);
        inbound["streamSettings"] = infra::parse(R"({"security":"TLS","tlsSettings":{"selfSigned":true}})");
        const auto parsed = infra::StaticInboundConfig::FromJson(inbound);
        EXPECT_TRUE(parsed.stream_settings.Tls().self_signed);
    }
}

TEST(ConfigSemantics, RequiresClientArrayAndSeparatesServerIdentityFromUserPasswords) {
    for (const auto text : {
             R"({"port":443,"protocol":"vmess"})",
             R"({"port":443,"protocol":"vmess","settings":{}})",
             R"({"port":443,"protocol":"vless","settings":{"clients":null}})",
             R"({"port":443,"protocol":"trojan","settings":{"clients":{"password":"secret"}}})",
             R"({"port":443,"protocol":"anytls","settings":{"clients":["secret"]}})",
             R"({"port":443,"protocol":"shadowsocks","settings":{"password":"secret","clients":[]}})"}) {
        EXPECT_THROW(infra::StaticInboundConfig::FromJson(infra::parse(text).as_object()),
                     std::invalid_argument) << text;
    }
    const auto source = infra::parse(R"({
        "port":8388,"protocol":"Shadowsocks","settings":{
            "method":"2022-BLAKE3-AES-128-GCM","serverKey":"AAECAwQFBgcICQoLDA0ODw==",
            "clients":[{"password":"EBESExQVFhcYGRobHB0eHw==","email":"User@Example"}]}
    })");
    const auto parsed = infra::StaticInboundConfig::FromJson(source.as_object());
    const auto& settings = std::get<infra::ShadowsocksInboundSpec>(parsed.settings);
    EXPECT_EQ(settings.method, "2022-blake3-aes-128-gcm");
    EXPECT_EQ(settings.server_key, "AAECAwQFBgcICQoLDA0ODw==");
    ASSERT_EQ(parsed.users.size(), 1U);
    EXPECT_EQ(parsed.users.front().credential, "EBESExQVFhcYGRobHB0eHw==");
    EXPECT_EQ(parsed.users.front().email, "User@Example");
}

namespace {
struct StaticClientFieldCase {
    const char* name;
    const char* protocol;
    const char* credential_field;
    const char* invalid_field;
};
class StaticClientSchema : public testing::TestWithParam<StaticClientFieldCase> {};
}  // namespace

TEST_P(StaticClientSchema, RejectsForeignCredentialFields) {
    const auto& test = GetParam();
    auto source = infra::parse(R"({"port":443,"settings":{"clients":[{}]}})");
    source.as_object()["protocol"] = test.protocol;
    auto& client = source.as_object().at("settings").as_object()
        .at("clients").as_array()[0].as_object();
    constexpr const char* credential = "b831381d-6324-4d53-ad4f-8cda48b30811";
    client[test.credential_field] = credential;
    const auto normalized = infra::StaticInboundConfig::FromJson(source.as_object());
    ASSERT_EQ(normalized.users.size(), 1U);
    EXPECT_EQ(normalized.users.front().credential, credential);
    client[test.invalid_field] = "other-credential";
    EXPECT_THROW(infra::StaticInboundConfig::FromJson(source.as_object()), std::invalid_argument);
}

INSTANTIATE_TEST_SUITE_P(
    CredentialBoundaries, StaticClientSchema,
    testing::Values(
        StaticClientFieldCase{"VmessFlow", "vmess", "id", "flow"},
        StaticClientFieldCase{"VmessAlterId", "vmess", "id", "alterId"},
        StaticClientFieldCase{"TrojanId", "trojan", "password", "id"},
        StaticClientFieldCase{"ShadowsocksKey", "shadowsocks", "password", "key"},
        StaticClientFieldCase{"VlessPassword", "vless", "id", "password"},
        StaticClientFieldCase{"AnytlsId", "anytls", "password", "id"}),
    [](const testing::TestParamInfo<StaticClientFieldCase>& test) { return test.param.name; });

namespace {

class ConfigFiles {
public:
    ConfigFiles() {
        auto pattern = (std::filesystem::temp_directory_path() / "cnode_config_XXXXXX").string();
        if (!::mkdtemp(pattern.data())) throw std::runtime_error("cannot create config test directory");
        root_ = std::move(pattern);
    }
    ConfigFiles(const ConfigFiles&) = delete;
    ConfigFiles& operator=(const ConfigFiles&) = delete;
    ~ConfigFiles() {
        std::error_code ignored;
        std::filesystem::remove_all(root_, ignored);
    }

    [[nodiscard]] std::filesystem::path Path(std::string_view name) const { return root_ / name; }

    std::filesystem::path Write(std::string_view name, std::string_view contents) const {
        const auto path = Path(name);
        std::ofstream file;
        file.exceptions(std::ios::failbit | std::ios::badbit);
        file.open(path, std::ios::binary);
        file << contents;
        file.close();
        return path;
    }

private:
    std::filesystem::path root_;
};

std::string ReadExampleFile(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("failed to open example config: " + path.string());
    }
    std::ostringstream buffer;
    buffer << input.rdbuf();
    return buffer.str();
}

void ReplaceAll(std::string& text, std::string_view from, std::string_view to) {
    size_t pos = 0;
    while ((pos = text.find(from, pos)) != std::string::npos) {
        text.replace(pos, from.size(), to);
        pos += to.size();
    }
}
}  // namespace

TEST(ConfigSemantics, LoadsOnlyTheSpecifiedFileWithoutScanningSiblings) {
    const ConfigFiles files;
    const auto path = files.Write("custom.json", R"({
        "workers":1,"dns":{"servers":["127.0.0.1"]},
        "inbounds":[{"protocol":"vmess","port":12001,"settings":{
            "clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}}]
    })");
    for (const auto name : {"config.json", "inbounds.json", "outbounds.json", "routing.json"}) {
        files.Write(name, "{");
    }
    const auto config = infra::LoadConfig(path);
    ASSERT_TRUE(config);
    EXPECT_EQ(config->config_dir, path.parent_path());
    ASSERT_EQ(config->static_inbounds.size(), 1U);
    EXPECT_EQ(config->static_inbounds.front().port, 12001);
    EXPECT_TRUE(infra::ValidateGlobalConfig(*config));
    EXPECT_FALSE(infra::LoadConfig(path.parent_path()));
    EXPECT_FALSE(infra::LoadConfig(path.parent_path() / "missing.json"));
    for (const auto raw : {"[]", "null", "{", R"({"workers":1,"workers":2})"}) {
        EXPECT_FALSE(infra::LoadConfig(files.Write("config.json", raw))) << raw;
    }
}

TEST(ConfigSemantics, MergesInlineAndExplicitFragmentsBeforeResolvingReferences) {
    const ConfigFiles files;
    const auto path = files.Write("config.json", R"({
        "workers":1,"dns":{"servers":["127.0.0.1"]},"includes":["z.json","a.json"],
        "outbounds":[{"tag":"Main","protocol":"freedom"}],
        "inbounds":[{"protocol":"vmess","port":12001,"outbound":{"fallback":"Later"},
            "settings":{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}}]
    })");
    files.Write("z.json", R"({
        "panels":[{"name":"MainPanel","apiHost":"https://panel.example","key":"key",
                   "nodes":[{"nodeType":"vmess","nodeIds":[1]}]}],
        "inbounds":[{"protocol":"trojan","port":12002,"outbound":"Main",
                     "settings":{"clients":[{"password":"secret"}]}}],
        "outbounds":[{"tag":"First","protocol":"freedom"}],
        "routing":{"rules":[{"network":"tcp","outboundTag":"Later"}]}
    })");
    files.Write("a.json", R"({"outbounds":[{"tag":"Later","protocol":"blackhole"}]})");
    const auto config = infra::LoadConfig(path);
    ASSERT_TRUE(config);
    EXPECT_TRUE(infra::ValidateGlobalConfig(*config));
    ASSERT_EQ(config->static_inbounds.size(), 2U);
    EXPECT_EQ(config->static_inbounds[0].port, 12001);
    EXPECT_EQ(config->static_inbounds[1].port, 12002);
    ASSERT_EQ(config->panels.size(), 1U);
    EXPECT_EQ(config->panels.front().name, "MainPanel");
    ASSERT_EQ(config->routing.rules.size(), 1U);
    EXPECT_EQ(config->routing.rules.front().outbound_tag, "Later");
    const auto find = [&](std::string_view tag) {
        return std::ranges::find(config->outbounds, tag, &infra::OutboundSourceConfig::tag);
    };
    EXPECT_LT(find("Main"), find("First"));
    EXPECT_LT(find("First"), find("Later"));
    EXPECT_NE(find("Later"), config->outbounds.end());
    EXPECT_NE(find("direct"), config->outbounds.end());
    EXPECT_NE(find("blackhole"), config->outbounds.end());
}

TEST(ConfigSemantics, RejectsDuplicateRemoteNodeAcrossMainAndIncludedPanels) {
    const ConfigFiles files;
    const auto path = files.Write("config.json", R"({
        "workers":1,"dns":{"servers":["127.0.0.1"]},"includes":["panels.json"],
        "panels":[{"name":"First","apiHost":"https://panel.example","key":"one",
                   "nodes":[{"nodeType":"vmess","nodeIds":[1,2]}]}]
    })");
    files.Write("panels.json", R"({"panels":[
        {"name":"Second","apiHost":"https://PANEL.example:443/","key":"two",
         "nodes":[{"nodeType":"vless","nodeIds":[1]},{"nodeType":"VMESS","nodeIds":[2]}]}
    ]})");
    const auto config = infra::LoadConfig(path);
    ASSERT_TRUE(config);
    ASSERT_EQ(config->panels.size(), 2U);
    EXPECT_FALSE(infra::ValidateGlobalConfig(*config));
}

TEST(ConfigSemantics, RejectsMalformedMissingOrRepeatedIncludes) {
    const ConfigFiles files;
    files.Write("part.json", R"({"outbounds":[]})");
    for (const auto text : {
             R"({"includes":"part.json"})", R"({"includes":[""]})",
             R"({"includes":["part.json",null]})", R"({"includes":["part.json\u0000bad"]})",
             R"({"includes":["absent.json"]})", R"({"includes":["./config.json"]})",
             R"({"includes":["part.json","./part.json"]})"}) {
        EXPECT_FALSE(infra::LoadConfig(files.Write("config.json", text))) << text;
    }
}

TEST(ConfigSemantics, IncludeIdentityFollowsTheOpenedFileNotItsSpelling) {
    const ConfigFiles files;
    const auto part = files.Write("part.json", R"({"inbounds":[]})");
    std::filesystem::create_hard_link(part, files.Path("hard.json"));
    std::filesystem::create_symlink(part, files.Path("link.json"));
    ASSERT_EQ(::mkfifo(files.Path("pipe").c_str(), 0600), 0);
    for (const auto text : {R"({"includes":["part.json","hard.json"]})",
                            R"({"includes":["part.json","link.json"]})",
                            R"({"includes":["pipe"]})"}) {
        EXPECT_FALSE(infra::LoadConfig(files.Write("config.json", text))) << text;
    }
    EXPECT_TRUE(infra::LoadConfig(files.Write("config.json", R"({"includes":["link.json"]})")));
}

TEST(ConfigSemantics, RejectsInvalidFragmentInsteadOfPublishingPartialConfiguration) {
    const ConfigFiles files;
    const auto path = files.Write("config.json", R"({
        "workers":1,"dns":{"servers":["127.0.0.1"]},"includes":["first.json","part.json"]
    })");
    files.Write("first.json", R"({"outbounds":[{"tag":"first","protocol":"freedom"}]})");
    for (const auto text : {
             "{", "null", R"([{"tag":"direct","protocol":"freedom"}])", R"({"rules":[]})",
             R"({"outbounds":[],"outbounds":[]})", R"({"Outbounds":[]})",
             R"({"workers":1})", R"({"includes":[]})", R"({"log":{}})",
             R"({"inbounds":{}})", R"({"outbounds":[null]})", R"({"panels":[[]]})",
             R"({"routing":[]})", R"({"outbounds":[{"protocol":"freedom","settings":{"typo":"auto"}}]})"}) {
        files.Write("part.json", text);
        EXPECT_FALSE(infra::LoadConfig(path)) << text;
    }
}

TEST(ConfigSemantics, RejectsMultipleRoutingDeclarationsIncludingEmptyObjects) {
    const ConfigFiles files;
    files.Write("first.json", R"({"routing":{}})");
    files.Write("second.json", R"({"routing":{"rules":[]}})");
    for (const auto text : {R"({"routing":{},"includes":["first.json"]})",
                            R"({"includes":["first.json","second.json"]})"}) {
        EXPECT_FALSE(infra::LoadConfig(files.Write("config.json", text))) << text;
    }
}

TEST(ConfigSemantics, DefersLoadingCertificateFilesUntilMaterialPreparation) {
    const ConfigFiles files;
    auto document = infra::parse(R"({
        "workers":1,"outbounds":[{"tag":"direct","protocol":"freedom"}],
        "panels":[{"name":"Panel","key":"key","apiHost":"https://panel.example",
                   "nodes":[{"nodeType":"trojan","nodeIds":[1]}]}]
    })");
    auto& group = document.as_object().at("panels").as_array()[0].as_object()
                      .at("nodes").as_array()[0].as_object();
    group["tls"] = infra::object{{"enabled", true},
                                 {"certFile", files.Path("missing.pem").string()},
                                 {"keyFile", files.Path("missing.key").string()}};
    auto config = infra::ParseConfig(document.as_object());
    ASSERT_TRUE(config);
    ASSERT_TRUE(infra::ValidateGlobalConfig(*config));
    EXPECT_THROW(infra::PrepareTlsMaterials(*config), std::invalid_argument);
}

TEST(ConfigSemantics, OfficialExampleConfigsParseAndPassSemanticValidation) {
    const ConfigFiles files;
    const auto root = std::filesystem::path(CNODE_TEST_SOURCE_DIR);
    const auto fixtures = root / "tests/fixtures/anytls-pool";
    constexpr std::string_view kDummyRealityKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    for (const auto name : {"config.json", "inbounds.json", "outbounds.json", "routing.json"}) {
        auto text = ReadExampleFile(root / "config" / (std::string(name) + ".example"));
        ReplaceAll(text, "/opt/cnode/certs/fullchain.pem", (fixtures / "cert.pem").generic_string());
        ReplaceAll(text, "/opt/cnode/certs/privkey.pem", (fixtures / "key.pem").generic_string());
        ReplaceAll(text, "your-reality-private-key", kDummyRealityKey);
        ReplaceAll(text, "your-reality-public-key", kDummyRealityKey);
        ReplaceAll(text, "your-ss2022-server-psk-base64", "AAECAwQFBgcICQoLDA0ODw==");
        ReplaceAll(text, "your-ss2022-user-psk-base64", "EBESExQVFhcYGRobHB0eHw==");
        files.Write(name, text);
    }
    auto config = infra::LoadConfig(files.Path("config.json"));
    ASSERT_TRUE(config);
    EXPECT_FALSE(config->panels.empty());
    EXPECT_FALSE(config->routing.rules.empty());
    EXPECT_FALSE(config->static_inbounds.empty());
    EXPECT_TRUE(std::ranges::any_of(config->outbounds, [](const auto& outbound) {
        return outbound.tag == "proxy-vmess";
    }));

    EXPECT_TRUE(infra::ValidateStaticInboundSemantics(
        config->static_inbounds, app::RegisteredListeners).Ok());
    EXPECT_TRUE(infra::ValidateOutboundSelectionSemantics(
                    config->outbounds, config->routing.rules, config->static_inbounds)
                    .Ok());
    ASSERT_TRUE(infra::ValidateGlobalConfig(*config));
    infra::PrepareTlsMaterials(*config);
    const auto nodes = infra::ExpandPanelNodes(config->panels);
    EXPECT_TRUE(std::ranges::any_of(nodes, [](const auto& node) {
        return node.tls.pem && !node.tls.pem->certificate_chain.empty() && !node.tls.pem->private_key.empty();
    }));
    EXPECT_TRUE(std::ranges::any_of(config->static_inbounds, [](const auto& inbound) {
        const auto* tls = inbound.stream_settings.FindTls();
        return tls && tls->pem && !tls->pem->certificate_chain.empty() && !tls->pem->private_key.empty();
    }));
}
