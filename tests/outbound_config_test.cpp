#include <gtest/gtest.h>

#include "infra/config.hpp"
#include "infra/json.hpp"
#include "proxy/vmess_security.hpp"
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>

namespace {

static_assert(std::is_aggregate_v<infra::FreedomSettings>);
static_assert(std::is_aggregate_v<infra::BlackholeSettings>);
static_assert(std::is_aggregate_v<infra::ShadowsocksSettings>);
static_assert(std::is_aggregate_v<infra::TrojanSettings>);
static_assert(std::is_aggregate_v<infra::VlessSettings>);
static_assert(std::is_aggregate_v<infra::VmessSettings>);
static_assert(std::is_aggregate_v<infra::AnyTlsSettings>);

infra::OutboundSettings Parse(std::string_view protocol, std::string_view body) {
    const auto source = infra::parse(body);
    return infra::ParseOutboundSettings(protocol, source.as_object());
}

TEST(OutboundConfig, VlessCustomIdMapsToDocumentedUuid) {
    const auto custom = std::get<infra::VlessSettings>(Parse("vless",
        R"({"address":"example.com","id":"我爱🍉老师1314","encryption":"none"})"));
    const auto uuid = std::get<infra::VlessSettings>(Parse("vless",
        R"({"address":"example.com","id":"5783a3e7-e373-51cd-8642-c83782b807c5","encryption":"none"})"));
    EXPECT_EQ(custom.id, uuid.id);
}

TEST(OutboundConfig, PacketEncodingsRemainDistinct) {
    struct Case { std::string_view spelling; infra::PacketEncoding encoding; };
    for (const auto& test : {
        Case{"none", infra::PacketEncoding::None},
        Case{"packetaddr", infra::PacketEncoding::PacketAddr},
        Case{"XUDP", infra::PacketEncoding::Xudp}}) {
        const auto settings = std::get<infra::VlessSettings>(Parse("vless",
            std::string(R"({"address":"example.com","id":"custom","packetEncoding":")") +
            std::string(test.spelling) + R"("})"));
        EXPECT_EQ(settings.packet_encoding, test.encoding);
    }
    for (const auto encoding : {"", "raw", "packet", "packet-addr"}) {
        EXPECT_THROW(Parse("vless", std::string(R"({"address":"example.com","id":"custom","packetEncoding":")") +
                           encoding + R"("})"), std::invalid_argument);
    }
}

TEST(OutboundConfig, OnlyFlatEndpointsAndProtocolSpecificCredentialsAreAccepted) {
    for (const auto body : {
        R"({"vnext":[{"address":"example.com","users":[{"id":"custom"}]}]})",
        R"({"address":"other.example","id":"valid","vnext":[{"address":"example.com","users":[{"id":"custom"}]}]})",
        R"({"address":"example.com","users":[{"id":"custom"}]})",
        R"({"address":"example.com","uuid":"custom"})"}) {
        SCOPED_TRACE(body);
        EXPECT_THROW(Parse("vless", body), std::invalid_argument);
    }
    EXPECT_THROW(Parse("shadowsocks", R"({"address":"example.com","key":"secret"})"),
                 std::invalid_argument);
    for (const auto protocol : {"trojan", "shadowsocks", "anytls"}) {
        SCOPED_TRACE(protocol);
        EXPECT_THROW(Parse(protocol,
            R"({"servers":[{"address":"example.com","port":443,"password":"secret"}]})"),
            std::invalid_argument);
        EXPECT_THROW(Parse(protocol,
            R"({"address":"example.com","port":443,"password":"other","servers":[{"address":"example.com","port":443,"password":"secret"}]})"),
            std::invalid_argument);
    }
}

TEST(OutboundConfig, VmessRejectsAlterIdAndNestedUsersEvenWhenZero) {
    for (const auto body : {
        R"({"address":"example.com","id":"b831381d-6324-4d53-ad4f-8cda48b30811","alterId":0})",
        R"({"address":"example.com","id":"b831381d-6324-4d53-ad4f-8cda48b30811","alterId":1})",
        R"({"vnext":[{"address":"example.com","port":443,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","alterId":0}]}]})"}) {
        SCOPED_TRACE(body);
        EXPECT_THROW(Parse("vmess", body), std::invalid_argument);
    }
}

TEST(OutboundConfig, VmessUsesItsOwnSecurityNamesAndRetainsImplementedModes) {
    struct Case { std::string_view spelling; proxy::VmessSecurity security; };
    for (const auto& test : {
        Case{"AuTo", proxy::VmessSecurity::AES_128_GCM},
        Case{"AES-128-GCM", proxy::VmessSecurity::AES_128_GCM},
        Case{"chacha20-poly1305", proxy::VmessSecurity::CHACHA20_POLY1305},
        Case{"none", proxy::VmessSecurity::NONE}, Case{"zero", proxy::VmessSecurity::ZERO}}) {
        const auto settings = std::get<infra::VmessSettings>(Parse("vmess",
            std::string(R"({"address":"example.com","id":"b831381d-6324-4d53-ad4f-8cda48b30811","security":")") +
            std::string(test.spelling) + R"("})"));
        EXPECT_EQ(settings.security, test.security);
    }
    EXPECT_THROW(Parse("vmess",
        R"({"address":"example.com","id":"b831381d-6324-4d53-ad4f-8cda48b30811","security":"chacha20-ietf-poly1305"})"),
        std::invalid_argument);
    EXPECT_THROW(Parse("vmess",
        R"({"address":"example.com","id":"b831381d-6324-4d53-ad4f-8cda48b30811","security":""})"),
        std::invalid_argument);
}

struct UnknownKeySettings { const char* protocol; const char* field; const char* body; };
class UnknownOutboundSettings : public testing::TestWithParam<UnknownKeySettings> {};
TEST_P(UnknownOutboundSettings, RejectsUnknownKeysAtEverySchemaLayer) {
    const auto& test = GetParam();
    try {
        (void)Parse(test.protocol, test.body);
        FAIL() << "Accepted unknown field " << test.field;
    } catch (const std::invalid_argument& error) {
        const auto diagnostic = std::string("unknown field '") + test.field + "'";
        EXPECT_NE(std::string_view(error.what()).find(diagnostic), std::string_view::npos) << error.what();
    }
}
INSTANTIATE_TEST_SUITE_P(LocalSchema, UnknownOutboundSettings, testing::Values(
    UnknownKeySettings{"freedom", "domainStratgey", R"({"domainStratgey":"UseIP"})"},
    UnknownKeySettings{"blackhole", "status", R"({"response":{"type":"http","status":403}})"},
    UnknownKeySettings{"blackhole", "unknown", R"({"unknown":true})"},
    UnknownKeySettings{"anytls", "unknown", R"({"address":"example.com","port":443,"password":"secret","unknown":true})"},
    UnknownKeySettings{"trojan", "unknown", R"({"address":"example.com","password":"secret","unknown":true})"},
    UnknownKeySettings{"trojan", "serverName", R"({"address":"example.com","password":"secret","serverName":"example.com"})"},
    UnknownKeySettings{"trojan", "allowInsecure", R"({"address":"example.com","password":"secret","allowInsecure":false})"},
    UnknownKeySettings{"shadowsocks", "unknown", R"({"address":"example.com","password":"secret","unknown":true})"},
    UnknownKeySettings{"vless", "packetencoding", R"({"address":"example.com","id":"custom","packetencoding":"none"})"},
    UnknownKeySettings{"vmess", "unknown", R"({"address":"example.com","id":"b831381d-6324-4d53-ad4f-8cda48b30811","unknown":true})"}),
    [](const testing::TestParamInfo<UnknownKeySettings>& test) {
        return std::string(test.param.protocol) + "_" + test.param.field;
    });

TEST(OutboundConfig, EndpointValidationRejectsWrongTypesAndAmbiguousArrays) {
    for (const auto body : {
        R"({"address":"example.com","port":"443","password":"secret"})",
        R"({"address":"example.com","port":0,"password":"secret"})",
        R"({"address":"example.com:443","password":"secret"})",
        R"({"servers":null})", R"({"servers":[]})", R"({"servers":[null]})",
        R"({"servers":[{"address":"one.example","password":"secret"},{"address":"two.example","password":"secret"}]})"}) {
        EXPECT_THROW(Parse("trojan", body), std::invalid_argument);
    }
}

TEST(OutboundConfig, TrojanUsesStreamTlsAndValidatesNamesEvenWhenInsecure) {
    auto source = infra::parse(R"({
        "protocol":"TrOjAn","tag":"Proxy",
        "settings":{"address":"127.0.0.1","port":8443,"password":"MiXeD"},
        "streamSettings":{"security":"TLS","tlsSettings":{
            "serverName":"ORIGIN.Example","allowInsecure":true,"alpn":["h2"]}}
    })");
    const auto outbound = infra::OutboundSourceConfig::FromJson(source.as_object());
    EXPECT_EQ(outbound.tag, "Proxy");
    EXPECT_EQ(outbound.protocol, "trojan");
    const auto& settings = std::get<infra::TrojanSettings>(outbound.settings);
    EXPECT_EQ(settings.password, "MiXeD");
    EXPECT_EQ(settings.server.port, 8443);
    ASSERT_TRUE(outbound.stream_settings.IsTls());
    const auto& tls = outbound.stream_settings.Tls();
    EXPECT_EQ(tls.server_name, "origin.example");
    EXPECT_TRUE(tls.allow_insecure);
    ASSERT_EQ(tls.alpn.size(), 1U);
    EXPECT_EQ(tls.alpn.front(), "h2");
    auto& name = source.as_object().at("streamSettings").as_object()
                     .at("tlsSettings").as_object().at("serverName");
    for (const auto invalid : {"bad/name", "example.com:443", "[::1]"}) {
        name = invalid;
        EXPECT_THROW(infra::OutboundSourceConfig::FromJson(source.as_object()),
                     std::invalid_argument) << invalid;
    }
}

TEST(OutboundConfig, FreedomOnlyAcceptsHandlerLevelBinding) {
    const auto valid = infra::parse(R"({"protocol":"freedom","sendThrough":"AUTO"})");
    const auto outbound = infra::OutboundSourceConfig::FromJson(valid.as_object());
    ASSERT_TRUE(outbound.send_through);
    EXPECT_EQ(outbound.send_through->GetMode(), transport::OutboundBind::Mode::Auto);
    for (const auto body : {R"({"protocol":"freedom","settings":{"sendThrough":"auto"}})",
                            R"({"protocol":"freedom","sendThroughStrategy":"ip_hash"})",
                            R"({"protocol":"freedom","sendthrough":"auto"})"}) {
        EXPECT_THROW(infra::OutboundSourceConfig::FromJson(infra::parse(body).as_object()),
                     std::invalid_argument) << body;
    }
}

}  // namespace
