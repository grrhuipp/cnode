#include <gtest/gtest.h>
#include "infra/config.hpp"
#include "infra/json.hpp"
#include "routing/dispatcher.hpp"
#include <stdexcept>
namespace {
class ExcludedDomain : public testing::TestWithParam<const char*> {};
TEST_P(ExcludedDomain, MatchesCaseInsensitivelyAndIgnoresRootDot) {
    ::routing::SniffConfig config;
    config.domains_excluded = {"Blocked.Example", "safe.example"};
    EXPECT_TRUE(config.IsDomainExcluded(GetParam()));
    EXPECT_FALSE(config.IsDomainExcluded("not-safe.example"));
}
INSTANTIATE_TEST_SUITE_P(Names, ExcludedDomain,
    testing::Values("blocked.example", "SAFE.EXAMPLE", "blocked.example."));
}

TEST(SniffConfig, OverridesOnlySupportedSelectedProtocols) {
    const auto source = infra::parse(R"({"port":12001,"protocol":"vmess","settings":{"clients":[]},"sniffing":{
        "destOverride":["QUIC"],"domainsExcluded":["Blocked.Example."],"routeOnly":false}})");
    const auto config = infra::StaticInboundConfig::FromJson(source.as_object()).sniffing;
    EXPECT_FALSE(config.route_only);
    EXPECT_TRUE(config.IsDomainExcluded("blocked.example"));
    EXPECT_TRUE(config.MatchesDestOverride("quic"));
    EXPECT_FALSE(config.MatchesDestOverride("tls"));
    EXPECT_EQ(::routing::SniffedProtocolBit("fakedns"), 0);
    EXPECT_FALSE(config.MatchesDestOverride("fakedns"));
}

TEST(SniffConfig, RejectsUnknownFieldsAndUnsupportedOverrides) {
    for (const auto text : {R"({"destoverride":["tls"]})", R"({"route_only":true})",
                            R"({"destOverride":["http","fakedns"]})",
                            R"({"destOverride":["fakedns+others"]})",
                            R"({"destOverride":["unknown"]})",
                            R"({"domainsExcluded":["example.org:443"]})"}) {
        const infra::object source{{"port", 12001}, {"protocol", "vmess"},
                                   {"settings", infra::object{{"clients", infra::array{}}}},
                                   {"sniffing", infra::parse(text)}};
        EXPECT_THROW(infra::StaticInboundConfig::FromJson(source), std::invalid_argument) << text;
    }
}
