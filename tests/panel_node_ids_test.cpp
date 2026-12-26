#include <gtest/gtest.h>

#include "infra/config.hpp"
#include "infra/json.hpp"

#include <algorithm>
#include <chrono>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <utility>

TEST(PanelNodeIds, AcceptsPositiveIdsThroughIntMaximum) {
    const auto ids = ::infra::PanelNodeIds::Parse(::infra::array{
        int64_t{1}, uint64_t{static_cast<uint64_t>(std::numeric_limits<int>::max())}});
    EXPECT_FALSE(ids.Empty());
    EXPECT_EQ(ids.Front(), 1);
    ASSERT_EQ(ids.Values().size(), 2);
    EXPECT_EQ(ids.Values()[1], std::numeric_limits<int>::max());
}

TEST(PanelNodeIds, AcceptsSingleElementArray) {
    const auto ids = infra::PanelNodeIds::Parse(infra::array{7});
    ASSERT_EQ(ids.Values().size(), 1);
    EXPECT_EQ(ids.Front(), 7);
}

namespace {
class InvalidPanelNodeIds : public ::testing::TestWithParam<int> {};
TEST_P(InvalidPanelNodeIds, RejectsInvalidNodeSelection) {
    ::infra::value value;
    switch (GetParam()) {
    case 0: value = ::infra::array{}; break;
    case 1: value = int64_t{1}; break;
    case 2: value = ::infra::array{int64_t{-1}}; break;
    case 3: value = ::infra::array{int64_t{0}}; break;
    case 4: value = ::infra::array{uint64_t{static_cast<uint64_t>(std::numeric_limits<int>::max()) + 1}}; break;
    case 5: value = ::infra::array{int64_t{1}, "2"}; break;
    case 6: value = ::infra::array{int64_t{1}, int64_t{1}}; break;
    }
    EXPECT_THROW(static_cast<void>(::infra::PanelNodeIds::Parse(value)), std::invalid_argument);
}
INSTANTIATE_TEST_SUITE_P(ConfigurationErrors, InvalidPanelNodeIds,
    ::testing::Values(0, 1, 2, 3, 4, 5, 6), ([](const ::testing::TestParamInfo<int>& info) {
        constexpr const char* names[]{"Empty", "NotArray", "Negative", "Zero", "Overflow", "MixedTypes", "Duplicate"};
        return names[info.param];
    }));
}  // namespace

namespace {

infra::object Panel(std::string_view name, std::string_view host) {
    return {{"name", name}, {"apiHost", host}, {"key", "PanelKey"},
            {"nodes", infra::array{infra::object{{"nodeType", "vmess"}, {"nodeIds", infra::array{7, 8}}}}}};
}

bool ValidPanels(const infra::array& panels) {
    const auto config = infra::ParseConfig({
        {"workers", 1}, {"panels", panels},
        {"outbounds", infra::array{infra::object{{"tag", "direct"}, {"protocol", "freedom"}}}}});
    return config && infra::ValidateGlobalConfig(*config);
}

TEST(PanelNodeIds, ExpandsGroupsWithoutLeakingOverridesAcrossSiblings) {
    const auto root = infra::parse(R"({
        "workers":1,"outbounds":[{"tag":"direct","protocol":"freedom"}],
        "panels":[{
            "name":"PanelA","type":"v2BOARD","apiHost":"https://panel.example/Prefix",
            "key":"CaseSensitive","requestTimeout":17,
            "listenIp":"127.0.0.1","sendThrough":"192.0.2.9",
            "enableDns":true,"dnsType":"UseIPv6","proxyProtocol":"ON",
            "tls":{"enabled":true,"selfSigned":true},
            "nodes":[
                {"nodeType":"VMess","nodeIds":[7,8],"listenIp":"::1",
                 "sendThrough":["2001:db8::/64"],"sendThroughStrategy":"IP_HASH",
                 "enableDns":false,"dnsType":"ForceIPv4","proxyProtocol":"off",
                 "tls":{"enabled":false}},
                {"nodeType":"HyStErIa2","nodeIds":[9]}
            ]
        }]
    })");
    const auto config = infra::ParseConfig(root.as_object());
    ASSERT_TRUE(config);
    ASSERT_TRUE(infra::ValidateGlobalConfig(*config));
    const auto nodes = infra::ExpandPanelNodes(config->panels);
    ASSERT_EQ(nodes.size(), 3U);
    for (int id : {7, 8, 9}) {
        SCOPED_TRACE(id);
        const auto node = std::ranges::find(nodes, id, &infra::PanelNodeRuntimeConfig::node_id);
        ASSERT_NE(node, nodes.end());
        EXPECT_EQ(node->panel_name, "PanelA");
        EXPECT_EQ(node->api_host, "https://panel.example/Prefix");
        EXPECT_EQ(node->key, "CaseSensitive");
        EXPECT_EQ(node->request_timeout, std::chrono::seconds(17));
        if (id == 9) {
            EXPECT_EQ(node->node_type, "hysteria2");
            EXPECT_EQ(node->listen_ip, *transport::InboundListen::Parse("127.0.0.1"));
            EXPECT_EQ(node->send_through.ExplicitAddress(), net::ip::make_address("192.0.2.9"));
            EXPECT_TRUE(node->enable_dns);
            EXPECT_EQ(node->dns_type, proxy::DomainStrategy::UseIPv6);
            EXPECT_EQ(node->proxy_protocol, transport::ProxyProtocolMode::On);
            EXPECT_TRUE(node->tls.enabled);
            EXPECT_TRUE(node->tls.self_signed);
        } else {
            EXPECT_EQ(node->node_type, "vmess");
            EXPECT_EQ(node->listen_ip, *transport::InboundListen::Parse("::1"));
            EXPECT_EQ(node->send_through.GetMode(), transport::OutboundBind::Mode::Ordered);
            EXPECT_TRUE(node->send_through.PrefersIPv6());
            EXPECT_FALSE(node->enable_dns);
            EXPECT_EQ(node->dns_type, proxy::DomainStrategy::ForceIPv4);
            EXPECT_EQ(node->proxy_protocol, transport::ProxyProtocolMode::Off);
            EXPECT_FALSE(node->tls.enabled);
            EXPECT_FALSE(node->tls.self_signed);
        }
    }
}

TEST(PanelNodeIds, DuplicateIdentityUsesEveryIdAndGroupAcrossNormalizedOrigins) {
    for (const auto& [first, second] : {
             std::pair{"HTTPS://Panel.Example/Api/", "https://panel.example:443/Api"},
             std::pair{"http://[2001:db8::1]/", "http://[2001:0db8:0:0:0:0:0:1]:80"}}) {
        SCOPED_TRACE(first);
        auto panel = Panel("One", first);
        auto other = Panel("Two", second);
        other["key"] = "DifferentKey";
        other["nodes"] = infra::parse(R"([
            {"nodeType":"vless","nodeIds":[8]},
            {"nodeType":"VMESS","nodeIds":[10,8]}
        ])");
        EXPECT_FALSE(ValidPanels({panel, other}));
        other["apiHost"] = "https://panel.example/Other";
        EXPECT_TRUE(ValidPanels({panel, other}));
        other["name"] = "One";
        EXPECT_FALSE(ValidPanels({panel, other}));
    }
}

TEST(PanelNodeIds, RejectsDuplicateGroupsButAllowsDifferentNodeFamilies) {
    auto panel = Panel("Main", "https://panel.example");
    auto& groups = panel.at("nodes").as_array();
    groups.push_back(infra::object{{"nodeType", "vless"}, {"nodeIds", infra::array{8}}});
    EXPECT_TRUE(ValidPanels({panel}));
    groups[1].as_object()["nodeType"] = "VMess";
    EXPECT_FALSE(ValidPanels({panel}));

    panel["tls"] = infra::object{{"enabled", true}, {"selfSigned", true}};
    groups[0].as_object()["nodeType"] = "hysteria";
    groups[1].as_object()["nodeType"] = "hysteria2";
    EXPECT_FALSE(ValidPanels({panel}));
    groups[1].as_object()["nodeIds"] = infra::array{9};
    EXPECT_TRUE(ValidPanels({panel}));
}

TEST(PanelNodeIds, HysteriaRequiresEffectiveTlsInEachGroup) {
    for (const auto protocol : {"hysteria", "hysteria2"}) {
        SCOPED_TRACE(protocol);
        auto panel = Panel("Main", "https://panel.example");
        auto& groups = panel.at("nodes").as_array();
        groups.push_back(infra::object{{"nodeType", protocol}, {"nodeIds", infra::array{10}}});
        EXPECT_FALSE(ValidPanels({panel}));
        panel["tls"] = infra::object{{"enabled", true}, {"selfSigned", true}};
        EXPECT_TRUE(ValidPanels({panel}));
        groups[1].as_object()["tls"] = infra::object{{"enabled", false}};
        EXPECT_FALSE(ValidPanels({panel}));
    }
}

TEST(PanelNodeIds, RejectsIncompleteOrAmbiguousTlsAtEitherLevel) {
    for (const auto tls : {R"({"enabled":true})", R"({"enabled":true,"certFile":"cert.pem"})",
                           R"({"enabled":false,"selfSigned":true})",
                           R"({"enabled":false,"keyFile":"key.pem","certFile":"cert.pem"})",
                           R"({"enabled":true,"selfSigned":true,"keyFile":"key.pem","certFile":"cert.pem"})",
                           R"({"enabled":true,"selfsigned":true})"}) {
        SCOPED_TRACE(tls);
        auto outer = Panel("Main", "https://panel.example");
        auto group = outer;
        outer["tls"] = infra::parse(tls);
        group.at("nodes").as_array()[0].as_object()["tls"] = infra::parse(tls);
        EXPECT_FALSE(ValidPanels({outer}));
        EXPECT_FALSE(ValidPanels({group}));
    }
}

TEST(PanelNodeIds, RequiresCanonicalNodeGroupsAndBoundedRequestTimeout) {
    auto panel = Panel("Main", "https://panel.example");
    for (int seconds : {0, 1, 3600, 3601}) {
        panel["requestTimeout"] = seconds;
        EXPECT_EQ(ValidPanels({panel}), seconds == 1 || seconds == 3600) << seconds;
    }
    panel["requestTimeout"] = 1;
    for (const auto text : {"[]", "null", "{}", "[null]", R"([{"nodeType":"vmess"}])",
                            R"([{"nodeIds":[1]}])", R"([{"nodeType":"invalid","nodeIds":[1]}])",
                            R"([{"nodeType":"vmess","nodeIDs":[1]}])",
                            R"([{"nodeType":"vmess","nodeIds":[1],"requestTimeout":5}])"}) {
        panel["nodes"] = infra::parse(text);
        EXPECT_FALSE(ValidPanels({panel})) << text;
    }
    const auto flat = infra::parse(R"([{"name":"Main","apiHost":"https://panel.example",
        "key":"PanelKey","nodeType":"vmess","nodeIds":[7]}])");
    EXPECT_FALSE(ValidPanels(flat.as_array()));
}

}  // namespace
