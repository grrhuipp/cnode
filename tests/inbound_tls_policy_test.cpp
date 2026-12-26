#include <gtest/gtest.h>

#include "controller/node_transaction.hpp"

#include <string>

namespace {
struct TlsCase { const char* protocol; bool panel; bool node; bool enabled; };
class InboundTlsPolicy : public testing::TestWithParam<TlsCase> {};

TEST_P(InboundTlsPolicy, RequiresPanelPermissionAndProtocolTls) {
    const auto& item = GetParam();
    ::api::NodeInfo node;
    node.NodeType = item.protocol;
    node.EnableTLS = item.node;
    ::infra::PanelNodeRuntimeConfig panel;
    panel.tls.enabled = item.panel;
    panel.tls.self_signed = item.panel;
    EXPECT_EQ(::controller::ShouldEnableInboundTls(panel, node), item.enabled);
}

INSTANTIATE_TEST_SUITE_P(Protocols, InboundTlsPolicy, testing::Values(
    TlsCase{"vless", false, false, false}, TlsCase{"vless", false, true, false},
    TlsCase{"vless", true, false, false}, TlsCase{"vless", true, true, true},
    TlsCase{"anytls", false, false, false}, TlsCase{"anytls", true, false, true},
    TlsCase{"trojan", false, false, false}, TlsCase{"trojan", true, false, true},
    TlsCase{"hysteria", true, false, true}, TlsCase{"hysteria2", true, false, true}),
    [](const testing::TestParamInfo<TlsCase>& test) {
        const auto& item = test.param;
        return std::string(item.protocol) + (item.panel ? "_panelOn" : "_panelOff") +
               (item.node ? "_nodeOn" : "_nodeOff");
    });
}  // namespace
