#include <gtest/gtest.h>

#include "controller/node_transaction.hpp"
namespace {
using ::api::NodeInfo;

NodeInfo MakeNode() {
    NodeInfo node;
    node.NodeType = "trojan";
    node.Port = 443;
    node.TransportProtocol = "tcp";
    node.Host = "example.test";
    return node;
}

TEST(NodeConfigChanged, DetectsTransportPathAndProtocolChanges) {
    const auto current = MakeNode();
    auto changed = current;
    changed.TransportProtocol = "ws";
    EXPECT_TRUE(::controller::NodeConfigChanged(current, changed));
    changed = current;
    changed.Path = "/proxy";
    EXPECT_TRUE(::controller::NodeConfigChanged(current, changed));
    changed = current;
    changed.NodeType = "shadowsocks";
    EXPECT_TRUE(::controller::NodeConfigChanged(current, changed));
}

TEST(NodeConfigChanged, ComparesTheAdvertisedPaddingNotSnapshotAddresses) {
    auto current = MakeNode();
    current.NodeType = "anytls";
    auto changed = current;
    const auto parse = [](std::string_view text) {
        return std::make_shared<const proxy::AnyTlsPaddingScheme>(
            proxy::ParseAnyTlsPaddingScheme(text).value());
    };
    current.PaddingScheme = parse("stop=2\n1=64-65");
    EXPECT_TRUE(controller::NodeConfigChanged(current, changed));
    changed.PaddingScheme = parse("stop=2\n1=64-65");
    EXPECT_FALSE(controller::NodeConfigChanged(current, changed));
    changed.PaddingScheme = parse("stop=2\n1=65-66");
    EXPECT_TRUE(controller::NodeConfigChanged(current, changed));
}

TEST(NodeConfigChanged, ScheduleOnlyChangesDoNotReplaceInbound) {
    const auto current = MakeNode();
    auto changed = current;
    changed.PullInterval = current.PullInterval + 1;
    changed.PushInterval = current.PushInterval + 2;
    EXPECT_FALSE(::controller::NodeConfigChanged(current, changed));
}
}  // namespace
