#include <gtest/gtest.h>
#include "app/default_dispatcher.hpp"
#include "app/prepared_inbound.hpp"
#include "infra/config.hpp"
#include "infra/json.hpp"
#include <stdexcept>
#include <utility>

namespace {
template <typename Policy>
concept SelectablePolicy = requires(Policy&& policy) {
    ::app::SelectOutbound(std::forward<Policy>(policy));
};
static_assert(SelectablePolicy<::routing::OutboundSelectionPolicy&>);
static_assert(SelectablePolicy<const ::routing::OutboundSelectionPolicy&>);
static_assert(!SelectablePolicy<::routing::OutboundSelectionPolicy>);
static_assert(!SelectablePolicy<const ::routing::OutboundSelectionPolicy>);
static_assert(!SelectablePolicy<::routing::ForceOutbound>);
static_assert(!SelectablePolicy<::routing::ForceOutbound&>);
static_assert(!SelectablePolicy<::routing::RouteWithFallback>);
static_assert(!SelectablePolicy<::routing::RouteWithFallback&>);
}  // namespace

TEST(OutboundSelection, StaticOutboundShapeDeterminesWhetherRulesCanOverrideTheTag) {
    struct Case {
        const char* declaration;
        bool routed;
        const char* expected;
    };
    for (const auto& test : {
             Case{nullptr, false, "direct"}, Case{R"("Proxy")", false, "Proxy"},
             Case{"{}", true, "direct"}, Case{R"({"fallback":"Proxy"})", true, "Proxy"}}) {
        SCOPED_TRACE(test.declaration ? test.declaration : "omitted");
        auto document = infra::parse(R"({"port":12001,"protocol":"vmess",
            "settings":{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}})");
        if (test.declaration) document.as_object()["outbound"] = infra::parse(test.declaration);
        const auto prepared = app::PrepareStartupInbounds(
            {infra::StaticInboundConfig::FromJson(document.as_object())}, false);
        ASSERT_EQ(prepared.size(), 1U);
        const auto& policy = prepared.front().receiver.dispatch_policy.Outbound();
        EXPECT_EQ(app::RequiresRouting(policy), test.routed);
        EXPECT_EQ(app::SelectOutbound(policy).outbound_tag, test.expected);
        const auto match = app::SelectOutbound(
            policy, routing::RouteDecision{.outbound_tag = "blocked", .matched = true});
        EXPECT_EQ(match.outbound_tag, test.routed ? "blocked" : test.expected);
    }
}

TEST(OutboundSelection, RejectsEmptyForcedAndFallbackTags) {
    EXPECT_THROW((void)::routing::ForceOutbound(""), std::invalid_argument);
    EXPECT_THROW((void)::routing::RouteWithFallback(""), std::invalid_argument);
}

TEST(OutboundSelection, ForcedTagOverridesMatchedRoute) {
    // Selection borrows the variant's tag, not the converting policy temporary.
    const ::routing::OutboundSelectionPolicy policy = ::routing::ForceOutbound("direct");
    EXPECT_FALSE(::app::RequiresRouting(policy));
    const auto selected = ::app::SelectOutbound(
        policy, ::routing::RouteDecision{.outbound_tag = "blocked", .matched = true});
    EXPECT_EQ(selected.outbound_tag, "direct");
    EXPECT_EQ(selected.source, ::app::SelectionSource::Forced);
}

TEST(OutboundSelection, MatchedRuleOverridesFallback) {
    const ::routing::OutboundSelectionPolicy policy = ::routing::RouteWithFallback("panel-direct");
    EXPECT_TRUE(::app::RequiresRouting(policy));
    const auto selected = ::app::SelectOutbound(
        policy, ::routing::RouteDecision{.outbound_tag = "proxy", .matched = true});
    EXPECT_EQ(selected.outbound_tag, "proxy");
    EXPECT_EQ(selected.source, ::app::SelectionSource::Rule);
}

TEST(OutboundSelection, MissingRuleUsesFallback) {
    const ::routing::OutboundSelectionPolicy policy = ::routing::RouteWithFallback("panel-direct");
    const auto selected = ::app::SelectOutbound(policy);
    EXPECT_EQ(selected.outbound_tag, "panel-direct");
    EXPECT_EQ(selected.source, ::app::SelectionSource::Fallback);
}
