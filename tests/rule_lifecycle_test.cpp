#include <gtest/gtest.h>

#include "common/rule.hpp"
#include "common/session.hpp"

#include <memory>
#include <regex>
#include <string_view>
#include <vector>

namespace {

::common::DetectRulePolicy::RuleListPtr MakeRules(
    std::initializer_list<::common::DetectRule> rules) {
    return std::make_shared<const ::common::DetectRulePolicy::RuleList>(rules);
}

}  // namespace
class RuleLifecycle : public testing::Test {
protected:
    void SetUp() override {
        context.inbound.tag = tag;
        context.inbound.user_id = 42;
        context.inbound.user_email = "alice@example.com";
        context.outbound.target = ::common::TargetAddress("blocked.example", 443);
        policy.Prepare(tag, MakeRules({::common::DetectRule{
            .Pattern = ::common::LinearRegex::CompileOrThrow("blocked\\.example"),
        }}));
        policy.Finish(true);
    }
    static constexpr std::string_view tag = "panel|vmess|443";
    ::common::DetectRulePolicy policy;
    ::common::Context context;
};

TEST_F(RuleLifecycle, MatchesTargetOnlyForAuthenticatedInboundIdentity) {
    EXPECT_TRUE(policy.Blocked(context));
    context.outbound.target = ::common::TargetAddress("allowed.example", 443);
    EXPECT_FALSE(policy.Blocked(context));
    context.outbound.target = ::common::TargetAddress("blocked.example", 443);
    context.inbound.user_id = 0;
    EXPECT_FALSE(policy.Blocked(context));
    context.inbound.user_id = 42;
    context.inbound.tag = "another-node";
    EXPECT_FALSE(policy.Blocked(context));
}

TEST_F(RuleLifecycle, ReplacementAndRemovalStayPrivateUntilCommit) {
    EXPECT_TRUE(policy.Blocked(context));
    policy.Prepare(tag, MakeRules({::common::DetectRule{
        .Pattern = ::common::LinearRegex::CompileOrThrow("replacement\\.example"),
    }}));
    EXPECT_TRUE(policy.Blocked(context));
    EXPECT_FALSE(policy.Blocked(context, true));
    policy.Finish(true);
    EXPECT_FALSE(policy.Blocked(context));
    context.outbound.target = ::common::TargetAddress("replacement.example", 443);
    EXPECT_TRUE(policy.Blocked(context));
    policy.Prepare(tag, {});
    EXPECT_TRUE(policy.Blocked(context));
    policy.Finish(false);
    EXPECT_TRUE(policy.Blocked(context));
    policy.Prepare(tag, {});
    policy.Finish(true);
    EXPECT_FALSE(policy.Blocked(context));
}

TEST_F(RuleLifecycle, RouteOnlyAndOriginalTargetsCannotBypassBlocking) {
    context.outbound.target = ::common::TargetAddress("1.1.1.1", 443);
    context.outbound.route_target = ::common::TargetAddress("blocked.example", 443);
    EXPECT_TRUE(policy.Blocked(context));
    context.outbound.route_target = ::common::TargetAddress("allowed.example", 443);
    context.outbound.original_target = ::common::TargetAddress("blocked.example", 443);
    EXPECT_TRUE(policy.Blocked(context));
    context.outbound.original_target = {};
    EXPECT_FALSE(policy.Blocked(context));
}

TEST_F(RuleLifecycle, ResolvedAddressCannotBypassIpBlocking) {
    policy.Prepare(tag, MakeRules({::common::DetectRule{
        .Pattern = ::common::LinearRegex::CompileOrThrow("192\\.0\\.2\\.99"),
    }}));
    policy.Finish(true);
    context.outbound.target = ::common::TargetAddress("allowed.example", 443);
    context.outbound.target.resolved_addr = ::net::ip::make_address("192.0.2.99");
    EXPECT_TRUE(policy.Blocked(context));
    context.outbound.target.resolved_addr = std::nullopt;
    EXPECT_FALSE(policy.Blocked(context));
}
