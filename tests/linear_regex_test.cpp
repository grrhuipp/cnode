#include <gtest/gtest.h>

#include "common/linear_regex.hpp"

#include <chrono>
#include <string>

namespace {

using common::LinearRegex;

TEST(LinearRegex, BasicSyntaxAnchorsClassesAndQuantifiers) {
    auto r1 = LinearRegex::Compile(R"(^([a-z0-9-]+\.)*example\.com:(80|443)$)");
    ASSERT_TRUE(r1) << r1.error();
    EXPECT_TRUE(r1->Search("example.com:443"));
    EXPECT_TRUE(r1->Search("sub.api.example.com:80"));
    EXPECT_FALSE(r1->Search("example.com:8080"));
    EXPECT_FALSE(r1->Search("bad_example.com:443"));

    auto r2 = LinearRegex::Compile(R"(\b\d{1,3}(\.\d{1,3}){3}:[0-9]{2,5}\b)");
    ASSERT_TRUE(r2) << r2.error();
    EXPECT_TRUE(r2->Search("192.0.2.1:443"));
    EXPECT_FALSE(r2->Search("192.0.2:443"));

    auto r3 = LinearRegex::Compile(R"(^[^.]+\.google\.com$)", {.ignore_case = true});
    ASSERT_TRUE(r3) << r3.error();
    EXPECT_TRUE(r3->Search("WWW.GOOGLE.COM"));
    EXPECT_FALSE(r3->Search("a.b.google.com"));

    auto r4 = LinearRegex::Compile(R"((?i:BitTorrent)|(?-i:Exact))");
    ASSERT_TRUE(r4) << r4.error();
    EXPECT_TRUE(r4->Search("bittorrent-client"));
    EXPECT_TRUE(r4->Search("Exact"));
    EXPECT_FALSE(r4->Search("exact"));
}

TEST(LinearRegex, ImmuneToCatastrophicBacktrackingAndEpsilonLoops) {
    auto evil = LinearRegex::Compile(R"(^(a+)+b$)");
    ASSERT_TRUE(evil) << evil.error();
    const std::string pathological(200, 'a');
    const auto start = std::chrono::steady_clock::now();
    EXPECT_FALSE(evil->Search(pathological));
    EXPECT_TRUE(evil->Search(pathological + "b"));
    const auto elapsed = std::chrono::steady_clock::now() - start;
    EXPECT_LT(elapsed, std::chrono::milliseconds(100));

    auto eps_loop = LinearRegex::Compile(R"(((a*)*|b*)*c)");
    ASSERT_TRUE(eps_loop) << eps_loop.error();
    EXPECT_FALSE(eps_loop->Search("aaaaaaaaaaaa"));
    EXPECT_TRUE(eps_loop->Search("aaaaabbbbc"));
}

TEST(LinearRegex, RejectsMalformedAndNonRegularPatterns) {
    EXPECT_FALSE(LinearRegex::Compile("[").has_value());
    EXPECT_FALSE(LinearRegex::Compile("(").has_value());
    EXPECT_FALSE(LinearRegex::Compile(")").has_value());
    EXPECT_FALSE(LinearRegex::Compile("*abc").has_value());
    EXPECT_FALSE(LinearRegex::Compile("a{5,2}").has_value());
    EXPECT_FALSE(LinearRegex::Compile("(a)\\1").has_value());
    EXPECT_FALSE(LinearRegex::Compile("(?=foo)bar").has_value());
    EXPECT_FALSE(LinearRegex::Compile("(a{100}){50}").has_value());
}

}  // namespace
