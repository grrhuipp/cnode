#include <gtest/gtest.h>

#include "infra/config.hpp"
#include "infra/json.hpp"
#include "proxy/uot_version.hpp"
#include <optional>
#include <stdexcept>
#include <string_view>

namespace {

std::optional<proxy::UotVersion> Parse(std::string_view fields) {
    auto source = infra::parse(fields);
    source.as_object()["address"] = "example.com";
    source.as_object()["password"] = "secret";
    return std::get<infra::ShadowsocksSettings>(
        infra::ParseOutboundSettings("shadowsocks", source.as_object())).uot_version;
}

TEST(SsOutboundUot, ExplicitVersionsAreNormalized) {
    using Version = proxy::UotVersion;
    EXPECT_EQ(Parse(R"({"uot":"v1"})"), Version::V1);
    EXPECT_EQ(Parse(R"({"uot":"V2"})"), Version::V2);
    EXPECT_FALSE(Parse(R"({"uot":"Off"})"));
    EXPECT_FALSE(Parse("{}"));
}

TEST(SsOutboundUot, InvalidOrAmbiguousPoliciesAreRejected) {
    for (const auto body : {
        R"({"uot":true})", R"({"uot":false})", R"({"uot":null})",
        R"({"uot":""})", R"({"uot":"v3"})", R"({"UOT":"v1"})",
        R"({"uot":"v1","uotVersion":1})", R"({"uot":{"version":1}})",
        R"({"uot":{"enabled":true,"version":2}})", R"({"uot":{"enabled":false}})",
        R"({"uot":true,"uotVersion":3})", R"({"uot":"true"})",
        R"({"uot":{"enabled":true,"version":3}})",
        R"({"uot":{"enabled":1,"version":2}})", R"({"uotVersion":2})",
        R"({"uot":1})", R"({"uot":false,"uotVersion":2})",
        R"({"uot":{"enabled":false,"version":2}})",
        R"({"uot":{"version":1},"uotVersion":1})"}) {
        SCOPED_TRACE(body);
        EXPECT_THROW(Parse(body), std::invalid_argument);
    }
}

}  // namespace
