#include <gtest/gtest.h>

#include "common/hash.hpp"
#include "transport/xhttp_session.hpp"
#include <array>
#include <cstdlib>
#include <unordered_map>

TEST(XhttpPacketSessionKey, IsolatesSessionIdsAndInboundNamespaces) {
    using Key = ::transport::XHttpPacketSessionKey;
    using Map = std::unordered_map<
        Key,
        int,
        ::transport::XHttpPacketSessionKeyHash,
        ::transport::XHttpPacketSessionKeyEq>;
    Map sessions;

    Key first{.session_id = "shared-session", .session_namespace = "inbound-a"};
    Key second{.session_id = "second-session", .session_namespace = "inbound-a"};
    Key other_namespace{.session_id = "shared-session", .session_namespace = "inbound-b"};
    sessions.emplace(std::move(first), 1);
    sessions.emplace(std::move(second), 2);
    sessions.emplace(std::move(other_namespace), 3);

    const auto first_it = sessions.find(::transport::XHttpPacketSessionKeyRef{
        "shared-session", "inbound-a"});
    const auto second_it = sessions.find(::transport::XHttpPacketSessionKeyRef{
        "second-session", "inbound-a"});
    const auto other_it = sessions.find(::transport::XHttpPacketSessionKeyRef{
        "shared-session", "inbound-b"});
    ASSERT_EQ(sessions.size(), 3u);
    ASSERT_NE(first_it, sessions.end());
    ASSERT_NE(second_it, sessions.end());
    ASSERT_NE(other_it, sessions.end());
    EXPECT_EQ(first_it->second, 1);
    EXPECT_EQ(second_it->second, 2);
    EXPECT_EQ(other_it->second, 3);

    const ::transport::XHttpPacketSessionKeyHash hasher{};
    EXPECT_EQ(hasher(::transport::XHttpPacketSessionKey{"shared-session", "inbound-a"}),
              hasher(::transport::XHttpPacketSessionKeyRef{"shared-session", "inbound-a"}));
    EXPECT_NE(hasher(::transport::XHttpPacketSessionKeyRef{"ab", "c"}),
              hasher(::transport::XHttpPacketSessionKeyRef{"a", "bc"}));

    const std::array<uint8_t, 8> sample{1, 2, 3, 4, 5, 6, 7, 8};
    EXPECT_EQ(::common::ProcessSipHash24(sample), ::common::ProcessSipHash24(sample));
    const std::array<uint8_t, 8> flipped{1, 2, 3, 4, 5, 6, 7, 9};
    EXPECT_NE(::common::ProcessSipHash24(sample), ::common::ProcessSipHash24(flipped));
}
