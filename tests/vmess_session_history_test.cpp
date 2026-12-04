#include <gtest/gtest.h>

#include "proxy/vmess/session_history.hpp"

#include <chrono>

namespace {
using Clock = proxy::VmessSessionHistory::Clock;
using TimePoint = proxy::VmessSessionHistory::TimePoint;

TimePoint AtSeconds(int64_t seconds) {
    return TimePoint{std::chrono::seconds(seconds)};
}

proxy::VmessSessionHistory::SessionKey Key(uint8_t byte) {
    proxy::VmessSessionHistory::SessionKey key{};
    key.fill(byte);
    return key;
}

TEST(VmessSessionHistory, FullTableRejectsWithoutEvictingUnexpiredTuples) {
    proxy::VmessSessionHistory history(2);
    EXPECT_TRUE(history.AddIfNew(Key(1), AtSeconds(1000)));
    EXPECT_TRUE(history.AddIfNew(Key(2), AtSeconds(1001)));
    EXPECT_FALSE(history.AddIfNew(Key(3), AtSeconds(1002)));
    EXPECT_FALSE(history.AddIfNew(Key(1), AtSeconds(1002)));
    EXPECT_FALSE(history.AddIfNew(Key(2), AtSeconds(1002)));
    EXPECT_TRUE(history.AddIfNew(Key(3), AtSeconds(1000) + proxy::VmessSessionHistory::kTtl));
    EXPECT_FALSE(history.AddIfNew(Key(2), AtSeconds(1000) + proxy::VmessSessionHistory::kTtl));
    EXPECT_FALSE(history.AddIfNew(Key(3), AtSeconds(1000) + proxy::VmessSessionHistory::kTtl));
}

TEST(VmessSessionHistory, ReplayDoesNotExtendExactExpiryBoundary) {
    proxy::VmessSessionHistory history(1);
    EXPECT_TRUE(history.AddIfNew(Key(1), AtSeconds(1000)));
    EXPECT_FALSE(history.AddIfNew(
        Key(1), AtSeconds(1000) + proxy::VmessSessionHistory::kTtl - std::chrono::seconds(1)));
    EXPECT_TRUE(history.AddIfNew(Key(1), AtSeconds(1000) + proxy::VmessSessionHistory::kTtl));
}

TEST(VmessSessionHistory, ZeroCapacityNeverAccepts) {
    proxy::VmessSessionHistory history(0);
    EXPECT_FALSE(history.AddIfNew(Key(1), AtSeconds(1000)));
    EXPECT_FALSE(history.AddIfNew(Key(1), AtSeconds(1000) + proxy::VmessSessionHistory::kTtl));
}
}  // namespace
