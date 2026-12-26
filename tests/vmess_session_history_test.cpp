#include <gtest/gtest.h>

#include "proxy/vmess/body.hpp"
#include "proxy/vmess/session_history.hpp"
#include "worker_coordinator_fixture.hpp"

#include <asio/co_spawn.hpp>
#include <asio/use_future.hpp>
#include <array>
#include <chrono>
#include <stdexcept>

namespace {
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

TEST(VmessSessionHistory, UnpreparedExecutorCannotCreateAnIndependentHistory) {
    net::io_context io;
    app::UserStore::VmessCredential user{};
    std::array<uint8_t, 16> key{}, iv{};
    auto result = net::co_spawn(io, proxy::RegisterSessionIfNew(user, key, iv), net::use_future);
    io.run();
    EXPECT_THROW((void)result.get(), std::logic_error);
}

TEST(VmessSessionHistory, ReplayIsSharedAcrossWorkersButIsolatedAcrossMeshes) {
    ReplayWorkerPair pair;
    pair.Start();
    app::UserStore::VmessCredential user{};
    std::array<uint8_t, 16> key{}, iv{};
    auto first = net::co_spawn(pair.first, proxy::RegisterSessionIfNew(user, key, iv), net::use_future);
    auto second = net::co_spawn(pair.second, proxy::RegisterSessionIfNew(user, key, iv), net::use_future);
    EXPECT_NE(first.get(), second.get());

    net::io_context single;
    std::array contexts{&single};
    app::InstallWorkerExtensions(contexts);
    auto run = [&]() -> net::awaitable<void> {
        EXPECT_TRUE(co_await proxy::RegisterSessionIfNew(user, key, iv));
        EXPECT_FALSE(co_await proxy::RegisterSessionIfNew(user, key, iv));
        co_await ReplayWorkerPair::Stop(single);
        try {
            (void)co_await proxy::RegisterSessionIfNew(user, key, iv);
            ADD_FAILURE() << "closed VMess admission succeeded";
        } catch (const IoSystemError& error) {
            EXPECT_EQ(error.code(), net::error::operation_aborted);
        }
    };
    auto done = net::co_spawn(single, run(), net::use_future);
    single.run();
    done.get();

    auto admit = [&] {
        return net::co_spawn(pair.second, proxy::RegisterSessionIfNew(user, key, iv),
                             net::use_future).get();
    };
    EXPECT_FALSE(admit());
    ++iv.back();
    EXPECT_TRUE(admit());
    ++key.back();
    EXPECT_TRUE(admit());
    ++user.uuid_bytes.back();
    EXPECT_TRUE(admit());
    EXPECT_FALSE(admit());
}
}  // namespace
