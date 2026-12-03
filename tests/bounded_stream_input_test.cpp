#include <gtest/gtest.h>

#include "common/bounded_stream_input.hpp"

#include <asio/co_spawn.hpp>
#include <asio/detached.hpp>

#include <cstring>
#include <span>
#include <string>
#include <string_view>

namespace {

common::MultiBuffer MakeBuffer(std::string_view text) {
    common::MultiBuffer mb;
    EXPECT_TRUE(mb.AppendSpan(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(text.data()), text.size())));
    return mb;
}

std::string ToString(const common::MultiBuffer& mb) {
    std::string out(mb.byte_size(), '\0');
    (void)mb.CopyPrefixTo(std::span<uint8_t>(reinterpret_cast<uint8_t*>(out.data()), out.size()));
    return out;
}

TEST(BoundedStreamInput, CoalescesWithinLimitAndAppliesBackpressure) {
    net::io_context io;
    common::BoundedStreamInput pipe(io.get_executor(), 8);

    auto a = MakeBuffer("1234");
    auto b = MakeBuffer("5678");
    auto c = MakeBuffer("90");
    EXPECT_TRUE(pipe.TryPush(a));
    EXPECT_TRUE(pipe.TryPush(b));
    EXPECT_FALSE(pipe.TryPush(c));
    EXPECT_EQ(pipe.QueuedBytes(), 8u);

    bool slow_done = false;
    net::co_spawn(io, [&]() -> net::awaitable<void> {
        co_await pipe.PushSlow(std::move(c));
        pipe.CloseEof();
        slow_done = true;
    }, net::detached);

    io.poll();
    EXPECT_FALSE(slow_done);

    common::MultiBuffer first;
    ASSERT_TRUE(pipe.TryRead(first));
    EXPECT_EQ(ToString(first), "12345678");

    std::string second_text;
    bool eof_seen = false;
    net::co_spawn(io, [&]() -> net::awaitable<void> {
        auto second = co_await pipe.Read();
        EXPECT_TRUE(second.has_value());
        if (second) second_text = ToString(*second);
        auto eof = co_await pipe.Read();
        EXPECT_TRUE(eof.has_value());
        if (eof) eof_seen = eof->empty();
    }, net::detached);

    io.run();
    EXPECT_TRUE(slow_done);
    EXPECT_EQ(second_text, "90");
    EXPECT_TRUE(eof_seen);
}

TEST(BoundedStreamInput, AbortAfterEofDropsUnreadBytesAndFirstErrorWins) {
    net::io_context io;
    common::BoundedStreamInput pipe(io.get_executor(), 16);

    auto data = MakeBuffer("hello");
    EXPECT_TRUE(pipe.TryPush(data));
    pipe.CloseEof();
    EXPECT_TRUE(pipe.HasQueued());

    EXPECT_TRUE(pipe.Abort(common::ErrorCode::TIMEOUT));
    EXPECT_FALSE(pipe.Abort(common::ErrorCode::CANCELLED));
    EXPECT_FALSE(pipe.HasQueued());
    EXPECT_EQ(pipe.Error(), common::ErrorCode::TIMEOUT);

    common::ErrorCode read_err = common::ErrorCode::OK;
    net::co_spawn(io, [&]() -> net::awaitable<void> {
        auto res = co_await pipe.Read();
        EXPECT_FALSE(res.has_value());
        if (!res) read_err = res.error();
    }, net::detached);

    io.run();
    EXPECT_EQ(read_err, common::ErrorCode::TIMEOUT);
}

}  // namespace
