#include <gtest/gtest.h>

#include "common/defaults.hpp"
#include "common/hash.hpp"
#include "proxy/shadowsocks/ss_salt_pool.hpp"
#include "worker_coordinator_fixture.hpp"
#include <asio/bind_cancellation_slot.hpp>
#include <asio/cancellation_signal.hpp>
#include <asio/co_spawn.hpp>
#include <asio/post.hpp>
#include <asio/use_future.hpp>

#include <array>
#include <chrono>
#include <future>
#include <stdexcept>

namespace {
using Admission = proxy::Ss2022SaltAdmission;
using Clock = proxy::Ss2022SaltPool::Clock;

proxy::KeyBytes Salt(uint8_t byte, uint8_t size = 16) {
    proxy::KeyBytes salt;
    salt.size = size;
    salt.bytes.fill(byte);
    return salt;
}

TEST(Ss2022SaltPool, KeysContainFullSaltAndLength) {
    proxy::Ss2022SaltPool pool;
    const auto now = Clock::time_point{};
    auto short_salt = Salt(7);
    auto long_salt = Salt(7, 32);
    EXPECT_EQ(pool.Admit(short_salt.span(), now), Admission::Accepted);
    EXPECT_EQ(pool.Admit(long_salt.span(), now), Admission::Accepted);
    EXPECT_EQ(pool.Admit(short_salt.span(), now), Admission::Replayed);
    EXPECT_EQ(pool.Admit(long_salt.span(), now), Admission::Replayed);
    long_salt.bytes.back() ^= 1;
    EXPECT_EQ(pool.Admit(long_salt.span(), now), Admission::Accepted);
    EXPECT_EQ(pool.Size(), 3u);
}

TEST(Ss2022SaltPool, RetainsUntilExactSixtyFiveSecondBoundaryWithoutRefreshingReplay) {
    proxy::Ss2022SaltPool pool;
    const auto now = Clock::time_point{};
    const auto salt = Salt(1);
    EXPECT_EQ(pool.Admit(salt.span(), now), Admission::Accepted);
    EXPECT_EQ(pool.Admit(salt.span(), now + proxy::Ss2022SaltPool::kRetention -
        std::chrono::nanoseconds(1)), Admission::Replayed);
    EXPECT_EQ(pool.Admit(salt.span(), now + proxy::Ss2022SaltPool::kRetention), Admission::Accepted);
    EXPECT_EQ(pool.Size(), 1u);
}

TEST(Ss2022SaltPool, FullTableRejectsNewSaltWithoutEvictingUnexpiredEntries) {
    proxy::Ss2022SaltPool pool(2);
    const auto now = Clock::time_point{};
    const auto first = Salt(1), second = Salt(2, 32), third = Salt(3);
    EXPECT_EQ(pool.Admit(first.span(), now), Admission::Accepted);
    EXPECT_EQ(pool.Admit(second.span(), now + std::chrono::seconds(1)), Admission::Accepted);
    EXPECT_EQ(pool.Admit(third.span(), now + std::chrono::seconds(2)), Admission::Limited);
    EXPECT_EQ(pool.Admit(first.span(), now + std::chrono::seconds(2)), Admission::Replayed);
    EXPECT_EQ(pool.Admit(second.span(), now + std::chrono::seconds(2)), Admission::Replayed);
    EXPECT_EQ(pool.Size(), 2u);
    EXPECT_EQ(pool.Admit(third.span(), now + proxy::Ss2022SaltPool::kRetention), Admission::Accepted);
    EXPECT_EQ(pool.Admit(second.span(), now + proxy::Ss2022SaltPool::kRetention), Admission::Replayed);
    EXPECT_EQ(pool.Size(), 2u);
}

TEST(Ss2022SaltPool, InvalidLengthsAndZeroCapacityFailClosed) {
    proxy::Ss2022SaltPool pool;
    const std::array<uint8_t, 33> bytes{};
    for (const auto size : {0u, 15u, 17u, 31u, 33u}) {
        EXPECT_EQ(pool.Admit(std::span(bytes).first(size), Clock::time_point{}), Admission::Limited);
    }
    EXPECT_EQ(pool.Size(), 0u);
    proxy::Ss2022SaltPool empty(0);
    EXPECT_EQ(empty.Admit(Salt(1).span(), Clock::time_point{}), Admission::Limited);
}

TEST(Ss2022SaltPool, AllocationFailureRejectsWithoutForgettingAcceptedSalt) {
    proxy::Ss2022SaltPool pool(4);
    const auto first = Salt(1), second = Salt(2);
    const auto now = Clock::time_point{};
    ASSERT_EQ(pool.Admit(first.span(), now), Admission::Accepted);
    common::ScopedOperatorNewProcessFault fault_guard;
    const auto failures = common::rejected_process_allocations;
    common::reject_next_process_allocation = true;
    const auto result = pool.Admit(second.span(), now);
    common::reject_next_process_allocation = false;
    EXPECT_EQ(result, Admission::Limited);
    EXPECT_EQ(common::rejected_process_allocations, failures + 1);
    EXPECT_EQ(pool.Size(), 1u);
    EXPECT_EQ(pool.Admit(first.span(), now), Admission::Replayed);
    EXPECT_EQ(pool.Admit(second.span(), now), Admission::Accepted);
}

TEST(Ss2022SaltPool, UnpreparedExecutorCannotCreateAnIndependentHistory) {
    net::io_context io;
    auto result = net::co_spawn(io, proxy::AdmitSs2022RequestSalt(Salt(1)), net::use_future);
    io.run();
    EXPECT_THROW((void)result.get(), std::logic_error);
}

class SaltWorkers : public testing::Test {
protected:
    ReplayWorkerPair pair;

    static size_t Owner(const proxy::KeyBytes& salt) {
        return common::ProcessSipHash24(salt.span()) % 2;
    }

    static Admission Admit(net::io_context& worker, const proxy::KeyBytes& salt) {
        return net::co_spawn(worker, proxy::AdmitSs2022RequestSalt(salt), net::use_future).get();
    }
};

TEST_F(SaltWorkers, TwoExplicitWorkerReactorsShareOneAuthoritativePool) {
    pair.Start();
    const auto salt = Salt(9, 32);
    EXPECT_EQ(Admit(pair.first, salt), Admission::Accepted);
    EXPECT_EQ(Admit(pair.second, salt), Admission::Replayed);
    EXPECT_EQ(Admit(pair.first, salt), Admission::Replayed);
    EXPECT_EQ(Admit(pair.second, Salt(10)), Admission::Accepted);
}

TEST_F(SaltWorkers, MailboxCapacityAndClosedAdmissionFailClosedAndJoin) {
    // Three distinct salts guarantee two assigned to the same Worker, even
    // though the process hash seed is random.
    auto held = Salt(4), salt = Salt(5);
    if (Owner(held) != Owner(salt)) {
        const auto third = Salt(6);
        if (Owner(third) == Owner(held)) salt = third;
        else held = third;
    }
    auto& sender = *pair.workers[1 - Owner(salt)];
    std::array<std::future<Admission>, common::kWorkerMailboxCapacity> pending;
    for (auto& result : pending) {
        result = net::co_spawn(sender, proxy::AdmitSs2022RequestSalt(held), net::use_future);
    }
    sender.poll();
    auto limited = net::co_spawn(sender, proxy::AdmitSs2022RequestSalt(salt), net::use_future);
    sender.poll();

    pair.Start();
    EXPECT_EQ(limited.get(), Admission::Limited);
    size_t accepted = 0;
    for (auto& result : pending) {
        const auto outcome = result.get();
        EXPECT_NE(outcome, Admission::Limited);
        accepted += outcome == Admission::Accepted;
    }
    EXPECT_EQ(accepted, 1u);
    EXPECT_EQ(Admit(sender, salt), Admission::Accepted);
    pair.RequestStop(Owner(salt)).get();
    for (auto* worker : pair.workers) {
        try {
            (void)Admit(*worker, salt);
            ADD_FAILURE() << "closed salt admission succeeded";
        } catch (const IoSystemError& error) {
            EXPECT_EQ(error.code(), net::error::operation_aborted);
        }
    }
}

TEST_F(SaltWorkers, ShutdownDrainsAcceptedCallsBeforeReleasingHistory) {
    const auto salt = Salt(12);
    auto& sender = *pair.workers[1 - Owner(salt)];
    // Queue the stop first, but let the sender reserve its mailbox slot
    // before the owner's event loop can close admission.
    const auto& joined = pair.RequestStop(Owner(salt));
    auto admitted = net::co_spawn(sender, proxy::AdmitSs2022RequestSalt(salt), net::use_future);
    sender.poll();
    pair.Start();
    joined.get();
    EXPECT_EQ(admitted.get(), Admission::Accepted);
}

TEST_F(SaltWorkers, CancellationJoinsAcceptedOwnerWorkBeforeReturning) {
    const auto salt = Salt(11);
    auto& sender = *pair.workers[1 - Owner(salt)];
    net::cancellation_signal cancellation;
    auto admitted = net::co_spawn(sender, proxy::AdmitSs2022RequestSalt(salt),
        net::bind_cancellation_slot(cancellation.slot(), net::use_future));
    sender.poll();
    net::post(sender, [&cancellation] { cancellation.emit(net::cancellation_type::all); });
    sender.poll();
    EXPECT_EQ(admitted.wait_for(std::chrono::seconds::zero()), std::future_status::timeout);
    pair.Start();
    EXPECT_EQ(admitted.get(), Admission::Accepted);
    EXPECT_EQ(Admit(*pair.workers[Owner(salt)], salt), Admission::Replayed);
}

}  // namespace
