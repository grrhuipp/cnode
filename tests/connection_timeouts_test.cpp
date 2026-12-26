#include <gtest/gtest.h>
#include "infra/config.hpp"
#include "infra/json.hpp"
#include "transport/connection_timeouts.hpp"
#include <chrono>
#include <memory>

namespace {
using namespace std::chrono_literals;
struct Owner {
    int calls = 0;
    ::common::ErrorCode reason = ::common::ErrorCode::OK;
    void OnTimeout(::common::ErrorCode error) noexcept { ++calls; reason = error; }
};
using Timeouts = ::transport::ConnectionTimeouts<Owner>;

TEST(ConnectionTimeouts, ConfigurationRequiresPositiveIntegralBudgetsForEveryPhase) {
    auto root = infra::parse(R"({
        "workers":1,"outbounds":[{"tag":"direct","protocol":"freedom"}],
        "timeouts":{"handshake":1,"dial":2,"write":3,"connIdle":4,"uplinkOnly":5,"downlinkOnly":6}
    })");
    const auto parsed = infra::ParseConfig(root.as_object());
    ASSERT_TRUE(parsed);
    ASSERT_TRUE(infra::ValidateGlobalConfig(*parsed));
    EXPECT_EQ(parsed->timeouts.HandshakeTimeout(), 1s);
    EXPECT_EQ(parsed->timeouts.DialTimeout(), 2s);
    EXPECT_EQ(parsed->timeouts.WriteTimeout(), 3s);
    EXPECT_EQ(parsed->timeouts.IdleTimeout(), 4s);
    EXPECT_EQ(parsed->timeouts.UplinkOnlyTimeout(), 5s);
    EXPECT_EQ(parsed->timeouts.DownlinkOnlyTimeout(), 6s);
    auto& fields = root.as_object().at("timeouts").as_object();
    for (auto& [key, value] : fields) {
        SCOPED_TRACE(key);
        value = 0;
        const auto zero = infra::ParseConfig(root.as_object());
        EXPECT_FALSE(zero && infra::ValidateGlobalConfig(*zero));
        value = 4294967296ULL;
        EXPECT_FALSE(infra::ParseConfig(root.as_object()));
        value = 1.5;
        EXPECT_FALSE(infra::ParseConfig(root.as_object()));
        value = 1;
    }
}

TEST(ConnectionTimeouts, ActivityArmsIdleTimeoutAfterCompletedWrite) {
    ::net::io_context io;
    Owner owner;
    Timeouts timeouts(io, owner);
    timeouts.SetIdleTimeout(1s);
    timeouts.BeginWrite();
    timeouts.EndWrite();
    timeouts.TouchActivity();
    io.run_for(1100ms);
    EXPECT_EQ(owner.calls, 1);
    EXPECT_EQ(owner.reason, ::common::ErrorCode::CANCELLED);
    EXPECT_TRUE(timeouts.ConsumeIdleTimeout());
    EXPECT_FALSE(timeouts.ConsumeWriteTimeout());
}

TEST(ConnectionTimeouts, WriteTimeoutSurvivesPhaseReplacementAndClear) {
    ::net::io_context io;
    Owner owner;
    Timeouts timeouts(io, owner);
    auto old = timeouts.StartPhaseDeadline(1s);
    auto current = timeouts.StartPhaseDeadline(2s);
    EXPECT_TRUE(old);
    EXPECT_TRUE(current);
    EXPECT_FALSE(old.Expired());
    EXPECT_FALSE(current.Expired());
    timeouts.ClearPhaseDeadline();
    EXPECT_FALSE(current.Expired());
    EXPECT_FALSE(timeouts.ConsumePhaseDeadline());
    timeouts.SetWriteTimeout(1s);
    timeouts.BeginWrite();
    auto later_phase = timeouts.StartPhaseDeadline(2s);
    io.run_for(1100ms);
    EXPECT_EQ(owner.calls, 1);
    EXPECT_TRUE(later_phase);
    EXPECT_FALSE(later_phase.Expired());
    EXPECT_TRUE(timeouts.ConsumeWriteTimeout());
    EXPECT_FALSE(timeouts.ConsumePhaseDeadline());
}

TEST(ConnectionTimeouts, StopAndClearInvalidateExpiredPhase) {
    ::net::io_context io;
    Owner owner;
    Timeouts timeouts(io, owner);
    auto phase = timeouts.StartPhaseDeadline(1s);
    io.run_for(1100ms);
    EXPECT_EQ(owner.calls, 1);
    EXPECT_TRUE(timeouts.ConsumePhaseDeadline());
    timeouts.Stop();
    timeouts.ClearPhaseDeadline();
    EXPECT_FALSE(phase.Expired());
    EXPECT_FALSE(timeouts.ConsumePhaseDeadline());
}

TEST(ConnectionTimeouts, DestructionCancelsMaximumDeadlineBeforeOwnerDestruction) {
    ::net::io_context io;
    auto owner = std::make_unique<Owner>();
    auto timeouts = std::make_unique<Timeouts>(io, *owner);
    timeouts->SetIdleTimeout(std::chrono::seconds::max());
    timeouts->BeginRead();
    timeouts.reset();
    io.run_for(10ms);
    EXPECT_EQ(owner->calls, 0);
    owner.reset();
    io.restart();
    io.run_for(10ms);
}

TEST(ConnectionTimeouts, ActivityDoesNotExtendPhaseDeadline) {
    ::net::io_context io;
    Owner owner;
    Timeouts timeouts(io, owner);
    timeouts.SetIdleTimeout(1s);
    auto phase = timeouts.StartPhaseDeadline(1s);
    io.run_for(600ms);
    EXPECT_EQ(owner.calls, 0);
    timeouts.TouchActivity();
    io.restart();
    io.run_for(600ms);
    EXPECT_EQ(owner.calls, 1);
    EXPECT_TRUE(phase.Expired());
    EXPECT_TRUE(timeouts.ConsumePhaseDeadline());
    EXPECT_FALSE(timeouts.ConsumeIdleTimeout());
}
} // namespace
