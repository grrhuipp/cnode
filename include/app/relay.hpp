#pragma once

#include "common/defaults.hpp"
#include "common/multi_buffer.hpp"
#include "common/relay_result.hpp"
#include "transport/link.hpp"

#include <chrono>
#include <cstdint>
#include <memory>

// ============================================================================
// Relay 配置
// ============================================================================
namespace common {
struct Context;
}  // namespace common

namespace app {

class SharedRelayRateBuckets;
struct StatsShard;

[[nodiscard]] std::shared_ptr<SharedRelayRateBuckets> AllocateSharedRelayRateBuckets(
    uint64_t speed_limit);

struct RelayConfig {
    std::chrono::seconds uplink_only{common::kUplinkOnlyTimeout};     // 下行 EOF 后上行最多保留多久
    std::chrono::seconds downlink_only{common::kDownlinkOnlyTimeout}; // 上行 EOF 后下行最多保留多久
    std::chrono::seconds idle_timeout{0};
    std::chrono::seconds write_timeout{0};
    uint64_t speed_limit = 0;              // bytes/s，0 = 不限速
    SharedRelayRateBuckets* shared_rate_buckets = nullptr;
};

inline constexpr auto kRelayCloseGraceTimeout = std::chrono::seconds(1);

// The inbound deadline ends at authentication, before sniffing. Outbounds
// transition directly from their handshake into steady-state timeouts.
void SetRelayTimeouts(
    transport::LinkControl* control,
    const RelayConfig& config) noexcept;
void PrepareOutboundLinkControl(
    transport::LinkControl* control,
    const RelayConfig& config) noexcept;

void ClearLinkPhaseDeadline(transport::LinkControl* control) noexcept;
[[nodiscard]] bool ConsumeLinkTimeout(transport::LinkControl* control) noexcept;
void CloseLinkAbortive(transport::LinkControl* control) noexcept;

// Symmetric bidirectional relay between two transport::Link endpoints.
// Either side may omit control (nullptr) for split/logical inputs;
// cancellation sources and close grace timers still cover both directions.
net::awaitable<common::RelayResult> DoRelayLink(
    net::io_context& io_context,
    transport::Link inbound,
    transport::Link outbound,
    common::Context& ctx,
    StatsShard& stats,
    const RelayConfig& config = RelayConfig{},
    common::MultiBufferBatch initial_payload = {});

}  // namespace app

