#pragma once

#include "common/defaults.hpp"
#include "common/error.hpp"
#include "common/multi_buffer.hpp"
#include "transport/link.hpp"
#include "app/stats.hpp"

#include <chrono>
#include <cstdint>

// ============================================================================
// Relay 配置
// ============================================================================
namespace common {
struct Context;
}  // namespace common

namespace app {

struct RelayConfig {
    std::chrono::seconds uplink_only{common::kUplinkOnlyTimeout};     // 下行 EOF 后上行最多保留多久
    std::chrono::seconds downlink_only{common::kDownlinkOnlyTimeout}; // 上行 EOF 后下行最多保留多久
    std::chrono::seconds idle_timeout{0};
    std::chrono::seconds write_timeout{0};
    uint64_t speed_limit = 0;              // bytes/s，0 = 不限速
};

// ============================================================================
// Relay 结果
// ============================================================================
struct RelayResult : common::ResultStatus {
    uint64_t bytes_up = 0;
    uint64_t bytes_down = 0;
    bool client_closed_first = false;
    bool close_side_known = false;
};

inline constexpr auto kRelayCloseGraceTimeout = std::chrono::seconds(1);

// Applies steady-state relay timeouts to an outbound link's control plane and
// clears any remaining handshake phase deadline.
void PrepareOutboundLinkControl(
    const transport::LinkControl& control,
    const RelayConfig& config) noexcept;

// Symmetric bidirectional relay between two transport::Link endpoints.
// Either side may omit control (std::monostate) for split/logical inputs;
// cancellation sources and close grace timers still cover both directions.
net::awaitable<RelayResult> DoRelayLink(
    net::io_context& io_context,
    transport::Link inbound,
    transport::Link outbound,
    common::Context& ctx,
    StatsShard& stats,
    const RelayConfig& config = RelayConfig{},
    common::MultiBufferBatch initial_payload = {});

}  // namespace app

