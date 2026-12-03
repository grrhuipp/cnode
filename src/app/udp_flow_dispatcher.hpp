#pragma once

#include "common/asio_types.hpp"
#include "common/error.hpp"
#include "common/multi_buffer.hpp"
#include "common/relay_result.hpp"
#include "routing/dispatcher.hpp"
#include "transport/link.hpp"

#include <cstdint>
#include <memory>

namespace common {
struct Context;
}
namespace infra {
struct TimeoutsConfig;
}
namespace transport {
class AsyncStream;
}

namespace app {

class DefaultDispatcher;
struct StatsShard;

// Demultiplexes one authenticated PerPacket UDP association (Xray's
// common/udp.Dispatcher model) into independently routed SingleLink flows,
// feeding each flow unidirectionally into DefaultDispatcher::DispatchFlow.
net::awaitable<void> DispatchUdpFlows(
    DefaultDispatcher& dispatcher,
    net::io_context& io_context,
    const routing::DispatchPolicy& policy,
    routing::DispatchRequest request,
    common::Context& parent_context,
    StatsShard& stats,
    const infra::TimeoutsConfig& timeouts,
    uint32_t pressure_idle_timeout,
    common::RelayResult& result,
    common::ErrorCode& cancellation_reason);

}  // namespace app
