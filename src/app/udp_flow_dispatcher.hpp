#pragma once

#include "common/asio_types.hpp"
#include "common/multi_buffer.hpp"
#include "common/relay_result.hpp"
#include "routing/dispatcher.hpp"
#include "transport/link.hpp"

namespace common {
struct Context;
}
namespace infra {
struct TimeoutsConfig;
}

namespace app {

class DefaultDispatcher;
struct RelayConfig;
struct StatsShard;

// Inspect datagrams on an authenticated link or association. Filtering alone
// keeps a single route; split flows never repeat carrier admission.
net::awaitable<common::RelayResult> DispatchUdpFlows(
    DefaultDispatcher& dispatcher,
    net::io_context& io_context,
    const routing::DispatchPolicy& policy,
    routing::UdpDispatchPlan plan,
    transport::Link parent_link,
    common::InitialPayload first_packet,
    common::Context& parent_context,
    StatsShard& stats,
    const infra::TimeoutsConfig& timeouts,
    RelayConfig relay_config);

}  // namespace app
