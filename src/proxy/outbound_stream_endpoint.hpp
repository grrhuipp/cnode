#pragma once

// 出站冷路径的下一跳与 streamSettings 准备。
// 端点基类见 outbound_endpoint_base.hpp。

#include "outbound_endpoint_base.hpp"
#include "infra/config_types.hpp"
#include "transport/outbound_target_builder.hpp"
#include "transport/stream_settings.hpp"
#include "transport/transport_security.hpp"

#include <utility>

namespace proxy {

// Cold-path result for a proxy protocol with a next hop: the validated server
// and the Handler's sender settings (sendThrough is applied by proxyman).
struct PreparedNextHop {
    transport::OutboundServer server;
    transport::OutboundSenderSettings sender;
};

// The one application of a protocol's stream defaults (TLS requirement,
// fallback SNI, ALPN) to the source streamSettings. Without an explicit
// fallback server name the next hop's address is used.
[[nodiscard]] inline PreparedNextHop PrepareNextHop(
    const infra::OutboundSourceConfig& source,
    const transport::OutboundServer& server,
    transport::OutboundStreamDefaults defaults) {
    if (defaults.fallback_server_name.empty()) {
        defaults.fallback_server_name = server.address;
    }
    auto settings = transport::NormalizeOutboundStreamSettings(source.stream_settings, defaults);
    transport::TransportSecurity::Prepare(settings, transport::StreamEndpointRole::Outbound);
    return PreparedNextHop{
        .server = server,
        .sender = {.stream_settings = std::move(settings),
                   .send_through = {}},
    };
}

}  // namespace proxy
