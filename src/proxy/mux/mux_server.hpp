#pragma once

#include "common/asio_types.hpp"
#include "common/relay_result.hpp"
#include "proxy/inbound_admission.hpp"
#include "transport/link.hpp"

#include <cstdint>

namespace transport {

class AsyncStream;

}  // namespace transport
namespace app {

struct StatsShard;
struct AdmissionEnvironment;

}  // namespace app
namespace infra {

struct TimeoutsConfig;

}  // namespace infra


namespace routing {
class Dispatcher;
}  // namespace routing

namespace common {
struct Context;
}  // namespace common

namespace proxy {

struct InboundSettings;

// ============================================================================
// ServeMuxInbound - Mux.Cool 多路复用入站服务端（VMess/VLESS Command=Mux）
//
// 对应 xray-core common/mux server 侧职责；帧编解码在 common/mux/mux_codec.hpp。
//
// client_link: 已完成外层协议解密的 inbound Link。
// dispatcher: 子会话回到主请求链路重新路由和出站处理。
// environment: each child takes logical admission under the physical family;
// a refused child closes with OptionError without affecting its parent.
// ============================================================================
// Xray session.AllowedNetwork for a Mux.Cool parent: Vision carries only XUDP
// sub-sessions, so a TCP NEW frame breaks the whole parent connection.
enum class MuxAllowedNetwork : uint8_t { Any, Udp };

net::awaitable<common::RelayResult> ServeMuxInbound(
    net::io_context& io_context,
    transport::Link client_link,
    transport::AsyncStream& client_control,
    routing::Dispatcher& dispatcher,
    const InboundSettings& settings,
    const app::AdmissionEnvironment& environment,
    common::Context& parent_ctx,
    app::StatsShard& stats,
    const infra::TimeoutsConfig& timeouts,
    uint32_t pressure_idle_timeout,
    MuxAllowedNetwork allowed_network);

// Protocol-agnostic session driver for Mux.Cool parents (VMess/VLESS).
class MuxSessionDriver final : public InboundSessionDriver {
public:
    MuxSessionDriver(transport::Link link, transport::AsyncStream& control,
                     MuxAllowedNetwork allowed) noexcept
        : link_(link), control_(control), allowed_(allowed) {}

    net::awaitable<common::RelayResult> Run(InboundContext& context) override {
        return ServeMuxInbound(
            context.io_context, link_, control_, context.dispatcher,
            context.settings, context.admission, context.session,
            context.admission.stats, context.timeouts,
            context.pressure_idle_timeout, allowed_);
    }

private:
    transport::Link link_;
    transport::AsyncStream& control_;
    MuxAllowedNetwork allowed_;
};

}  // namespace proxy
