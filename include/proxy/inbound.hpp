#pragma once

#include "common/asio_types.hpp"
#include "common/relay_result.hpp"

#include <cstdint>
#include <memory>
#include <utility>

namespace app {
class InboundHandler;
}  // namespace app

namespace transport {
class AsyncStream;
}  // namespace transport

namespace infra {
struct TimeoutsConfig;
}  // namespace infra

namespace common {
struct Context;
}  // namespace common

namespace routing {
struct DispatchPolicy;
class Dispatcher;
}  // namespace routing

namespace proxy {

// Prepared by the inbound Handler. Protocols see selection policy and stream
// capabilities, never listener tags, panel settings or transport configuration.
struct InboundSettings {
    const routing::DispatchPolicy& dispatch_policy;
    bool raw_tcp;
    bool tls_like;
    const app::InboundHandler* inbound_owner = nullptr;
};

// ============================================================================
// Inbound - 入站流式协议处理器接口（代理层）
//
// 职责：协议解析、认证和 dispatcher handoff，不涉及传输层（TLS/WS 由 proxyman inbound 负责）。
// 原生包级 UDP 协议使用独立的 proxy::PacketInbound（proxy/packet_inbound.hpp）。
// ============================================================================
class Inbound {
public:
    virtual ~Inbound() noexcept = default;

    // -----------------------------------------------------------------------
    // 从已建立的传输流中解析协议头，并移交给 dispatcher。
    //
    // @param stream  已完成 TLS/WS 等传输层握手的字节流
    // @param settings Handler 准备的分发策略与传输能力，不含监听配置
    // @param ctx     会话上下文（用于填充用户信息、错误记录）
    // @param pressure_idle_timeout Worker 当前压力模式的空闲超时秒数；0 表示未启用
    // @return        dispatcher/relay 结果；协议解析失败在进入 dispatcher 前返回错误
    // -----------------------------------------------------------------------
    virtual net::awaitable<common::RelayResult> Process(
        std::unique_ptr<transport::AsyncStream> stream,
        routing::Dispatcher& dispatcher,
        InboundSettings settings,
        net::io_context& io_context,
        common::Context& ctx,
        const infra::TimeoutsConfig& timeouts,
        uint32_t pressure_idle_timeout) final {
        return process_(*this, std::move(stream), dispatcher, settings,
                        io_context, ctx, timeouts, pressure_idle_timeout);
    }

protected:
    // Only a concrete protocol's typed session can bind the common executor.
    template <typename Protocol>
    explicit Inbound(std::in_place_type_t<Protocol>) noexcept
        : process_(&Execute<Protocol>) {}

private:
    using ProcessFunction = net::awaitable<common::RelayResult> (*)(
        Inbound&, std::unique_ptr<transport::AsyncStream>, routing::Dispatcher&,
        InboundSettings, net::io_context&, common::Context&,
        const infra::TimeoutsConfig&, uint32_t);

    template <typename Protocol>
    static net::awaitable<common::RelayResult> Execute(
        Inbound&, std::unique_ptr<transport::AsyncStream>, routing::Dispatcher&,
        InboundSettings, net::io_context&, common::Context&,
        const infra::TimeoutsConfig&, uint32_t);

    const ProcessFunction process_;
};

}  // namespace proxy
