#pragma once

#include "common/asio_types.hpp"
#include "common/defaults.hpp"
#include "common/relay_result.hpp"
#include "common/domain_name.hpp"
#include "common/multi_buffer.hpp"
#include "common/constants.hpp"
#include "transport/async_stream.hpp"

#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

// ============================================================================
// SniffConfig - 流量嗅探配置（所有协议共用）
//
// destOverride 是封闭的协议集合（routing::SniffedProtocolBit），配置边界一次
// 解析为位集；字段之间没有派生状态，任意构造结果即可直接进入热路径。
// ============================================================================
namespace routing {

// 可嗅探协议名到位的唯一映射：嗅探 destOverride 与路由规则的 protocol 条件共用
// 同一张表，配置边界一次换算成位集，热路径只做位运算。
inline constexpr uint8_t kSniffedTls = 1u << 0;
inline constexpr uint8_t kSniffedHttp = 1u << 1;
inline constexpr uint8_t kSniffedQuic = 1u << 2;
inline constexpr uint8_t kSniffedBitTorrent = 1u << 3;

[[nodiscard]] constexpr uint8_t SniffedProtocolBit(std::string_view protocol) noexcept {
    if (protocol == common::kTls) return kSniffedTls;
    if (protocol == common::kHttp) return kSniffedHttp;
    if (protocol == common::kQuic) return kSniffedQuic;
    if (protocol == common::kBitTorrent) return kSniffedBitTorrent;
    return 0;
}

struct SniffConfig {
    bool enabled = true;
    bool metadata_only = false;
    bool route_only = true;
    uint8_t dest_override =
        routing::kSniffedTls | routing::kSniffedHttp | routing::kSniffedQuic;
    std::vector<std::string> domains_excluded;

    [[nodiscard]] bool MatchesDestOverride(std::string_view protocol) const noexcept {
        return (dest_override & routing::SniffedProtocolBit(protocol)) != 0;
    }

    [[nodiscard]] bool IsDomainExcluded(std::string_view hostname) const noexcept {
        for (const auto& excluded : domains_excluded) {
            if (common::DnsHostnamesEqual(excluded, hostname)) {
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] bool operator==(const SniffConfig&) const = default;
};

}  // namespace routing

namespace transport {

class AsyncStream;

}  // namespace transport

namespace common {
struct Context;
}

namespace app {

struct StatsShard;

}  // namespace app
namespace infra {

struct TimeoutsConfig;

}  // namespace infra

namespace routing {

// Dispatcher-owned outbound selection policy. Both alternatives require an
// explicit target, so a receiver cannot accidentally inherit mutable process
// state or enter the hot path without a complete selection policy.
struct ForceOutbound {
    explicit ForceOutbound(std::string tag)
        : outbound_tag(std::move(tag)) {
        if (outbound_tag.empty()) {
            throw std::invalid_argument("forced outbound tag must not be empty");
        }
    }

    std::string outbound_tag;
};

struct RouteWithFallback {
    explicit RouteWithFallback(std::string tag)
        : outbound_tag(std::move(tag)) {
        if (outbound_tag.empty()) {
            throw std::invalid_argument("routing fallback tag must not be empty");
        }
    }

    std::string outbound_tag;
};

using OutboundSelectionPolicy = std::variant<ForceOutbound, RouteWithFallback>;

// 入站只描述承载。Mux、XUDP、VLESS packet-addr 虽逐包寻址，仍是一条
// Xray link；不能据地址格式推断失败范围或是否必须拆流。
// 逐包寻址的关联既可能承载于可靠字节流，也可能直接使用数据报。
enum class UdpCarrier : uint8_t {
    FixedTargetLink,
    PerPacketLink,
    StreamAssociation,
    DatagramAssociation,
};
enum class UdpAddressing : uint8_t { FixedTarget, PerPacket };
enum class UdpFlowMode : uint8_t { Direct, TargetAndQuicCid };
enum class UdpFailurePolicy : uint8_t { EndOnLastFailure, IsolateFlow };

struct UdpDispatchPlan {
    UdpAddressing addressing;
    UdpFlowMode mode;
    UdpFailurePolicy failure;
    bool block_quic;
};

// 只有接收器准备时能改变嗅探与路由策略。能按 QUIC 选路的 link 必须从
// 第一个普通包起就允许拆流，不能根据首包是否为 Initial 决定整条链路的模式。
class DispatchPolicy {
public:
    DispatchPolicy(SniffConfig sniffing, OutboundSelectionPolicy outbound)
        : sniffing_(std::move(sniffing)), outbound_(std::move(outbound)),
          link_mode_(Sniffing() && sniffing_.MatchesDestOverride(common::kQuic) &&
                     std::holds_alternative<RouteWithFallback>(outbound_)
                         ? UdpFlowMode::TargetAndQuicCid : UdpFlowMode::Direct) {}

    [[nodiscard]] const SniffConfig* Sniffing() const& noexcept {
        return sniffing_.enabled && !sniffing_.metadata_only ? &sniffing_ : nullptr;
    }
    const SniffConfig* Sniffing() const&& = delete;

    [[nodiscard]] const OutboundSelectionPolicy& Outbound() const& noexcept {
        return outbound_;
    }
    const OutboundSelectionPolicy& Outbound() const&& = delete;

    [[nodiscard]] UdpDispatchPlan PlanUdp(
        UdpCarrier carrier, common::QuicBlockMode mode) const noexcept {
        const bool datagram = carrier == UdpCarrier::DatagramAssociation;
        const bool block_quic = mode == common::QuicBlockMode::On ||
            (mode == common::QuicBlockMode::Auto && !datagram);
        if (datagram || carrier == UdpCarrier::StreamAssociation) {
            return {UdpAddressing::PerPacket, UdpFlowMode::TargetAndQuicCid,
                    UdpFailurePolicy::IsolateFlow, block_quic};
        }
        return {carrier == UdpCarrier::FixedTargetLink
                    ? UdpAddressing::FixedTarget : UdpAddressing::PerPacket,
                link_mode_, UdpFailurePolicy::EndOnLastFailure, block_quic};
    }

private:
    SniffConfig sniffing_;
    OutboundSelectionPolicy outbound_;
    UdpFlowMode link_mode_;
};

// Owns the stream and first payload while the caller keeps any protocol
// reader/writer wrappers alive until Dispatch completes. Logical substreams
// borrow their session-owned endpoints instead of inventing another owner.
class DispatchRequest {
public:
    explicit DispatchRequest(
        std::unique_ptr<transport::AsyncStream> stream,
        common::InitialPayload payload = {})
        : stream_(std::move(stream))
        , link_{stream_.get(), stream_.get(), stream_.get()}
        , first_payload(std::move(payload)) {}

    DispatchRequest(
        std::unique_ptr<transport::AsyncStream> stream,
        transport::Link link,
        common::InitialPayload payload = {})
        : stream_(std::move(stream))
        , link_(link)
        , first_payload(std::move(payload)) {
        if (!link_.HasControl() && stream_) link_.control = stream_.get();
    }

    explicit DispatchRequest(
        transport::Link link,
        common::InitialPayload payload = {})
        : link_(link), first_payload(std::move(payload)) {}

    DispatchRequest(DispatchRequest&&) noexcept = default;
    DispatchRequest& operator=(DispatchRequest&&) noexcept = default;
    DispatchRequest(const DispatchRequest&) = delete;
    DispatchRequest& operator=(const DispatchRequest&) = delete;

    [[nodiscard]] transport::Link Endpoints() const noexcept { return link_; }

private:
    std::unique_ptr<transport::AsyncStream> stream_;
    transport::Link link_;

public:
    common::InitialPayload first_payload;
    UdpCarrier udp_carrier = UdpCarrier::StreamAssociation;
};

// ============================================================================
// Dispatcher - routing feature interface
//
// Dispatch 接收不可变策略和拥有流/首包的 DispatchRequest；
// 路由编排是实现细节，唯一公开热路径直接进入
// outbound.Process 和 relay。
// ============================================================================
class Dispatcher {
public:
    virtual ~Dispatcher() noexcept = default;

    virtual net::awaitable<common::RelayResult> Dispatch(
        net::io_context& io_context,
        const DispatchPolicy& policy,
        DispatchRequest request,
        common::Context& ctx,
        app::StatsShard& stats,
        const infra::TimeoutsConfig& timeouts) = 0;
};

}  // namespace routing
