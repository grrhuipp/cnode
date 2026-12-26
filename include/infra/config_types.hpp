#pragma once

#include "common/asio_types.hpp"
#include "common/defaults.hpp"
#include "common/constants.hpp"
#include "routing/dispatcher.hpp"
#include "routing/router.hpp"
#include "infra/outbound_types.hpp"
#include "infra/runtime_config_types.hpp"
#include "transport/inbound_listen.hpp"
#include "transport/proxy_protocol.hpp"
#include "transport/stream_settings.hpp"
#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace proxy {
class AnyTlsPaddingScheme;
}  // namespace proxy

namespace infra {

// ============================================================================
// 路由规则配置
// ============================================================================
struct RoutingPortRange {
    uint16_t start = 0;
    uint16_t end = 0;
};

class RoutingIpNetwork {
public:
    RoutingIpNetwork(const RoutingIpNetwork&) = default;
    RoutingIpNetwork& operator=(const RoutingIpNetwork&) = default;
    RoutingIpNetwork(RoutingIpNetwork&&) noexcept = default;
    RoutingIpNetwork& operator=(RoutingIpNetwork&&) noexcept = default;

    [[nodiscard]] const std::array<uint8_t, 16>& Network() const noexcept {
        return network_;
    }
    [[nodiscard]] uint8_t Prefix() const noexcept { return prefix_; }
    [[nodiscard]] bool IsV6() const noexcept { return is_v6_; }
    [[nodiscard]] static std::optional<RoutingIpNetwork> Parse(
        std::string_view value);

private:
    RoutingIpNetwork() = default;

    std::array<uint8_t, 16> network_{};
    uint8_t prefix_ = 0;
    bool is_v6_ = false;
};

struct RouteRuleConfig {
    // 匹配条件（可多选）
    std::vector<std::string> domain_suffix;  // 域名后缀
    std::vector<std::string> domain_keyword; // 域名关键词
    std::vector<std::string> domain_full;    // 完整域名
    std::vector<std::string> domain_regex;   // 正则域名
    std::vector<std::string> geosite;        // GeoSite tag (e.g., "cn", "category-ads")
    std::vector<RoutingIpNetwork> ip;        // 归一化后的目标 IP 网络
    std::vector<std::string> geoip;          // GeoIP tag (e.g., "cn", "private")
    std::vector<RoutingPortRange> port;       // 归一化后的目标端口区间
    std::vector<std::string> network;        // 网络类型 (tcp/udp)
    std::vector<std::string> inbound_tag;    // 入站标签
    std::vector<std::string> user;           // 用户 email
    std::vector<RoutingIpNetwork> source;    // 归一化后的来源 IP 网络
    std::vector<RoutingPortRange> source_port; // 归一化后的来源端口区间
    std::vector<std::string> protocol;       // 嗅探协议 (http/tls/bittorrent)

    std::string outbound_tag;                // 目标出站

    static RouteRuleConfig FromJson(const object& j);
};

struct RoutingConfig {
    routing::DomainStrategy domain_strategy = routing::DomainStrategy::AsIs;
    std::vector<RouteRuleConfig> rules;

    static RoutingConfig FromJson(const object& j);
};

// ============================================================================
// DNS 配置
// ============================================================================
struct DnsConfig {
    // 空表示未配置：LoadConfig 按 /etc/resolv.conf 采用系统 DNS；显式空数组在解析时拒绝。
    std::vector<udp::endpoint> servers;
    uint32_t timeout = common::kDnsTimeout;
    uint32_t cache_size = common::kDnsCacheSize;
    uint32_t min_ttl = common::kDnsMinTTL;
    uint32_t max_ttl = common::kDnsMaxTTL;

    static DnsConfig FromJson(const object& j);
};

// ============================================================================
// 入站配置
// ============================================================================

// How a Shadowsocks 2022 user credential becomes its user key. Static sources
// carry base64 PSKs; panels carry user UUIDs from which SS2022 keys derive.
enum class Ss2022UserKey : uint8_t {
    Base64Psk,
    UuidDerived,
};

struct ShadowsocksInboundSpec {
    std::string method = std::string(common::kAes256Gcm);
    // SS2022 server identity PSK (EIH). Empty disables the identity header.
    std::string server_key;
    Ss2022UserKey ss2022_user_key = Ss2022UserKey::Base64Psk;
};

struct VlessInboundSpec {
    std::string decryption = std::string(common::kNone);
};

struct AnyTlsInboundSpec {
    std::shared_ptr<const proxy::AnyTlsPaddingScheme> padding_scheme;
};

struct HysteriaInboundSpec {
    uint32_t up_mbps = 0;
    uint32_t down_mbps = 0;
};

// Symmetric pure-data variant of protocol-specific inbound settings.
using InboundProtocolSettings = std::variant<
    std::monostate,
    ShadowsocksInboundSpec,
    VlessInboundSpec,
    AnyTlsInboundSpec,
    HysteriaInboundSpec>;

// One authenticated user. `credential` is already the protocol credential
// (UUID, password or PSK); sources resolve their own field aliases.
struct InboundUserSpec {
    int64_t user_id = 0;
    std::string email;
    std::string credential;
    std::string flow;
    uint64_t speed_limit = 0;
    uint32_t device_limit = 0;
};

// The source-neutral inbound aggregate. Panel and static sources both map to
// it; the shared builder prepares runtime state only from this value.
struct InboundSpec {
    std::string tag;
    std::vector<std::string> all_tags;
    // Opaque reporting identity; empty disables per-user reporting.
    std::string accounting_key;
    std::string protocol;
    transport::InboundListen listen;
    uint16_t port = 0;
    transport::ProxyProtocolMode proxy_protocol = transport::ProxyProtocolMode::Auto;
    InboundProtocolSettings settings;
    std::vector<InboundUserSpec> users;
    // Normalized and validated by the source's shared field parsers.
    transport::StreamSettings stream_settings;
    routing::SniffConfig sniffing;
    routing::OutboundSelectionPolicy outbound_policy;
};

// Static inbound source. Only tag fallback and default forced-"direct" outbound
// policy remain static-specific; the rest maps 1:1 to InboundSpec.
struct StaticInboundConfig {
    std::vector<std::string> tags;
    std::string protocol;
    transport::InboundListen listen;
    uint16_t port = 0;
    InboundProtocolSettings settings;
    std::vector<InboundUserSpec> users;
    transport::StreamSettings stream_settings;
    routing::SniffConfig sniffing;
    transport::ProxyProtocolMode proxy_protocol = transport::ProxyProtocolMode::Auto;
    std::optional<routing::OutboundSelectionPolicy> outbound_policy;
    static StaticInboundConfig FromJson(const object& j);
};

struct OutboundSourceConfig {
    std::string tag;
    std::string protocol;
    OutboundSettings settings;
    transport::StreamSettings stream_settings;
    std::optional<transport::OutboundBind> send_through;
    bool passthrough = false;
    static OutboundSourceConfig FromJson(const object& j);
};

}  // namespace infra

