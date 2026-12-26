#pragma once

#include "common/defaults.hpp"
#include "common/constants.hpp"
#include "infra/config_types.hpp"
#include "transport/inbound_listen.hpp"
#include "transport/proxy_protocol.hpp"
#include "transport/stream_settings.hpp"
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tl/expected.hpp>
#include <utility>
#include <vector>

namespace transport {

struct TlsPemMaterial;

}  // namespace transport
namespace infra {
class object;
class value;
}  // namespace infra

namespace infra {
[[nodiscard]] transport::StreamSettings ParseStreamSettings(const object& source, transport::StreamEndpointRole role);
[[nodiscard]] OutboundSettings ParseOutboundSettings(
    std::string_view protocol, const object& settings);

class PanelNodeIds {
public:
    PanelNodeIds() = default;

    [[nodiscard]] bool Empty() const noexcept { return values_.empty(); }
    [[nodiscard]] int Front() const noexcept { return values_.front(); }
    [[nodiscard]] std::span<const int> Values() const noexcept { return values_; }

    [[nodiscard]] static PanelNodeIds Parse(const infra::value& value);

private:
    std::vector<int> values_;
};

struct PanelApiUrlParts {
    std::string host;
    uint16_t port = 0;
    std::string path_prefix;
    bool use_ssl = false;
};

[[nodiscard]] bool IsValidPanelName(std::string_view name) noexcept;
[[nodiscard]] bool IsValidPanelKey(std::string_view key) noexcept;
[[nodiscard]] std::optional<PanelApiUrlParts> ParsePanelApiUrl(std::string_view url);

// ============================================================================
// 两级面板配置（面板连接实例 × 节点组声明）
// ============================================================================
struct PanelTlsConfig {
    bool enabled = false;
    bool self_signed = false;
    std::string cert_file;
    std::string key_file;
    std::shared_ptr<const transport::TlsPemMaterial> pem;

    static PanelTlsConfig FromJson(const object& j);
    [[nodiscard]] bool Validate(const PanelLogContext& log_context) const;
};

struct PanelNodeGroupConfig {
    PanelNodeIds node_ids;
    std::string node_type;
    std::optional<transport::InboundListen> listen_ip;
    std::optional<transport::OutboundBind> send_through;
    std::optional<bool> enable_dns;
    std::optional<proxy::DomainStrategy> dns_type;
    std::optional<transport::ProxyProtocolMode> proxy_protocol;
    std::optional<PanelTlsConfig> tls;

    static PanelNodeGroupConfig FromJson(const object& j);
};

struct PanelConfig {
    std::string name;
    std::string type = std::string(common::kV2Board);
    std::string api_host;
    std::string key;
    std::chrono::seconds request_timeout{common::kPanelRequestTimeout};
    transport::InboundListen listen_ip;
    transport::OutboundBind send_through = transport::OutboundBind::Auto();
    bool enable_dns = true;
    proxy::DomainStrategy dns_type = proxy::DomainStrategy::UseIP;
    transport::ProxyProtocolMode proxy_protocol = transport::ProxyProtocolMode::Auto;
    PanelTlsConfig tls;
    std::vector<PanelNodeGroupConfig> nodes;

    static PanelConfig FromJson(const object& j);
    // 成功时返回规范化的来源，用于跨面板节点判重。
    [[nodiscard]] std::optional<PanelApiUrlParts> Validate() const;
};

// Resolved single-node runtime configuration inherited from PanelConfig + PanelNodeGroupConfig.
struct PanelNodeRuntimeConfig {
    std::string panel_name;
    std::string panel_type = std::string(common::kV2Board);
    std::string api_host;
    std::string key;
    std::chrono::seconds request_timeout{common::kPanelRequestTimeout};
    int node_id = 0;
    std::string node_type;
    transport::InboundListen listen_ip;
    transport::OutboundBind send_through = transport::OutboundBind::Auto();
    bool enable_dns = true;
    proxy::DomainStrategy dns_type = proxy::DomainStrategy::UseIP;
    transport::ProxyProtocolMode proxy_protocol = transport::ProxyProtocolMode::Auto;
    PanelTlsConfig tls;
};

[[nodiscard]] std::vector<PanelNodeRuntimeConfig> ExpandPanelNodes(
    std::span<const PanelConfig> panels);
struct Config {
    LogConfig log;
    DnsConfig dns;
    LimitsConfig limits;
    TimeoutsConfig timeouts;
    RoutingConfig routing;
    std::vector<PanelConfig> panels;
    std::vector<StaticInboundConfig> static_inbounds;
    std::vector<OutboundSourceConfig> outbounds;
    uint32_t workers = 0;  // 加载时将 0 归一化为可用 CPU 核心数。
    common::QuicBlockMode block_quic = common::kDefaultBlockQuic;
    std::filesystem::path config_dir;
    std::vector<std::string> includes;
};

// 单一主配置文件入口；额外片段仅通过主配置的显式 "includes" 数组加载。
[[nodiscard]] std::optional<Config> LoadConfig(const std::filesystem::path& path);
[[nodiscard]] std::optional<Config> ParseConfig(const object& source);
// The composition root supplies the same registration lookup used at startup.
using ListenerLookup = std::optional<transport::ListenerCapabilities>(std::string_view) noexcept;
// Global settings, panel identities and outbound references. Listener claims
// are checked once against the complete startup set, including --test.
[[nodiscard]] bool ValidateGlobalConfig(const Config& config);
// Loads static and panel PEM material only after Sans-I/O validation.
void PrepareTlsMaterials(Config& config);
[[nodiscard]] std::vector<std::string> GetUsedGeoIPTags(const RoutingConfig& routing);
[[nodiscard]] std::vector<std::string> GetUsedGeoSiteTags(const RoutingConfig& routing);

enum class ConfigSemanticError {
    None,
    NoOutbounds,
    EmptyOutboundTag,
    ReservedOutboundTag,
    DuplicateOutboundTag,
    EmptyRouteOutboundTag,
    UnknownRouteOutboundTag,
    EmptyStaticInboundOutboundTag,
    UnknownStaticInboundOutboundTag,
};

struct ConfigSemanticValidation {
    ConfigSemanticError error = ConfigSemanticError::None;
    size_t index = 0;
    std::string_view tag;

    [[nodiscard]] bool Ok() const noexcept {
        return error == ConfigSemanticError::None;
    }
};

enum class StaticInboundSemanticError {
    None,
    InvalidPort,
    EmptyTag,
    ReservedTag,
    DuplicateTag,
    UnsupportedProtocol,
    DuplicateEndpoint,
};

struct StaticInboundSemanticValidation {
    StaticInboundSemanticError error = StaticInboundSemanticError::None;
    size_t index = 0;
    size_t conflicting_index = 0;
    std::string detail;

    [[nodiscard]] bool Ok() const noexcept {
        return error == StaticInboundSemanticError::None;
    }

    [[nodiscard]] std::string Message() const;
};

[[nodiscard]] ConfigSemanticValidation ValidateOutboundSelectionSemantics(
    std::span<const OutboundSourceConfig> outbounds,
    std::span<const RouteRuleConfig> rules,
    std::span<const StaticInboundConfig> inbounds);

[[nodiscard]] StaticInboundSemanticValidation ValidateStaticInboundSemantics(
    std::span<const StaticInboundConfig> inbounds, ListenerLookup& lookup);


// Cold-path configuration normalization. A string preserves the existing
// binding semantics; an ordered array chooses only assigned local addresses.
[[nodiscard]] transport::OutboundBind ParseOutboundBindConfig(
    const infra::value& value, const infra::value* strategy = nullptr);


// ---------------------------------------------------------------------------
// REALITY (Xray-core infra/conf/transport_internet.go REALITYConfig semantics)
// ---------------------------------------------------------------------------

// Server-side REALITY fields after wire mapping. `std::nullopt` means the
// field was not declared; a declared empty value is invalid where Xray-core
// rejects it.
struct RealityServerInput {
    std::optional<std::string> private_key;
    // An empty entry permits a ClientHello without SNI.
    std::vector<std::string> server_names;
    // Each entry holds "" .. 16 hex characters.
    std::vector<std::string> short_ids;
    std::optional<std::string> dest;  // "host:port"
    uint64_t xver = 0;
    std::optional<std::string> mldsa65_seed;
    std::string min_client_ver;  // "" = unbounded
    std::string max_client_ver;  // "" = unbounded
    uint64_t max_time_diff = 0;
};

// Validates and writes the server-side fields into `out`; client-only fields
// of `out` are left untouched.
[[nodiscard]] tl::expected<void, std::string> ApplyRealityServerInput(
    const RealityServerInput& input, transport::RealityConfig& out);

// Requirements of a REALITY config terminating client connections.
[[nodiscard]] tl::expected<void, std::string> ValidateInboundReality(
    const transport::RealityConfig& config);

// ---------------------------------------------------------------------------
// TLS / transport request fields
// ---------------------------------------------------------------------------

// "" stays unset; otherwise an IP literal or DNS hostname, lowercased.
[[nodiscard]] tl::expected<std::string, std::string> NormalizeTlsServerName(
    std::string_view value, std::string_view field);

// "" selects the transport default "/"; otherwise an HTTP request target.
[[nodiscard]] tl::expected<std::string, std::string> NormalizeTransportPath(
    std::string_view value, std::string_view field);

// "" stays unset; otherwise an HTTP authority, lowercased.
[[nodiscard]] tl::expected<std::string, std::string> NormalizeHttpAuthority(
    std::string_view value, std::string_view field);

// gRPC serviceName: no whitespace, controls or '#', and the derived request
// path must be a valid HTTP request target.
[[nodiscard]] tl::expected<void, std::string> ValidateGrpcServiceName(
    std::string_view value, std::string_view field);

// ---------------------------------------------------------------------------
// AnyTLS padding scheme
// ---------------------------------------------------------------------------

// A string or an array of strings joined with '\n'; null leaves the scheme
// unset. Non-empty schemes are parsed once and fit one UpdatePaddingScheme frame.
[[nodiscard]] tl::expected<std::shared_ptr<const proxy::AnyTlsPaddingScheme>, std::string>
ParseAnyTlsPaddingScheme(
    const infra::value& value, std::string_view field);

// ---------------------------------------------------------------------------
// HTTP/2 initial window
// ---------------------------------------------------------------------------

inline constexpr uint32_t kHttp2MaxInitialWindow = 0x7fffffffU;
[[nodiscard]] tl::expected<std::optional<uint32_t>, std::string>
ParseHttp2InitialWindow(const object& source);

}  // namespace infra

