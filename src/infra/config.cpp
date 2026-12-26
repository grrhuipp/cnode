#include "infra/config.hpp"
#include "common/ascii.hpp"
#include "common/domain_name.hpp"
#include "common/file_descriptor.hpp"
#include "common/http_headers.hpp"
#include "common/ip_address.hpp"
#include "common/linear_regex.hpp"
#include "common/target_address.hpp"
#include "common/constants.hpp"
#include "infra/json.hpp"
#include "proxy/anytls_padding.hpp"
#include "routing/dispatcher.hpp"
#include "transport/transport_security.hpp"
#include "infra/log.hpp"
#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <fcntl.h>
#include <unistd.h>
#include <format>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <sys/stat.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>


namespace infra {

std::optional<RoutingIpNetwork> RoutingIpNetwork::Parse(std::string_view value) {
    const auto parsed = common::ParseNetwork(value);
    if (!parsed) return std::nullopt;
    RoutingIpNetwork result;
    result.prefix_ = parsed->prefix_length;
    result.is_v6_ = parsed->address.is_v6();
    if (result.is_v6_) {
        std::ranges::copy(parsed->address.to_v6().to_bytes(), result.network_.begin());
    } else {
        std::ranges::copy(parsed->address.to_v4().to_bytes(), result.network_.begin());
    }
    return result;
}


namespace {

// Header presence policy is independent of v1/v2 format detection.
transport::ProxyProtocolMode ParseProxyProtocolMode(
    const infra::object& object, std::string_view key,
    transport::ProxyProtocolMode fallback = transport::ProxyProtocolMode::Auto) {
    const auto* value = object.if_contains(key);
    if (!value) return fallback;
    if (value->is_string()) {
        const auto mode = common::LowerAscii(value->as_string());
        if (mode == "off") return transport::ProxyProtocolMode::Off;
        if (mode == "auto") return transport::ProxyProtocolMode::Auto;
        if (mode == "on") return transport::ProxyProtocolMode::On;
    }
    throw std::invalid_argument(
        "proxyProtocol must be off, auto or on");
}

common::QuicBlockMode ParseQuicBlockMode(const infra::value& value) {
    using Mode = common::QuicBlockMode;
    if (value.is_string()) {
        const auto& mode = value.as_string();
        if (common::EqualsAsciiCI(mode, "auto")) return Mode::Auto;
        if (common::EqualsAsciiCI(mode, "on")) return Mode::On;
        if (common::EqualsAsciiCI(mode, "off")) return Mode::Off;
    }
    throw std::invalid_argument("blockQuic must be \"auto\", \"on\", or \"off\"");
}

transport::InboundListen ParseInboundListen(
    const infra::object& object,
    std::string_view key,
    std::string_view field_label,
    transport::InboundListen fallback) {
    const auto* value = object.if_contains(key);
    if (!value) {
        return fallback;
    }
    if (!value->is_string()) {
        throw std::invalid_argument(std::format("{} must be a string", field_label));
    }
    if (value->as_string().empty()) {
        throw std::invalid_argument(std::format("{} must not be empty", field_label));
    }
    auto parsed = transport::InboundListen::Parse(value->as_string());
    if (!parsed) {
        throw std::invalid_argument(std::format(
            "{} '{}' must be auto or an IP address",
            field_label, value->as_string()));
    }
    return std::move(*parsed);
}

// A REALITY server name names a TLS ClientHello SNI: a DNS hostname, never an
// IP literal and never with a trailing dot.
bool IsValidRealityServerName(std::string_view name) noexcept {
    return !name.empty() && !common::ParseLiteral(name) &&
           common::IsValidDnsHostname(name, common::TrailingDotPolicy::Forbid);
}

// Xray destOverride names to the SniffConfig bitset; fakedns is rejected.
tl::expected<uint8_t, std::string> ParseSniffDestOverride(
    std::span<const std::string> protocols) {
    uint8_t bits = 0;
    for (const auto& raw : protocols) {
        const std::string protocol = common::LowerAscii(raw);
        if (protocol == "fakedns" || protocol == "fakedns+others") {
            return tl::unexpected(
                "sniffing destOverride fakedns is not supported");
        }
        const uint8_t bit = routing::SniffedProtocolBit(protocol);
        if (bit == 0) {
            return tl::unexpected(std::format(
                "sniffing destOverride contains unsupported value '{}'",
                protocol));
        }
        bits |= bit;
    }
    return bits;
}

}  // namespace

tl::expected<std::optional<uint32_t>, std::string>
ParseHttp2InitialWindow(const object& source) {
    auto parsed = ParseJsonUint64(
        source,
        "initialWindowSize",
        kHttp2MaxInitialWindow);
    if (!parsed) {
        return tl::unexpected(std::move(parsed.error()));
    }
    if (!*parsed) {
        return std::optional<uint32_t>{};
    }
    return std::optional<uint32_t>{static_cast<uint32_t>(**parsed)};
}

transport::OutboundBind ParseOutboundBindConfig(
    const infra::value& value, const infra::value* strategy) {
    if (value.is_string()) {
        if (strategy) {
            throw std::invalid_argument(
                "sendThroughStrategy requires an array sendThrough");
        }
        if (value.as_string().empty()) {
            throw std::invalid_argument("sendThrough must not be empty");
        }
        auto result = transport::OutboundBind::Parse(value.as_string());
        if (!result) {
            throw std::invalid_argument(
                "sendThrough must be auto, wildcard, an IP address, or an array of IPs/CIDRs");
        }
        return std::move(*result);
    }
    if (!value.is_array()) {
        throw std::invalid_argument("sendThrough must be a string or an array of IPs/CIDRs");
    }

    auto policy = transport::OutboundBind::ChoicePolicy::Random;
    if (strategy) {
        if (!strategy->is_string()) {
            throw std::invalid_argument(
                "sendThroughStrategy must be random, ip_hash, or user_hash");
        }
        if (common::EqualsAsciiCI(strategy->as_string(), "random")) {
            policy = transport::OutboundBind::ChoicePolicy::Random;
        } else if (common::EqualsAsciiCI(strategy->as_string(), "ip_hash")) {
            policy = transport::OutboundBind::ChoicePolicy::IpHash;
        } else if (common::EqualsAsciiCI(strategy->as_string(), "user_hash")) {
            policy = transport::OutboundBind::ChoicePolicy::UserHash;
        } else {
            throw std::invalid_argument(
                "sendThroughStrategy must be random, ip_hash, or user_hash");
        }
    }
    std::vector<std::string_view> entries;
    entries.reserve(value.as_array().size());
    for (const auto& entry : value.as_array()) {
        if (!entry.is_string()) {
            throw std::invalid_argument("sendThrough array must contain only IP/CIDR strings");
        }
        entries.push_back(entry.as_string());
    }
    auto result = transport::OutboundBind::ParseCandidates(entries, policy);
    if (!result) {
        throw std::invalid_argument("sendThrough array contains an invalid IP/CIDR or is empty");
    }
    return std::move(*result);
}

namespace {

std::optional<transport::OutboundBind> ParseOptionalOutboundBind(
    const object& source, std::string_view context) {
    const auto* send_through = source.if_contains("sendThrough");
    const auto* strategy = source.if_contains("sendThroughStrategy");
    if (strategy && !send_through) {
        throw std::invalid_argument(
            std::string(context) + " sendThroughStrategy requires sendThrough");
    }
    if (!send_through) {
        return std::nullopt;
    }
    return ParseOutboundBindConfig(*send_through, strategy);
}

}  // namespace

OutboundSourceConfig OutboundSourceConfig::FromJson(const object& j) {
    static constexpr std::array<std::string_view, 7> kKeys{
        "tag", "protocol", "settings", "streamSettings",
        "sendThrough", "sendThroughStrategy", "passthrough"};
    RejectUnknownKeys(j, kKeys, "outbound");
    OutboundSourceConfig cfg;

    cfg.tag = JsonStringOr(j, "tag", "");
    cfg.protocol = common::LowerAscii(JsonStringOr(j, "protocol", ""));

    const auto* settings = RequireJson(ParseJsonObject(j, "settings"));
    const object empty_settings;
    cfg.settings = ParseOutboundSettings(cfg.protocol, settings ? *settings : empty_settings);
    if (const auto* stream_settings = RequireJson(ParseJsonObject(j, "streamSettings"))) {
        cfg.stream_settings = ParseStreamSettings(
            *stream_settings, transport::StreamEndpointRole::Outbound);
    }

    cfg.send_through = ParseOptionalOutboundBind(j, "outbound");
    cfg.passthrough = JsonBoolOr(j, "passthrough", false);

    return cfg;
}


// ============================================================================
// JSON 辅助函数
// ============================================================================

namespace {

[[nodiscard]] RoutingIpNetwork RequireRoutingIpNetwork(
    std::string_view value, std::string_view field) {
    auto parsed = RoutingIpNetwork::Parse(value);
    if (!parsed) {
        throw std::invalid_argument(std::format(
            "routing field '{}' contains invalid IP network '{}'", field, value));
    }
    return std::move(*parsed);
}

[[nodiscard]] std::string RequireRoutingDomainName(
    std::string value,
    std::string_view kind) {
    if (!common::IsValidDnsHostname(
            value, common::TrailingDotPolicy::Allow)) {
        throw std::invalid_argument(std::format(
            "routing domain {} contains invalid DNS hostname '{}'",
            kind, value));
    }
    common::NormalizeDnsHostnameInPlace(value);
    if (common::ParseLiteral(value).has_value()) {
        throw std::invalid_argument(std::format(
            "routing domain {} contains invalid DNS hostname '{}'",
            kind, value));
    }
    return value;
}


[[nodiscard]] std::string RequireRoutingDomainRegexp(std::string value) {
    if (value.empty()) {
        throw std::invalid_argument(
            "routing domain regexp must not be empty");
    }
    if (common::ContainsControlCharacter(value)) {
        throw std::invalid_argument(
            "routing domain regexp contains control characters");
    }
    if (auto compiled = common::LinearRegex::Compile(value, {.ignore_case = true}); !compiled) {
        throw std::invalid_argument(std::format(
            "routing domain regexp '{}' is invalid: {}", value, compiled.error()));
    }
    return value;
}

[[nodiscard]] std::string RequireRoutingSelector(
    std::string value,
    std::string_view field,
    bool lowercase) {
    if (value.empty()) {
        throw std::invalid_argument(std::format(
            "routing {} must not be empty", field));
    }
    for (char& ch : value) {
        const unsigned char byte = static_cast<unsigned char>(ch);
        if (byte < 0x20 || byte == 0x7f) {
            throw std::invalid_argument(std::format(
                "routing {} contains control characters", field));
        }
        if (lowercase) {
            ch = common::ToLowerAscii(byte);
        }
    }
    return value;
}

[[nodiscard]] std::string RequireRoutingNetwork(std::string value) {
    value = RequireRoutingSelector(std::move(value), "network", true);
    if (value != common::kTcp &&
        value != common::kUdp) {
        throw std::invalid_argument(std::format(
            "routing network contains unsupported value '{}'", value));
    }
    return value;
}

[[nodiscard]] routing::DomainStrategy RequireRoutingDomainStrategy(
    std::string value) {
    const std::string original = value;
    value = RequireRoutingSelector(
        std::move(value), "domainStrategy", true);
    if (value == "asis") {
        return routing::DomainStrategy::AsIs;
    }
    if (value == "ipifnonmatch") {
        return routing::DomainStrategy::IPIfNonMatch;
    }
    if (value == "ipondemand") {
        return routing::DomainStrategy::IPOnDemand;
    }
    throw std::invalid_argument(std::format(
        "routing domainStrategy contains unsupported value '{}'", original));
}

[[nodiscard]] routing::DomainStrategy ParseRoutingDomainStrategy(
    const infra::object& object) {
    const auto* value = object.if_contains("domainStrategy");
    if (!value) {
        return routing::DomainStrategy::AsIs;
    }
    if (!value->is_string()) {
        throw std::invalid_argument("domainStrategy must be a string");
    }
    return RequireRoutingDomainStrategy(std::string(value->as_string()));
}

uint32_t JsonUint32Or(
    const object& obj,
    std::string_view key,
    uint32_t fallback) {
    return static_cast<uint32_t>(RequireJson(ParseJsonUint64(
        obj, key, std::numeric_limits<uint32_t>::max())).value_or(fallback));
}


uint16_t RequiredJsonPort(const object& obj, std::string_view key) {
    const auto result = ReadJsonPort(obj, key);
    switch (result.error) {
        case JsonPortError::None:
            return result.value;
        case JsonPortError::Missing:
            throw std::invalid_argument(std::string(key) + " is required");
        case JsonPortError::InvalidType:
            throw std::invalid_argument(std::string(key) + " must be an integer");
        case JsonPortError::OutOfRange:
            throw std::invalid_argument(
                std::string(key) + " must be between 1 and 65535");
    }
    throw std::invalid_argument(std::string(key) + " is invalid");
}

std::vector<std::string> JsonStringArrayOrEmpty(
    const object& obj,
    std::string_view key) {
    return RequireJson(ParseJsonStringArray(obj, key)).value_or(
        std::vector<std::string>{});
}

transport::TlsVersion ParseTlsVersion(
    std::string_view value, std::string_view field) {
    if (value == "1.2") return transport::TlsVersion::V1_2;
    if (value == "1.3") return transport::TlsVersion::V1_3;
    throw std::invalid_argument(std::format(
        "tls {} must be 1.2 or 1.3", field));
}


void require_http_header_name(
    std::string_view value, std::string_view field) {
    if (!value.empty() && !common::IsValidHttpHeaderName(value)) {
        throw std::invalid_argument(std::format(
            "{} must be a valid HTTP header name", field));
    }
}

void parse_http_headers(const object& j,
                        common::HttpHeaders& headers,
                        std::string_view key = "headers") {
    const auto* declaration = j.if_contains(key);
    if (!declaration) return;
    if (!declaration->is_object()) {
        throw std::invalid_argument(std::format("{} must be an object", key));
    }
    for (const auto& [name, raw_value] : declaration->as_object()) {
        if (!common::IsValidHttpHeaderName(name)) {
            throw std::invalid_argument("HTTP header name is invalid");
        }
        if (!raw_value.is_string()) {
            throw std::invalid_argument(std::format(
                "HTTP header '{}' must be a string", name));
        }
        const std::string normalized =
            common::LowerAscii(name);
        if (!common::IsValidHttpHeaderValue(raw_value.as_string())) {
            throw std::invalid_argument(std::format(
                "HTTP header '{}' contains invalid control characters",
                normalized));
        }
        std::string value(raw_value.as_string());
        if (normalized == "host") {
            value = RequireJson(infra::NormalizeHttpAuthority(
                value, "HTTP header 'host'"));
        }
        if (!headers.emplace(normalized, std::move(value)).second) {
            throw std::invalid_argument(std::format("duplicate HTTP header '{}'", normalized));
        }
    }
}


uint16_t ParseRoutingPortNumber(std::string_view value,
                                std::string_view field) {
    value = common::TrimHttpOws(value);
    uint16_t port = 0;
    if (!common::TargetAddress::ParsePort(value, port)) {
        throw std::invalid_argument(std::format(
            "routing {} value '{}' must be an integer between 1 and 65535",
            field, value));
    }
    return port;
}

RoutingPortRange ParseRoutingPortRange(std::string_view value,
                                       std::string_view field) {
    const size_t dash = value.find('-');
    if (dash == std::string_view::npos) {
        const uint16_t port = ParseRoutingPortNumber(value, field);
        return {.start = port, .end = port};
    }
    if (dash == 0 || dash + 1 == value.size() ||
        value.find('-', dash + 1) != std::string_view::npos) {
        throw std::invalid_argument(std::format(
            "routing {} port range '{}' is invalid", field, value));
    }

    const uint16_t start = ParseRoutingPortNumber(value.substr(0, dash), field);
    const uint16_t end = ParseRoutingPortNumber(value.substr(dash + 1), field);
    if (start > end) {
        throw std::invalid_argument(std::format(
            "routing {} port range '{}' must be ascending", field, value));
    }
    return {.start = start, .end = end};
}

// Xray 逗号列表的唯一拆分：逐项去除首尾空白，保留空项交由字段校验拒绝。
std::vector<std::string_view> SplitRoutingList(std::string_view text) {
    std::vector<std::string_view> items;
    size_t start = 0;
    for (;;) {
        const size_t comma = text.find(',', start);
        const size_t end = comma == std::string_view::npos ? text.size() : comma;
        items.push_back(common::TrimHttpOws(text.substr(start, end - start)));
        if (comma == std::string_view::npos) {
            return items;
        }
        start = comma + 1;
    }
}

void AppendRoutingPortText(std::vector<RoutingPortRange>& out,
                           std::string_view text,
                           std::string_view field) {
    for (const std::string_view item : SplitRoutingList(text)) {
        out.push_back(ParseRoutingPortRange(item, field));
    }
}

void AppendRoutingPortValue(std::vector<RoutingPortRange>& out,
                            const infra::value& value,
                            std::string_view field) {
    if (value.is_string()) {
        AppendRoutingPortText(out, value.as_string(), field);
        return;
    }
    if (value.is_int64() || value.is_uint64()) {
        const auto parsed = JsonUnsignedInteger(value);
        if (!parsed || *parsed == 0 ||
            *parsed > std::numeric_limits<uint16_t>::max()) {
            throw std::invalid_argument(std::format(
                "routing {} must be an integer between 1 and 65535", field));
        }
        const auto port = static_cast<uint16_t>(*parsed);
        out.push_back(RoutingPortRange{.start = port, .end = port});
        return;
    }
    throw std::invalid_argument(std::format(
        "routing {} must be a port, range, or array of ports and ranges", field));
}

void AppendRoutingPortField(const infra::object& object,
                            std::string_view key,
                            std::vector<RoutingPortRange>& out) {
    const auto* value = object.if_contains(key);
    if (!value) {
        return;
    }
    if (value->is_array()) {
        if (value->as_array().empty()) {
            throw std::invalid_argument(std::format(
                "routing {} must not be empty", key));
        }
        for (const auto& item : value->as_array()) {
            AppendRoutingPortValue(out, item, key);
        }
        return;
    }
    AppendRoutingPortValue(out, *value, key);
}


void ValidatePath(std::string_view path, std::string_view field) {
    if (path.empty()) {
        throw std::invalid_argument(std::format("{} must not be empty", field));
    }
    if (path.find('\0') != std::string_view::npos) {
        throw std::invalid_argument(std::format("{} must not contain NUL", field));
    }
}

std::string OptionalPath(const object& source, std::string_view field) {
    auto path = RequireJson(ParseJsonString(source, field));
    if (!path) return {};
    ValidatePath(*path, field);
    return std::move(*path);
}

}  // namespace

// ============================================================================
// LogConfig
// ============================================================================
LogConfig LogConfig::FromJson(const object& j) {
    static constexpr std::array<std::string_view, 7> kKeys{
        "logLevel", "logDir", "access", "error", "maxDays", "rotateDaily", "gzip"};
    RejectUnknownKeys(j, kKeys, "log");
    LogConfig cfg;
    const auto level_name = common::LowerAscii(JsonStringOr(j, "logLevel", common::kDefaultLevel));
    const auto level = ParseLogLevel(level_name);
    if (!level) {
        throw std::invalid_argument(std::format(
            "logLevel '{}' must be none, trace, debug, info, warning, or error", level_name));
    }
    cfg.level = *level;

    const auto path_field = [&](std::string_view name, std::filesystem::path& target) {
        if (auto path = OptionalPath(j, name); !path.empty()) target = std::move(path);
    };
    path_field("logDir", cfg.log_dir);
    path_field("access", cfg.access_path);
    path_field("error", cfg.error_path);

    cfg.max_days = static_cast<uint16_t>(RequireJson(ParseJsonUint64(
        j, "maxDays", std::numeric_limits<uint16_t>::max())).value_or(cfg.max_days));

    cfg.rotate_daily = JsonBoolOr(j, "rotateDaily", cfg.rotate_daily);
    cfg.gzip = JsonBoolOr(j, "gzip", cfg.gzip);

    if (Log::ResolveTargetPath(cfg.log_dir, cfg.error_path, "error", cfg.rotate_daily) ==
        Log::ResolveTargetPath(cfg.log_dir, cfg.access_path, "access", cfg.rotate_daily)) {
        throw std::invalid_argument("log access and error paths must be distinct");
    }
    return cfg;
}

// ============================================================================
// DnsConfig
// ============================================================================
namespace {

udp::endpoint ParseDnsServer(std::string_view text) {
    // Endpoint syntax and default ports belong to configuration normalization.
    uint16_t port = 53;
    if (const auto split = common::SplitHostPort(text);
        split && (!split->bracketed || split->has_port) &&
        (!split->has_port || common::TargetAddress::ParsePort(split->port, port))) {
        if (const auto address = common::ParseLiteral(split->host);
            address && (!split->bracketed || address->is_v6())) {
            return {*address, port};
        }
    }
    throw std::invalid_argument(std::format(
        "dns server '{}' must be an IP, IPv4:port or [IPv6]:port with port 1..65535", text));
}

}  // namespace

DnsConfig DnsConfig::FromJson(const object& j) {
    static constexpr std::array<std::string_view, 5> kKeys{
        "servers", "timeout", "cacheSize", "minTtl", "maxTtl"};
    RejectUnknownKeys(j, kKeys, "dns");
    DnsConfig cfg;
    if (const auto* servers = j.if_contains("servers")) {
        if (!servers->is_array()) {
            throw std::invalid_argument("dns servers must be an array of IP endpoint strings");
        }
        if (servers->as_array().empty()) {
            throw std::invalid_argument(
                "dns servers must not be empty; omit it to use the system resolver");
        }
        cfg.servers.reserve(servers->as_array().size());
        for (const auto& server : servers->as_array()) {
            if (!server.is_string()) {
                throw std::invalid_argument("dns server must be an IP endpoint string");
            }
            cfg.servers.push_back(ParseDnsServer(server.as_string()));
        }
    }
    cfg.timeout    = JsonUint32Or(j, "timeout", cfg.timeout);
    cfg.cache_size = JsonUint32Or(j, "cacheSize", cfg.cache_size);
    cfg.min_ttl    = JsonUint32Or(j, "minTtl", cfg.min_ttl);
    cfg.max_ttl    = JsonUint32Or(j, "maxTtl", cfg.max_ttl);
    return cfg;
}

// ============================================================================
// LimitsConfig
// ============================================================================
LimitsConfig LimitsConfig::FromJson(const object& j) {
    static constexpr std::array<std::string_view, 3> kKeys{
        "maxConnections", "maxConnectionsPerIp", "ipBan"};
    RejectUnknownKeys(j, kKeys, "limits");
    LimitsConfig cfg;
    cfg.max_connections = JsonUint32Or(j, "maxConnections", cfg.max_connections);
    cfg.max_connections_per_ip = JsonUint32Or(j, "maxConnectionsPerIp", cfg.max_connections_per_ip);
    if (const auto* ip_ban = RequireJson(ParseJsonObject(j, "ipBan"))) {
        static constexpr std::array<std::string_view, 4> kIpBanKeys{
            "enabled", "failureLimit", "windowSeconds", "banSeconds"};
        RejectUnknownKeys(*ip_ban, kIpBanKeys, "limits.ipBan");
        cfg.ip_ban.enabled = JsonBoolOr(*ip_ban, "enabled", cfg.ip_ban.enabled);
        cfg.ip_ban.failure_limit =
            JsonUint32Or(*ip_ban, "failureLimit", cfg.ip_ban.failure_limit);
        cfg.ip_ban.window_seconds =
            JsonUint32Or(*ip_ban, "windowSeconds", cfg.ip_ban.window_seconds);
        cfg.ip_ban.ban_seconds =
            JsonUint32Or(*ip_ban, "banSeconds", cfg.ip_ban.ban_seconds);
        if (cfg.ip_ban.failure_limit == 0 ||
            cfg.ip_ban.window_seconds == 0 ||
            cfg.ip_ban.ban_seconds == 0) {
            throw std::invalid_argument(
                "limits.ipBan failureLimit, windowSeconds and banSeconds must be greater than zero");
        }
    }
    return cfg;
}

// ============================================================================
// TimeoutsConfig
// ============================================================================
TimeoutsConfig TimeoutsConfig::FromJson(const object& j) {
    static constexpr std::array<std::string_view, 6> kKeys{
        "handshake", "dial", "write", "connIdle", "uplinkOnly", "downlinkOnly"};
    RejectUnknownKeys(j, kKeys, "timeouts");
    TimeoutsConfig cfg;
    cfg.handshake = JsonUint32Or(j, "handshake", cfg.handshake);
    cfg.dial = JsonUint32Or(j, "dial", cfg.dial);
    cfg.write = JsonUint32Or(j, "write", cfg.write);
    cfg.idle = JsonUint32Or(j, "connIdle", cfg.idle);
    cfg.uplink_only = JsonUint32Or(j, "uplinkOnly", cfg.uplink_only);
    cfg.downlink_only = JsonUint32Or(j, "downlinkOnly", cfg.downlink_only);
    return cfg;
}

// ============================================================================
// RouteRuleConfig
// ============================================================================
RouteRuleConfig RouteRuleConfig::FromJson(const object& j) {
    static constexpr std::array<std::string_view, 16> kKeys{
        "domain", "domainSuffix", "domainKeyword", "domainFull", "domainRegex",
        "geosite", "ip", "geoip", "port", "sourcePort",
        "network", "inboundTag", "user", "source", "protocol", "outboundTag"};
    RejectUnknownKeys(j, kKeys, "routing rule");
    RouteRuleConfig rule;

    // 域名匹配 - 处理 xray 格式 (domain 数组可能包含 geosite:xxx, full:xxx 等)
    if (auto arr = RequireJson(ParseJsonStringArray(j, "domain"))) {
        if (arr->empty()) {
            throw std::invalid_argument("routing domain must not be empty");
        }
        for (std::string& val : *arr) {
            // 解析前缀
            if (val.starts_with("geosite:")) {
                rule.geosite.push_back(RequireRoutingSelector(
                    val.substr(8), "geosite tag", true));
            } else if (val.starts_with("full:")) {
                rule.domain_full.push_back(RequireRoutingDomainName(
                    val.substr(5), "full"));
            } else if (val.starts_with("keyword:")) {
                rule.domain_keyword.push_back(RequireRoutingSelector(
                    val.substr(8), "domain keyword", true));
            } else if (val.starts_with("regexp:")) {
                rule.domain_regex.push_back(RequireRoutingDomainRegexp(
                    val.substr(7)));
            } else if (val.starts_with("domain:")) {
                rule.domain_suffix.push_back(RequireRoutingDomainName(
                    val.substr(7), "suffix"));
            } else {
                // 默认作为后缀匹配
                rule.domain_suffix.push_back(RequireRoutingDomainName(
                    std::move(val), "suffix"));
            }
        }
    }

    struct DomainField {
        std::string_view key;
        std::vector<std::string> RouteRuleConfig::*member;
        std::string (*normalize)(std::string);
    };
    static constexpr DomainField fields[] = {
        {"domainSuffix", &RouteRuleConfig::domain_suffix,
         +[](std::string value) { return RequireRoutingDomainName(std::move(value), "suffix"); }},
        {"domainKeyword", &RouteRuleConfig::domain_keyword,
         +[](std::string value) { return RequireRoutingSelector(std::move(value), "domain keyword", true); }},
        {"domainFull", &RouteRuleConfig::domain_full,
         +[](std::string value) { return RequireRoutingDomainName(std::move(value), "full"); }},
        {"domainRegex", &RouteRuleConfig::domain_regex, RequireRoutingDomainRegexp},
        {"geosite", &RouteRuleConfig::geosite,
         +[](std::string value) { return RequireRoutingSelector(std::move(value), "geosite tag", true); }},
    };
    for (const auto& field : fields) {
        auto values = RequireJson(ParseJsonStringArray(j, field.key));
        if (!values) continue;
        if (values->empty()) {
            throw std::invalid_argument(std::format("routing {} must not be empty", field.key));
        }
        auto& destination = rule.*field.member;
        for (auto& value : *values) {
            destination.push_back(field.normalize(std::move(value)));
        }
    }

    // IP 匹配 - 处理 xray 格式 (ip 数组可能包含 geoip:xxx)
    if (auto arr = RequireJson(ParseJsonStringArray(j, "ip"))) {
        if (arr->empty()) {
            throw std::invalid_argument("routing ip must not be empty");
        }
        for (std::string& val : *arr) {
            if (val.starts_with("geoip:")) {
                rule.geoip.push_back(RequireRoutingSelector(
                    val.substr(6), "geoip tag", true));
            } else {
                rule.ip.push_back(RequireRoutingIpNetwork(val, "ip"));
            }
        }
    }
    if (auto arr = RequireJson(ParseJsonStringArray(j, "geoip"))) {
        if (arr->empty()) {
            throw std::invalid_argument(
                "routing geoip tag must not be empty");
        }
        for (auto& value : *arr) {
            rule.geoip.push_back(RequireRoutingSelector(
                std::move(value), "geoip tag", true));
        }
    }

    // 辅助：解析字符串/数组字段，支持逗号分隔字符串（Xray 格式）
    auto parse_str_or_array = [&](std::string_view key) {
        const auto* value = j.if_contains(key);
        if (!value) {
            return std::vector<std::string>{};
        }
        std::vector<std::string> candidate;
        if (value->is_array()) {
            candidate = JsonStringArrayOrEmpty(j, key);
        } else if (value->is_string()) {
            for (const std::string_view item : SplitRoutingList(value->as_string())) {
                candidate.emplace_back(item);
            }
        } else {
            throw std::invalid_argument(std::format(
                "routing {} must be a string or array of strings", key));
        }
        if (candidate.empty()) {
            throw std::invalid_argument(std::format(
                "routing {} must not be empty", key));
        }
        return candidate;
    };

    // 端口（支持 Xray 格式: "53,443,1000-2000"）
    AppendRoutingPortField(j, "port", rule.port);

    // 网络类型（支持 Xray 格式: "tcp,udp"）
    {
        auto vals = parse_str_or_array("network");
        for (auto& value : vals) {
            rule.network.push_back(RequireRoutingNetwork(std::move(value)));
        }
    }

    // 入站标签
    {
        auto vals = parse_str_or_array("inboundTag");
        for (auto& value : vals) {
            rule.inbound_tag.push_back(RequireRoutingSelector(
                std::move(value), "inboundTag", false));
        }
    }

    // 用户 email（Xray user 字段）
    {
        auto vals = parse_str_or_array("user");
        for (auto& value : vals) {
            rule.user.push_back(RequireRoutingSelector(
                std::move(value), "user", false));
        }
    }

    // 来源 IP/CIDR（Xray source 字段）
    for (const auto& value : parse_str_or_array("source")) {
        rule.source.push_back(RequireRoutingIpNetwork(value, "source"));
    }

    // 来源端口（Xray sourcePort 字段）
    AppendRoutingPortField(j, "sourcePort", rule.source_port);

    // 嗅探协议（Xray protocol 字段）
    {
        auto vals = parse_str_or_array("protocol");
        for (auto& value : vals) {
            rule.protocol.push_back(RequireRoutingSelector(
                std::move(value), "protocol", true));
        }
    }

    // 目标出站
    rule.outbound_tag = JsonStringOr(j, "outboundTag", "");

    const bool has_condition =
        !rule.domain_suffix.empty() ||
        !rule.domain_keyword.empty() || !rule.domain_full.empty() ||
        !rule.domain_regex.empty() || !rule.geosite.empty() ||
        !rule.ip.empty() || !rule.geoip.empty() || !rule.port.empty() ||
        !rule.network.empty() || !rule.inbound_tag.empty() ||
        !rule.user.empty() || !rule.source.empty() ||
        !rule.source_port.empty() || !rule.protocol.empty();
    if (!has_condition) {
        throw std::invalid_argument(
            "routing rule must contain at least one condition");
    }

    return rule;
}

// ============================================================================
// RoutingConfig
// ============================================================================
RoutingConfig RoutingConfig::FromJson(const object& j) {
    static constexpr std::array<std::string_view, 2> kKeys{"domainStrategy", "rules"};
    RejectUnknownKeys(j, kKeys, "routing");
    RoutingConfig cfg;
    cfg.domain_strategy = ParseRoutingDomainStrategy(j);
    if (const auto* rules = j.if_contains("rules")) {
        if (!rules->is_array()) {
            throw std::invalid_argument("routing rules must be an array of objects");
        }
        for (const auto& rule : rules->as_array()) {
            if (!rule.is_object()) {
                throw std::invalid_argument("routing rules entries must be objects");
            }
            cfg.rules.push_back(RouteRuleConfig::FromJson(rule.as_object()));
        }
    }
    return cfg;
}

// ============================================================================
// WsConfig / StreamSettings
// ============================================================================

namespace {

transport::WsConfig ParseWsConfig(const object& j) {
    static constexpr std::array<std::string_view, 3> kKeys{
        "path", "headers", "realIpHeader"};
    RejectUnknownKeys(j, kKeys, "wsSettings");
    transport::WsConfig cfg;
    cfg.path = RequireJson(infra::NormalizeTransportPath(
        JsonStringOr(j, "path", ""), "ws path"));
    parse_http_headers(j, cfg.headers);
    cfg.real_ip_header = common::LowerAscii(
        JsonStringOr(j, "realIpHeader", cfg.real_ip_header));
    require_http_header_name(cfg.real_ip_header, "ws realIpHeader");
    return cfg;
}

transport::HttpUpgradeConfig ParseHttpUpgradeConfig(const object& j) {
    static constexpr std::array<std::string_view, 4> kKeys{
        "path", "host", "headers", "realIpHeader"};
    RejectUnknownKeys(j, kKeys, "httpupgradeSettings");
    transport::HttpUpgradeConfig cfg;
    cfg.path = RequireJson(infra::NormalizeTransportPath(
        JsonStringOr(j, "path", ""), "http upgrade path"));
    cfg.host = RequireJson(infra::NormalizeHttpAuthority(
        JsonStringOr(j, "host", ""), "http upgrade host"));
    parse_http_headers(j, cfg.headers);
    cfg.real_ip_header = common::LowerAscii(JsonStringOr(j, "realIpHeader", ""));
    require_http_header_name(
        cfg.real_ip_header, "http upgrade realIpHeader");
    return cfg;
}

transport::HttpConfig ParseHttpConfig(const object& j) {
    static constexpr std::array<std::string_view, 7> kKeys{
        "path", "host", "method", "headers", "realIpHeader", "forceHttp2", "initialWindowSize"};
    RejectUnknownKeys(j, kKeys, "httpSettings");
    transport::HttpConfig cfg;
    cfg.path = RequireJson(infra::NormalizeTransportPath(
        JsonStringOr(j, "path", ""), "http path"));
    cfg.host = RequireJson(infra::NormalizeHttpAuthority(
        JsonStringOr(j, "host", ""), "http host"));
    cfg.method = JsonStringOr(j, "method", "");
    if (!cfg.method.empty() &&
        !common::IsValidHttpHeaderName(cfg.method)) {
        throw std::invalid_argument("http method must be a valid HTTP token");
    }
    parse_http_headers(j, cfg.headers);
    cfg.real_ip_header = common::LowerAscii(JsonStringOr(j, "realIpHeader", ""));
    require_http_header_name(cfg.real_ip_header, "http realIpHeader");
    cfg.force_http2 = JsonBoolOr(j, "forceHttp2", false);
    cfg.initial_window_size = RequireJson(ParseHttp2InitialWindow(j));
    return cfg;
}

transport::GrpcConfig ParseGrpcConfig(const object& j) {
    static constexpr std::array<std::string_view, 5> kKeys{
        "authority", "serviceName", "userAgent", "multiMode", "initialWindowSize"};
    RejectUnknownKeys(j, kKeys, "grpcSettings");
    transport::GrpcConfig cfg;
    cfg.authority = RequireJson(infra::NormalizeHttpAuthority(
        JsonStringOr(j, "authority", ""), "grpc authority"));
    cfg.service_name = JsonStringOr(j, "serviceName", "");
    cfg.user_agent = JsonStringOr(j, "userAgent", "");
    cfg.multi_mode = JsonBoolOr(j, "multiMode", false);
    RequireJson(infra::ValidateGrpcServiceName(
        cfg.service_name, "grpc serviceName"));
    if (!common::IsValidHttpHeaderValue(cfg.user_agent)) {
        throw std::invalid_argument(
            "grpc userAgent contains invalid control characters");
    }
    cfg.initial_window_size = RequireJson(ParseHttp2InitialWindow(j));
    return cfg;
}

enum class XHttpEndpoint { Listener, Upload, Download };

transport::XHttpConfig ParseXHttpConfig(const object& j, XHttpEndpoint endpoint);
void ParseStreamSecurity(const object& j, transport::StreamEndpointRole role,
                         transport::StreamSettings& cfg);

std::shared_ptr<const transport::XHttpDownloadSettings> ParseXHttpDownloadSettings(
    const object& j) {
    static constexpr std::array<std::string_view, 9> kKeys{
        "address", "port", "sendThrough", "sendThroughStrategy",
        "network", "security", "tlsSettings", "realitySettings", "xhttpSettings"};
    RejectUnknownKeys(j, kKeys, "xhttpSettings.downloadSettings");
    auto settings = std::make_shared<transport::XHttpDownloadSettings>();

    const auto* address_val = j.if_contains("address");
    if (!address_val) {
        throw std::invalid_argument("xhttp download address is required");
    }
    if (!address_val->is_string() || address_val->as_string().empty()) {
        throw std::invalid_argument("xhttp download address must be a non-empty string");
    }
    settings->address = RequireJson(infra::NormalizeTlsServerName(
        common::WithoutTrailingRootDot(address_val->as_string()),
        "xhttp download address"));

    if (!j.contains("port")) {
        throw std::invalid_argument("xhttp download port is required");
    }
    const auto parsed_port = ReadJsonPort(j, "port");
    if (!parsed_port.Valid()) {
        throw std::invalid_argument(
            "xhttp download port must be an integer between 1 and 65535");
    }
    settings->port = parsed_port.value;

    if (auto bind = infra::ParseOptionalOutboundBind(j, "xhttp download")) {
        settings->send_through = std::move(*bind);
    }

    if (!common::EqualsAsciiCI(JsonStringOr(j, "network", common::kXHttp), common::kXHttp)) {
        throw std::invalid_argument("xhttp download network must be xhttp");
    }
    transport::StreamSettings stream;
    ParseStreamSecurity(j, transport::StreamEndpointRole::Outbound, stream);
    auto& download = stream.EnsureXHttp();
    if (const auto* child = RequireJson(ParseJsonObject(j, "xhttpSettings"))) {
        download = ParseXHttpConfig(*child, XHttpEndpoint::Download);
    }
    if (download.IsStreamOne()) {
        throw std::invalid_argument("xhttp download mode stream-one is not supported");
    }
    settings->stream_settings = transport::NormalizeStreamSettings(std::move(stream));
    return settings;
}

// Xray-core SplitHTTPConfig.Build rejects any mode outside this set.
transport::XHttpMode ParseXHttpMode(std::string_view value) {
    if (common::EqualsAsciiCI(value, "auto")) return transport::XHttpMode::Auto;
    if (common::EqualsAsciiCI(value, "packet-up")) return transport::XHttpMode::PacketUp;
    if (common::EqualsAsciiCI(value, "stream-up")) return transport::XHttpMode::StreamUp;
    if (common::EqualsAsciiCI(value, "stream-one")) return transport::XHttpMode::StreamOne;
    throw std::invalid_argument(std::format("xhttp mode '{}' is not supported", common::LowerAscii(value)));
}

transport::XHttpConfig ParseXHttpConfig(const object& j, XHttpEndpoint endpoint) {
    static constexpr std::array<std::string_view, 7> kKeys{
        "path", "host", "mode", "headers", "noGrpcHeader", "noSseHeader", "downloadSettings"};
    RejectUnknownKeys(j, kKeys, "xhttpSettings");
    transport::XHttpConfig cfg;
    cfg.path = RequireJson(infra::NormalizeTransportPath(
        JsonStringOr(j, "path", ""), "xhttp path"));
    cfg.host = RequireJson(infra::NormalizeHttpAuthority(
        JsonStringOr(j, "host", ""), "xhttp host"));
    cfg.mode = ParseXHttpMode(JsonStringOr(j, "mode", "auto"));
    parse_http_headers(j, cfg.headers);
    cfg.no_grpc_header = JsonBoolOr(j, "noGrpcHeader", false);
    cfg.no_sse_header = JsonBoolOr(j, "noSseHeader", false);
    if (const auto* declaration = RequireJson(ParseJsonObject(j, "downloadSettings"))) {
        if (endpoint == XHttpEndpoint::Download)
            throw std::invalid_argument("nested xhttp downloadSettings is not supported");
        if (endpoint == XHttpEndpoint::Listener)
            throw std::invalid_argument("inbound xhttp cannot use downloadSettings");
        if (cfg.IsStreamOne())
            throw std::invalid_argument("xhttp upload mode stream-one cannot use downloadSettings");
        cfg.download_settings = ParseXHttpDownloadSettings(*declaration);
    }
    return cfg;
}

transport::RealityConfig ParseRealityConfig(const object& j, transport::StreamEndpointRole role) {
    transport::RealityConfig cfg;
    cfg.alpn = JsonStringArrayOrEmpty(j, "alpn");
    if (!transport::IsValidTlsAlpn(cfg.alpn)) {
        throw std::invalid_argument(
            "realitySettings alpn entries must contain between 1 and 255 bytes and must be unique");
    }
    if (role == transport::StreamEndpointRole::Inbound) {
        static constexpr std::array<std::string_view, 10> kKeys{
            "dest", "xver", "serverNames", "privateKey", "shortIds",
            "minClientVer", "maxClientVer", "maxTimeDiff", "mldsa65Seed", "alpn"};
        RejectUnknownKeys(j, kKeys, "inbound realitySettings");
        infra::RealityServerInput server;
        server.dest = RequireJson(ParseJsonString(j, "dest"));
        server.xver = RequireJson(ParseJsonUint64(j, "xver")).value_or(0);
        server.server_names = JsonStringArrayOrEmpty(j, "serverNames");
        server.private_key = RequireJson(ParseJsonString(j, "privateKey"));
        server.short_ids = JsonStringArrayOrEmpty(j, "shortIds");
        server.min_client_ver = JsonStringOr(j, "minClientVer", "");
        server.max_client_ver = JsonStringOr(j, "maxClientVer", "");
        server.max_time_diff = RequireJson(ParseJsonUint64(j, "maxTimeDiff")).value_or(0);
        server.mldsa65_seed = RequireJson(ParseJsonString(j, "mldsa65Seed"));
        RequireJson(infra::ApplyRealityServerInput(server, cfg));
        RequireJson(infra::ValidateInboundReality(cfg));
        return cfg;
    }
    static constexpr std::array<std::string_view, 7> kKeys{
        "serverName", "publicKey", "shortId", "fingerprint", "spiderX", "mldsa65Verify", "alpn"};
    RejectUnknownKeys(j, kKeys, "outbound realitySettings");
    if (const auto mldsa65_verify = RequireJson(ParseJsonString(j, "mldsa65Verify"))) {
        auto parsed = transport::ParseRealityMldsa65PublicKey(*mldsa65_verify);
        if (!parsed) {
            throw std::invalid_argument("REALITY mldsa65Verify is invalid");
        }
        cfg.mldsa65_verify =
            std::make_shared<const transport::RealityMldsa65PublicKey>(*parsed);
    }
    if (const auto fingerprint = RequireJson(ParseJsonString(j, "fingerprint"))) {
        if (fingerprint->empty()) {
            throw std::invalid_argument("realitySettings.fingerprint must not be empty");
        }
        auto normalized = transport::NormalizeRealityFingerprint(*fingerprint);
        if (!normalized) {
            throw std::invalid_argument("REALITY fingerprint is invalid");
        }
        cfg.fingerprint = std::move(*normalized);
    }
    if (const auto server_name = RequireJson(ParseJsonString(j, "serverName"))) {
        cfg.server_name = common::LowerAscii(*server_name);
        if (!infra::IsValidRealityServerName(cfg.server_name)) {
            throw std::invalid_argument("REALITY serverName is invalid");
        }
    }
    if (const auto public_key = RequireJson(ParseJsonString(j, "publicKey"))) {
        if (public_key->empty()) {
            throw std::invalid_argument("realitySettings.publicKey must not be empty");
        }
        auto parsed = transport::ParseRealityKey(*public_key);
        if (!parsed) {
            throw std::invalid_argument("REALITY publicKey is invalid");
        }
        cfg.public_key = *parsed;
    }
    auto short_id = transport::ParseRealityShortId(
        JsonStringOr(j, "shortId", ""));
    if (!short_id) {
        throw std::invalid_argument("REALITY shortId is invalid");
    }
    cfg.short_id = *short_id;
    cfg.spider_x = JsonStringOr(j, "spiderX", "");
    if (!cfg.spider_x.empty() &&
        (cfg.spider_x.front() != '/' ||
         !common::IsValidHttpRequestTarget(cfg.spider_x))) {
        throw std::invalid_argument(
            "REALITY spiderX must be a valid HTTP path starting with '/'");
    }
    if (!cfg.public_key) throw std::invalid_argument("outbound REALITY requires publicKey");
    return cfg;
}

void ParseStreamSecurity(const object& j, transport::StreamEndpointRole role,
                         transport::StreamSettings& cfg) {
    const auto security_mode =
        transport::ParseSecurityMode(JsonStringOr(j, "security", common::kNone));
    if (security_mode == transport::SecurityMode::Unsupported) {
        throw std::invalid_argument("streamSettings.security is unsupported");
    }

    const auto* tls_obj = RequireJson(ParseJsonObject(j, "tlsSettings"));
    const auto* reality_obj = RequireJson(ParseJsonObject(j, "realitySettings"));
    if (tls_obj && security_mode != transport::SecurityMode::Tls) {
        throw std::invalid_argument("tlsSettings requires security \"tls\"");
    }
    if (reality_obj && security_mode != transport::SecurityMode::Reality) {
        throw std::invalid_argument("realitySettings requires security \"reality\"");
    }

    if (security_mode == transport::SecurityMode::Tls) {
        static constexpr std::array<std::string_view, 9> kTlsKeys{
            "minVersion", "maxVersion", "serverName", "allowInsecure",
            "caFile", "alpn", "certFile", "keyFile", "selfSigned"};
        if (tls_obj) {
            RejectUnknownKeys(*tls_obj, kTlsKeys, "tlsSettings");
        }
        auto& tls_cfg = cfg.EnsureTls();
        if (tls_obj) {
            tls_cfg.min_version = ParseTlsVersion(
                JsonStringOr(*tls_obj, "minVersion", "1.2"), "minVersion");
            tls_cfg.max_version = ParseTlsVersion(
                JsonStringOr(*tls_obj, "maxVersion", "1.3"), "maxVersion");
            if (tls_cfg.min_version > tls_cfg.max_version) {
                throw std::invalid_argument("tls minVersion must not exceed maxVersion");
            }
            tls_cfg.server_name = RequireJson(infra::NormalizeTlsServerName(
                JsonStringOr(*tls_obj, "serverName", ""), "tls serverName"));
            tls_cfg.allow_insecure = JsonBoolOr(*tls_obj, "allowInsecure", false);
            tls_cfg.ca_file = OptionalPath(*tls_obj, "caFile");
            tls_cfg.self_signed = JsonBoolOr(*tls_obj, "selfSigned", false);
            if (role == transport::StreamEndpointRole::Inbound && tls_obj->contains("allowInsecure")) {
                throw std::invalid_argument("inbound tls allowInsecure is not supported");
            }
            if (role == transport::StreamEndpointRole::Inbound && tls_obj->contains("caFile")) {
                throw std::invalid_argument("inbound tls caFile is not supported");
            }
            if (role == transport::StreamEndpointRole::Outbound && tls_obj->contains("selfSigned")) {
                throw std::invalid_argument("outbound tls selfSigned is not supported");
            }
            if (tls_cfg.allow_insecure && !tls_cfg.ca_file.empty()) {
                throw std::invalid_argument("tls caFile cannot be used with allowInsecure");
            }
            tls_cfg.alpn = JsonStringArrayOrEmpty(*tls_obj, "alpn");
            if (!transport::IsValidTlsAlpn(tls_cfg.alpn)) {
                throw std::invalid_argument(
                    "tls alpn entries must contain between 1 and 255 bytes and must be unique");
            }
            tls_cfg.cert_file = OptionalPath(*tls_obj, "certFile");
            tls_cfg.key_file = OptionalPath(*tls_obj, "keyFile");
            if (tls_cfg.cert_file.empty() != tls_cfg.key_file.empty()) {
                throw std::invalid_argument("tls certFile and keyFile must be configured together");
            }
        }
        if (role == transport::StreamEndpointRole::Inbound) {
            if (tls_cfg.self_signed && tls_cfg.HasCertificatePair()) {
                throw std::invalid_argument(
                    "inbound tls cannot combine selfSigned with certFile/keyFile");
            }
            if (!tls_cfg.self_signed && !tls_cfg.HasCertificatePair()) {
                throw std::invalid_argument(
                    "inbound tls requires certFile and keyFile, or explicit selfSigned: true");
            }
        }
    } else if (security_mode == transport::SecurityMode::Reality) {
        if (!reality_obj) {
            throw std::invalid_argument("security \"reality\" requires realitySettings");
        }
        cfg.security = ParseRealityConfig(*reality_obj, role);
    }
}

}  // namespace

transport::StreamSettings ParseStreamSettings(
    const object& j, transport::StreamEndpointRole role) {
    static constexpr std::array<std::string_view, 9> kKeys{
        "network", "security", "tlsSettings", "realitySettings",
        "wsSettings", "httpupgradeSettings", "httpSettings", "grpcSettings", "xhttpSettings"};
    RejectUnknownKeys(j, kKeys, "streamSettings");

    transport::StreamSettings cfg;
    const auto network = JsonStringOr(j, "network", common::kTcp);
    const auto network_mode = transport::ParseNetworkMode(network);
    if (network_mode == transport::NetworkMode::Unsupported) {
        throw std::invalid_argument("streamSettings.network is unsupported");
    }
    cfg.SetNetworkMode(network_mode);
    ParseStreamSecurity(j, role, cfg);

    const auto* ws = RequireJson(ParseJsonObject(j, "wsSettings"));
    const auto* http_upgrade = RequireJson(ParseJsonObject(j, "httpupgradeSettings"));
    const auto* http = RequireJson(ParseJsonObject(j, "httpSettings"));
    const auto* grpc = RequireJson(ParseJsonObject(j, "grpcSettings"));
    const auto* xhttp = RequireJson(ParseJsonObject(j, "xhttpSettings"));

    if (ws && network_mode != transport::NetworkMode::Ws) {
        throw std::invalid_argument("wsSettings requires network \"ws\"");
    }
    if (http_upgrade && network_mode != transport::NetworkMode::HttpUpgrade) {
        throw std::invalid_argument("httpupgradeSettings requires network \"httpupgrade\"");
    }
    if (http && network_mode != transport::NetworkMode::Http) {
        throw std::invalid_argument("httpSettings requires network \"http\" or \"h2\"");
    }
    if (grpc && network_mode != transport::NetworkMode::Grpc) {
        throw std::invalid_argument("grpcSettings requires network \"grpc\"");
    }
    if (xhttp && network_mode != transport::NetworkMode::XHttp) {
        throw std::invalid_argument("xhttpSettings requires network \"xhttp\"");
    }

    if (ws) cfg.EnsureWs() = infra::ParseWsConfig(*ws);
    if (http_upgrade) cfg.EnsureHttpUpgrade() = infra::ParseHttpUpgradeConfig(*http_upgrade);
    if (http) cfg.EnsureHttp() = infra::ParseHttpConfig(*http);
    if (grpc) cfg.EnsureGrpc() = infra::ParseGrpcConfig(*grpc);
    if (xhttp) {
        cfg.EnsureXHttp() = ParseXHttpConfig(*xhttp, role == transport::StreamEndpointRole::Inbound
            ? XHttpEndpoint::Listener : XHttpEndpoint::Upload);
    }
    if (common::EqualsAsciiCI(network, "h2")) {
        cfg.EnsureHttp().force_http2 = true;
    }

    return transport::NormalizeStreamSettings(std::move(cfg));
}

// ============================================================================
// StaticInboundConfig
// ============================================================================
namespace {

void ParseStaticClients(
    const object& settings,
    std::string_view credential_field,
    bool allow_flow,
    std::vector<InboundUserSpec>& out) {
    const auto* client_values = settings.if_contains("clients");
    if (!client_values || !client_values->is_array()) {
        throw std::invalid_argument("inbound settings.clients must be an array");
    }
    out.reserve(out.size() + client_values->as_array().size());
    for (const auto& client : client_values->as_array()) {
        if (!client.is_object()) {
            throw std::invalid_argument("clients entries must be objects");
        }
        const auto& client_obj = client.as_object();
        if (allow_flow) {
            const std::array<std::string_view, 3> keys{credential_field, "flow", "email"};
            RejectUnknownKeys(client_obj, keys, "inbound settings.clients[]");
        } else {
            const std::array<std::string_view, 2> keys{credential_field, "email"};
            RejectUnknownKeys(client_obj, keys, "inbound settings.clients[]");
        }
        auto credential = JsonStringOr(client_obj, credential_field, "");
        if (credential.empty()) {
            throw std::invalid_argument(std::format(
                "inbound settings.clients[{}].{} is required", out.size(), credential_field));
        }
        out.push_back(InboundUserSpec{
            .user_id = 0,
            .email = JsonStringOr(client_obj, "email", ""),
            .credential = std::move(credential),
            .flow = allow_flow
                ? common::LowerAscii(JsonStringOr(client_obj, "flow", ""))
                : std::string{},
            .speed_limit = 0,
            .device_limit = 0,
        });
    }
}

void ParseStaticSettings(
    std::string_view protocol,
    const object& settings,
    StaticInboundConfig& cfg) {
    if (protocol == common::kVmess) {
        static constexpr std::array<std::string_view, 1> kKeys{"clients"};
        RejectUnknownKeys(settings, kKeys, "vmess inbound settings");
        cfg.settings = std::monostate{};
        ParseStaticClients(settings, "id", false, cfg.users);
        return;
    }
    if (protocol == common::kVless) {
        static constexpr std::array<std::string_view, 2> kKeys{"decryption", "clients"};
        RejectUnknownKeys(settings, kKeys, "vless inbound settings");
        VlessInboundSpec spec;
        spec.decryption = JsonStringOr(settings, "decryption", common::kNone);
        if (spec.decryption.empty()) throw std::invalid_argument("VLESS decryption must not be empty");
        if (common::EqualsAsciiCI(spec.decryption, common::kNone)) {
            spec.decryption = std::string(common::kNone);
        }
        cfg.settings = std::move(spec);
        ParseStaticClients(settings, "id", true, cfg.users);
        return;
    }
    if (protocol == common::kTrojan) {
        static constexpr std::array<std::string_view, 1> kKeys{"clients"};
        RejectUnknownKeys(settings, kKeys, "trojan inbound settings");
        cfg.settings = std::monostate{};
        ParseStaticClients(settings, "password", false, cfg.users);
        return;
    }
    if (protocol == common::kAnyTLS) {
        static constexpr std::array<std::string_view, 2> kKeys{"paddingScheme", "clients"};
        RejectUnknownKeys(settings, kKeys, "anytls inbound settings");
        AnyTlsInboundSpec spec;
        if (const auto* padding = settings.if_contains("paddingScheme")) {
            if (padding->is_null()) throw std::invalid_argument("paddingScheme must not be null");
            spec.padding_scheme = RequireJson(
                infra::ParseAnyTlsPaddingScheme(*padding, "paddingScheme"));
        }
        cfg.settings = std::move(spec);
        ParseStaticClients(settings, "password", false, cfg.users);
        return;
    }
    if (protocol == common::kHysteria || protocol == common::kHysteria2) {
        static constexpr std::array<std::string_view, 3> kKeys{"upMbps", "downMbps", "clients"};
        RejectUnknownKeys(settings, kKeys, "hysteria inbound settings");
        HysteriaInboundSpec spec;
        spec.up_mbps = JsonUint32Or(settings, "upMbps", spec.up_mbps);
        spec.down_mbps = JsonUint32Or(settings, "downMbps", spec.down_mbps);
        cfg.settings = spec;
        ParseStaticClients(settings, "password", false, cfg.users);
        return;
    }
    if (protocol == common::kShadowsocks) {
        static constexpr std::array<std::string_view, 3> kKeys{"method", "serverKey", "clients"};
        RejectUnknownKeys(settings, kKeys, "shadowsocks inbound settings");
        ShadowsocksInboundSpec spec;
        spec.method = common::LowerAscii(JsonStringOr(settings, "method", spec.method));
        if (spec.method.empty()) throw std::invalid_argument("Shadowsocks method must not be empty");
        spec.server_key = JsonStringOr(settings, "serverKey", "");
        if (settings.contains("serverKey") && spec.server_key.empty())
            throw std::invalid_argument("Shadowsocks serverKey must not be empty");
        cfg.settings = std::move(spec);
        ParseStaticClients(settings, "password", false, cfg.users);
        return;
    }
    throw std::invalid_argument(std::format("static inbound has unsupported protocol '{}'", protocol));
}

[[nodiscard]] std::optional<routing::OutboundSelectionPolicy>
ParseStaticInboundOutboundPolicy(const object& j) {
    const auto* raw = j.if_contains("outbound");
    if (!raw) return std::nullopt;
    if (raw->is_string()) {
        if (raw->as_string().empty()) {
            throw std::invalid_argument("static inbound outbound tag must not be empty");
        }
        return routing::OutboundSelectionPolicy{routing::ForceOutbound(raw->as_string())};
    }
    if (raw->is_object()) {
        static constexpr std::array<std::string_view, 1> kOutboundKeys{"fallback"};
        RejectUnknownKeys(raw->as_object(), kOutboundKeys, "static inbound outbound");
        std::string fallback = JsonStringOr(raw->as_object(), "fallback", common::kDirect);
        if (fallback.empty()) {
            throw std::invalid_argument("static inbound outbound.fallback must not be empty");
        }
        return routing::OutboundSelectionPolicy{routing::RouteWithFallback(std::move(fallback))};
    }
    throw std::invalid_argument(
        "static inbound outbound must be a string tag or {\"fallback\": \"<tag>\"}");
}

}  // namespace

StaticInboundConfig StaticInboundConfig::FromJson(const object& j) {
    static constexpr std::array<std::string_view, 9> kKeys{
        "tag", "protocol", "listen", "port", "proxyProtocol",
        "settings", "streamSettings", "sniffing", "outbound"};
    RejectUnknownKeys(j, kKeys, "inbound");

    StaticInboundConfig cfg;
    if (const auto* p = j.if_contains("tag")) {
        if (p->is_string()) {
            cfg.tags.push_back(std::string(p->as_string()));
        } else if (p->is_array()) {
            if (p->as_array().empty()) {
                throw std::invalid_argument("static inbound tag array must not be empty");
            }
            for (const auto& item : p->as_array()) {
                if (!item.is_string()) {
                    throw std::invalid_argument("static inbound tag array must contain only strings");
                }
                cfg.tags.push_back(std::string(item.as_string()));
            }
        } else {
            throw std::invalid_argument("static inbound tag must be a string or array of strings");
        }
    }

    if (const auto* proto = j.if_contains("protocol")) {
        if (!proto->is_string()) {
            throw std::invalid_argument("static inbound protocol must be a string");
        }
        cfg.protocol = common::LowerAscii(std::string(proto->as_string()));
    }

    cfg.listen = ParseInboundListen(j, "listen", "static inbound listen", cfg.listen);
    cfg.port = RequiredJsonPort(j, "port");
    cfg.proxy_protocol = ParseProxyProtocolMode(j, "proxyProtocol");

    const auto* settings = RequireJson(ParseJsonObject(j, "settings"));
    if (!settings) throw std::invalid_argument("inbound settings.clients is required");
    ParseStaticSettings(cfg.protocol, *settings, cfg);

    if (const auto* stream_settings = RequireJson(ParseJsonObject(j, "streamSettings"))) {
        cfg.stream_settings = infra::ParseStreamSettings(
            *stream_settings, transport::StreamEndpointRole::Inbound);
    }
    if ((cfg.protocol == common::kHysteria || cfg.protocol == common::kHysteria2) &&
        !cfg.stream_settings.IsTls()) {
        throw std::invalid_argument("Hysteria static inbound requires streamSettings.security \"tls\"");
    }

    if (const auto* sniffing = RequireJson(ParseJsonObject(j, "sniffing"))) {
        static constexpr std::array<std::string_view, 5> kSniffKeys{
            "enabled", "metadataOnly", "routeOnly", "domainsExcluded", "destOverride"};
        RejectUnknownKeys(*sniffing, kSniffKeys, "sniffing");
        cfg.sniffing.enabled = JsonBoolOr(*sniffing, "enabled", true);
        cfg.sniffing.metadata_only = JsonBoolOr(*sniffing, "metadataOnly", false);
        cfg.sniffing.route_only = JsonBoolOr(*sniffing, "routeOnly", true);
        cfg.sniffing.domains_excluded =
            JsonStringArrayOrEmpty(*sniffing, "domainsExcluded");
        for (auto& excluded : cfg.sniffing.domains_excluded) {
            if (!common::IsValidDnsHostname(
                    excluded, common::TrailingDotPolicy::Allow)) {
                throw std::invalid_argument(std::format(
                    "sniffing domainsExcluded contains invalid DNS hostname '{}'",
                    excluded));
            }
            common::NormalizeDnsHostnameInPlace(excluded);
        }
        cfg.sniffing.dest_override = RequireJson(infra::ParseSniffDestOverride(
            JsonStringArrayOrEmpty(*sniffing, "destOverride")));
    }

    cfg.outbound_policy = ParseStaticInboundOutboundPolicy(j);
    return cfg;
}

// ============================================================================
// Config
// ============================================================================

namespace {

template <typename Item>
void LoadConfigItems(const infra::value& value, std::vector<Item>& destination);

void ApplyConfigFragment(const object& j, Config& cfg, bool& has_routing, bool is_root) {
    if (is_root) {
        static constexpr std::array<std::string_view, 11> kRootKeys{
            "log", "workers", "blockQuic", "dns", "limits", "timeouts",
            "includes", "panels", "inbounds", "outbounds", "routing"};
        RejectUnknownKeys(j, kRootKeys, "config");
    } else {
        static constexpr std::array<std::string_view, 4> kIncludeKeys{
            "panels", "inbounds", "outbounds", "routing"};
        RejectUnknownKeys(j, kIncludeKeys, "included config");
    }

    if (const auto* panels = j.if_contains("panels")) {
        if (!panels->is_array()) {
            throw std::invalid_argument("panels must be an array");
        }
        for (const auto& panel : panels->as_array()) {
            if (!panel.is_object()) {
                throw std::invalid_argument("panel entry must be an object");
            }
            cfg.panels.push_back(PanelConfig::FromJson(panel.as_object()));
        }
    }
    if (const auto* inbounds = j.if_contains("inbounds")) {
        LoadConfigItems(*inbounds, cfg.static_inbounds);
    }
    if (const auto* outbounds = j.if_contains("outbounds")) {
        LoadConfigItems(*outbounds, cfg.outbounds);
    }
    if (const auto* routing = j.if_contains("routing")) {
        if (!routing->is_object()) {
            throw std::invalid_argument("routing must be an object");
        }
        if (has_routing) {
            throw std::invalid_argument("routing must be declared at most once across config and includes");
        }
        has_routing = true;
        cfg.routing = RoutingConfig::FromJson(routing->as_object());
    }
}

}  // namespace

std::optional<Config> ParseConfig(const object& j) {
    Config cfg;

    try {
        bool has_routing = false;
        ApplyConfigFragment(j, cfg, has_routing, true);

        if (const auto* log = RequireJson(ParseJsonObject(j, "log"))) {
            cfg.log = LogConfig::FromJson(*log);
        }

        if (const auto* mode = j.if_contains("blockQuic")) {
            cfg.block_quic = ParseQuicBlockMode(*mode);
        }
        cfg.workers = JsonUint32Or(j, "workers", cfg.workers);
        if (cfg.workers > common::kMaxWorkers) {
            throw std::invalid_argument(std::format(
                "workers must be between 0 and {}", common::kMaxWorkers));
        }

        if (const auto* dns = RequireJson(ParseJsonObject(j, "dns"))) {
            cfg.dns = DnsConfig::FromJson(*dns);
        }

        if (const auto* limits = RequireJson(ParseJsonObject(j, "limits"))) {
            cfg.limits = LimitsConfig::FromJson(*limits);
        }

        if (const auto* timeouts = RequireJson(ParseJsonObject(j, "timeouts"))) {
            cfg.timeouts = TimeoutsConfig::FromJson(*timeouts);
        }

        cfg.includes = JsonStringArrayOrEmpty(j, "includes");
        for (const auto& entry : cfg.includes) ValidatePath(entry, "includes entry");

        if (cfg.workers == 0) {
            cfg.workers = std::thread::hardware_concurrency();
            if (cfg.workers == 0) {
                cfg.workers = 1;
            }
        }

        return cfg;
    } catch (const std::invalid_argument& e) {
        Log::WriteConsole(LogLevel::ERROR, std::format("Failed to parse config: {}", e.what()));
        return std::nullopt;
    }
}

namespace {

// 只有 ENOENT 表示缺失；在同一已打开的描述符上判重与读取。
struct ConfigFileAbsent {};
struct ConfigFileInvalid {};
using ConfigFileLoad = std::variant<value, ConfigFileAbsent, ConfigFileInvalid>;
using ConfigFileRead = std::variant<std::string, ConfigFileAbsent, ConfigFileInvalid>;

using ConfigFileIdentities = std::set<std::pair<dev_t, ino_t>>;

ConfigFileRead ReadConfigFile(const std::filesystem::path& path,
                              ConfigFileIdentities* visited = nullptr) {
    const auto file_name = path.filename().string();
    const common::FileDescriptor file(::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC));
    if (file.fd < 0) {
        const int error = errno;
        if (error == ENOENT) {
            return ConfigFileAbsent{};
        }
        Log::WriteConsole(LogLevel::ERROR, std::format(
            "Configuration read failed: file={} reason={}",
            file_name, std::generic_category().message(error)));
        return ConfigFileInvalid{};
    }

    struct stat info{};
    if (::fstat(file.fd, &info) != 0) {
        const int error = errno;
        Log::WriteConsole(LogLevel::ERROR, std::format(
            "Configuration stat failed: file={} reason={}",
            file_name, std::generic_category().message(error)));
        return ConfigFileInvalid{};
    }
    if (!S_ISREG(info.st_mode)) {
        Log::WriteConsole(LogLevel::ERROR, std::format(
            "--config expects a file, got {}: {}",
            S_ISDIR(info.st_mode) ? "directory" : "non-regular file", path.string()));
        return ConfigFileInvalid{};
    }
    if (visited && !visited->emplace(info.st_dev, info.st_ino).second) {
        Log::WriteConsole(LogLevel::ERROR, std::format(
            "Duplicate or self-referencing config include: file={}", path.string()));
        return ConfigFileInvalid{};
    }

    std::string content;
    std::array<char, 16 * 1024> chunk;
    for (;;) {
        const ssize_t count = ::read(file.fd, chunk.data(), chunk.size());
        if (count == 0) break;
        if (count < 0) {
            const int error = errno;
            if (error == EINTR) continue;
            Log::WriteConsole(LogLevel::ERROR, std::format(
                "Configuration read failed: file={} reason={}",
                file_name, std::generic_category().message(error)));
            return ConfigFileInvalid{};
        }
        content.append(chunk.data(), static_cast<size_t>(count));
    }
    return content;
}

ConfigFileLoad LoadJsonFile(const std::filesystem::path& path, ConfigFileIdentities& visited) {
    auto read = ReadConfigFile(path, &visited);
    auto* content = std::get_if<std::string>(&read);
    if (!content) {
        return std::holds_alternative<ConfigFileAbsent>(read)
            ? ConfigFileLoad{ConfigFileAbsent{}} : ConfigFileLoad{ConfigFileInvalid{}};
    }
    try {
        return parse(*content);
    } catch (const parse_error& e) {
        Log::WriteConsole(LogLevel::ERROR, std::format(
            "Configuration parsing failed: file={} reason={}",
            path.filename().string(), e.what()));
        return ConfigFileInvalid{};
    }
}

// dns.servers 未配置时使用系统解析器的上游，语义对齐 resolv.conf(5) 与 glibc/musl
// res_init：';' 或 '#' 开头的行是注释；行首关键字 "nameserver" 后跟空白，取下一个
// 令牌（遇空白、';'、'#' 结束）；无法解析的地址按系统解析器行为跳过；至多采用前
// MAXNS(3) 个；文件缺失或没有可用 nameserver 时使用本机 127.0.0.1。resolv.conf 不
// 表达端口，固定 UDP 53。文件存在但读取失败属于系统配置损坏，阻断加载。只在启动
// 加载时读取一次，运行期不跟随文件变化。
constexpr const char* kSystemResolvConf = "/etc/resolv.conf";
constexpr size_t kResolvConfMaxNameservers = 3;
constexpr uint16_t kResolvConfNameserverPort = 53;

std::optional<std::vector<udp::endpoint>> LoadSystemDnsServers() {
    std::vector<udp::endpoint> servers;
    auto read = ReadConfigFile(kSystemResolvConf);
    if (std::holds_alternative<ConfigFileInvalid>(read)) {
        return std::nullopt;
    }
    constexpr std::string_view kKeyword = "nameserver";
    constexpr std::string_view kBlank = " \t\r\v\f";
    if (const auto* content = std::get_if<std::string>(&read)) {
        std::string_view rest = *content;
        while (!rest.empty() && servers.size() < kResolvConfMaxNameservers) {
            const auto line_end = rest.find('\n');
            std::string_view line = rest.substr(0, line_end);
            rest = line_end == std::string_view::npos ? std::string_view{} : rest.substr(line_end + 1);
            if (!line.starts_with(kKeyword) || line.size() == kKeyword.size() ||
                kBlank.find(line[kKeyword.size()]) == std::string_view::npos) {
                continue;
            }
            line.remove_prefix(kKeyword.size());
            const auto token_begin = line.find_first_not_of(kBlank);
            if (token_begin == std::string_view::npos) {
                continue;
            }
            line.remove_prefix(token_begin);
            const std::string token(line.substr(0, line.find_first_of(" \t\r\v\f;#")));
            // asio 的 make_address 与系统解析器同样经 inet_pton 解析，并把链路本地
            // IPv6 的 "%接口名" 经 if_nametoindex 转为 scope ID。
            std::error_code ec;
            const auto address = net::ip::make_address(token, ec);
            if (!ec) {
                servers.emplace_back(address, kResolvConfNameserverPort);
            }
        }
    }
    if (servers.empty()) {
        servers.emplace_back(net::ip::address_v4::loopback(), kResolvConfNameserverPort);
    }
    return servers;
}

template <typename Item>
void LoadConfigItems(const infra::value& value, std::vector<Item>& destination) {
    if (!value.is_array()) {
        throw std::invalid_argument("config list must be an array of objects");
    }
    for (const auto& item : value.as_array()) {
        if (!item.is_object()) {
            throw std::invalid_argument("config list entries must be objects");
        }
        destination.push_back(Item::FromJson(item.as_object()));
    }
}

std::vector<std::string> GetUsedRouteRuleTags(
    const RoutingConfig& routing,
    const std::vector<std::string> RouteRuleConfig::* field) {
    std::vector<std::string> tags;
    std::unordered_set<std::string_view> seen;
    for (const auto& rule : routing.rules) {
        for (const auto& tag : rule.*field) {
            if (seen.insert(tag).second) {
                tags.push_back(tag);
            }
        }
    }
    return tags;
}

}  // namespace

std::optional<Config> LoadConfig(const std::filesystem::path& path) {
    if (path.empty() || path.native().find('\0') != std::string::npos) {
        Log::WriteConsole(LogLevel::ERROR, "Configuration path must be non-empty and contain no NUL");
        return std::nullopt;
    }
    std::filesystem::path config_dir = path.parent_path();
    if (config_dir.empty()) {
        config_dir = ".";
    }

    ConfigFileIdentities visited;
    auto loaded = LoadJsonFile(path, visited);
    auto* main_config = std::get_if<value>(&loaded);
    if (!main_config) {
        Log::WriteConsole(LogLevel::ERROR, std::format(
            "Main configuration load failed: file={} missing={}",
            path.filename().string(),
            std::holds_alternative<ConfigFileAbsent>(loaded)));
        return std::nullopt;
    }

    if (!main_config->is_object()) {
        Log::WriteConsole(LogLevel::ERROR, "Main configuration must be an object");
        return std::nullopt;
    }
    const auto& main_obj = main_config->as_object();
    auto cfg_opt = ParseConfig(main_obj);
    if (!cfg_opt) {
        return std::nullopt;
    }

    Config& cfg = *cfg_opt;
    cfg.config_dir = config_dir;

    bool has_routing = main_obj.contains("routing");
    if (!cfg.includes.empty()) {
        for (const auto& include_entry : cfg.includes) {
            std::filesystem::path include_path(include_entry);
            if (include_path.is_relative()) {
                include_path = config_dir / include_path;
            }
            auto fragment_loaded = LoadJsonFile(include_path, visited);
            auto* fragment_val = std::get_if<value>(&fragment_loaded);
            if (!fragment_val) {
                Log::WriteConsole(LogLevel::ERROR, std::format(
                    "Included configuration load failed: file={} missing={}",
                    include_entry,
                    std::holds_alternative<ConfigFileAbsent>(fragment_loaded)));
                return std::nullopt;
            }
            if (!fragment_val->is_object()) {
                Log::WriteConsole(LogLevel::ERROR, std::format(
                    "Included configuration must be an object: file={}", include_entry));
                return std::nullopt;
            }
            try {
                ApplyConfigFragment(fragment_val->as_object(), cfg, has_routing, false);
            } catch (const std::invalid_argument& e) {
                Log::WriteConsole(LogLevel::ERROR, std::format(
                    "Included configuration parsing failed: file={} reason={}",
                    include_entry, e.what()));
                return std::nullopt;
            }
        }
    }

    if (cfg.dns.servers.empty()) {
        auto system_servers = LoadSystemDnsServers();
        if (!system_servers) {
            return std::nullopt;
        }
        cfg.dns.servers = std::move(*system_servers);
    }

    bool has_direct = false;
    bool has_blackhole = false;
    for (const auto& ob : cfg.outbounds) {
        if (ob.tag == common::kDirect) has_direct = true;
        if (ob.tag == common::kBlackhole) has_blackhole = true;
    }

    if (!has_direct) {
        infra::OutboundSourceConfig direct;
        direct.tag = std::string(common::kDirect);
        direct.protocol = std::string(common::kFreedom);
        direct.settings = infra::FreedomSettings{};
        cfg.outbounds.insert(cfg.outbounds.begin(), std::move(direct));
    }

    if (!has_blackhole) {
        infra::OutboundSourceConfig blackhole;
        blackhole.tag = std::string(common::kBlackhole);
        blackhole.protocol = std::string(common::kBlackhole);
        blackhole.settings = infra::BlackholeSettings{};
        cfg.outbounds.push_back(std::move(blackhole));
    }

    return cfg_opt;
}

ConfigSemanticValidation ValidateOutboundSelectionSemantics(
    std::span<const infra::OutboundSourceConfig> outbounds,
    std::span<const RouteRuleConfig> rules,
    std::span<const StaticInboundConfig> inbounds) {
    if (outbounds.empty()) {
        return {.error = ConfigSemanticError::NoOutbounds, .index = 0, .tag = {}};
    }

    std::unordered_set<std::string_view> tags;
    tags.reserve(outbounds.size());
    for (size_t i = 0; i < outbounds.size(); ++i) {
        const std::string_view tag = outbounds[i].tag;
        if (tag.empty()) {
            return {
                .error = ConfigSemanticError::EmptyOutboundTag,
                .index = i,
                .tag = {},
            };
        }
        if (tag.starts_with(common::kPanelNodeTagPrefix)) {
            return {.error = ConfigSemanticError::ReservedOutboundTag, .index = i, .tag = tag};
        }
        if (!tags.insert(tag).second) {
            return {
                .error = ConfigSemanticError::DuplicateOutboundTag,
                .index = i,
                .tag = tag,
            };
        }
    }

    for (size_t i = 0; i < rules.size(); ++i) {
        const std::string_view tag = rules[i].outbound_tag;
        if (tag.empty()) {
            return {
                .error = ConfigSemanticError::EmptyRouteOutboundTag,
                .index = i,
                .tag = {},
            };
        }
        if (!tags.contains(tag)) {
            return {
                .error = ConfigSemanticError::UnknownRouteOutboundTag,
                .index = i,
                .tag = tag,
            };
        }
    }

    for (size_t i = 0; i < inbounds.size(); ++i) {
        if (!inbounds[i].outbound_policy) continue;
        const std::string_view tag = std::visit(
            [](const auto& policy) -> std::string_view { return policy.outbound_tag; },
            *inbounds[i].outbound_policy);
        if (tag.empty()) {
            return {
                .error = ConfigSemanticError::EmptyStaticInboundOutboundTag,
                .index = i,
                .tag = tag,
            };
        }
        if (!tags.contains(tag)) {
            return {
                .error = ConfigSemanticError::UnknownStaticInboundOutboundTag,
                .index = i,
                .tag = tag,
            };
        }
    }

    return {};
}

std::string StaticInboundSemanticValidation::Message() const {
    switch (error) {
        case StaticInboundSemanticError::None: return {};
        case StaticInboundSemanticError::InvalidPort:
            return std::format("at index {} has an invalid port", index);
        case StaticInboundSemanticError::EmptyTag:
            return std::format("at index {} has an empty tag", index);
        case StaticInboundSemanticError::ReservedTag:
            return std::format("at index {} uses reserved panel tag '{}'", index, detail);
        case StaticInboundSemanticError::DuplicateTag:
            return std::format("at index {} duplicates tag '{}' from index {}", index, detail, conflicting_index);
        case StaticInboundSemanticError::UnsupportedProtocol:
            return std::format("at index {} has unsupported protocol '{}'", index, detail);
        case StaticInboundSemanticError::DuplicateEndpoint:
            return std::format("at index {} duplicates listen endpoint '{}' from index {}", index, detail, conflicting_index);
    }
    throw std::logic_error("unknown static inbound validation result");
}

StaticInboundSemanticValidation ValidateStaticInboundSemantics(
    std::span<const StaticInboundConfig> inbounds, ListenerLookup& lookup) {
    std::unordered_map<std::string, size_t> tags;
    tags.reserve(inbounds.size());
    std::vector<transport::EndpointClaim> claims;
    claims.reserve(inbounds.size());

    for (size_t i = 0; i < inbounds.size(); ++i) {
        const auto& inbound = inbounds[i];
        if (inbound.port == 0) {
            return {
                .error = StaticInboundSemanticError::InvalidPort,
                .index = i,
                .conflicting_index = 0,
                .detail = {},
            };
        }

        auto validate_tag = [&](std::string tag) -> StaticInboundSemanticValidation {
            if (tag.empty()) {
                return {
                    .error = StaticInboundSemanticError::EmptyTag,
                    .index = i,
                    .conflicting_index = 0,
                    .detail = {},
                };
            }
            if (tag.starts_with(common::kPanelNodeTagPrefix)) {
                return {.error = StaticInboundSemanticError::ReservedTag,
                        .index = i, .conflicting_index = 0, .detail = std::move(tag)};
            }
            if (const auto [it, inserted] = tags.emplace(std::move(tag), i); !inserted) {
                return {
                    .error = StaticInboundSemanticError::DuplicateTag,
                    .index = i,
                    .conflicting_index = it->second,
                    .detail = it->first,
                };
            }
            return {};
        };

        if (inbound.tags.empty()) {
            if (auto err = validate_tag(
                    common::BuildProtocolPortTag(inbound.protocol, inbound.port));
                !err.Ok()) {
                return err;
            }
        } else {
            for (const auto& tag : inbound.tags) {
                if (auto err = validate_tag(tag); !err.Ok()) {
                    return err;
                }
            }
        }

        const auto listeners = lookup(inbound.protocol);
        if (!listeners) {
            return {.error = StaticInboundSemanticError::UnsupportedProtocol,
                    .index = i, .conflicting_index = 0, .detail = inbound.protocol};
        }
        const auto& claim = claims.emplace_back(listeners->Claim(inbound.port, inbound.listen));
        for (size_t previous = 0; previous < i; ++previous) {
            if (claims[previous].ConflictsWith(claim)) {
                return {
                    .error = StaticInboundSemanticError::DuplicateEndpoint,
                    .index = i,
                    .conflicting_index = previous,
                    .detail = std::to_string(inbound.port),
                };
            }
        }
    }

    return {};
}

bool ValidateGlobalConfig(const Config& config) {
    if (config.workers == 0 || config.workers > common::kMaxWorkers) {
        LOG_CONSOLE_ERROR("Worker count must be between 1 and {}", common::kMaxWorkers);
        return false;
    }

    if (config.timeouts.handshake == 0 ||
        config.timeouts.dial == 0 ||
        config.timeouts.write == 0 ||
        config.timeouts.idle == 0 ||
        config.timeouts.uplink_only == 0 ||
        config.timeouts.downlink_only == 0 ||
        config.dns.timeout == 0) {
        LOG_CONSOLE_ERROR("Timeout values must be positive");
        return false;
    }

    if (config.dns.min_ttl > config.dns.max_ttl) {
        LOG_CONSOLE_ERROR("DNS minTtl must be less than or equal to maxTtl");
        return false;
    }

    std::unordered_set<std::string> panel_names;
    std::unordered_set<std::string> remote_panel_nodes;
    for (const auto& panel : config.panels) {
        const auto parts = panel.Validate();
        if (!parts) return false;
        if (!panel_names.insert(panel.name).second) {
            const PanelLogContext log_context{panel.name, panel.api_host, 0, ""};
            LOG_PANEL_ERROR(log_context, "Duplicate panel name '{}'", panel.name);
            return false;
        }
        const std::string origin_key = std::format(
            "{}://{}:{}{}",
            parts->use_ssl ? "https" : "http",
            parts->host,
            parts->port,
            parts->path_prefix);
        for (const auto& group : panel.nodes) {
            const auto family = common::CanonicalPanelNodeFamily(group.node_type);
            for (const int node_id : group.node_ids.Values()) {
                auto remote_key = std::format("{}|{}|{}", origin_key, family, node_id);
                if (!remote_panel_nodes.insert(std::move(remote_key)).second) {
                    const PanelLogContext log_context{panel.name, panel.api_host, node_id, group.node_type};
                    LOG_PANEL_ERROR(log_context, "Duplicate panel node identity");
                    return false;
                }
            }
        }
    }

    const auto semantic = ValidateOutboundSelectionSemantics(
        config.outbounds, config.routing.rules, config.static_inbounds);
    switch (semantic.error) {
        case ConfigSemanticError::None:
            break;
        case ConfigSemanticError::NoOutbounds:
            LOG_CONSOLE_ERROR("At least one outbound is required");
            return false;
        case ConfigSemanticError::EmptyOutboundTag:
            LOG_CONSOLE_ERROR("Outbound at index {} has an empty tag", semantic.index);
            return false;
        case ConfigSemanticError::ReservedOutboundTag:
            LOG_CONSOLE_ERROR("Outbound at index {} uses reserved panel tag '{}'", semantic.index, semantic.tag);
            return false;
        case ConfigSemanticError::DuplicateOutboundTag:
            LOG_CONSOLE_ERROR("Duplicate outbound tag '{}' at index {}",
                      semantic.tag, semantic.index);
            return false;
        case ConfigSemanticError::EmptyRouteOutboundTag:
            LOG_CONSOLE_ERROR("Routing rule at index {} has an empty outbound tag",
                      semantic.index);
            return false;
        case ConfigSemanticError::UnknownRouteOutboundTag:
            LOG_CONSOLE_ERROR("Routing rule at index {} references unknown outbound '{}'",
                      semantic.index, semantic.tag);
            return false;
        case ConfigSemanticError::EmptyStaticInboundOutboundTag:
            LOG_CONSOLE_ERROR("Static inbound at index {} has an empty outboundTag", semantic.index);
            return false;
        case ConfigSemanticError::UnknownStaticInboundOutboundTag:
            LOG_CONSOLE_ERROR("Static inbound at index {} references unknown outboundTag '{}'",
                      semantic.index, semantic.tag);
            return false;
    }

    return true;
}

std::vector<std::string> GetUsedGeoIPTags(const RoutingConfig& routing) {
    return GetUsedRouteRuleTags(routing, &RouteRuleConfig::geoip);
}

std::vector<std::string> GetUsedGeoSiteTags(const RoutingConfig& routing) {
    return GetUsedRouteRuleTags(routing, &RouteRuleConfig::geosite);
}


namespace {

std::shared_ptr<const transport::TlsPemMaterial> LoadValidatedPanelTlsPem(
    std::string cert_file, std::string key_file) {
    transport::TlsConfig tls;
    tls.cert_file = std::move(cert_file);
    tls.key_file = std::move(key_file);
    transport::LoadTlsPemMaterial(tls);
    if (!transport::ValidateServerTlsConfig(tls)) {
        throw std::invalid_argument(
            "Panel TLS certificate or private key is invalid");
    }
    return std::move(tls.pem);
}

void PreparePanelTlsConfigMaterial(PanelTlsConfig& tls) {
    if (tls.enabled && !tls.self_signed &&
        !tls.cert_file.empty() && !tls.key_file.empty() && !tls.pem) {
        tls.pem = LoadValidatedPanelTlsPem(tls.cert_file, tls.key_file);
    }
}

}  // namespace

void PrepareTlsMaterials(Config& config) {
    for (auto& inbound : config.static_inbounds) {
        transport::LoadStreamTlsMaterials(inbound.stream_settings);
    }
    for (auto& outbound : config.outbounds) {
        transport::LoadStreamTlsMaterials(outbound.stream_settings);
    }
    for (auto& panel : config.panels) {
        PreparePanelTlsConfigMaterial(panel.tls);
        for (auto& group : panel.nodes) {
            if (group.tls) {
                PreparePanelTlsConfigMaterial(*group.tls);
            }
        }
    }
}

PanelNodeIds PanelNodeIds::Parse(const infra::value& value) {
    if (!value.is_array()) {
        throw std::invalid_argument("Panel nodeIds must be an array");
    }
    if (value.as_array().empty()) {
        throw std::invalid_argument("Panel nodeIds must not be empty");
    }

    PanelNodeIds result;
    std::unordered_set<int> unique;
    result.values_.reserve(value.as_array().size());
    unique.reserve(value.as_array().size());
    for (const auto& item : value.as_array()) {
        uint64_t raw = 0;
        if (item.is_int64()) {
            const int64_t signed_value = item.as_int64();
            if (signed_value <= 0) {
                throw std::invalid_argument("Panel nodeIds entry must be positive");
            }
            raw = static_cast<uint64_t>(signed_value);
        } else if (item.is_uint64()) {
            raw = item.as_uint64();
        } else {
            throw std::invalid_argument("Panel nodeIds entry must be an integer");
        }
        if (raw == 0 || raw > static_cast<uint64_t>(std::numeric_limits<int>::max())) {
            throw std::invalid_argument(std::format(
                "Panel nodeIds entry {} must be between 1 and {}",
                raw, std::numeric_limits<int>::max()));
        }
        const int node_id = static_cast<int>(raw);
        if (!unique.insert(node_id).second) {
            throw std::invalid_argument(std::format(
                "Panel nodeIds entry {} is duplicated", node_id));
        }
        result.values_.push_back(node_id);
    }
    return result;
}

bool IsValidPanelName(std::string_view name) noexcept {
    if (name.empty()) {
        return false;
    }
    for (const unsigned char ch : name) {
        if (ch < 0x20 || ch == 0x7f || ch == '/' || ch == '\\') {
            return false;
        }
    }
    return true;
}

bool IsValidPanelKey(std::string_view key) noexcept {
    if (key.empty()) {
        return false;
    }
    for (const unsigned char ch : key) {
        if (ch <= 0x20 || ch == 0x7f || ch == '?' || ch == '#' || ch == '&') {
            return false;
        }
    }
    return true;
}

std::optional<PanelApiUrlParts> ParsePanelApiUrl(std::string_view url) {
    const size_t scheme_pos = url.find("://");
    if (scheme_pos == std::string_view::npos) {
        return std::nullopt;
    }
    const std::string_view scheme = url.substr(0, scheme_pos);
    const bool is_http =
        common::EqualsAsciiCI(scheme, common::kHttp);
    const bool is_https =
        common::EqualsAsciiCI(scheme, common::kHttps);
    if (!is_http && !is_https) {
        return std::nullopt;
    }
    const bool use_ssl = is_https;
    const std::string_view rest = url.substr(scheme_pos + 3);
    const size_t path_pos = rest.find('/');
    const std::string_view authority = path_pos == std::string_view::npos
        ? rest
        : rest.substr(0, path_pos);
    std::string_view path_prefix = path_pos == std::string_view::npos
        ? std::string_view{}
        : rest.substr(path_pos);

    if (!common::IsValidHttpAuthority(authority)) {
        return std::nullopt;
    }
    for (const unsigned char ch : path_prefix) {
        if (ch <= 0x20 || ch == 0x7f || ch == '?' || ch == '#') {
            return std::nullopt;
        }
    }

    const auto split = common::SplitHostPort(authority);
    if (!split) {
        return std::nullopt;
    }
    uint16_t port = use_ssl ? 443 : 80;
    if (split->has_port && !common::TargetAddress::ParsePort(split->port, port)) {
        return std::nullopt;
    }

    const auto literal_address = common::ParseLiteral(split->host);
    if (split->bracketed) {
        if (!literal_address || !literal_address->is_v6()) {
            return std::nullopt;
        }
    } else if (split->host.find(':') != std::string_view::npos ||
               (!literal_address &&
                !common::IsValidDnsHostname(split->host, common::TrailingDotPolicy::Allow))) {
        return std::nullopt;
    }
    std::string normalized_host;
    if (literal_address) {
        normalized_host = common::AddressText(*literal_address).View();
    } else {
        normalized_host = split->host;
        common::NormalizeDnsHostnameInPlace(normalized_host);
        if (common::ParseLiteral(normalized_host).has_value()) {
            return std::nullopt;
        }
    }

    while (!path_prefix.empty() && path_prefix.back() == '/') {
        path_prefix.remove_suffix(1);
    }

    return PanelApiUrlParts{
        .host = std::move(normalized_host),
        .port = port,
        .path_prefix = std::string(path_prefix),
        .use_ssl = use_ssl,
    };
}

PanelTlsConfig PanelTlsConfig::FromJson(const object& j) {
    static constexpr std::array<std::string_view, 4> kKeys{
        "enabled", "selfSigned", "certFile", "keyFile"};
    RejectUnknownKeys(j, kKeys, "panel tls");
    PanelTlsConfig cfg;
    cfg.enabled = JsonBoolOr(j, "enabled", false);
    cfg.self_signed = JsonBoolOr(j, "selfSigned", false);
    cfg.cert_file = OptionalPath(j, "certFile");
    cfg.key_file = OptionalPath(j, "keyFile");
    return cfg;
}

bool PanelTlsConfig::Validate(const PanelLogContext& log_context) const {
    if (!enabled) {
        if (self_signed || !cert_file.empty() || !key_file.empty()) {
            LOG_PANEL_ERROR(log_context,
                "Panel TLS is disabled; remove selfSigned, certFile, and keyFile or set enabled: true");
            return false;
        }
        return true;
    }
    if (cert_file.empty() != key_file.empty()) {
        LOG_PANEL_ERROR(log_context, "Panel TLS certFile and keyFile must be configured together");
        return false;
    }
    if (self_signed && !cert_file.empty()) {
        LOG_PANEL_ERROR(log_context, "Panel TLS cannot combine selfSigned with certFile/keyFile");
        return false;
    }
    if (!self_signed && cert_file.empty()) {
        LOG_PANEL_ERROR(log_context,
            "Panel TLS requires certFile and keyFile, or explicit selfSigned: true");
        return false;
    }
    return true;
}

PanelNodeGroupConfig PanelNodeGroupConfig::FromJson(const object& j) {
    static constexpr std::array<std::string_view, 9> kKeys{
        "nodeIds", "nodeType", "listenIp", "sendThrough", "sendThroughStrategy",
        "enableDns", "dnsType", "proxyProtocol", "tls"};
    RejectUnknownKeys(j, kKeys, "panel node group");

    PanelNodeGroupConfig cfg;
    if (const auto* ids = j.if_contains("nodeIds")) {
        cfg.node_ids = PanelNodeIds::Parse(*ids);
    }
    cfg.node_type = common::LowerAscii(JsonStringOr(j, "nodeType", ""));
    if (j.contains("listenIp")) {
        cfg.listen_ip = ParseInboundListen(j, "listenIp", "Panel node listenIp", transport::InboundListen{});
    }
    cfg.send_through = ParseOptionalOutboundBind(j, "panel node");
    if (const auto enable_dns = RequireJson(ParseJsonBool(j, "enableDns"))) {
        cfg.enable_dns = *enable_dns;
    }
    if (const auto* value = j.if_contains("dnsType")) {
        if (!value->is_string()) {
            throw std::invalid_argument("Panel node dnsType must be a domain strategy string");
        }
        const auto strategy = proxy::ParseDomainStrategy(value->as_string());
        if (!strategy) {
            throw std::invalid_argument("Panel node dnsType is not a supported domain strategy");
        }
        cfg.dns_type = *strategy;
    }
    if (j.contains("proxyProtocol")) {
        cfg.proxy_protocol = ParseProxyProtocolMode(j, "proxyProtocol");
    }
    if (const auto* tls_obj = RequireJson(ParseJsonObject(j, "tls"))) {
        cfg.tls = PanelTlsConfig::FromJson(*tls_obj);
    }
    return cfg;
}

PanelConfig PanelConfig::FromJson(const object& j) {
    static constexpr std::array<std::string_view, 13> kKeys{
        "name", "type", "apiHost", "key", "requestTimeout",
        "listenIp", "sendThrough", "sendThroughStrategy",
        "enableDns", "dnsType", "proxyProtocol", "tls", "nodes"};
    RejectUnknownKeys(j, kKeys, "panel");

    PanelConfig cfg;
    cfg.name = JsonStringOr(j, "name", "");
    cfg.type = JsonStringOr(j, "type", common::kV2Board);
    if (common::EqualsAsciiCI(cfg.type, common::kV2Board)) {
        cfg.type = std::string(common::kV2Board);
    }
    cfg.api_host = JsonStringOr(j, "apiHost", "");
    cfg.key = JsonStringOr(j, "key", "");
    cfg.request_timeout = std::chrono::seconds(
        JsonUint32Or(j, "requestTimeout", static_cast<uint32_t>(cfg.request_timeout.count())));
    cfg.listen_ip = ParseInboundListen(j, "listenIp", "Panel listenIp", cfg.listen_ip);
    if (auto bind = ParseOptionalOutboundBind(j, "panel")) {
        cfg.send_through = std::move(*bind);
    }
    cfg.enable_dns = JsonBoolOr(j, "enableDns", cfg.enable_dns);
    if (const auto* value = j.if_contains("dnsType")) {
        if (!value->is_string()) {
            throw std::invalid_argument("Panel dnsType must be a domain strategy string");
        }
        const auto strategy = proxy::ParseDomainStrategy(value->as_string());
        if (!strategy) {
            throw std::invalid_argument("Panel dnsType is not a supported domain strategy");
        }
        cfg.dns_type = *strategy;
    }
    cfg.proxy_protocol = ParseProxyProtocolMode(j, "proxyProtocol", cfg.proxy_protocol);
    if (const auto* tls_obj = RequireJson(ParseJsonObject(j, "tls"))) {
        cfg.tls = PanelTlsConfig::FromJson(*tls_obj);
    }
    if (const auto* nodes_val = j.if_contains("nodes")) {
        if (!nodes_val->is_array()) {
            throw std::invalid_argument("Panel nodes must be an array");
        }
        cfg.nodes.reserve(nodes_val->as_array().size());
        for (const auto& item : nodes_val->as_array()) {
            if (!item.is_object()) {
                throw std::invalid_argument("Panel nodes entries must be objects");
            }
            cfg.nodes.push_back(PanelNodeGroupConfig::FromJson(item.as_object()));
        }
    }
    return cfg;
}

std::optional<PanelApiUrlParts> PanelConfig::Validate() const {
    const PanelLogContext panel_log{name, api_host, 0, ""};
    if (request_timeout <= std::chrono::seconds::zero() ||
        request_timeout > std::chrono::seconds(common::kMaxPanelRequestTimeout)) {
        LOG_PANEL_ERROR(panel_log, "Panel requestTimeout must be between 1 and {} seconds",
                        common::kMaxPanelRequestTimeout);
        return std::nullopt;
    }
    if (name.empty()) {
        LOG_PANEL_ERROR(panel_log, "Panel name is required");
        return std::nullopt;
    }
    if (!IsValidPanelName(name)) {
        LOG_PANEL_ERROR(panel_log, "Panel name must not contain control characters or slashes");
        return std::nullopt;
    }
    if (api_host.empty()) {
        LOG_PANEL_ERROR(panel_log, "Panel apiHost is required");
        return std::nullopt;
    }
    auto parts = ParsePanelApiUrl(api_host);
    if (!parts) {
        LOG_PANEL_ERROR(panel_log, "Panel apiHost is invalid");
        return std::nullopt;
    }
    if (key.empty()) {
        LOG_PANEL_ERROR(panel_log, "Panel key is required");
        return std::nullopt;
    }
    if (!IsValidPanelKey(key)) {
        LOG_PANEL_ERROR(panel_log, "Panel key contains invalid characters");
        return std::nullopt;
    }
    if (type != common::kV2Board) {
        LOG_PANEL_ERROR(panel_log, "Panel type must be {}", common::kV2Board);
        return std::nullopt;
    }
    if (!tls.Validate(panel_log)) return std::nullopt;
    if (nodes.empty()) {
        LOG_PANEL_ERROR(panel_log, "Panel nodes must not be empty");
        return std::nullopt;
    }
    for (const auto& group : nodes) {
        const PanelLogContext group_log{
            name, api_host, group.node_ids.Empty() ? 0 : group.node_ids.Front(), group.node_type};
        if (group.node_ids.Empty()) {
            LOG_PANEL_ERROR(group_log, "Panel nodeIds is required");
            return std::nullopt;
        }
        if (group.node_type != common::kVmess &&
            group.node_type != common::kVless &&
            group.node_type != common::kTrojan &&
            group.node_type != common::kShadowsocks &&
            group.node_type != common::kAnyTLS &&
            group.node_type != common::kHysteria &&
            group.node_type != common::kHysteria2) {
            LOG_PANEL_ERROR(group_log,
                "Panel nodeType must be {}, {}, {}, {}, {}, {} or {}",
                common::kVmess, common::kVless, common::kTrojan,
                common::kShadowsocks, common::kAnyTLS, common::kHysteria, common::kHysteria2);
            return std::nullopt;
        }
        if (group.tls && !group.tls->Validate(group_log)) return std::nullopt;
        const auto& effective_tls = group.tls ? *group.tls : tls;
        if (common::CanonicalPanelNodeFamily(group.node_type) == common::kHysteria &&
            !effective_tls.enabled) {
            LOG_PANEL_ERROR(group_log, "Hysteria requires tls.enabled: true");
            return std::nullopt;
        }
    }
    return parts;
}

std::vector<PanelNodeRuntimeConfig> ExpandPanelNodes(
    std::span<const PanelConfig> panels) {
    std::vector<PanelNodeRuntimeConfig> expanded;
    for (const auto& panel : panels) {
        for (const auto& group : panel.nodes) {
            for (const int node_id : group.node_ids.Values()) {
                expanded.push_back(PanelNodeRuntimeConfig{
                    .panel_name = panel.name,
                    .panel_type = panel.type,
                    .api_host = panel.api_host,
                    .key = panel.key,
                    .request_timeout = panel.request_timeout,
                    .node_id = node_id,
                    .node_type = group.node_type,
                    .listen_ip = group.listen_ip.value_or(panel.listen_ip),
                    .send_through = group.send_through.value_or(panel.send_through),
                    .enable_dns = group.enable_dns.value_or(panel.enable_dns),
                    .dns_type = group.dns_type.value_or(panel.dns_type),
                    .proxy_protocol = group.proxy_protocol.value_or(panel.proxy_protocol),
                    .tls = group.tls.value_or(panel.tls),
                });
            }
        }
    }
    return expanded;
}


tl::expected<void, std::string> ApplyRealityServerInput(
    const RealityServerInput& input, transport::RealityConfig& out) {
    if (input.private_key) {
        if (input.private_key->empty()) {
            return tl::unexpected("REALITY privateKey must not be empty");
        }
        auto parsed = transport::ParseRealityKey(*input.private_key);
        if (!parsed) {
            return tl::unexpected("REALITY privateKey is invalid");
        }
        out.private_key = *parsed;
    }

    std::vector<std::string> server_names;
    server_names.reserve(input.server_names.size());
    for (const auto& name : input.server_names) {
        // An empty entry explicitly permits a REALITY ClientHello without SNI.
        if (!name.empty() && !IsValidRealityServerName(name)) {
            return tl::unexpected(
                "REALITY serverNames contains an invalid hostname");
        }
        server_names.push_back(common::LowerAscii(name));
    }

    std::vector<transport::RealityShortId> short_ids;
    short_ids.reserve(input.short_ids.size());
    for (const auto& short_id : input.short_ids) {
        auto parsed = transport::ParseRealityShortId(short_id);
        if (!parsed) {
            return tl::unexpected("REALITY shortIds contains an invalid value");
        }
        short_ids.push_back(*parsed);
    }

    std::string dest_host;
    uint16_t dest_port = 0;
    if (input.dest) {
        const auto parsed = common::TargetAddress::Parse(*input.dest);
        if (!parsed) {
            return tl::unexpected("REALITY dest is invalid");
        }
        dest_host = parsed->IsIP()
            ? common::NormalizeAddressString(*parsed->resolved_addr)
            : std::string(parsed->host);
        dest_port = parsed->port;
    }

    if (input.xver > 2) {
        return tl::unexpected("REALITY xver must be between 0 and 2");
    }
    if (input.xver != 0 && (dest_host.empty() || dest_port == 0)) {
        return tl::unexpected(
            "REALITY xver 1 and 2 require dest for PROXY protocol forwarding");
    }

    std::optional<transport::RealityKey> mldsa65_seed;
    if (input.mldsa65_seed) {
        auto parsed =
            transport::ParseRealityMldsa65Seed(*input.mldsa65_seed);
        if (input.mldsa65_seed->empty() || !parsed) {
            return tl::unexpected("REALITY mldsa65Seed is invalid");
        }
        mldsa65_seed = *parsed;
    }

    const auto min_client_version =
        transport::ParseRealityClientVersion(input.min_client_ver);
    if (!min_client_version) {
        return tl::unexpected("REALITY minClientVer is invalid");
    }
    const auto max_client_version =
        transport::ParseRealityClientVersion(input.max_client_ver);
    if (!max_client_version) {
        return tl::unexpected("REALITY maxClientVer is invalid");
    }
    if (*min_client_version && *max_client_version &&
        transport::RealityClientVersionValue(**min_client_version) >
            transport::RealityClientVersionValue(**max_client_version)) {
        return tl::unexpected(
            "REALITY minClientVer must not exceed maxClientVer");
    }

    out.server_names = std::move(server_names);
    out.short_ids = std::move(short_ids);
    out.dest_host = std::move(dest_host);
    out.dest_port = dest_port;
    out.xver = static_cast<uint8_t>(input.xver);
    if (mldsa65_seed) {
        out.mldsa65_seed = *mldsa65_seed;
    }
    out.min_client_version = *min_client_version;
    out.max_client_version = *max_client_version;
    out.max_time_diff = input.max_time_diff;
    return {};
}

tl::expected<void, std::string> ValidateInboundReality(
    const transport::RealityConfig& config) {
    if (!config.private_key) {
        return tl::unexpected("inbound REALITY requires privateKey");
    }
    if (config.server_names.empty()) {
        return tl::unexpected(
            "inbound REALITY requires at least one serverName");
    }
    if (config.short_ids.empty()) {
        return tl::unexpected("inbound REALITY requires at least one shortId");
    }
    return {};
}

tl::expected<std::string, std::string> NormalizeTlsServerName(
    std::string_view value, std::string_view field) {
    if (value.empty()) {
        return std::string{};
    }
    if (!common::ParseLiteral(value) &&
        !common::IsValidDnsHostname(value, common::TrailingDotPolicy::Forbid)) {
        return tl::unexpected(std::format(
            "{} must be an IP address or DNS hostname", field));
    }
    return common::LowerAscii(std::string(value));
}

tl::expected<std::string, std::string> NormalizeTransportPath(
    std::string_view value, std::string_view field) {
    if (value.empty()) {
        return std::string(common::kRootPath);
    }
    if (!common::IsValidHttpRequestTarget(value)) {
        return tl::unexpected(std::format(
            "{} must be a valid HTTP request target", field));
    }
    return std::string(value);
}

tl::expected<std::string, std::string> NormalizeHttpAuthority(
    std::string_view value, std::string_view field) {
    if (value.empty()) {
        return std::string{};
    }
    if (!common::IsValidHttpAuthority(value)) {
        return tl::unexpected(std::format(
            "{} must be a valid HTTP authority", field));
    }
    return common::LowerAscii(std::string(value));
}

tl::expected<void, std::string> ValidateGrpcServiceName(
    std::string_view value, std::string_view field) {
    for (const unsigned char ch : value) {
        if (ch <= 0x20 || ch == 0x7f || ch == '#') {
            return tl::unexpected(std::format(
                "{} contains invalid characters", field));
        }
    }
    transport::GrpcConfig probe;
    probe.service_name = std::string(value);
    if (!common::IsValidHttpRequestTarget(probe.RequestPath())) {
        return tl::unexpected(std::format(
            "{} path must be a valid HTTP request target", field));
    }
    return {};
}

tl::expected<std::shared_ptr<const proxy::AnyTlsPaddingScheme>, std::string>
ParseAnyTlsPaddingScheme(const infra::value& value, std::string_view field) {
    if (value.is_null()) return nullptr;
    std::string joined;
    std::string_view scheme;
    if (value.is_string()) {
        scheme = value.as_string();
    } else if (value.is_array()) {
        bool first = true;
        for (const auto& item : value.as_array()) {
            if (!item.is_string()) {
                return tl::unexpected(std::format(
                    "{} must contain only strings", field));
            }
            if (!first) {
                joined.push_back('\n');
            }
            joined.append(item.as_string());
            first = false;
        }
        scheme = joined;
    } else {
        return tl::unexpected(std::format(
            "{} must be a string, array of strings, or null", field));
    }
    if (scheme.empty()) return nullptr;
    // The advertised raw scheme must fit in one UpdatePaddingScheme frame.
    if (scheme.size() > proxy::kMaxFramePayload) {
        return tl::unexpected(std::format(
            "{} exceeds {} bytes", field, proxy::kMaxFramePayload));
    }
    auto parsed = proxy::ParseAnyTlsPaddingScheme(scheme);
    if (!parsed) return tl::unexpected(std::format("{} is invalid", field));
    return std::make_shared<const proxy::AnyTlsPaddingScheme>(std::move(*parsed));
}

}  // namespace infra
