#include "infra/config.hpp"
#include "infra/json.hpp"
#include "common/ascii.hpp"
#include "common/scoped_cleanse.hpp"
#include "proxy/anytls_padding.hpp"
#include "proxy/vless_config.hpp"
#include <array>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>

namespace infra {
namespace {

transport::OutboundServer Server(const object& source, uint16_t default_port) {
    const auto port = ReadJsonPort(source, "port");
    if (port.error != JsonPortError::None && port.error != JsonPortError::Missing) {
        throw std::invalid_argument("outbound server port must be an integer between 1 and 65535");
    }
    auto server = transport::MakeOutboundServer(JsonStringOr(source, "address", ""),
                                                port.Valid() ? port.value : default_port);
    if (!server) throw std::invalid_argument(std::string(server.error()));
    return std::move(*server);
}

std::string Password(const object& source) {
    auto password = JsonStringOr(source, "password", "");
    if (password.empty()) throw std::invalid_argument("outbound password is required");
    return password;
}

std::optional<proxy::UotVersion> ParseCanonicalUot(const object& source) {
    const auto* value = source.if_contains("uot");
    if (!value) return std::nullopt;
    if (!value->is_string()) {
        throw std::invalid_argument("Shadowsocks uot must be \"off\", \"v1\", or \"v2\"");
    }
    const auto mode = common::LowerAscii(value->as_string());
    if (mode == "off") return std::nullopt;
    if (mode == "v1") return proxy::UotVersion::V1;
    if (mode == "v2") return proxy::UotVersion::V2;
    throw std::invalid_argument("Shadowsocks uot must be \"off\", \"v1\", or \"v2\"");
}

std::chrono::seconds PositiveSeconds(const object& source, std::string_view key,
                                     std::chrono::seconds fallback) {
    const auto value = RequireJson(ParseJsonUint64(source, key));
    if (!value) return fallback;
    const auto maximum = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::duration::max()).count();
    if (*value == 0 || *value > static_cast<uint64_t>(maximum)) {
        throw std::invalid_argument(std::string(key) + " exceeds the positive steady clock range");
    }
    return std::chrono::seconds(static_cast<std::chrono::seconds::rep>(*value));
}

}  // namespace

OutboundSettings ParseOutboundSettings(std::string_view protocol, const object& source) {
    if (protocol == common::kFreedom) {
        static constexpr std::array<std::string_view, 2> kKeys{"domainStrategy", "redirect"};
        RejectUnknownKeys(source, kKeys, "freedom outbound settings");
        FreedomSettings result;
        const auto strategy = proxy::ParseDomainStrategy(
            JsonStringOr(source, "domainStrategy", "AsIs"));
        if (!strategy) throw std::invalid_argument("unsupported freedom domainStrategy");
        result.domain_strategy = *strategy;
        const auto redirect = JsonStringOr(source, "redirect", "");
        if (!redirect.empty()) {
            result.redirect = common::TargetAddress::Parse(redirect);
            if (!result.redirect || !result.redirect->IsValid()) {
                throw std::invalid_argument("freedom redirect must be a valid host:port");
            }
        }
        return result;
    }
    if (protocol == common::kBlackhole) {
        static constexpr std::array<std::string_view, 1> kKeys{"response"};
        RejectUnknownKeys(source, kKeys, "blackhole outbound settings");
        BlackholeSettings result;
        if (const auto* response = RequireJson(ParseJsonObject(source, "response"))) {
            static constexpr std::array<std::string_view, 1> kResponseKeys{"type"};
            RejectUnknownKeys(*response, kResponseKeys, "blackhole outbound settings.response");
            const auto type = common::LowerAscii(JsonStringOr(*response, "type", "none"));
            if (type != "none" && type != "http") {
                throw std::invalid_argument("blackhole response.type must be none or http");
            }
            result.http_response = type == "http";
        }
        return result;
    }
    if (protocol == common::kAnyTLS) {
        static constexpr std::array<std::string_view, 6> kKeys{
            "address", "port", "password",
            "idleSessionCheckInterval", "idleSessionTimeout", "minIdleSession"};
        RejectUnknownKeys(source, kKeys, "anytls outbound settings");
        AnyTlsSettings result;
        result.server = Server(source, 0);
        auto password = Password(source);
        common::ScopedCleanse cleanse{password};
        result.password_hash = proxy::HashAnyTlsPassword(password);
        result.idle_session_check_interval = PositiveSeconds(
            source, "idleSessionCheckInterval", result.idle_session_check_interval);
        result.idle_session_timeout = PositiveSeconds(
            source, "idleSessionTimeout", result.idle_session_timeout);
        result.min_idle_sessions = static_cast<size_t>(RequireJson(ParseJsonUint64(
            source, "minIdleSession", std::numeric_limits<size_t>::max())).value_or(0));
        return result;
    }
    if (protocol == common::kShadowsocks) {
        static constexpr std::array<std::string_view, 5> kKeys{
            "address", "port", "method", "password", "uot"};
        RejectUnknownKeys(source, kKeys, "shadowsocks outbound settings");
        ShadowsocksSettings result;
        result.server = Server(source, 8388);
        const auto cipher = proxy::ParseCipherMethod(JsonStringOr(source, "method", "aes-256-gcm"));
        if (!cipher) throw std::invalid_argument("unsupported Shadowsocks method");
        result.cipher = *cipher;
        result.password = Password(source);
        result.uot_version = ParseCanonicalUot(source);
        return result;
    }
    if (protocol == common::kTrojan) {
        static constexpr std::array<std::string_view, 3> kKeys{"address", "port", "password"};
        RejectUnknownKeys(source, kKeys, "trojan outbound settings");
        return TrojanSettings{
            .server = Server(source, 443),
            .password = Password(source),
        };
    }
    if (protocol == common::kVless) {
        static constexpr std::array<std::string_view, 6> kKeys{
            "address", "port", "id", "flow", "encryption", "packetEncoding"};
        RejectUnknownKeys(source, kKeys, "vless outbound settings");
        VlessSettings result;
        result.server = Server(source, 443);
        const auto id = JsonStringOr(source, "id", "");
        const auto uuid = proxy::ParseUuidBytes(id);
        if (!uuid) throw std::invalid_argument("VLESS id must be a UUID or a 1-30 byte custom id");
        result.id = *uuid;
        result.flow = common::LowerAscii(JsonStringOr(source, "flow", ""));
        if (!result.flow.empty() && result.flow != "xtls-rprx-vision" &&
            result.flow != "xtls-rprx-vision-udp443") {
            throw std::invalid_argument("unsupported VLESS flow");
        }
        auto value = JsonStringOr(source, "encryption", common::kNone);
        if (value.empty()) throw std::invalid_argument("VLESS encryption must not be empty");
        auto encryption = proxy::ParseVlessClientEncryption(value);
        if (!encryption) {
            throw std::invalid_argument(
                std::string(proxy::VlessEncryptionParseErrorMessage(encryption.error())));
        }
        if (*encryption) {
            result.encryption =
                std::make_shared<const proxy::VlessEncryptionConfig>(std::move(**encryption));
        }
        const auto packet = JsonStringOr(source, "packetEncoding", "xudp");
        if (common::EqualsAsciiCI(packet, "none")) result.packet_encoding = PacketEncoding::None;
        else if (common::EqualsAsciiCI(packet, "packetaddr")) result.packet_encoding = PacketEncoding::PacketAddr;
        else if (common::EqualsAsciiCI(packet, "xudp")) result.packet_encoding = PacketEncoding::Xudp;
        else throw std::invalid_argument("packetEncoding must be none, packetaddr, or xudp");
        return result;
    }
    if (protocol == common::kVmess) {
        static constexpr std::array<std::string_view, 4> kKeys{
            "address", "port", "id", "security"};
        RejectUnknownKeys(source, kKeys, "vmess outbound settings");
        auto endpoint = Server(source, 443);
        const auto id = JsonStringOr(source, "id", "");
        const auto uuid = common::ParseUuid(id);
        if (!uuid) throw std::invalid_argument("VMess id must be a UUID");
        const auto security = common::LowerAscii(JsonStringOr(source, "security", "auto"));
        proxy::VmessSecurity cipher;
        if (security == "auto" || security == "aes-128-gcm") {
            cipher = proxy::VmessSecurity::AES_128_GCM;
        } else if (security == "chacha20-poly1305") {
            cipher = proxy::VmessSecurity::CHACHA20_POLY1305;
        } else if (security == "none") {
            cipher = proxy::VmessSecurity::NONE;
        } else if (security == "zero") {
            cipher = proxy::VmessSecurity::ZERO;
        } else {
            throw std::invalid_argument("unsupported VMess security");
        }
        return VmessSettings{.server = std::move(endpoint), .id = *uuid, .security = cipher};
    }
    throw std::invalid_argument("unsupported outbound protocol");
}

}  // namespace infra
