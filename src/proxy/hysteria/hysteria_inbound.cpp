#include "../inbound_process.hpp"
#include "../handshake_errors.hpp"
#include "transport/hysteria_wire.hpp"
#include "transport/quic_listener.hpp"
#include "app/inbound_handler.hpp"
#include "common/multi_buffer.hpp"
#include "common/session.hpp"
#include "common/constants.hpp"
#include "routing/dispatcher.hpp"
#include "infra/config_types.hpp"
#include "infra/log.hpp"
#include "proxy/inbound.hpp"
#include "transport/async_stream.hpp"

#include <tl/expected.hpp>

#include <algorithm>
#include <array>
#include <memory>
#include <span>
#include <utility>
#include <cstdint>

namespace proxy {
namespace {

constexpr size_t kMaxRequestHeaderBytes = 8192;



[[nodiscard]] tl::expected<common::TargetAddress, transport::ProtocolError>
ParseTcpRequest(transport::HysteriaVersion version, std::span<const uint8_t> header,
                size_t& header_bytes) {
    if (version == transport::HysteriaVersion::V1) {
        auto request = transport::ParseV1Request(header);
        if (!request) return tl::unexpected(request.error());
        if (request->udp) return tl::unexpected(transport::ProtocolError::Invalid);
        header_bytes = request->header_bytes;
        return std::move(request->target);
    }
    auto request = transport::ParseV2TcpRequest(header);
    if (!request) return tl::unexpected(request.error());
    header_bytes = request->header_bytes;
    return std::move(request->target);
}

net::awaitable<tl::expected<common::InitialPayload, common::ErrorCode>>
CompleteHysteriaTcpHandshake(
    transport::AsyncStream& stream,
    transport::HysteriaVersion version,
    common::Context& ctx) {
    common::MultiBuffer received;
    common::TargetAddress decoded_target;
    for (;;) {
        common::MultiBuffer chunk;
        try {
            chunk = co_await stream.ReadMultiBuffer();
        } catch (const transport::LinkError& error) {
            co_return tl::unexpected(
                ResolveHandshakeReadFailure(stream, error.code()));
        } catch (const IoSystemError& error) {
            co_return tl::unexpected(ClassifyHandshakeReadException(stream, error));
        }
        if (chunk.byte_size() == 0) {
            co_return tl::unexpected(ResolveHandshakeReadFailure(
                stream, received.byte_size() == 0 ? common::ErrorCode::SOCKET_EOF
                                                  : common::ErrorCode::PROTOCOL_DECODE_FAILED));
        }
        chunk.MoveTo(received, true);

        size_t header_bytes = 0;
        const size_t inspect_bytes =
            std::min(received.byte_size(), kMaxRequestHeaderBytes);
        auto target = ParseTcpRequest(
            version, received.PrefixSpan(inspect_bytes), header_bytes);
        if (target) {
            (void)received.DropPrefixBytes(header_bytes);
            decoded_target = std::move(*target);
            break;
        }
        if (target.error() == transport::ProtocolError::Incomplete &&
            received.byte_size() < kMaxRequestHeaderBytes) {
            continue;
        }
        const std::string_view reason = target.error() == transport::ProtocolError::Incomplete
            ? "request header too large" : "invalid request header";
        app::LogInboundRequestRejected(ctx, reason);
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }

    static constexpr std::array<uint8_t, 7> kV1OkResponse{1, 0, 0, 0, 0, 0, 0};
    static constexpr std::array<uint8_t, 3> kV2OkResponse{0, 0, 0};
    const auto response = version == transport::HysteriaVersion::V1
        ? std::span<const uint8_t>(kV1OkResponse)
        : std::span<const uint8_t>(kV2OkResponse);
    try {
        const net::const_buffer response_buf(response.data(), response.size());
        co_await stream.WriteBuffers({&response_buf, 1});
    } catch (const transport::LinkError& error) {
        co_return tl::unexpected(
            ConsumeStreamWriteTimeout(stream) ? common::ErrorCode::TIMEOUT : error.code());
    } catch (const IoSystemError& error) {
        co_return tl::unexpected(ClassifyHandshakeWriteException(stream, error));
    }

    app::BindInboundRequestTarget(
        ctx, app::InboundRequestTarget{common::Network::TCP, std::move(decoded_target)});
    stream.ClearPhaseDeadline();
    co_return common::InitialPayload(std::move(received));
}

}  // namespace

// proxy/hysteria server: the transport has authenticated the connection and
// bound its identity; each logical stream is either a UDP session or a TCP
// request whose target this handler reads before dispatch.
struct HysteriaInboundSession {
    static constexpr InboundAuthMode kAuthMode = InboundAuthMode::PreAuthenticatedByCarrier;

    explicit HysteriaInboundSession(transport::HysteriaVersion value) noexcept
        : version(value) {}
    HysteriaInboundSession(const HysteriaInboundSession&) = delete;
    HysteriaInboundSession(HysteriaInboundSession&&) = delete;

    net::awaitable<InboundPrepared> Prepare(
        std::unique_ptr<transport::AsyncStream>& stream, InboundContext& context) {
        auto handshake = co_await CompleteHysteriaTcpHandshake(
            *stream, version, context.session);
        if (!handshake) co_return tl::unexpected(handshake.error());
        co_return routing::DispatchRequest{std::move(stream), std::move(*handshake)};
    }

    transport::HysteriaVersion version;
};

class HysteriaInbound final : public ::proxy::Inbound {
public:
    HysteriaInbound(const app::AdmissionEnvironment& environment,
                    transport::HysteriaVersion version) noexcept
        : Inbound(std::in_place_type<HysteriaInbound>),
          environment_(environment), version_(version) {}

    using Session = HysteriaInboundSession;
    const app::AdmissionEnvironment& Environment() const noexcept { return environment_; }
    auto SessionArguments() const noexcept { return std::tuple{version_}; }

private:
    const app::AdmissionEnvironment& environment_;
    transport::HysteriaVersion version_;
};

namespace {

constexpr uint64_t kBytesPerSecondPerMbps = 125000;

[[nodiscard]] uint64_t MbpsToBytesPerSecond(uint32_t mbps) noexcept {
    return static_cast<uint64_t>(mbps) * kBytesPerSecondPerMbps;
}

std::optional<std::shared_ptr<const app::PreparedInboundSettings>>
PrepareSettings(transport::HysteriaVersion version, const infra::InboundProtocolSettings& config,
                transport::StreamSettings& stream_settings) {
    const infra::HysteriaInboundSpec empty_spec{};
    const auto* spec = std::get_if<infra::HysteriaInboundSpec>(&config);
    if (!spec && !std::holds_alternative<std::monostate>(config)) {
        return std::nullopt;
    }
    const auto& effective = spec ? *spec : empty_spec;
    transport::PrepareHysteriaServerSecurity(version, stream_settings);
    return std::make_shared<const app::PreparedInboundSettings>(
        transport::HysteriaSettings{
            .version = version,
            .upload_bytes_per_second = MbpsToBytesPerSecond(effective.up_mbps),
            .download_bytes_per_second = MbpsToBytesPerSecond(effective.down_mbps),
        });
}

std::unique_ptr<::proxy::Inbound> CreateInbound(
    const app::AdmissionEnvironment& environment,
    const app::BuildRequest& request) {
    const auto* settings = std::get_if<transport::HysteriaSettings>(request.settings.get());
    if (!settings) return nullptr;
    return std::make_unique<HysteriaInbound>(environment, settings->version);
}

std::optional<app::UserSet> BuildUsers(
    const app::BuildRequest& request,
    std::span<const infra::InboundUserSpec> specs) {
    return ::proxy::BuildHashedInboundUsers<
        app::PreparedHysteriaUser>(
        "Hysteria", request, specs,
        [](auto& user, std::string_view credential) {
            user.credential_hash = transport::HashCredential(credential);
        });
}

app::ProxyRegistration Registration(transport::TcpListenerMode tcp) {
    app::ProxyRegistration registration;
    registration.user_protocol = app::UserProtocol::Hysteria;
    registration.listeners = {.tcp = tcp, .datagram = transport::DatagramTransport::Quic};
    registration.traits = {.mailbox_email_defaults_to_tag = true, .requires_tls = true};
    registration.create_quic_listener = +[](uint32_t worker_id,
                                            uint32_t worker_count,
                                            net::io_context& io,
                                            app::DatagramSessionEnvironment environment) {
        return transport::CreateHysteriaListener(
            worker_id, worker_count, io, app::MakeQuicCarrierHost(std::move(environment)));
    };
    registration.create_tcp_handler = &CreateInbound;
    registration.build_users = &BuildUsers;
    return registration;
}

}  // namespace

void RegisterHysteriaInbounds() {
    auto v1 = Registration(transport::TcpListenerMode::None);
    v1.prepare_settings = [](std::string_view, const infra::InboundProtocolSettings& config,
                             transport::StreamSettings& stream_settings) {
        return PrepareSettings(transport::HysteriaVersion::V1, config, stream_settings);
    };
    app::RegisterProxy(common::kHysteria, std::move(v1));

    auto v2 = Registration(transport::TcpListenerMode::AcceptClose);
    v2.prepare_settings = [](std::string_view, const infra::InboundProtocolSettings& config,
                             transport::StreamSettings& stream_settings) {
        return PrepareSettings(transport::HysteriaVersion::V2, config, stream_settings);
    };
    app::RegisterProxy(common::kHysteria2, std::move(v2));
}

}  // namespace proxy
