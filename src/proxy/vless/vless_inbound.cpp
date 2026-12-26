#include "common/ascii.hpp"
#include "../handshake_errors.hpp"
#include "../mux/mux_server.hpp"
#include "common/scoped_cleanse.hpp"
#include "../inbound_process.hpp"
#include "proxy/inbound.hpp"
#include "vless_codec.hpp"
#include "vless_encryption.hpp"
#include "app/inbound_handler.hpp"
#include "app/user_store.hpp"
#include "common/const_buffer_span.hpp"
#include "common/multi_buffer.hpp"
#include "common/error.hpp"
#include "common/session.hpp"
#include "common/constants.hpp"
#include "routing/dispatcher.hpp"
#include "infra/config_types.hpp"
#include "infra/log.hpp"
#include "transport/async_stream.hpp"
#include "transport/link.hpp"

#include <array>
#include <functional>
#include <tl/expected.hpp>
#include <memory>
#include <optional>
#include <span>
#include <utility>


namespace {

using transport::BufferedStreamReader;

// Coalesces the fixed response header into the first downstream write.
class VlessResponseHeaderWriter final : public transport::MultiBufferWriter {
public:
    explicit VlessResponseHeaderWriter(transport::MultiBufferWriter& dst) noexcept
        : dst_(dst) {}

    net::awaitable<void> WriteMultiBuffer(common::MultiBuffer mb) override {
        if (header_sent_) {
            return dst_.WriteMultiBuffer(std::move(mb));
        }
        return WriteFirstMultiBuffer(std::move(mb));
    }

    [[nodiscard]] bool TryWriteMultiBuffer(common::MultiBuffer& mb) noexcept override {
        return header_sent_ && dst_.TryWriteMultiBuffer(mb);
    }

    net::awaitable<void> WriteBuffers(std::span<const net::const_buffer> buffers) override {
        if (header_sent_) {
            return dst_.WriteBuffers(buffers);
        }
        return WriteFirstBuffers(buffers);
    }
    net::awaitable<void> AsyncShutdownWrite() override {
        if (!header_sent_) {
            header_sent_ = true;
            const std::array<net::const_buffer, 1> out{HeaderBuffer()};
            co_await dst_.WriteBuffers(out);
        }
        co_await dst_.AsyncShutdownWrite();
    }

    bool WriteShutdownClosesLink() const noexcept override {
        return dst_.WriteShutdownClosesLink();
    }

private:
    net::awaitable<void> WriteFirstMultiBuffer(common::MultiBuffer mb) {
        if (mb.byte_size() == 0) {
            mb.clear();
            co_return;
        }
        header_sent_ = true;
        std::array<net::const_buffer, 2> out;
        size_t count = 0;
        out[count++] = HeaderBuffer();
        if (const auto bytes = mb.FrontSpan(); !bytes.empty()) {
            out[count++] = net::buffer(bytes.data(), bytes.size());
        }
        co_await dst_.WriteBuffers({out.data(), count});
        mb.clear();
    }

    net::awaitable<void> WriteFirstBuffers(std::span<const net::const_buffer> buffers) {
        if (std::ranges::all_of(buffers, [](const net::const_buffer& b) { return b.size() == 0; })) {
            co_return;
        }
        header_sent_ = true;
        common::ConstBufferSpanBuilder<2> out;
        out.Append(HeaderBuffer());
        out.AppendBuffers(buffers);
        co_await dst_.WriteBuffers(out.Span());
    }

    [[nodiscard]] static net::const_buffer HeaderBuffer() noexcept {
        return net::const_buffer(::proxy::kResponseHeader.data(),
                                 ::proxy::kResponseHeader.size());
    }

    transport::MultiBufferWriter& dst_;
    bool header_sent_ = false;
};


net::awaitable<tl::expected<::proxy::VlessRequestHeader, common::ErrorCode>>
ReadVlessRequestHeader(transport::BufferedStreamReader& active_reader,
                       transport::AsyncStream& stream,
                       common::Context& ctx) {
    const auto& client_ip = ctx.inbound.source_ip;
    using ::proxy::VlessRequestDecodeStatus;
    std::array<uint8_t, ::proxy::kVlessMaxRequestHeaderSize> handshake{};
    size_t total_read = 0;
    common::ScopedCleanse cleanse_handshake{handshake};
    size_t required = 1;
    for (;;) {
        bool read_ok = false;
        size_t step_read = 0;
        try {
            read_ok = active_reader.ReadBuffered(
                          handshake.data() + total_read,
                          required - total_read,
                          step_read) ||
                      co_await active_reader.ReadExact(
                          handshake.data() + total_read,
                          required - total_read, &step_read);
        } catch (const IoSystemError& error) {
            const common::ErrorCode classified =
                proxy::ClassifyHandshakeReadException(stream, error);
            if (classified == common::ErrorCode::TIMEOUT) {
                LOG_CONN_WARN(ctx, "handshake phase deadline from {}:{}",
                              client_ip, ctx.inbound.source_port);
            }
            co_return tl::unexpected(classified);
        }
        if (!read_ok) {
            co_return tl::unexpected(
                proxy::ResolveHandshakeReadFailure(
                    stream,
                    total_read == 0 && step_read == 0
                        ? common::ErrorCode::SOCKET_EOF
                        : common::ErrorCode::PROTOCOL_DECODE_FAILED));
        }
        total_read = required;

        auto decoded = ::proxy::DecodeVlessRequestHeader(
            std::span<const uint8_t>(handshake.data(), total_read));
        switch (decoded.status) {
        case VlessRequestDecodeStatus::Complete:
            co_return std::move(decoded.header);
        case VlessRequestDecodeStatus::Incomplete:
            required = decoded.required;
            continue;
        case VlessRequestDecodeStatus::InvalidVersion:
            app::LogInboundRequestRejected(ctx, "invalid protocol version");
            co_return tl::unexpected(common::ErrorCode::PROTOCOL_INVALID_VERSION);
        case VlessRequestDecodeStatus::InvalidAddress:
            app::LogInboundRequestRejected(ctx, "invalid target address");
            co_return tl::unexpected(common::ErrorCode::PROTOCOL_INVALID_ADDRESS);
        case VlessRequestDecodeStatus::InvalidCommand:
        case VlessRequestDecodeStatus::InvalidAddons:
            break;
        }
        app::LogInboundRequestRejected(ctx, "invalid request header");
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }
}



struct VlessSessionMeta {
    bool packet_addr_udp = false;
    bool use_vision = false;
};


template <bool Encrypted>
struct VlessEncryptionState {};

template <>
struct VlessEncryptionState<true> {
    std::optional<::proxy::VlessEncryptedIo> io;
    std::optional<::proxy::VlessEncryptionIssuedTicket> issued_ticket;
};

}  // namespace
namespace proxy {
// Plain sessions never reserve space for the encrypted record layer. Both
// variants install their borrowing wrappers only in the stable common frame.
template <bool Encrypted>
struct VlessInboundSession {
    explicit VlessInboundSession(
        const std::shared_ptr<const ::proxy::VlessEncryptionConfig>& config) noexcept
        : decryption(config) {}

    VlessInboundSession(const VlessInboundSession&) = delete;
    VlessInboundSession(VlessInboundSession&&) = delete;

    ~VlessInboundSession() {
        OPENSSL_cleanse(request_uuid.data(), request_uuid.size());
    }

    net::awaitable<tl::expected<app::AuthenticatedInbound, common::ErrorCode>>
    Authenticate(transport::AsyncStream& stream,
                 app::InboundAuthentication authentication,
                 proxy::InboundContext& context) {
        auto& ctx = context.session;
        const auto& environment = context.admission;
        const std::string_view tag = ctx.inbound.tag;
        const auto& client_ip = ctx.inbound.source_ip;
        protocol_reader.emplace(stream);
        auto* active_reader = &*protocol_reader;
        std::optional<std::array<uint8_t, 16>> resumed_identity;
        if constexpr (Encrypted) {
            try {
                auto runtime = co_await ::proxy::RunVlessEncryptionServerHandshake(
                    environment.coordinator, *protocol_reader, stream,
                    decryption, tag, ctx.worker_id);
                if (!runtime) {
                    if (proxy::ConsumeStreamDeadline(stream)) {
                        LOG_CONN_WARN(ctx, "encryption handshake timed out from {}:{}",
                                      client_ip, ctx.inbound.source_port);
                        co_return tl::unexpected(common::ErrorCode::TIMEOUT);
                    }
                    if (runtime.error() == ::proxy::VlessEncryptionHandshakeFailure::Closed) {
                        co_return tl::unexpected(common::ErrorCode::SOCKET_EOF);
                    }
                    const bool truncated =
                        runtime.error() == ::proxy::VlessEncryptionHandshakeFailure::Truncated;
                    const auto reason = truncated
                        ? "encryption handshake truncated" : "encryption handshake rejected";
                    if (truncated) {
                        LOG_CONN_WARN(ctx, "{} from {}:{}", reason, client_ip, ctx.inbound.source_port);
                    } else {
                        app::LogInboundRequestRejected(ctx, reason);
                    }
                    co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
                }
                encryption.issued_ticket = std::move(runtime->issued_ticket);
                resumed_identity = runtime->resumed_identity;
                encryption.io.emplace(*protocol_reader, stream, std::move(*runtime));
                active_reader = &encryption.io->plain_reader;
            } catch (...) {
                auto classified = proxy::ClassifyInboundHandshakeException(std::current_exception());
                if (proxy::ConsumeStreamDeadline(stream)) {
                    classified = common::ErrorCode::TIMEOUT;
                }
                if (classified == common::ErrorCode::CANCELLED) {
                    LOG_CONN_DEBUG(ctx, "encryption handshake cancelled from {}:{}",
                                   client_ip, ctx.inbound.source_port);
                } else if (classified == common::ErrorCode::TIMEOUT ||
                           classified == common::ErrorCode::SOCKET_READ_FAILED) {
                    LOG_CONN_WARN(ctx, "encryption handshake failed from {}:{} > {}",
                                  client_ip, ctx.inbound.source_port,
                                  classified == common::ErrorCode::TIMEOUT ? "timeout" : "transport error");
                } else if (classified != common::ErrorCode::RESOURCE_EXHAUSTED) {
                    app::LogInboundRequestRejected(ctx, "encryption handshake exception");
                }
                co_return tl::unexpected(classified);
            }
        }

        auto parsed_request = co_await ReadVlessRequestHeader(*active_reader, stream, ctx);
        if (!parsed_request) co_return tl::unexpected(parsed_request.error());
        auto& request = *parsed_request;
        common::ScopedCleanse cleanse_request_uuid{request.uuid};
        const app::KeyedInboundCredential keyed{app::UserProtocol::Vless, request.uuid};
        auto credential = authentication.TryVerifyCredentialSync(keyed);
        if (!credential) credential.emplace(co_await authentication.VerifyCredential(keyed));
        if (*credential != common::ErrorCode::OK) co_return tl::unexpected(*credential);
        const auto* user_info = environment.users.FindVlessUserBorrowed(tag, request.uuid);
        if (!user_info) {
            co_return tl::unexpected(co_await authentication.RejectCredential("no matching user"));
        }
        common::Network network = common::Network::TCP;
        if (request.command == ::proxy::VlessCommand::UDP) {
            network = common::Network::UDP;
        } else if (request.command == ::proxy::VlessCommand::MUX) {
            network = common::Network::MUX;
        }
        meta.packet_addr_udp =
            request.command == ::proxy::VlessCommand::UDP &&
            ::proxy::IsPacketAddrMagic(request.target);
        // Publish identity and target before validating flow/transport so those
        // request rejections retain the authenticated access-log metadata.
        auto bound = std::move(authentication).Bind(user_info->profile,
            app::InboundRequestTarget{
                network, std::move(request.target), std::move(request.forwarded)});
        if constexpr (Encrypted) {
            if (resumed_identity &&
                CRYPTO_memcmp(resumed_identity->data(), request.uuid.data(), request.uuid.size()) != 0) {
                co_return tl::unexpected(std::move(bound).Reject(
                    "resumed identity mismatch", common::ErrorCode::PROTOCOL_AUTH_FAILED));
            }
        }
        meta.use_vision = ::proxy::IsVisionFlow(request.flow);
        if (!request.flow.empty()) {
            if (std::string_view(request.flow) != user_info->flow) {
                co_return tl::unexpected(std::move(bound).Reject(
                    "request flow not allowed", common::ErrorCode::PROTOCOL_UNSUPPORTED));
            }
            if (!meta.use_vision) {
                co_return tl::unexpected(std::move(bound).Reject(
                    "unknown request flow", common::ErrorCode::PROTOCOL_UNSUPPORTED));
            }
        }
        if (!user_info->flow.empty() && !::proxy::IsVisionFlow(user_info->flow)) {
            co_return tl::unexpected(std::move(bound).Reject(
                "unsupported configured flow", common::ErrorCode::PROTOCOL_UNSUPPORTED));
        }
        if (request.flow.empty() && ::proxy::IsVisionFlow(user_info->flow)) {
            co_return tl::unexpected(std::move(bound).Reject(
                "missing required flow", common::ErrorCode::PROTOCOL_UNSUPPORTED));
        }
        // Vision carries UDP inside Mux.Cool, never as a bare UDP command.
        if (meta.use_vision && request.command == ::proxy::VlessCommand::UDP) {
            co_return tl::unexpected(std::move(bound).Reject(
                "flow does not support UDP", common::ErrorCode::PROTOCOL_UNSUPPORTED));
        }
        if (meta.use_vision &&
            !(context.settings.raw_tcp && (context.settings.tls_like || Encrypted))) {
            co_return tl::unexpected(std::move(bound).Reject(
                "flow requires raw TCP TLS-like transport", common::ErrorCode::PROTOCOL_UNSUPPORTED));
        }
        if (meta.use_vision) request_uuid = request.uuid;
        if constexpr (Encrypted) {
            if (encryption.issued_ticket) request_uuid = request.uuid;
        }
        co_return std::move(bound);
    }

    net::awaitable<InboundPrepared> Prepare(
        std::unique_ptr<transport::AsyncStream>& stream,
        proxy::InboundContext& context) {
        transport::AsyncStream* const raw_stream = stream.get();
        auto* active_reader = &*protocol_reader;
        if constexpr (Encrypted) {
            active_reader = &encryption.io->plain_reader;
            response_writer.emplace(encryption.io->writer);
            if (encryption.issued_ticket) {
                const auto& ctx = context.session;
                bool stored = false;
                try {
                    stored = co_await ::proxy::AuthenticateVlessTicket(
                        context.admission.coordinator, decryption, ctx.inbound.tag,
                        std::move(*encryption.issued_ticket), request_uuid);
                } catch (const app::WorkerMailboxFull&) {
                } catch (const std::bad_alloc&) {
                }
                encryption.issued_ticket.reset();
                if (!meta.use_vision)
                    OPENSSL_cleanse(request_uuid.data(), request_uuid.size());
                LOG_NET_DEBUG("inbound '{}' ticket issued worker={} stored={}",
                              ctx.inbound.tag, ctx.worker_id, stored);
            }
        } else {
            if (!meta.use_vision) {
                stream->DisableRawRead();
            }
            response_writer.emplace(*stream);
        }
        transport::Link link{active_reader, &*response_writer};
        if (meta.use_vision) {
            vision_reader.emplace(*active_reader, request_uuid, vision_traffic);
            vision_writer.emplace(*response_writer, request_uuid, vision_traffic);
            OPENSSL_cleanse(request_uuid.data(), request_uuid.size());
            link = transport::Link{&*vision_reader, &*vision_writer};
        }
        if (context.session.content.network == common::Network::MUX) {
            auto& driver = mux_driver.emplace(
                link, *stream,
                meta.use_vision ? MuxAllowedNetwork::Udp : MuxAllowedNetwork::Any);
            co_return std::ref(static_cast<InboundSessionDriver&>(driver));
        }
        common::InitialPayload first_datagram;
        if (context.session.content.network == common::Network::UDP) {
            udp_endpoint.emplace(*link.reader, *link.writer,
                context.session.outbound.target, meta.packet_addr_udp);
            if (meta.packet_addr_udp) {
                auto packet = co_await udp_endpoint->ReadMultiBuffer();
                if (packet.empty()) co_return InboundPeerClosed{};
                const auto datagram = common::InspectUdpDatagram(packet);
                if (!datagram.Valid() || !datagram.target || !datagram.target->IsValid())
                    co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
                app::BindInboundRequestTarget(context.session,
                    app::InboundRequestTarget{common::Network::UDP, *datagram.target});
                first_datagram = common::InitialPayload(std::move(packet));
            }
            link = transport::Link{&*udp_endpoint, &*udp_endpoint};
        } else if (!meta.use_vision) {
            first_datagram = common::InitialPayload(active_reader->TakePendingBuffer());
            if constexpr (Encrypted) {
                link.reader = &encryption.io->reader;
            } else {
                link.reader = raw_stream;
            }
        }
        routing::DispatchRequest request{std::move(stream), link, std::move(first_datagram)};
        request.udp_carrier = meta.packet_addr_udp
            ? routing::UdpCarrier::PerPacketLink : routing::UdpCarrier::FixedTargetLink;
        co_return std::move(request);
    }

    const std::shared_ptr<const ::proxy::VlessEncryptionConfig>& decryption;
    std::optional<transport::BufferedStreamReader> protocol_reader;
    VlessEncryptionState<Encrypted> encryption;
    std::optional<VlessResponseHeaderWriter> response_writer;
    ::proxy::VisionTrafficState vision_traffic;
    std::optional<::proxy::VisionReader> vision_reader;
    std::optional<::proxy::VisionWriter> vision_writer;
    std::optional<::proxy::VlessUdpStreamEndpoint> udp_endpoint;
    std::optional<MuxSessionDriver> mux_driver;
    VlessSessionMeta meta;
    std::array<uint8_t, 16> request_uuid{};
};
}  // namespace proxy

namespace proxy {

template <bool Encrypted>
class VlessInboundHandler final : public ::proxy::Inbound {
public:
    VlessInboundHandler(const ::app::AdmissionEnvironment& environment,
            std::shared_ptr<
                const ::proxy::VlessEncryptionConfig> decryption = {});
    ~VlessInboundHandler() override = default;

    using Session = VlessInboundSession<Encrypted>;
    const app::AdmissionEnvironment& Environment() const noexcept { return environment_; }
    auto SessionArguments() const noexcept { return std::tuple{std::cref(decryption_)}; }

private:
    const ::app::AdmissionEnvironment& environment_;
    std::shared_ptr<const ::proxy::VlessEncryptionConfig> decryption_;
};

}  // namespace proxy

template <bool Encrypted>
proxy::VlessInboundHandler<Encrypted>::VlessInboundHandler(
    const ::app::AdmissionEnvironment& environment,
    std::shared_ptr<const ::proxy::VlessEncryptionConfig> decryption)
    : Inbound(std::in_place_type<VlessInboundHandler>), environment_(environment)
    , decryption_(std::move(decryption)) {}



namespace {
[[nodiscard]] std::optional<::app::PreparedVlessUser>
BuildPreparedVlessUser(const ::infra::InboundUserSpec& spec) {
    auto uuid_bytes = ::proxy::ParseUuidBytes(spec.credential);
    if (!uuid_bytes) {
        return std::nullopt;
    }
    ::app::PreparedVlessUser info;
    info.uuid_bytes = *uuid_bytes;
    info.flow = common::LowerAscii(spec.flow);
    info.profile = proxy::MakeUserProfile(spec);
    return info;
}

}  // namespace

namespace proxy {
void RegisterVlessInbound() {
    ::app::ProxyRegistration reg;
    reg.user_protocol = ::app::UserProtocol::Vless;


    reg.create_tcp_handler =
        [](const ::app::AdmissionEnvironment& environment,
           const ::app::BuildRequest& req)
            -> std::unique_ptr<::proxy::Inbound> {
            const auto* settings = std::get_if<app::VlessInboundSettings>(req.settings.get());
            if (!settings) {
                return nullptr;
            }
            if (settings->decryption) {
                return std::make_unique<::proxy::VlessInboundHandler<true>>(
                    environment, settings->decryption);
            }
            return std::make_unique<::proxy::VlessInboundHandler<false>>(
                environment, settings->decryption);
        };

    reg.prepare_settings =
        [](std::string_view tag, const ::infra::InboundProtocolSettings& config,
           transport::StreamSettings& stream_settings)
            -> std::optional<std::shared_ptr<
                const ::app::PreparedInboundSettings>> {
            const ::infra::VlessInboundSpec empty_spec{};
            const auto* spec = std::get_if<::infra::VlessInboundSpec>(&config);
            if (!spec && !std::holds_alternative<std::monostate>(config)) {
                return std::nullopt;
            }
            const auto& effective = spec ? *spec : empty_spec;
            app::VlessInboundSettings settings;
            auto parsed = ::proxy::ParseVlessServerDecryption(
                effective.decryption);
            if (!parsed) {
                LOG_WARN("VLESS inbound '{}': invalid decryption: {}",
                         tag,
                         ::proxy::VlessEncryptionParseErrorMessage(
                             parsed.error()));
                return std::nullopt;
            }
            if (*parsed) {
                settings.decryption =
                    std::make_shared<const ::proxy::VlessEncryptionConfig>(
                        std::move(**parsed));
            } else if (stream_settings.IsTcp() &&
                       stream_settings.IsTlsLike()) {
                stream_settings.allow_raw_read = true;
            }
            return std::make_shared<const app::PreparedInboundSettings>(std::move(settings));
        };

    // Decryption settings are validated once by prepare_settings; inbound
    // preparation runs it before building users.
    reg.build_users =
        [](const ::app::BuildRequest& req,
           std::span<const ::infra::InboundUserSpec> specs)
            -> std::optional<::app::UserSet> {
            std::vector<::app::PreparedVlessUser> users;
            users.reserve(specs.size());
            for (const auto& spec : specs) {
                auto user = BuildPreparedVlessUser(spec);
                if (!user) {
                    LOG_WARN("VLESS inbound '{}': invalid user UUID", req.tag);
                    return std::nullopt;
                }
                users.push_back(std::move(*user));
            }
            return ::app::UserSet{std::move(users)};
        };

    ::app::RegisterProxy(
        ::common::kVless, std::move(reg));
}
}  // namespace proxy
