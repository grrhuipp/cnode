#include "../outbound_endpoint_base.hpp"
#include <openssl/mem.h>
#include <openssl/rand.h>
#include "common/blake3.hpp"
#include "proxy/outbound.hpp"
#include "vless_codec.hpp"
#include "vless_encryption.hpp"
#include "../handshake_errors.hpp"
#include "../outbound_stream_endpoint.hpp"
#include "app/outbound_handler.hpp"
#include "common/asio_types.hpp"
#include "common/multi_buffer.hpp"
#include "common/length_prefixed_packet_buffer.hpp"
#include "common/error.hpp"
#include "common/mux_codec.hpp"
#include "../udp_datagram_frame.hpp"
#include "common/session.hpp"
#include "common/constants.hpp"
#include "infra/log.hpp"
#include "infra/config_types.hpp"
#include "transport/async_stream.hpp"
#include "transport/outbound_target_builder.hpp"
#include "transport/link.hpp"

#include <array>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>

#include <chrono>
#include <cstdint>

namespace proxy {

struct VlessOutboundConfig {
    transport::OutboundServer server;
    std::array<uint8_t, 16> uuid_bytes{};
    std::shared_ptr<const proxy::VlessEncryptionConfig> encryption;
    std::string flow;
    // Xray "xtls-rprx-vision-udp443": wire flow stays plain Vision; only the
    // local UDP/443 rejection is lifted.
    bool vision_udp443 = false;
    bool packet_xudp = true;
    bool packet_addr = false;

    VlessOutboundConfig() = default;
    VlessOutboundConfig(const VlessOutboundConfig&) = default;
    VlessOutboundConfig& operator=(const VlessOutboundConfig&) = default;
    VlessOutboundConfig(VlessOutboundConfig&&) noexcept = default;
    VlessOutboundConfig& operator=(VlessOutboundConfig&&) noexcept = default;
    ~VlessOutboundConfig() noexcept {
        OPENSSL_cleanse(uuid_bytes.data(), uuid_bytes.size());
    }
};

class VlessOutboundHandler final : public ::proxy::Outbound {
public:
    explicit VlessOutboundHandler(std::shared_ptr<const ::proxy::VlessOutboundConfig> config);

    ~VlessOutboundHandler() override;

    struct Session;
    auto SessionArguments() noexcept {
        return std::tuple{std::cref(*config_),
                          encryption_tickets_ ? &*encryption_tickets_ : nullptr};
    }

private:
    std::shared_ptr<const ::proxy::VlessOutboundConfig> config_;
    std::optional<::proxy::VlessEncryptionClientTicketCache> encryption_tickets_;
};

namespace {
// Composable reader that strips the deferred 2-byte VLESS response header +
// optional addons on the first read, then forwards directly to `src_` with
// zero extra coroutine frame in steady state. Progress stays in this object
// so a cancelled read resumes at the exact stream offset.
class VlessResponseReader final : public transport::MultiBufferReader {
public:
    explicit VlessResponseReader(transport::BufferedStreamReader& src) noexcept
        : src_(src) {}

    common::CancellationSource& Cancellation() noexcept override {
        return src_.Cancellation();
    }
    transport::EofAction ReadEofAction() const noexcept override {
        return src_.ReadEofAction();
    }
    [[nodiscard]] bool EnableRawRead() noexcept override {
        return src_.EnableRawRead();
    }

    [[nodiscard]] bool TryReadMultiBuffer(common::MultiBuffer& out) noexcept override {
        return complete_ && src_.TryReadMultiBuffer(out);
    }

    net::awaitable<common::MultiBuffer> ReadMultiBuffer() override {
        if (complete_) {
            return src_.ReadMultiBuffer();
        }
        return ReadInitialMultiBuffer();
    }

private:
    net::awaitable<common::MultiBuffer> ReadInitialMultiBuffer() {
        if (!co_await src_.ReadExact(fixed_.data(), fixed_.size(), &fixed_read_)) {
            throw IoSystemError(io_error::connection_reset, "VLESS response header read failed");
        }
        if (fixed_[0] != proxy::kVlessVersion) {
            throw transport::LinkError(common::ErrorCode::PROTOCOL_DECODE_FAILED);
        }
        if (fixed_[1] != 0 &&
            !co_await src_.DiscardExact(fixed_[1], &addons_read_)) {
            throw IoSystemError(io_error::connection_reset, "VLESS response header read failed");
        }
        complete_ = true;
        co_return co_await src_.ReadMultiBuffer();
    }

    transport::BufferedStreamReader& src_;
    std::array<uint8_t, 2> fixed_{};
    size_t fixed_read_ = 0;
    size_t addons_read_ = 0;
    bool complete_ = false;
};

class VlessMuxUdpEndpoint final : public proxy::OutboundStreamEndpointBase {
public:
    VlessMuxUdpEndpoint(transport::AsyncStream& control,
                        transport::MultiBufferReader& body_reader,
                        transport::MultiBufferWriter& writer,
                        const common::TargetAddress& udp_target,
                        common::ForwardedMetadataView forwarded,
                        std::optional<std::array<uint8_t, 8>> global_id) noexcept
        : OutboundStreamEndpointBase(control)
        , body_reader_(body_reader)
        , writer_(writer)
        , udp_target_(udp_target)
        , forwarded_(forwarded)
        , global_id_(global_id) {}

    net::awaitable<common::MultiBuffer> ReadMultiBuffer() override {
        return proxy::ReadFramedUdpDatagram(
            body_reader_,
            [this]() {
                if (read_failed_) {
                    throw transport::LinkError(common::ErrorCode::PROTOCOL_DECODE_FAILED);
                }
                return peer_ended_;
            },
            [this](common::MultiBuffer& out) { return TryPopMuxDatagram(out); },
            [this](common::MultiBuffer raw) {
                try {
                    if (!common::AppendPacketStreamInput(pending_, std::move(raw))) {
                        throw transport::LinkError(common::ErrorCode::PROTOCOL_DECODE_FAILED);
                    }
                } catch (...) {
                    pending_.clear();
                    read_failed_ = true;
                    throw;
                }
            },
            [this]() {
                if (pending_.byte_size() != 0) {
                    throw transport::LinkError(common::ErrorCode::PROTOCOL_DECODE_FAILED);
                }
            });
    }

    net::awaitable<void> WriteMultiBuffer(common::MultiBuffer mb) override {
        co_await proxy::WriteFramedUdpDatagram<common::kMaxFrameHeaderBytes>(
            writer_,
            std::move(mb),
            global_id_ ? nullptr : &udp_target_,
            [this](const common::TargetAddress& target, size_t payload_size, auto& frame) {
                return EncodeDatagramHeader(target, payload_size, frame);
            });
        session_started_ = true;
        forwarded_ = {};
    }

    net::awaitable<void> WriteBuffers(std::span<const net::const_buffer> buffers) override {
        co_await proxy::WriteFramedUdpDatagram<common::kMaxFrameHeaderBytes>(
            writer_,
            buffers,
            [this](size_t payload_size, auto& frame) {
                return EncodeDatagramHeader(udp_target_, payload_size, frame);
            });
        session_started_ = true;
        forwarded_ = {};
    }

    net::awaitable<void> AsyncShutdownWrite() override {
        if (session_started_ && !end_sent_) {
            std::array<uint8_t, 6> write_frame{};
            const size_t header_len = common::EncodeEndTo(write_frame, session_id_);
            const net::const_buffer end_buf(write_frame.data(), header_len);
            co_await writer_.WriteBuffers(
                std::span<const net::const_buffer>{&end_buf, 1});
            end_sent_ = true;
        }
        co_await writer_.AsyncShutdownWrite();
    }

    transport::EofAction ReadEofAction() const noexcept override {
        return transport::EofAction::WaitForPeer;
    }

private:
    bool TryPopMuxDatagram(common::MultiBuffer& out) {
        while (auto header = common::DecodeFrame(pending_)) {
            if (header->frame_size == 0 || header->status == common::SessionStatus::NEW) {
                throw transport::LinkError(common::ErrorCode::PROTOCOL_DECODE_FAILED);
            }
            if (header->status == common::SessionStatus::KEEPALIVE) {
                (void)pending_.DropPrefixBytes(header->frame_size);
                pending_.ReleaseIfIdle();
                continue;
            }
            if (header->session_id != session_id_) {
                throw transport::LinkError(common::ErrorCode::PROTOCOL_DECODE_FAILED);
            }
            if ((header->option & common::kOptionError) != 0) {
                throw transport::LinkError(common::ErrorCode::PROTOCOL_DECODE_FAILED);
            }
            if (header->has_target && header->network != common::NetworkType::UDP) {
                throw transport::LinkError(common::ErrorCode::PROTOCOL_DECODE_FAILED);
            }
            common::MultiBuffer payload;
            if (header->data_len == 0) {
                (void)pending_.DropPrefixBytes(header->frame_size);
            } else {
                (void)pending_.DropPrefixBytes(header->frame_size - header->data_len);
                if (!pending_.MovePrefixTo(payload, header->data_len)) {
                    throw std::bad_alloc();
                }
            }
            pending_.ReleaseIfIdle();
            if (header->status == common::SessionStatus::END) {
                peer_ended_ = true;
                pending_.clear();
                if (!header->has_data) {
                    return false;
                }
            }
            if (!header->has_data) continue;
            const common::TargetAddress& src = header->has_target
                ? header->target
                : udp_target_;
            if (!common::SetUdpTarget(payload, src)) {
                throw std::bad_alloc();
            }
            out = std::move(payload);
            return true;
        }
        return false;
    }

    size_t EncodeDatagramHeader(
        const common::TargetAddress& target,
        size_t payload_size,
        std::array<uint8_t, common::kMaxFrameHeaderBytes>& write_frame) const {
        const size_t header_len = !session_started_
            ? common::EncodeNewHeaderTo(
                  write_frame, session_id_, common::NetworkType::UDP,
                  target, payload_size, true, forwarded_,
                  global_id_ ? &*global_id_ : nullptr)
            : common::EncodeKeepUDPHeaderTo(
                  write_frame, session_id_, target, payload_size);
        if (header_len == 0) {
            throw transport::LinkError(common::ErrorCode::PROTOCOL_INVALID_ADDRESS);
        }
        return header_len;
    }

    transport::MultiBufferReader& body_reader_;
    transport::MultiBufferWriter& writer_;
    const common::TargetAddress& udp_target_;
    common::ForwardedMetadataView forwarded_;
    std::optional<std::array<uint8_t, 8>> global_id_;
    bool session_started_ = false;
    bool end_sent_ = false;
    bool peer_ended_ = false;
    bool read_failed_ = false;
    uint16_t session_id_ = 1;
    common::MultiBuffer pending_;
};

// 稳态只保留拒绝信号和身份；完整 PFS 快照仅属于握手子协程。
// 此对象先于 encrypted_io 构造，且禁止移动，保证延迟读端的借用有效。
struct VlessClientTicketLease {
    explicit VlessClientTicketLease(
        ::proxy::VlessEncryptionClientTicketCache* cache) noexcept
        : cache(cache) {}

    VlessClientTicketLease(const VlessClientTicketLease&) = delete;
    VlessClientTicketLease& operator=(const VlessClientTicketLease&) = delete;
    VlessClientTicketLease(VlessClientTicketLease&&) = delete;
    VlessClientTicketLease& operator=(VlessClientTicketLease&&) = delete;

    void Acquire(::proxy::VlessEncryptionClientTicketCache& local) {
        if (!cache) return;
        local = *cache;
        identity = local.ticket;
        if (cache->remaining_uses > 0) {
            --cache->remaining_uses;
        }
    }

    void Publish(
        const ::proxy::VlessEncryptionClientTicketCache& local,
        std::chrono::steady_clock::time_point original_expiry) {
        if (!cache ||
            (CRYPTO_memcmp(local.ticket.data(), identity.data(), identity.size()) == 0 &&
             local.expires_at == original_expiry)) return;
        if (cache->remaining_uses == 0 ||
            CRYPTO_memcmp(cache->ticket.data(), identity.data(), identity.size()) == 0) {
            *cache = local;
        }
        identity = local.ticket;
    }

    ~VlessClientTicketLease() {
        if (!cache || !rejection.rejected) return;
        if (CRYPTO_memcmp(cache->ticket.data(), identity.data(), identity.size()) == 0) {
            cache->Clear();
        }
    }

    ::proxy::VlessEncryptionClientTicketCache* cache = nullptr;
    std::array<uint8_t, ::proxy::kVlessEncryptionTicketSize> identity{};
    ::proxy::VlessEncryptionTicketRejection rejection;
};

[[nodiscard]] size_t EncodeOutboundVlessRequestHeader(
    const VlessOutboundConfig& config,
    const common::TargetAddress& target,
    bool is_udp,
    bool use_vision,
    bool use_xudp,
    bool use_packet_addr,
    common::ForwardedMetadataView forwarded,
    std::span<uint8_t, ::proxy::kVlessMaxRequestHeaderSize> header_buf) {
    const common::TargetAddress packet_magic_target = use_packet_addr
        ? common::TargetAddress(::proxy::kPacketAddrMagicAddress, 0)
        : common::TargetAddress{};
    const common::TargetAddress& request_target =
        use_packet_addr ? packet_magic_target : target;
    return ::proxy::EncodeRequestHeaderTo(
        config.uuid_bytes,
        use_xudp
            ? ::proxy::VlessCommand::MUX
            : (is_udp ? ::proxy::VlessCommand::UDP : ::proxy::VlessCommand::TCP),
        request_target,
        header_buf.data(),
        header_buf.size(),
        use_vision ? std::string_view(config.flow) : std::string_view{},
        forwarded);
}

net::awaitable<tl::expected<::proxy::VlessActiveIo, common::ErrorCode>>
SendVlessHandshake(
    transport::AsyncStream& stream,
    const VlessOutboundConfig& config,
    VlessClientTicketLease& tickets,
    const common::TargetAddress& target,
    bool is_udp,
    bool use_vision,
    bool use_xudp,
    bool use_packet_addr,
    std::chrono::seconds handshake_timeout,
    transport::BufferedStreamReader& protocol_reader,
    transport::MultiBufferWriter& protocol_writer,
    std::optional<::proxy::VlessEncryptedIo>& encrypted_io,
    const transport::OutboundDialer& dialer,
    const common::Context& ctx) {
    auto* active_reader = &protocol_reader;
    auto* active_writer = &protocol_writer;
    ::proxy::VlessEncryptionClientTicketCache local_tickets;
    tickets.Acquire(local_tickets);
    const auto original_expiry = local_tickets.expires_at;
    stream.SetIdleTimeout(handshake_timeout);
    transport::PhaseDeadlineToken outbound_protocol_deadline =
        stream.StartPhaseDeadline(handshake_timeout);

    if (config.encryption) {
        try {
            auto runtime =
                co_await ::proxy::RunVlessEncryptionClientHandshake(
                    protocol_reader,
                    protocol_writer,
                    *config.encryption,
                    &local_tickets,
                    tickets.rejection);
            tickets.rejection.rejected =
                local_tickets.expires_at == std::chrono::steady_clock::time_point{};
            if (!runtime) {
                if (proxy::ConsumeOutboundHandshakeTimeout(
                        stream, outbound_protocol_deadline)) {
                    co_return tl::unexpected(common::ErrorCode::TIMEOUT);
                }
                co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
            }
            encrypted_io.emplace(
                protocol_reader, protocol_writer, std::move(*runtime));
            active_reader = &encrypted_io->plain_reader;
            active_writer = &encrypted_io->writer;
        } catch (...) {
            tickets.rejection.rejected =
                local_tickets.expires_at == std::chrono::steady_clock::time_point{};
            co_return tl::unexpected(
                proxy::ClassifyOutboundHandshakeException(
                    stream,
                    outbound_protocol_deadline,
                    common::ErrorCode::PROTOCOL_DECODE_FAILED));
        }
    }

    std::array<uint8_t, ::proxy::kVlessMaxRequestHeaderSize> header_buf{};
    const size_t header_len = EncodeOutboundVlessRequestHeader(
        config, target, is_udp, use_vision, use_xudp,
        use_packet_addr, dialer.ForwardedMetadata(ctx), header_buf);
    if (header_len == 0) {
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_ENCODE_FAILED);
    }
    try {
        const net::const_buffer header_buffer(header_buf.data(), header_len);
        co_await active_writer->WriteBuffers(
            std::span<const net::const_buffer>{&header_buffer, 1});
    } catch (...) {
        OPENSSL_cleanse(header_buf.data(), header_len);
        const common::ErrorCode classified = proxy::ClassifyOutboundHandshakeException(
            stream, outbound_protocol_deadline);
        if (encrypted_io && classified != common::ErrorCode::CANCELLED) {
            encrypted_io->reader.RejectDeferredTicket();
        }
        co_return tl::unexpected(classified);
    }
    OPENSSL_cleanse(header_buf.data(), header_len);
    tickets.Publish(local_tickets, original_expiry);
    co_return ::proxy::VlessActiveIo{active_reader, active_writer};
}

}  // namespace

struct VlessOutboundHandler::Session final : OutboundSession {
    OutboundPrepareContext& context;
    const VlessOutboundConfig& config;
    std::unique_ptr<transport::AsyncStream> stream;
    VlessClientTicketLease tickets;
    std::optional<transport::BufferedStreamReader> protocol_reader;
    std::optional<proxy::VlessEncryptedIo> encrypted_io;
    std::optional<VlessResponseReader> response_reader;
    proxy::VisionTrafficState traffic;
    std::optional<proxy::VisionReader> vision_reader;
    std::optional<proxy::VisionWriter> vision_writer;
    std::variant<std::monostate, proxy::VlessUdpStreamEndpoint, VlessMuxUdpEndpoint> endpoint;

    Session(OutboundPrepareContext& context, const VlessOutboundConfig& config,
            proxy::VlessEncryptionClientTicketCache* cache) noexcept
        : context(context), config(config), tickets(cache) {}

    net::awaitable<OutboundPrepareResult> Prepare() {
        auto& [ctx, dialer, timeouts] = context;
        if (!config.flow.empty()) {
            const auto network = ctx.content.network;
            const bool rejected_udp443 = network == common::Network::UDP &&
                ctx.outbound.target.port == 443 && !config.vision_udp443;
            if ((network != common::Network::TCP && network != common::Network::UDP) ||
                rejected_udp443) {
                co_return tl::unexpected(common::ErrorCode::PROTOCOL_UNSUPPORTED);
            }
        }
        auto dialed = co_await dialer.Dial(ctx, config.server);
        if (!dialed) co_return tl::unexpected(dialed.error());
        stream = std::move(*dialed);

        const auto& target = ctx.outbound.target;
        const bool is_udp = ctx.content.network == common::Network::UDP;
        const bool use_vision = !config.flow.empty();
        const bool use_xudp = is_udp && (config.packet_xudp || use_vision);
        const bool use_packet_addr = is_udp && config.packet_addr && !use_vision;
        protocol_reader.emplace(*stream);
        auto handshake = co_await SendVlessHandshake(
            *stream, config, tickets, target,
            is_udp, use_vision, use_xudp, use_packet_addr,
            timeouts.HandshakeTimeout(), *protocol_reader, *stream,
            encrypted_io, dialer, ctx);
        if (!handshake) {
            stream->CloseAbortive();
            co_return tl::unexpected(handshake.error());
        }
        auto& reader = *handshake->reader;
        auto& writer = *handshake->writer;
        response_reader.emplace(reader);
        if (use_vision) {
            vision_reader.emplace(*response_reader, config.uuid_bytes, traffic);
            vision_writer.emplace(writer, config.uuid_bytes, traffic);
        }
        if (use_xudp) {
            transport::MultiBufferReader& mux_reader = use_vision
                ? static_cast<transport::MultiBufferReader&>(*vision_reader)
                : static_cast<transport::MultiBufferReader&>(*response_reader);
            transport::MultiBufferWriter& mux_writer = use_vision
                ? static_cast<transport::MultiBufferWriter&>(*vision_writer)
                : writer;
            static const std::array<uint8_t, 32> kXudpBaseKey = [] {
                std::array<uint8_t, 32> key{};
                if (RAND_bytes(key.data(), static_cast<int>(key.size())) != 1) {
                    common::FailRuntime("vless-xudp", "CSPRNG unavailable");
                }
                return key;
            }();
            std::array<uint8_t, 8> gid{};
            const common::ID assoc_id = ctx.inbound.udp_association_id != 0
                ? ctx.inbound.udp_association_id
                : ctx.conn_id;
            if (assoc_id != 0) {
                std::array<uint8_t, 8> assoc_bytes{};
                for (size_t i = 0; i < assoc_bytes.size(); ++i) {
                    assoc_bytes[i] = static_cast<uint8_t>((assoc_id >> ((7 - i) * 8)) & 0xFFu);
                }
                common::Blake3DeriveKey(
                    "cnode vless xudp global id",
                    {kXudpBaseKey, assoc_bytes},
                    gid);
            } else {
                (void)RAND_bytes(gid.data(), static_cast<int>(gid.size()));
            }
            if (gid == std::array<uint8_t, 8>{}) gid[0] = 1;
            co_return endpoint.emplace<VlessMuxUdpEndpoint>(
                *stream, mux_reader, mux_writer, target,
                dialer.ForwardedMetadata(ctx), gid).AsLink();
        }
        if (is_udp) {
            co_return endpoint.emplace<proxy::VlessUdpStreamEndpoint>(
                *stream, *response_reader, writer, target, use_packet_addr).AsLink();
        }
        if (use_vision) {
            co_return transport::Link{&*vision_reader, &*vision_writer, stream.get()};
        }
        co_return transport::Link{&*response_reader, &writer, stream.get()};
    }

    void Finalize(const OutboundProcessResult& result, const std::exception_ptr& failure) noexcept {
        if (encrypted_io && (failure || !result || !result->Ok())) {
            encrypted_io->reader.RejectDeferredTicket();
        }
    }
};

VlessOutboundHandler::VlessOutboundHandler(std::shared_ptr<const VlessOutboundConfig> config)
    : Outbound(std::in_place_type<VlessOutboundHandler>)
    , config_(std::move(config))
    , encryption_tickets_(config_->encryption
          ? std::optional<proxy::VlessEncryptionClientTicketCache>(std::in_place)
          : std::nullopt) {}

VlessOutboundHandler::~VlessOutboundHandler() = default;


void RegisterVlessOutbound() {
    ::app::RegisterProxy(
    ::common::kVless,
    [](const ::infra::OutboundSourceConfig& cfg)
        -> std::optional<::app::PreparedOutboundProxy> {
        const auto* settings = std::get_if<::infra::VlessSettings>(&cfg.settings);
        if (!settings) return std::nullopt;
        ::proxy::VlessOutboundConfig vless_config;
        vless_config.uuid_bytes = settings->id;
        constexpr std::string_view kVisionUdp443Flow = "xtls-rprx-vision-udp443";
        vless_config.vision_udp443 = settings->flow == kVisionUdp443Flow;
        vless_config.flow = vless_config.vision_udp443
            ? std::string(::proxy::kVisionFlow) : settings->flow;
        vless_config.encryption = settings->encryption;
        vless_config.packet_xudp = settings->packet_encoding == ::infra::PacketEncoding::Xudp;
        vless_config.packet_addr = settings->packet_encoding == ::infra::PacketEncoding::PacketAddr;
        auto next_hop = ::proxy::PrepareNextHop(cfg, settings->server, ::transport::OutboundStreamDefaults{});
        auto& stream_settings = next_hop.sender.stream_settings;
        if (!vless_config.flow.empty()) {
            if (!(stream_settings.IsTlsLike() || vless_config.encryption != nullptr) ||
                stream_settings.network_mode != ::transport::NetworkMode::Tcp) {
                LOG_ERROR("VLESS outbound '{}': Vision requires TCP with TLS, Reality, or VLESS Encryption", cfg.tag);
                return std::nullopt;
            }
            if (!vless_config.encryption) {
                stream_settings.allow_raw_read = true;
            }
        }
        vless_config.server = std::move(next_hop.server);
        return ::app::PreparedOutboundProxy{
            .create = ::app::MakePreparedOutboundCreator<
                ::proxy::VlessOutboundConfig,
                +[](std::string_view,
                    std::shared_ptr<const ::proxy::VlessOutboundConfig> cfg_state,
                    ::net::io_context& /*io_context*/,
                    ::common::AwaitableTaskGroup& /*tasks*/) -> std::unique_ptr<::proxy::Outbound> {
                    return std::make_unique<::proxy::VlessOutboundHandler>(
                        std::move(cfg_state));
                }>(std::move(vless_config)),
            .sender = std::move(next_hop.sender),
        };
    });
}

}  // namespace proxy
