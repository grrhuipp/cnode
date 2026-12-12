#include "../inbound_process.hpp"
#include "../handshake_errors.hpp"
#include "common/scoped_cleanse.hpp"
#include "proxy/inbound.hpp"
#include "transport/async_stream.hpp"
#include "trojan_codec.hpp"
#include "routing/dispatcher.hpp"
#include "app/inbound_handler.hpp"
#include "app/user_store.hpp"
#include "infra/config_types.hpp"
#include "infra/log.hpp"
#include "common/session.hpp"
#include "transport/link.hpp"
#include <array>
#include <memory>
#include <span>
#include <tl/expected.hpp>
#include <optional>
#include <utility>


namespace proxy {
namespace {

constexpr size_t kMaxTrojanHandshakeBytes =
    kRequestPrefixSize + common::kMaxEncodedAddressSize + 2;

net::awaitable<tl::expected<TrojanRequest, common::ErrorCode>>
ReadRawTrojanRequest(transport::BufferedStreamReader& reader,
                     transport::AsyncStream& stream,
                     common::Context& ctx) {
    std::array<uint8_t, kMaxTrojanHandshakeBytes> handshake_buf{};
    common::ScopedCleanse cleanse_handshake{handshake_buf};
    size_t total_read = 0;
    size_t required = kRequestPrefixSize;
    while (true) {
        if (required > kMaxTrojanHandshakeBytes) {
            co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
        }
        if (total_read < required) {
            const auto progress = total_read == 0 ? proxy::HandshakeProgress::NotStarted
                                                  : proxy::HandshakeProgress::Started;
            auto read = co_await proxy::ReadBufferedHandshakeExact(
                reader,
                stream,
                std::span<uint8_t>(handshake_buf.data() + total_read, required - total_read),
                progress);
            if (!read) co_return tl::unexpected(read.error());
            total_read = required;
        }
        auto decoded = DecodeTrojanRequest(
            std::span<const uint8_t>(handshake_buf.data(), total_read));
        if (decoded.status == TrojanRequestDecodeStatus::Complete) {
            co_return std::move(decoded.request);
        }
        if (decoded.status == TrojanRequestDecodeStatus::InvalidAddress) {
            LOG_ACCESS(common::FormatAccessLog(ctx, common::AccessStatus::Rejected, "invalid target address"));
            co_return tl::unexpected(common::ErrorCode::PROTOCOL_INVALID_ADDRESS);
        }
        if (decoded.status == TrojanRequestDecodeStatus::InvalidHeader) {
            LOG_ACCESS(common::FormatAccessLog(ctx, common::AccessStatus::Rejected, "invalid request header"));
            co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
        }
        required = decoded.required;
    }
}

struct TrojanSession {
    TrojanSession() = default;
    TrojanSession(const TrojanSession&) = delete;
    TrojanSession(TrojanSession&&) = delete;

    std::optional<transport::BufferedStreamReader> protocol_reader;
    std::optional<TrojanUdpStreamEndpoint> udp_endpoint;

    net::awaitable<tl::expected<app::AuthenticatedInbound, common::ErrorCode>>
    Authenticate(transport::AsyncStream& stream,
                 app::InboundAuthentication authentication,
                 InboundContext& context) {
        auto& ctx = context.session;
        protocol_reader.emplace(stream);
        auto parsed_request = co_await ReadRawTrojanRequest(*protocol_reader, stream, ctx);
        if (!parsed_request) {
            co_return tl::unexpected(parsed_request.error());
        }
        auto& request = *parsed_request;
        common::ScopedCleanse cleanse_hash{request.password_hash};
        const app::KeyedInboundCredential keyed{
            app::UserProtocol::Trojan,
            {reinterpret_cast<const uint8_t*>(request.password_hash.data()), request.password_hash.size()}};
        auto credential = authentication.TryVerifyCredentialSync(keyed);
        if (!credential) credential.emplace(co_await authentication.VerifyCredential(keyed));
        if (*credential != common::ErrorCode::OK) co_return tl::unexpected(*credential);
        const auto* user_info = context.admission.users.FindTrojanUserBorrowed(
            ctx.inbound.tag, request.PasswordHashView());
        if (!user_info) {
            co_return tl::unexpected(co_await authentication.RejectCredential("no matching credential"));
        }
        const common::UserProfile profile = user_info->profile;
        const common::Network network = request.command == TrojanCommand::UDP_ASSOCIATE
            ? common::Network::UDP : common::Network::TCP;
        co_return std::move(authentication).Bind(profile,
            app::InboundRequestTarget{network, std::move(request.target), std::move(request.forwarded)});
    }

    InboundPrepared Prepare(std::unique_ptr<transport::AsyncStream>& stream,
                            InboundContext& context) {
        if (context.session.content.network == common::Network::UDP) {
            udp_endpoint.emplace(*stream, *protocol_reader);
            // Every Trojan UDP packet names its destination.
            routing::DispatchRequest request{
                std::move(stream), transport::Link{&*udp_endpoint, &*udp_endpoint}};
            request.udp_carrier = routing::UdpCarrier::StreamAssociation;
            return request;
        }
        return routing::DispatchRequest{
            std::move(stream),
            common::InitialPayload(protocol_reader->TakePendingBuffer())};
    }
};
}  // namespace

class TrojanInboundHandler final : public ::proxy::Inbound {
public:
    explicit TrojanInboundHandler(const ::app::AdmissionEnvironment& environment);

    using Session = TrojanSession;
    const app::AdmissionEnvironment& Environment() const noexcept { return environment_; }
    auto SessionArguments() const noexcept { return std::tuple{}; }

private:
    const ::app::AdmissionEnvironment& environment_;
};

// ============================================================================
// proxy/trojan/inbound.Handler 实现（代理层，无传输层知识）
// ============================================================================

TrojanInboundHandler::TrojanInboundHandler(
    const ::app::AdmissionEnvironment& environment)
    : Inbound(std::in_place_type<TrojanInboundHandler>), environment_(environment)
{}



// ============================================================================
// 自注册（静态初始化）
// ============================================================================
void RegisterTrojanInbound() {
    ::app::ProxyRegistration reg;
    reg.user_protocol = ::app::UserProtocol::Trojan;
    reg.traits.requires_tls = true;


    reg.create_tcp_handler =
        [](const ::app::AdmissionEnvironment& environment,
           const ::app::BuildRequest&) -> std::unique_ptr<::proxy::Inbound> {
            return std::make_unique<::proxy::TrojanInboundHandler>(environment);
        };

    reg.build_users =
        [](const ::app::BuildRequest& req,
           std::span<const ::infra::InboundUserSpec> specs) {
            return ::proxy::BuildHashedInboundUsers<
                ::app::PreparedTrojanUser>(
                "Trojan", req, specs,
                [](auto& info, std::string_view credential) {
                    const auto hash = ::proxy::HashTrojanPassword(credential);
                    info.password_hash.assign(hash.data(), hash.size());
                });
        };

    ::app::RegisterProxy(
        ::common::kTrojan, std::move(reg));
}
}  // namespace proxy
