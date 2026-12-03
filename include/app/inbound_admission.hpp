#pragma once

#include "app/inbound_handler.hpp"
#include "app/rate_limiter.hpp"
#include "app/relay.hpp"
#include "app/stats.hpp"
#include "app/user_online_tracker.hpp"
#include "app/user_store.hpp"
#include "app/worker_mailbox.hpp"
#include "common/asio_types.hpp"
#include "common/error.hpp"
#include "common/session.hpp"
#include "common/target_address.hpp"
#include "infra/runtime_config_types.hpp"
#include "infra/log.hpp"
#include "routing/dispatcher.hpp"
#include "transport/async_stream.hpp"
#include "transport/link.hpp"

#include <tl/expected.hpp>

#include <cstdint>
#include <exception>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

namespace app {

struct InboundRequestTarget {
    common::Network network = common::Network::TCP;
    common::TargetAddress target;
    std::optional<common::ForwardedMetadata> forwarded = std::nullopt;
};

// Malformed requests can be rejected before an authenticated identity exists.
inline void LogInboundRequestRejected(const common::Context& ctx, std::string_view reason) {
    LOG_CONN_WARN(ctx, "request rejected from {}:{} > {}", ctx.inbound.source_ip, ctx.inbound.source_port, reason);
    LOG_ACCESS(common::FormatAccessLog(ctx, common::AccessStatus::Rejected, reason));
}

inline void LogInboundAuthFailure(const common::Context& ctx, std::string_view reason) {
    LOG_CONN_WARN(ctx, "authentication failed from {}:{} > {}", ctx.inbound.source_ip, ctx.inbound.source_port, reason);
    LOG_ACCESS(common::FormatAccessLog(ctx, common::AccessStatus::Rejected, reason));
}

inline void BindInboundRequestTarget(common::Context& ctx, InboundRequestTarget request) {
    if (request.forwarded) ctx.inbound.ApplyForwardedMetadata(*request.forwarded);
    ctx.content.network = request.network;
    ctx.outbound.original_target = {};
    ctx.outbound.target = std::move(request.target);
    ctx.outbound.route_target = {};
}

[[nodiscard]] inline std::optional<net::awaitable<ConnectionLimiter::Admission>>
ReserveInboundConnection(const AdmissionEnvironment& environment,
                         ConnectionLimiter::ReservationScope scope,
                         const common::Context& ctx) {
    return environment.limiter.TryReserve({
        .scope = scope,
        .family = ctx.inbound.connection_family,
        .tag = ctx.inbound.tag,
        .ip = ctx.inbound.source_ip,
        .check_ban = ctx.inbound.HasProxyProtocolClientIP(),
    });
}

inline void RejectInboundAdmission(const common::Context& ctx, StatsShard& stats,
                                   ConnectionLimiter::RejectReason reason) {
    const auto* text = ConnectionLimiter::RejectReasonToString(reason);
    LOG_CONN_DEBUG(ctx, "connection rejected from {}:{} > {}",
                   ctx.inbound.source_ip, ctx.inbound.source_port, text);
    LOG_ACCESS(common::FormatAccessLog(ctx, common::AccessStatus::Rejected, text));
    stats.OnError();
}

[[nodiscard]] inline common::ErrorCode ClassifyInboundAdmissionException(
    std::exception_ptr failure,
    common::ErrorCode fallback = common::ErrorCode::INTERNAL) noexcept {
    try {
        std::rethrow_exception(failure);
    } catch (const WorkerMailboxFull&) {
        return common::ErrorCode::RESOURCE_EXHAUSTED;
    } catch (const std::bad_alloc&) {
        return common::ErrorCode::RESOURCE_EXHAUSTED;
    } catch (const IoSystemError& error) {
        return common::MapAsioError(error.code());
    } catch (...) {
        return transport::ClassifyFailure(failure, fallback);
    }
}

// A keyed credential exists before lookup. Trial-decryption protocols deliberately
// have no credential key: random SS salts and VMess AuthIDs never enter its ban table.
struct KeyedInboundCredential {
    UserProtocol protocol;
    std::span<const uint8_t> raw;
};

class AuthenticatedInbound;

class InboundAuthentication {
public:
    InboundAuthentication(InboundAuthentication&&) noexcept = default;
    InboundAuthentication(const InboundAuthentication&) = delete;

    [[nodiscard]] net::awaitable<common::ErrorCode> VerifyCredential(KeyedInboundCredential credential) {
        const auto revision = UserStore::CredentialRevision(credential.protocol, ctx_->inbound.tag);
        credential_ = environment_->limiter.FingerprintCredential(ctx_->inbound.tag, credential.raw, revision);
        // The lazy operation owns the fingerprint, never the caller's raw bytes
        // or this movable phase value.
        return CheckCredentialAdmission(*environment_, *ctx_, *credential_, credential.protocol, revision);
    }

    [[nodiscard]] net::awaitable<common::ErrorCode> RejectCredential(std::string_view reason) {
        return RecordFailure(*environment_, *ctx_, reason, credential_, common::ErrorCode::PROTOCOL_AUTH_FAILED);
    }

    [[nodiscard]] AuthenticatedInbound Bind(const common::UserProfile& profile,
                                            std::optional<InboundRequestTarget> request) &&;

private:
    friend net::awaitable<tl::expected<InboundAuthentication, common::ErrorCode>>
    BeginInboundAuthentication(const AdmissionEnvironment&, common::Context&);

    InboundAuthentication(const AdmissionEnvironment& environment, common::Context& ctx) noexcept
        : environment_(&environment), ctx_(&ctx) {}

    static net::awaitable<common::ErrorCode> CheckCredentialAdmission(
        const AdmissionEnvironment& environment, common::Context& ctx,
        AuthCredentialKey credential, UserProtocol protocol, uint64_t revision) {
        try {
            const auto reason = co_await environment.limiter.CheckCredential(credential);
            if (UserStore::CredentialRevision(protocol, ctx.inbound.tag) != revision ||
                reason == ConnectionLimiter::RejectReason::NONE) {
                co_return common::ErrorCode::OK;
            }
            co_return co_await RecordFailure(environment, ctx,
                ConnectionLimiter::RejectReasonToString(reason), std::nullopt,
                common::ErrorCode::BLOCKED);
        } catch (...) {
            co_return ClassifyInboundAdmissionException(std::current_exception());
        }
    }

    static net::awaitable<common::ErrorCode> RecordFailure(
        const AdmissionEnvironment& environment, common::Context& ctx, std::string_view reason,
        std::optional<AuthCredentialKey> credential, common::ErrorCode error) {
        LogInboundAuthFailure(ctx, reason);
        reason = {};
        const bool track_ip = environment.limiter.TracksAuthBan() && ctx.inbound.HasProxyProtocolClientIP();
        if (track_ip || credential) {
            try {
                co_await environment.limiter.OnAuthFailTracked(ctx.inbound.tag,
                    track_ip ? std::string_view(ctx.inbound.source_ip) : std::string_view{}, credential);
            } catch (const WorkerMailboxFull&) {
                LOG_CONN_WARN(ctx, "authentication failure tracking unavailable > mailbox full");
            } catch (const IoSystemError&) {
                LOG_CONN_WARN(ctx, "authentication failure tracking unavailable > coordinator I/O error");
            }
        }
        co_return error;
    }

    const AdmissionEnvironment* environment_;
    common::Context* ctx_;
    std::optional<AuthCredentialKey> credential_;
};

class AuthenticatedInbound {
public:
    AuthenticatedInbound(AuthenticatedInbound&&) noexcept = default;
    AuthenticatedInbound(const AuthenticatedInbound&) = delete;

    [[nodiscard]] common::ErrorCode Reject(std::string_view reason, common::ErrorCode error) && {
        LogInboundRequestRejected(*ctx_, reason);
        return error;
    }

    [[nodiscard]] net::awaitable<tl::expected<UserOnlineSessionGuard, common::ErrorCode>> Admit() && {
        return AdmitSession(*environment_, *ctx_, user_id_, device_limit_);
    }

private:
    friend class InboundAuthentication;

    AuthenticatedInbound(const AdmissionEnvironment& environment, common::Context& ctx,
                         const common::UserProfile& profile) noexcept
        : environment_(&environment), ctx_(&ctx), user_id_(profile.user_id), device_limit_(profile.device_limit) {}

    static net::awaitable<tl::expected<UserOnlineSessionGuard, common::ErrorCode>> AdmitSession(
        const AdmissionEnvironment& environment, common::Context& ctx,
        int64_t user_id, uint32_t device_limit) {
        try {
            auto session = co_await environment.online_users.TryConnectSession(
                ctx.inbound.tag, user_id, ctx.inbound.source_ip, device_limit);
            if (!session) {
                LOG_CONN_DEBUG(ctx, "User {} exceeded device limit ({})", user_id, device_limit);
                LOG_ACCESS(common::FormatAccessLog(ctx, common::AccessStatus::Rejected, "device limit"));
                co_return tl::unexpected(common::ErrorCode::PERMISSION_DENIED);
            }
            LOG_CONN_DEBUG(ctx, "authentication succeeded from {}:{}", ctx.inbound.source_ip, ctx.inbound.source_port);
            co_return std::move(*session);
        } catch (...) {
            co_return tl::unexpected(ClassifyInboundAdmissionException(std::current_exception()));
        }
    }

    const AdmissionEnvironment* environment_;
    common::Context* ctx_;
    int64_t user_id_;
    uint32_t device_limit_;
};

inline AuthenticatedInbound InboundAuthentication::Bind(
    const common::UserProfile& profile, std::optional<InboundRequestTarget> request) && {
    ctx_->inbound.user_id = profile.user_id;
    ctx_->inbound.user_email = profile.email;
    ctx_->content.speed_limit = profile.speed_limit;
    if (request) BindInboundRequestTarget(*ctx_, std::move(*request));
    return AuthenticatedInbound(*environment_, *ctx_, profile);
}

[[nodiscard]] inline net::awaitable<tl::expected<InboundAuthentication, common::ErrorCode>>
BeginInboundAuthentication(const AdmissionEnvironment& environment, common::Context& ctx) {
    ctx.inbound.user_id = 0;
    ctx.inbound.user_email.clear();
    try {
        if (environment.limiter.TracksAuthBan() && ctx.inbound.HasProxyProtocolClientIP() &&
            co_await environment.limiter.IsBanned(ctx.inbound.tag, ctx.inbound.source_ip)) {
            LOG_ACCESS(common::FormatAccessLog(ctx, common::AccessStatus::Rejected, "IP banned"));
            co_return tl::unexpected(common::ErrorCode::BLOCKED);
        }
        co_return InboundAuthentication(environment, ctx);
    } catch (...) {
        co_return tl::unexpected(ClassifyInboundAdmissionException(std::current_exception()));
    }
}

struct NativeAssociationAdmission {
    ConnectionLimiter::Reservation connection;
    ConnectionLimiter::Reservation ip;
    UserOnlineSessionGuard user_session;

    [[nodiscard]] static net::awaitable<std::optional<NativeAssociationAdmission>>
    Admit(const AdmissionEnvironment& environment, common::Context& ctx, AuthenticatedInbound bound) {
        NativeAssociationAdmission admitted;
        for (auto scope : {ConnectionLimiter::ReservationScope::Physical, ConnectionLimiter::ReservationScope::ClientIp}) {
            if (auto pending = ReserveInboundConnection(environment, scope, ctx)) {
                auto admission = co_await std::move(*pending);
                if (admission.reason != ConnectionLimiter::RejectReason::NONE) {
                    RejectInboundAdmission(ctx, environment.stats, admission.reason);
                    co_return std::nullopt;
                }
                (scope == ConnectionLimiter::ReservationScope::Physical ? admitted.connection : admitted.ip) =
                    std::move(admission.reservation);
            }
        }
        auto session = co_await std::move(bound).Admit();
        if (!session) {
            if (session.error() != common::ErrorCode::CANCELLED && session.error() != common::ErrorCode::SOCKET_EOF) {
                environment.stats.OnError();
            }
            co_return std::nullopt;
        }
        admitted.user_session = std::move(*session);
        co_return std::move(admitted);
    }
};

class InboundSubstreamAdmission {
public:
    explicit InboundSubstreamAdmission(StatsShard& stats) noexcept : connection_stats_(stats) {}

    // Reserves the logical-stream slot. Empty when the limiter tracks nothing
    // for it; otherwise the caller awaits the result and passes it to Hold.
    [[nodiscard]] static std::optional<net::awaitable<ConnectionLimiter::Admission>>
    Reserve(const AdmissionEnvironment& environment, const common::Context& ctx) {
        return ReserveInboundConnection(
            environment, ConnectionLimiter::ReservationScope::Logical, ctx);
    }

    [[nodiscard]] bool Hold(ConnectionLimiter::Admission admission, const common::Context& ctx, StatsShard& stats) {
        if (admission.reason != ConnectionLimiter::RejectReason::NONE) {
            RejectInboundAdmission(ctx, stats, admission.reason);
            return false;
        }
        reservation_ = std::move(admission.reservation);
        return true;
    }

private:
    ConnectionStatsScope connection_stats_;
    ConnectionLimiter::Reservation reservation_;
};

// Single substream admission + dispatch entry shared by protocol-level
// multiplexers (Mux, XUDP, AnyTLS) and message channels. Inherits authenticated
// carrier identity and quotas without re-reserving online devices. Returns
// std::nullopt when substream admission itself is refused so callers can send
// protocol-level refusal frames before tearing down the logical stream.
inline net::awaitable<std::optional<common::RelayResult>> DispatchAdmittedSubstream(
    const AdmissionEnvironment& admission,
    routing::Dispatcher& dispatcher,
    net::io_context& io_context,
    const routing::DispatchPolicy& policy,
    routing::DispatchRequest request,
    common::Context& ctx,
    StatsShard& stats,
    const infra::TimeoutsConfig& timeouts) {
    InboundSubstreamAdmission substream(stats);
    if (auto pending = InboundSubstreamAdmission::Reserve(admission, ctx);
        pending && !substream.Hold(co_await std::move(*pending), ctx, stats)) {
        co_return std::nullopt;
    }
    co_return co_await DispatchAuthenticatedInbound(
        dispatcher, io_context, policy, std::move(request), ctx, stats, timeouts);
}

template <typename PrepareRequest>
net::awaitable<std::optional<common::RelayResult>> DispatchAdmittedSubstream(
    const AdmissionEnvironment& admission,
    routing::Dispatcher& dispatcher,
    net::io_context& io_context,
    const routing::DispatchPolicy& policy,
    common::Context& ctx,
    StatsShard& stats,
    const infra::TimeoutsConfig& timeouts,
    PrepareRequest prepare_request) {
    InboundSubstreamAdmission substream(stats);
    if (auto pending = InboundSubstreamAdmission::Reserve(admission, ctx);
        pending && !substream.Hold(co_await std::move(*pending), ctx, stats)) {
        co_return std::nullopt;
    }
    auto prepared = co_await prepare_request();
    if (!prepared) {
        common::RelayResult failed;
        failed.error = prepared.error();
        co_return failed;
    }
    co_return co_await DispatchAuthenticatedInbound(
        dispatcher, io_context, policy, std::move(*prepared), ctx, stats, timeouts);
}

[[nodiscard]] inline common::RelayResult RejectInbound(
    StatsShard& stats, transport::AsyncStream* stream, common::ErrorCode error) noexcept {
    if (stream) stream->CloseAbortive();
    if (error != common::ErrorCode::CANCELLED && error != common::ErrorCode::SOCKET_EOF) stats.OnError();
    common::RelayResult result;
    result.error = error;
    return result;
}

}  // namespace app
