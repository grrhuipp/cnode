#pragma once

#include "app/inbound_admission.hpp"
#include "handshake_errors.hpp"
#include "infra/config_types.hpp"
#include "proxy/inbound.hpp"

#include <functional>
#include <optional>
#include <span>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace proxy {

[[nodiscard]] inline common::ErrorCode ClassifyInboundHandshakeException(
    std::exception_ptr failure,
    transport::AsyncStream* stream = nullptr,
    common::ErrorCode fallback = common::ErrorCode::INTERNAL) noexcept {
    try {
        std::rethrow_exception(failure);
    } catch (const IoSystemError& error) {
        return stream
            ? ClassifyHandshakeReadException(*stream, error)
            : common::MapAsioError(error.code());
    } catch (...) {
        return app::ClassifyInboundAdmissionException(failure, fallback);
    }
}

struct InboundContext {
    const app::AdmissionEnvironment& admission;
    routing::Dispatcher& dispatcher;
    InboundSettings settings;
    net::io_context& io_context;
    common::Context& session;
    const infra::TimeoutsConfig& timeouts;
    uint32_t pressure_idle_timeout;
};

// Declarative authentication mode for stream inbound sessions.
// PreAuthenticatedByCarrier is used when the transport carrier (e.g. QUIC)
// already authenticated the client and acquired the device lease.
enum class InboundAuthMode : uint8_t {
    AuthenticateInProtocol,
    PreAuthenticatedByCarrier,
};

// Protocol-agnostic multiplexed session driver (shared by Mux.Cool and AnyTLS).
// Lives inside the common ProcessInbound coroutine frame; substreams re-enter
// the main pipeline through app::DispatchAdmittedSubstream / DispatchAuthenticatedInbound.
class InboundSessionDriver {
public:
    virtual ~InboundSessionDriver() noexcept = default;
    virtual net::awaitable<common::RelayResult> Run(InboundContext& context) = 0;
};

struct InboundPeerClosed {};

using InboundPlan = std::variant<
    routing::DispatchRequest,
    std::reference_wrapper<InboundSessionDriver>,
    InboundPeerClosed>;

using InboundPrepared = tl::expected<InboundPlan, common::ErrorCode>;

template <typename T>
struct InboundPreparation {
    using Result = T;
    static constexpr bool asynchronous = false;
};

template <typename T, typename Executor>
struct InboundPreparation<net::awaitable<T, Executor>> {
    using Result = T;
    static constexpr bool asynchronous = true;
};

template <typename ProtocolSession>
inline constexpr InboundAuthMode kInboundAuthMode = []() consteval {
    if constexpr (requires { ProtocolSession::kAuthMode; }) {
        return ProtocolSession::kAuthMode;
    } else {
        return InboundAuthMode::AuthenticateInProtocol;
    }
}();

// Protocol state and all borrowing wrappers remain at their final address until
// the dispatcher or the protocol-agnostic session driver has joined.
template <typename ProtocolSession, typename... Arguments>
net::awaitable<common::RelayResult> ProcessInbound(
    std::unique_ptr<transport::AsyncStream> stream,
    InboundContext context,
    Arguments... arguments) {
    auto& stats = context.admission.stats;
    if (!stream) {
        co_return app::RejectInbound(stats, nullptr, common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }
    try {
        ProtocolSession protocol{std::move(arguments)...};
        static_assert(!std::is_move_constructible_v<ProtocolSession> &&
                      !std::is_copy_constructible_v<ProtocolSession>,
                      "inbound session state must stay in the common coroutine frame");
        app::UserOnlineSessionGuard user_session;
        auto resolve_stream_timeout = [&](common::ErrorCode error) noexcept {
            if (stream && error != common::ErrorCode::RESOURCE_EXHAUSTED &&
                ConsumeStreamDeadline(*stream)) {
                return common::ErrorCode::TIMEOUT;
            }
            return error;
        };
        if constexpr (kInboundAuthMode<ProtocolSession> == InboundAuthMode::AuthenticateInProtocol) {
            auto authentication = app::TryBeginInboundAuthenticationSync(
                context.admission, context.session);
            if (!authentication) {
                authentication.emplace(co_await app::BeginInboundAuthentication(
                    context.admission, context.session));
            }
            if (!*authentication)
                co_return app::RejectInbound(stats, stream.get(), resolve_stream_timeout(authentication->error()));
            auto authenticated = co_await protocol.Authenticate(
                *stream, std::move(**authentication), context);
            if (!authenticated)
                co_return app::RejectInbound(stats, stream.get(), resolve_stream_timeout(authenticated.error()));
            auto admitted = authenticated->TryAdmitSync();
            if (!admitted) {
                admitted.emplace(co_await std::move(*authenticated).Admit());
            }
            if (!*admitted)
                co_return app::RejectInbound(stats, stream.get(), resolve_stream_timeout(admitted->error()));
            user_session = std::move(**admitted);
        }
        using Preparation = InboundPreparation<decltype(protocol.Prepare(stream, context))>;
        using Prepared = typename Preparation::Result;
        static_assert(std::is_same_v<Prepared, InboundPrepared>,
                      "inbound Prepare must return proxy::InboundPrepared");
        std::optional<Prepared> prepared;
        if constexpr (Preparation::asynchronous) {
            prepared.emplace(co_await protocol.Prepare(stream, context));
        } else {
            prepared.emplace(protocol.Prepare(stream, context));
        }
        if (!*prepared)
            co_return app::RejectInbound(stats, stream.get(), resolve_stream_timeout(prepared->error()));
        auto& plan = **prepared;
        if (std::holds_alternative<InboundPeerClosed>(plan)) {
            co_return common::RelayResult{};
        }
        if (auto* driver = std::get_if<std::reference_wrapper<InboundSessionDriver>>(&plan)) {
            co_return co_await driver->get().Run(context);
        }
        auto& request = std::get<routing::DispatchRequest>(plan);
        co_return co_await app::DispatchAuthenticatedInbound(
            context.dispatcher, context.io_context, context.settings.dispatch_policy,
            std::move(request), context.session, stats, context.timeouts);
    } catch (...) {
        co_return app::RejectInbound(
            stats, stream.get(),
            ClassifyInboundHandshakeException(std::current_exception(), stream.get()));
    }
}

template <typename Protocol>
net::awaitable<common::RelayResult> Inbound::Execute(
    Inbound& inbound, std::unique_ptr<transport::AsyncStream> stream,
    routing::Dispatcher& dispatcher, InboundSettings settings,
    net::io_context& io_context, common::Context& ctx,
    const infra::TimeoutsConfig& timeouts, uint32_t pressure_idle_timeout) {
    auto& protocol = static_cast<Protocol&>(inbound);
    return std::apply([&](auto&&... arguments) {
        return ProcessInbound<typename Protocol::Session>(
            std::move(stream),
            InboundContext{protocol.Environment(), dispatcher, settings, io_context,
                           ctx, timeouts, pressure_idle_timeout},
            std::forward<decltype(arguments)>(arguments)...);
    }, protocol.SessionArguments());
}

[[nodiscard]] inline common::UserProfile MakeUserProfile(const ::infra::InboundUserSpec& spec) {
    common::UserProfile profile;
    profile.email = spec.email;
    profile.user_id = spec.user_id;
    profile.speed_limit = spec.speed_limit;
    profile.device_limit = spec.device_limit;
    return profile;
}

template <typename PreparedUser, typename AssignCredential>
[[nodiscard]] std::optional<::app::UserSet>
BuildHashedInboundUsers(std::string_view protocol_name, const ::app::BuildRequest& req,
                        std::span<const ::infra::InboundUserSpec> specs, AssignCredential&& assign_credential) {
    std::vector<PreparedUser> users;
    users.reserve(specs.size());
    for (const auto& spec : specs) {
        if (spec.credential.empty()) {
            LOG_WARN("{} inbound '{}': user credential is empty", protocol_name, req.tag);
            return std::nullopt;
        }
        PreparedUser user;
        assign_credential(user, spec.credential);
        user.profile = MakeUserProfile(spec);
        users.push_back(std::move(user));
    }
    return ::app::UserSet{std::move(users)};
}

}  // namespace proxy
