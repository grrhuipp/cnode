#pragma once

#include "common/asio_types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>

namespace common {
struct Context;
}  // namespace common

namespace transport {

enum class HysteriaVersion : uint8_t;
struct HysteriaSettings;
struct StreamSettings;
class SslContext;
class InboundTransportStreamHandler;

// 原位覆盖客户端 Initial 所在的数据报；零表示应静默丢弃，不发送空包。
[[nodiscard]] size_t WriteQuicRefusal(
    std::span<uint8_t> datagram, uint32_t version,
    std::span<const uint8_t> client_dcid, std::span<const uint8_t> client_scid) noexcept;

// Cold-path publication gate observed by QUIC listeners during two-phase swap.
class QuicPublicationGate {
public:
    virtual ~QuicPublicationGate() noexcept = default;
    [[nodiscard]] virtual bool Committed() const noexcept = 0;
    [[nodiscard]] virtual std::chrono::steady_clock::time_point RetirementDeadline() const noexcept = 0;
};

// Pure RAII physical-connection admission lease held by an accepted QUIC carrier.
class QuicCarrierLease {
public:
    virtual ~QuicCarrierLease() noexcept = default;
};

// Pure RAII online-device session lease held after QUIC client authentication.
class QuicAuthenticatedSessionLease {
public:
    virtual ~QuicAuthenticatedSessionLease() noexcept = default;
};

enum class QuicAuthStatus : uint8_t {
    Admitted,
    AuthFailed,
    DeviceLimited,
    Limited,
};

struct QuicAuthResult {
    QuicAuthStatus status = QuicAuthStatus::Limited;
    std::unique_ptr<QuicAuthenticatedSessionLease> session_lease;
    std::shared_ptr<InboundTransportStreamHandler> stream_sink;
};

// Narrow host contract injected by proxyman so transport-level QUIC listeners
// own zero app/* or proxy/* types.
class QuicCarrierHost {
public:
    virtual ~QuicCarrierHost() noexcept = default;
    [[nodiscard]] virtual const HysteriaSettings& Settings() const noexcept = 0;
    [[nodiscard]] virtual const SslContext& ServerSslContext() const noexcept = 0;
    [[nodiscard]] virtual std::chrono::seconds HandshakeTimeout() const noexcept = 0;
    [[nodiscard]] virtual std::chrono::seconds IdleTimeout() const noexcept = 0;
    virtual void PopulateInboundContext(common::Context& ctx) const = 0;
    virtual void OnConnectionAccepted() const noexcept = 0;
    virtual void OnConnectionClosed() const noexcept = 0;
    virtual void OnPhysicalConnectionOpened() const noexcept = 0;
    virtual void OnPhysicalConnectionClosed() const noexcept = 0;
    virtual void OnError() const noexcept = 0;
    [[nodiscard]] virtual net::awaitable<std::unique_ptr<QuicCarrierLease>>
    ReserveCarrier(common::Context& ctx) const = 0;
    [[nodiscard]] virtual net::awaitable<QuicAuthResult>
    AuthenticateCarrier(net::io_context& io_context,
                        std::shared_ptr<common::Context> session_ctx,
                        const std::array<uint8_t, 32>& credential_hash,
                        const QuicCarrierLease& carrier_lease) const = 0;
};

struct QuicListenerResourceStats {
    size_t sockets = 0;
    size_t sessions = 0;
    size_t connection_ids = 0;
    size_t queued_packets = 0;
};

// Cold-path lifecycle boundary. Requests remain owned by the concrete listener.
class QuicListener {
public:
    using SocketPtr = std::shared_ptr<udp::socket>;
    virtual ~QuicListener() noexcept = default;
    [[nodiscard]] virtual SocketPtr MakeSocket() = 0;
    [[nodiscard]] virtual SocketPtr AttachSocket(std::string_view key, SocketPtr socket) = 0;
    // Switch admission only; existing QUIC connections keep their host.
    virtual void StageAdmission(const QuicPublicationGate& publication,
                                bool before_commit,
                                bool after_commit,
                                std::shared_ptr<const QuicCarrierHost> replacement = nullptr) = 0;
    virtual void FinishAdmission(bool commit) noexcept = 0;
    [[nodiscard]] virtual QuicListenerResourceStats GetResourceStats() const noexcept {
        return {};
    }
    virtual void Start() = 0;
    virtual void RequestStop() noexcept = 0;
    virtual net::awaitable<void> AsyncJoin() = 0;
};

// Cold-path Hysteria QUIC listener factory and server security preparation.
void PrepareHysteriaServerSecurity(HysteriaVersion version, StreamSettings& stream_settings);
[[nodiscard]] std::unique_ptr<QuicListener> CreateHysteriaListener(
    uint32_t worker_id,
    uint32_t worker_count,
    net::io_context& io,
    std::shared_ptr<const QuicCarrierHost> host);

}  // namespace transport
