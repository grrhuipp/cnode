#pragma once

#include "common/asio_types.hpp"
#include "transport/stream_settings.hpp"
#include <chrono>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>

namespace transport {

class AsyncStream;
class SslContext;
class TcpStream;

// Process startup only, before creating Workers. No lazy shared initialization.
void InitializeTlsIo();

// Load any missing PEMs for this stream and its optional XHTTP download.
void LoadStreamTlsMaterials(StreamSettings& settings);

// Cold-path validation that a server TLS PEM pair constructs a usable SSL_CTX.
[[nodiscard]] bool ValidateServerTlsConfig(const TlsConfig& config);

enum class ClientTlsHandshakeStatus : uint8_t {
    Ok,
    InvalidServerIdentity,
    HandshakeFailed,
};

struct ClientTlsHandshakeResult {
    ClientTlsHandshakeStatus status = ClientTlsHandshakeStatus::HandshakeFailed;
    std::unique_ptr<AsyncStream> stream;
};

// Shared read-only system-CA HTTPS client context for control-plane requests.
[[nodiscard]] std::shared_ptr<SslContext> AcquireHttpsClientContext();

// Wraps an established TCP socket in a verified client TLS stream bounded by |timeout|.
[[nodiscard]] net::awaitable<ClientTlsHandshakeResult> HandshakeClientTlsStream(
    std::unique_ptr<TcpStream> inner,
    const SslContext& context,
    std::string_view server_identity,
    std::chrono::seconds timeout);

// Main-control-loop host for auto-signed TLS certificate renewal.
// Runs CLOCK_REALTIME timerfd waits directly on the supplied io_context
// without spawning a private background thread.
class AutoSignRenewalHost {
public:
    explicit AutoSignRenewalHost(net::io_context& io_context);
    ~AutoSignRenewalHost() noexcept;
    AutoSignRenewalHost(const AutoSignRenewalHost&) = delete;
    AutoSignRenewalHost& operator=(const AutoSignRenewalHost&) = delete;

    void Start();
    void RequestStop() noexcept;
    net::awaitable<void> AsyncJoin();

    struct State;
private:
    std::shared_ptr<State> state_;
};

// ============================================================================
// TransportSecurity - shared immutable TLS / REALITY configuration
//
// Prepare once before publishing receiver settings. Each Worker owns its
// SSL/socket independently and borrows only this immutable context. Auto-sign
// renewal publishes a new SSL_CTX snapshot off all Worker threads; active SSL
// objects retain their old snapshot through the library reference count.
// ============================================================================
class TransportSecurity {
public:
    // Throws std::invalid_argument when a configured TLS or REALITY context
    // cannot be built; the failing step is logged by the context builder.
    TransportSecurity(const StreamSettings& settings, StreamEndpointRole role);
    ~TransportSecurity();
    static void Prepare(StreamSettings& settings, StreamEndpointRole role);
    static void PrepareQuicServer(StreamSettings& settings, std::span<const std::string> alpn);

    // Pinned: in-flight handshakes borrow the contexts by address.
    TransportSecurity(const TransportSecurity&) = delete;
    TransportSecurity& operator=(const TransportSecurity&) = delete;

    // Null when the settings use security "none".
    [[nodiscard]] SslContext* Context() const noexcept { return context_.get(); }

    // Null unless an outbound XHTTP stream has downloadSettings.
    [[nodiscard]] const TransportSecurity* XHttpDownload() const noexcept {
        return xhttp_download_.get();
    }

private:
    explicit TransportSecurity(std::unique_ptr<SslContext> context);
    StreamEndpointRole role_ = StreamEndpointRole::Inbound;
    std::shared_ptr<SslContext> context_;
    std::shared_ptr<TransportSecurity> xhttp_download_;
};

}  // namespace transport
