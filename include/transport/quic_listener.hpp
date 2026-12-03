#pragma once

#include "common/asio_types.hpp"
#include <memory>
#include <string_view>

namespace app {
struct DatagramSessionEnvironment;
class Publication;
}

namespace transport {
// Cold-path lifecycle boundary. Requests remain owned by the concrete listener.
class QuicListener {
public:
    using SocketPtr = std::shared_ptr<udp::socket>;
    virtual ~QuicListener() noexcept = default;
    [[nodiscard]] virtual SocketPtr MakeSocket() = 0;
    [[nodiscard]] virtual SocketPtr AttachSocket(std::string_view key, SocketPtr socket) = 0;
    // Switch admission only; existing QUIC connections keep their environment.
    virtual void StageAdmission(const app::Publication& publication, bool before_commit,
                                bool after_commit,
                                const app::DatagramSessionEnvironment* replacement = nullptr) = 0;
    virtual void FinishAdmission(bool commit) noexcept = 0;
    virtual void Start() = 0;
    virtual void RequestStop() noexcept = 0;
    virtual net::awaitable<void> AsyncJoin() = 0;
};

enum class HysteriaVersion : uint8_t;
struct StreamSettings;

// Cold-path Hysteria QUIC listener factory and server security preparation
// (implemented in src/transport/hysteria_ingress.cpp).
void PrepareHysteriaServerSecurity(HysteriaVersion version, StreamSettings& stream_settings);
[[nodiscard]] std::unique_ptr<QuicListener> CreateHysteriaListener(
    uint32_t worker_id, uint32_t worker_count, net::io_context& io,
    app::DatagramSessionEnvironment environment);

} // namespace transport
