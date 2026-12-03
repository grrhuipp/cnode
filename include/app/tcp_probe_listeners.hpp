#pragma once

#include "common/asio_types.hpp"
#include <cstdint>
#include <memory>
#include <string_view>

namespace app {

struct PortBinding;

// Optional TCP readiness probes belong to the control loop, not the data Workers.
class TcpProbeListeners {
public:
    explicit TcpProbeListeners(net::io_context& io);
    ~TcpProbeListeners();
    TcpProbeListeners(const TcpProbeListeners&) = delete;
    TcpProbeListeners& operator=(const TcpProbeListeners&) = delete;
    void ReserveRequired(const PortBinding& binding);
    // QUIC families: bit 0 = IPv4, bit 1 = IPv6. Call after Workers finish.
    void Finish(std::string_view previous_tag, const PortBinding& binding,
                uint8_t quic_families, bool commit) noexcept;
    void RequestStop() noexcept;

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace app
