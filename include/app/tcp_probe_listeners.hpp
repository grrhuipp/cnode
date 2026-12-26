#pragma once

#include "common/asio_types.hpp"
#include <cstdint>
#include <memory>
#include <string_view>

namespace app {

struct PortBinding;

// Optional exclusive TCP readiness probes hosted on the dedicated admission
// reactor so Internet SYN/accept floods cannot starve control-plane sync or DNS,
// while preserving non-SO_REUSEPORT exclusive bind semantics.
class TcpProbeListeners {
public:
    explicit TcpProbeListeners(net::io_context& io);
    ~TcpProbeListeners();
    TcpProbeListeners(const TcpProbeListeners&) = delete;
    TcpProbeListeners& operator=(const TcpProbeListeners&) = delete;
    net::awaitable<void> ReserveRequired(const PortBinding& binding);
    // QUIC families: bit 0 = IPv4, bit 1 = IPv6. Call after Workers finish.
    net::awaitable<void> Finish(std::string_view previous_tag, const PortBinding& binding,
                                uint8_t quic_families, bool commit);
    void RequestStop() noexcept;
    // Join after the last publication, before stopping the admission reactor.
    // Returns only after all retired and current accepts and retries finish.
    net::awaitable<void> AsyncJoin();

private:
    struct State;
    std::shared_ptr<State> state_;
};

} // namespace app
