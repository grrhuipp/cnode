#include "app/tcp_probe_listeners.hpp"

#include "app/prepared_inbound.hpp"
#include "common/ip_address.hpp"
#include "common/session.hpp"
#include "infra/log.hpp"

#include <asio/ip/v6_only.hpp>
#include <asio/steady_timer.hpp>

#include <algorithm>
#include <chrono>
#include <exception>
#include <memory>
#include <new>
#include <string>
#include <utility>
#include <vector>

namespace app {

namespace {

struct TcpProbeSocket : std::enable_shared_from_this<TcpProbeSocket> {
    explicit TcpProbeSocket(net::io_context& io) : acceptor(io), retry(io) {}

    void Accept() noexcept {
        try {
            acceptor.async_accept([self = shared_from_this()](IoErrorCode error, tcp::socket socket) {
                if (!self->acceptor.is_open() || error == net::error::operation_aborted) return;
                if (!error) {
                    socket.close(error);
                    self->Accept();
                    return;
                }
                self->Retry();
            });
        } catch (const std::exception&) {
            Close();
        }
    }

    void Retry() noexcept {
        try {
            retry.expires_after(std::chrono::milliseconds(100));
            retry.async_wait([self = shared_from_this()](IoErrorCode error) {
                if (!error && self->acceptor.is_open()) self->Accept();
            });
        } catch (const std::exception&) {
            Close();
        }
    }

    void Close() noexcept {
        IoErrorCode ignored;
        acceptor.close(ignored);
        retry.cancel();
    }

    tcp::acceptor acceptor;
    net::steady_timer retry;
};

}  // namespace

struct TcpProbeListeners::State {
    struct Probe {
        std::string tag;
        tcp::endpoint endpoint;
        std::shared_ptr<TcpProbeSocket> socket;
    };
    net::io_context& io;
    std::vector<Probe> probes;
    std::vector<PortBinding> reservations;
    bool stopping = false;

    static bool Overlaps(const tcp::endpoint& endpoint, const PortBinding& binding) noexcept {
        return endpoint.port() == binding.port &&
            std::ranges::any_of(binding.listen.Candidates(), [&](const auto& address) {
                const auto local = endpoint.address();
                return local.is_v4() == address.is_v4() &&
                    (local == address || local.is_unspecified() || address.is_unspecified());
            });
    }

    void Refresh() {
        if (stopping) return;
        for (auto& probe : probes) {
            if (probe.socket && probe.socket->acceptor.is_open()) continue;
            if (std::ranges::any_of(reservations, [&](const auto& binding) {
                    return Overlaps(probe.endpoint, binding);
                })) continue;

            auto socket = std::make_shared<TcpProbeSocket>(io);
            IoErrorCode error;
            socket->acceptor.open(probe.endpoint.protocol(), error);
            if (!error && probe.endpoint.address().is_v6())
                socket->acceptor.set_option(net::ip::v6_only(true), error);
            if (!error)
                socket->acceptor.set_option(net::socket_base::reuse_address(true), error);
            // Deliberately no SO_REUSEPORT: bind either acquires the endpoint
            // exclusively or loses to the existing TCP listener, even at the same UID.
            if (!error) socket->acceptor.bind(probe.endpoint, error);
            if (!error) socket->acceptor.listen(net::socket_base::max_listen_connections, error);
            if (error) {
                LOG_WARN("TCP probe listener skipped tag={} endpoint={} > {}", probe.tag,
                    common::FormatEndpointForLog(
                        common::AddressText(probe.endpoint.address()).View(), probe.endpoint.port()),
                    error.message());
                continue;
            }
            socket->Accept();
            probe.socket = std::move(socket);
        }
    }
};

TcpProbeListeners::TcpProbeListeners(net::io_context& io)
    : state_(new State{.io = io, .probes = {}, .reservations = {}}) {}

TcpProbeListeners::~TcpProbeListeners() { RequestStop(); }

void TcpProbeListeners::ReserveRequired(const PortBinding& binding) {
    if (state_->stopping || binding.tcp_listener != TcpListenerMode::Required) return;
    state_->reservations.push_back(binding);
    for (auto& probe : state_->probes) {
        if (!probe.socket || !State::Overlaps(probe.endpoint, binding)) continue;
        std::exchange(probe.socket, {})->Close();
    }
}

void TcpProbeListeners::Finish(std::string_view previous_tag, const PortBinding& binding,
                               uint8_t quic_families, bool commit) noexcept {
    if (state_->stopping) return;
    std::erase_if(state_->reservations, [&](const auto& item) { return item.tag == binding.tag; });
    try {
        if (commit) {
            std::erase_if(state_->probes, [&](auto& probe) {
                if (probe.tag != previous_tag && probe.tag != binding.tag) return false;
                if (probe.socket) probe.socket->Close();
                return true;
            });
            if (binding.tcp_listener == TcpListenerMode::AcceptClose) {
                for (const auto& address : binding.listen.Candidates()) {
                    if (quic_families & (address.is_v4() ? 1 : 2))
                        state_->probes.push_back({binding.tag, tcp::endpoint(address, binding.port), {}});
                }
            }
        }
        state_->Refresh();
    } catch (const std::exception& error) {
        try { LOG_WARN("TCP probe listener skipped tag={} > {}", binding.tag, error.what()); }
        catch (const std::bad_alloc&) {} // An optional probe cannot fail an already committed listener.
    }
}

void TcpProbeListeners::RequestStop() noexcept {
    if (std::exchange(state_->stopping, true)) return;
    for (auto& probe : state_->probes) {
        if (probe.socket) probe.socket->Close();
    }
    state_->probes.clear();
    state_->reservations.clear();
}

}  // namespace app
