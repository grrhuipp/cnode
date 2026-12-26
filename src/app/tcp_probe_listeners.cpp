#include "app/tcp_probe_listeners.hpp"

#include "app/prepared_inbound.hpp"
#include "common/awaitable_task_group.hpp"
#include "common/error.hpp"
#include "common/ip_address.hpp"
#include "common/session.hpp"
#include "infra/log.hpp"

#include <asio/as_tuple.hpp>
#include <asio/co_spawn.hpp>
#include <asio/ip/v6_only.hpp>
#include <asio/post.hpp>
#include <asio/steady_timer.hpp>
#include <asio/this_coro.hpp>
#include <asio/use_awaitable.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <exception>
#include <memory>
#include <new>
#include <string>
#include <utility>
#include <vector>

namespace app {

namespace {

struct TcpProbeSocket {
    explicit TcpProbeSocket(net::io_context& io) : acceptor(io), retry(io) {}

    // Retirement releases the endpoint immediately. The task keeps only its
    // own socket alive until the outstanding accept or retry has completed.
    static net::awaitable<void> Run(std::shared_ptr<TcpProbeSocket> probe) {
        while (probe->acceptor.is_open()) {
            auto [error, socket] = co_await probe->acceptor.async_accept(net::as_tuple(net::use_awaitable));
            if (!error) continue;
            if (!probe->acceptor.is_open() || error == net::error::operation_aborted) co_return;
            probe->retry.expires_after(std::chrono::milliseconds(100));
            const auto [retry_error] = co_await probe->retry.async_wait(net::as_tuple(net::use_awaitable));
            if (retry_error) co_return;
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
    explicit State(net::io_context& owner) : io(owner), tasks(owner.get_executor()) {}

    net::io_context& io;
    common::ResidentTaskGroup tasks;
    std::vector<Probe> probes;
    std::vector<PortBinding> reservations;
    std::atomic<bool> stop_requested{false};
    bool stopping = false;

    static bool Overlaps(const tcp::endpoint& endpoint, const PortBinding& binding) noexcept {
        return endpoint.port() == binding.port && binding.listen.Overlaps(endpoint.address());
    }

    void StopOnOwner() noexcept {
        if (std::exchange(stopping, true)) return;
        for (auto& probe : probes) {
            if (probe.socket) probe.socket->Close();
        }
        probes.clear();
        reservations.clear();
    }

    net::awaitable<void> JoinOnOwner() {
        StopOnOwner();
        co_await tasks.AsyncJoin();
    }

    void ReserveOnOwner(PortBinding binding) {
        if (stopping || stop_requested.load(std::memory_order_acquire)) return;
        const auto& reserved = reservations.emplace_back(std::move(binding));
        for (auto& probe : probes) {
            if (!probe.socket || !Overlaps(probe.endpoint, reserved)) continue;
            std::exchange(probe.socket, {})->Close();
        }
    }

    void FinishOnOwner(std::string_view previous_tag, const PortBinding& binding,
                       uint8_t quic_families, bool commit) noexcept {
        if (stopping || stop_requested.load(std::memory_order_acquire)) return;
        std::erase_if(reservations, [&](const auto& item) { return item.tag == binding.tag; });
        try {
            if (commit) {
                std::erase_if(probes, [&](auto& probe) {
                    if (probe.tag != previous_tag && probe.tag != binding.tag) return false;
                    if (probe.socket) probe.socket->Close();
                    return true;
                });
                if (binding.listeners.tcp == transport::TcpListenerMode::AcceptClose) {
                    for (const auto& address : binding.listen.Candidates()) {
                        if (quic_families & (address.is_v4() ? 1 : 2))
                            probes.push_back({binding.tag, tcp::endpoint(address, binding.port), {}});
                    }
                }
            }
            Refresh();
        } catch (const std::exception& error) {
            try { LOG_WARN("TCP probe listener skipped tag={} > {}", binding.tag, error.what()); }
            catch (const std::bad_alloc&) {}
        }
    }

    void Refresh() {
        if (stopping || stop_requested.load(std::memory_order_acquire)) return;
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
            tasks.Spawn(TcpProbeSocket::Run(socket));
            probe.socket = std::move(socket);
        }
    }
};

TcpProbeListeners::TcpProbeListeners(net::io_context& io)
    : state_(std::make_shared<State>(io)) {}

TcpProbeListeners::~TcpProbeListeners() {
    RequestStop();
}

net::awaitable<void> TcpProbeListeners::ReserveRequired(const PortBinding& binding) {
    if (state_->stop_requested.load(std::memory_order_acquire) ||
        !binding.listeners.RequiresTcp()) co_return;
    if ((co_await net::this_coro::executor) == state_->io.get_executor()) {
        state_->ReserveOnOwner(binding);
        co_return;
    }
    auto state = state_;
    co_await net::co_spawn(state->io,
        [state, copy = binding]() mutable -> net::awaitable<void> {
            state->ReserveOnOwner(std::move(copy));
            co_return;
        }, net::use_awaitable);
}

net::awaitable<void> TcpProbeListeners::Finish(
    std::string_view previous_tag, const PortBinding& binding,
    uint8_t quic_families, bool commit) {
    co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
    if (state_->stop_requested.load(std::memory_order_acquire)) co_return;
    if ((co_await net::this_coro::executor) == state_->io.get_executor()) {
        state_->FinishOnOwner(previous_tag, binding, quic_families, commit);
        co_return;
    }
    auto state = state_;
    co_await net::co_spawn(state->io,
        [state, prev = std::string(previous_tag), copy = binding, quic_families, commit]()
            -> net::awaitable<void> {
            state->FinishOnOwner(prev, copy, quic_families, commit);
            co_return;
        }, net::use_awaitable);
}

void TcpProbeListeners::RequestStop() noexcept {
    if (state_->stop_requested.exchange(true, std::memory_order_acq_rel)) return;
    try {
        net::post(state_->io, [state = state_]() noexcept { state->StopOnOwner(); });
    } catch (...) {
        common::FailRuntime("tcp-probe-stop", "cannot notify admission reactor");
    }
}

net::awaitable<void> TcpProbeListeners::AsyncJoin() {
    co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
    state_->stop_requested.store(true, std::memory_order_release);
    auto state = state_;
    if ((co_await net::this_coro::executor) == state->io.get_executor()) {
        co_await state->JoinOnOwner();
    } else {
        co_await net::co_spawn(state->io, state->JoinOnOwner(), net::use_awaitable);
    }
}

}  // namespace app
