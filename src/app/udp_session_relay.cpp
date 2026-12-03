#include "app/udp_session_relay.hpp"
#include "app/worker_extension.hpp"

#include "app/udp_ingress.hpp"

#include <algorithm>
#include <new>
#include <utility>

namespace app {

PackedUdpEndpoint PackedUdpEndpoint::From(const udp::endpoint& endpoint) noexcept {
    PackedUdpEndpoint packed;
    packed.port = endpoint.port();
    const auto address = endpoint.address();
    if (address.is_v6()) {
        const auto v6 = address.to_v6();
        packed.v6 = true;
        packed.address = v6.to_bytes();
        packed.scope = v6.scope_id();
    } else {
        const auto bytes = address.to_v4().to_bytes();
        std::copy(bytes.begin(), bytes.end(), packed.address.begin());
    }
    return packed;
}

udp::endpoint PackedUdpEndpoint::Endpoint() const noexcept {
    if (v6) return udp::endpoint(net::ip::address_v6(address, scope), port);
    net::ip::address_v4::bytes_type bytes;
    std::copy_n(address.begin(), bytes.size(), bytes.begin());
    return udp::endpoint(net::ip::address_v4(bytes), port);
}

UdpSessionRelay::UdpSessionRelay(net::io_context& io_context,
                                 std::shared_ptr<Mesh> mesh, size_t index)
    : endpoint_(*this, io_context, std::move(mesh), index) {}

UdpSessionRelay::~UdpSessionRelay() = default;

void UdpSessionRelay::Stop() noexcept { endpoint_.Stop(); }

void UdpSessionRelay::Shutdown() noexcept {
    endpoint_.Shutdown();
    owned_.clear();
    routes_.clear();
}

uint32_t UdpSessionRelay::Index() const noexcept {
    return static_cast<uint32_t>(endpoint_.Index());
}

uint64_t UdpSessionRelay::ReserveToken(UdpIngress& ingress) {
    const uint64_t token = ++next_token_;
    owned_.emplace(token, &ingress);
    return token;
}

void UdpSessionRelay::ReleaseToken(uint64_t token) noexcept {
    owned_.erase(token);
    common::MaybeShrinkHashContainer(owned_);
}

void UdpSessionRelay::SendGone(uint32_t to, uint64_t token) noexcept {
    // Best-effort invalidation saves a coordinator lookup. The forwarding
    // Worker's fixed lease also retires the cache entry without new traffic.
    constexpr size_t kMaxBacklog = 1024;
    (void)endpoint_.TryPost(to, UdpRelayMessage{.kind = UdpRelayKind::Gone, .token = token,
                                                .packet_id = 0, .client = {}, .payload = nullptr},
                            kMaxBacklog);
}

void UdpSessionRelay::AddRoute(
    UdpSocketState& socket, const ClientSessionKey& client_key,
    const BuildRequest& prepared,
    SessionOwner owner, std::chrono::steady_clock::time_point deadline) noexcept {
    constexpr size_t kMaxCachedRoutes = 64 * 1024;
    const std::pair key{owner.worker, owner.token};
    if (const auto existing = socket.remote_routes.find(client_key);
        existing != socket.remote_routes.end()) {
        if (existing->second.owner == owner) return;
        RemoveRoute(existing->second);
    }
    if (routes_.size() >= kMaxCachedRoutes || routes_.contains(key)) return;

    auto& reclaimer = socket.owner->reclaimer_;
    try {
        reclaimer.ReserveRow();
        auto node = socket.remote_routes.try_emplace(client_key).first;
        auto& route = node->second;
        try {
            routes_.emplace(key, &route);
        } catch (const std::bad_alloc&) {
            socket.remote_routes.erase(node);
            return;
        }
        route.owner = owner;
        route.relay = this;
        route.socket = &socket;
        route.client_key = &node->first;
        route.configuration = prepared.settings;
        reclaimer.Register(route, deadline,
            [](UdpReclaimHook& hook, UdpReclaimHook::TimePoint) noexcept {
                auto& expired = static_cast<UdpRemoteRoute&>(hook);
                expired.relay->RemoveRoute(expired);
            });
    } catch (const std::bad_alloc&) {
        // The decoded datagrams still use the resolved owner; only caching failed.
    }
}

void UdpSessionRelay::RemoveRoute(UdpRemoteRoute& route) noexcept {
    auto& socket = *route.socket;
    routes_.erase({route.owner.worker, route.owner.token});
    socket.owner->reclaimer_.Unregister(route);
    socket.remote_routes.erase(*route.client_key);
    if (socket.remote_routes.empty()) decltype(socket.remote_routes){}.swap(socket.remote_routes);
    if (routes_.empty()) decltype(routes_){}.swap(routes_);
}

void UdpSessionRelay::Forward(uint32_t owner, uint64_t token, uint64_t packet_id,
                              const udp::endpoint& client, common::MultiBuffer payload) noexcept {
    // Datagrams waiting for ring room toward one Worker; beyond, they drop.
    constexpr size_t kMaxBacklog = 1024;
    if (payload.empty()) return;
    (void)endpoint_.TryPost(owner, UdpRelayMessage{
        .kind = UdpRelayKind::Datagram, .token = token, .packet_id = packet_id,
        .client = PackedUdpEndpoint::From(client), .payload = payload.pop_front().release()},
        kMaxBacklog);
}

void UdpSessionRelay::Receive(size_t from, UdpRelayMessage& message) noexcept {
    const auto source = static_cast<uint32_t>(from);
    switch (message.kind) {
    case UdpRelayKind::Datagram: {
        const auto found = owned_.find(message.token);
        if (found == owned_.end()) {
            SendGone(source, message.token);
            return;
        }
        found->second->ReceiveRelayedDatagram(
            source, message.token, message.packet_id, message.client.Endpoint(),
            common::MultiBuffer{common::BufferGuard{std::exchange(message.payload, nullptr)}});
        return;
    }
    case UdpRelayKind::Gone: {
        const auto found = routes_.find({source, message.token});
        if (found != routes_.end()) RemoveRoute(*found->second);
        return;
    }
    }
}

namespace {
const bool kUdpSessionRelayExtensionRegistered = [] {
    RegisterWorkerExtension(WorkerExtension{
        .install_mesh = [](std::span<net::io_context*> contexts) {
            common::InstallWorkerMesh<UdpSessionRelay>(contexts);
        },
        .stop_mesh = [](net::io_context& io) noexcept {
            common::StopWorkerMesh<UdpSessionRelay>(io);
        },
    });
    return true;
}();
}  // namespace

}  // namespace app
