#include "proxy/register_builtins.hpp"

#include "app/worker_extension.hpp"
#include "coordinator_services.hpp"
#include "mux/xudp.hpp"

#include <memory>
#include <mutex>
#include <span>
#include <stdexcept>
#include <unordered_set>
#include <utility>

namespace proxy {

namespace {

void InstallReplayShardMesh(std::span<net::io_context*> contexts) {
    if (contexts.empty()) return;
    using Host = common::WorkerMeshHost<ReplayWorkerShard>;
    std::unordered_set<net::io_context*> unique;
    for (auto* io : contexts) {
        if (!io || !unique.insert(io).second || net::has_service<Host>(*io)) {
            throw std::logic_error("duplicate or invalid replay Worker");
        }
    }

    // Unlike a relay, replay protection also needs a shard on a single Worker.
    // Publish the routes only after every context owns its endpoint.
    auto routes = std::make_shared<ReplayWorkerShard::Routes>();
    ReplayWorkerShard::Routes prepared;
    prepared.reserve(contexts.size());
    for (size_t i = 0; i < contexts.size(); ++i) {
        auto& io = *contexts[i];
        auto shard = std::make_unique<ReplayWorkerShard>(io, routes, i, contexts.size());
        prepared.push_back(shard.get());
        net::make_service<Host>(io, std::move(shard));
    }
    routes->swap(prepared);
}

net::awaitable<void> JoinReplayShardTasks(net::io_context& io) {
    if (auto* shard = common::FindWorkerMesh<ReplayWorkerShard>(io)) co_await shard->Join();
}

}  // namespace

void RegisterAnyTlsInbound();
void RegisterAnyTlsOutbound();
void RegisterBlackholeOutbound();
void RegisterFreedomOutbound();
void RegisterHysteriaInbounds();
void RegisterShadowsocksInbound();
void RegisterShadowsocksOutbound();
void RegisterTrojanInbound();
void RegisterTrojanOutbound();
void RegisterVlessInbound();
void RegisterVlessOutbound();
void RegisterVmessInbound();
void RegisterVmessOutbound();

CoordinatorServicesPtr PrepareCoordinatorServices() {
    return {new CoordinatorServices, [](CoordinatorServices* services) noexcept { delete services; }};
}

void EnsureBuiltinProtocolsRegistered() {
    static std::once_flag once;
    std::call_once(once, [] {
        RegisterAnyTlsInbound();
        RegisterAnyTlsOutbound();
        RegisterBlackholeOutbound();
        RegisterFreedomOutbound();
        RegisterHysteriaInbounds();
        RegisterShadowsocksInbound();
        RegisterShadowsocksOutbound();
        RegisterTrojanInbound();
        RegisterTrojanOutbound();
        RegisterVlessInbound();
        RegisterVlessOutbound();
        RegisterVmessInbound();
        RegisterVmessOutbound();
        RegisterXudpWorkerExtension();
        app::RegisterWorkerExtension(app::WorkerExtension{
            .install_mesh = &InstallReplayShardMesh,
            .stop_mesh = &common::StopWorkerMesh<ReplayWorkerShard>,
            .join_tasks = &JoinReplayShardTasks,
        });
    });
}

}  // namespace proxy
