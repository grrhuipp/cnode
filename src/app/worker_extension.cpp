#include "app/worker_extension.hpp"

#include "transport/transport_stack.hpp"
#include "udp_session_relay.hpp"

#include <algorithm>
#include <vector>

namespace app {
namespace {

bool SameExtension(const WorkerExtension& a, const WorkerExtension& b) noexcept {
    return a.install_mesh == b.install_mesh &&
           a.stop_sessions == b.stop_sessions &&
           a.join_sessions == b.join_sessions &&
           a.stop_mesh == b.stop_mesh &&
           a.join_tasks == b.join_tasks;
}

std::vector<WorkerExtension>& ExtensionRegistry() {
    static std::vector<WorkerExtension> registry = [] {
        std::vector<WorkerExtension> builtins;
        builtins.push_back(WorkerExtension{
            .install_mesh = &InstallUdpSessionRelayMesh,
            .stop_mesh = &StopUdpSessionRelayMesh,
        });
        builtins.push_back(WorkerExtension{
            .install_mesh = &transport::InstallXHttpWorkerMesh,
            .stop_mesh = &transport::StopXHttpWorkerMesh,
            .join_tasks = &transport::JoinXHttpWorkerTasks,
        });
        return builtins;
    }();
    return registry;
}

}  // namespace

void RegisterWorkerExtension(WorkerExtension extension) {
    auto& registry = ExtensionRegistry();
    const bool exists = std::ranges::any_of(registry, [&](const WorkerExtension& existing) noexcept {
        return SameExtension(existing, extension);
    });
    if (!exists) {
        registry.push_back(extension);
    }
}

void InstallWorkerExtensions(std::span<net::io_context*> contexts) {
    for (const auto& ext : ExtensionRegistry()) {
        if (ext.install_mesh) ext.install_mesh(contexts);
    }
}

void StopWorkerExtensionSessions(net::io_context& io_context) noexcept {
    for (const auto& ext : ExtensionRegistry()) {
        if (ext.stop_sessions) ext.stop_sessions(io_context);
    }
}

net::awaitable<void> JoinWorkerExtensionSessions(net::io_context& io_context) {
    for (const auto& ext : ExtensionRegistry()) {
        if (ext.join_sessions) co_await ext.join_sessions(io_context);
    }
}

void StopWorkerExtensionMeshes(net::io_context& io_context) noexcept {
    for (const auto& ext : ExtensionRegistry()) {
        if (ext.stop_mesh) ext.stop_mesh(io_context);
    }
}

net::awaitable<void> JoinWorkerExtensionTasks(net::io_context& io_context) {
    for (const auto& ext : ExtensionRegistry()) {
        if (ext.join_tasks) co_await ext.join_tasks(io_context);
    }
}

}  // namespace app
