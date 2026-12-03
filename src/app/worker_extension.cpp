#include "app/worker_extension.hpp"

#include "transport/transport_stack.hpp"
#include "udp_session_relay.hpp"

#include <vector>

namespace app {
namespace {

std::vector<WorkerExtension>& ExtensionRegistry() {
    static std::vector<WorkerExtension> registry;
    return registry;
}

}  // namespace

void RegisterWorkerExtension(WorkerExtension extension) {
    ExtensionRegistry().push_back(extension);
}

void InstallWorkerExtensions(std::span<net::io_context*> contexts) {
    InstallUdpSessionRelayMesh(contexts);
    transport::InstallXHttpWorkerMesh(contexts);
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
    StopUdpSessionRelayMesh(io_context);
    transport::StopXHttpWorkerMesh(io_context);
    for (const auto& ext : ExtensionRegistry()) {
        if (ext.stop_mesh) ext.stop_mesh(io_context);
    }
}

net::awaitable<void> JoinWorkerExtensionTasks(net::io_context& io_context) {
    co_await transport::JoinXHttpWorkerTasks(io_context);
    for (const auto& ext : ExtensionRegistry()) {
        if (ext.join_tasks) co_await ext.join_tasks(io_context);
    }
}

}  // namespace app
