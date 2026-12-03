#pragma once

#include "common/asio_types.hpp"

#include <span>

namespace app {

// Generic cross-Worker extension lifecycle hooks. Concrete transport/proxy
// modules self-register during static initialization so Worker and bootstrap
// never hardcode protocol- or transport-private headers.
struct WorkerExtension {
    void (*install_mesh)(std::span<net::io_context*>) = nullptr;
    void (*stop_sessions)(net::io_context&) noexcept = nullptr;
    net::awaitable<void> (*join_sessions)(net::io_context&) = nullptr;
    void (*stop_mesh)(net::io_context&) noexcept = nullptr;
    net::awaitable<void> (*join_tasks)(net::io_context&) = nullptr;
};

void RegisterWorkerExtension(WorkerExtension extension);

void InstallWorkerExtensions(std::span<net::io_context*> contexts);
void StopWorkerExtensionSessions(net::io_context& io_context) noexcept;
net::awaitable<void> JoinWorkerExtensionSessions(net::io_context& io_context);
void StopWorkerExtensionMeshes(net::io_context& io_context) noexcept;
net::awaitable<void> JoinWorkerExtensionTasks(net::io_context& io_context);

}  // namespace app
