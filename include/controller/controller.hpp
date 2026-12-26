#pragma once

// ============================================================================
// service/controller/controller.hpp - XrayR-style node controller public API
//
// The panel sync state, node/user caches, traffic aggregation, and builder
// helpers are cold-path controller implementation details. Keep this public
// boundary narrow so panel synchronization cannot leak into Worker hot paths.
// ============================================================================

#include "common/asio_types.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>


namespace app {

struct PortBinding;
class TcpProbeListeners;
class Worker;

}  // namespace app
namespace infra {

struct PanelNodeRuntimeConfig;

}  // namespace infra

namespace api {
class API;
}  // namespace api

namespace controller {

class Controller {
public:
    Controller(net::io_context& io_context,
               const std::vector<std::unique_ptr<app::Worker>>& workers,
               app::TcpProbeListeners& tcp_probes);
    ~Controller();

    Controller(const Controller&) = delete;
    Controller& operator=(const Controller&) = delete;
    Controller(Controller&&) = delete;
    Controller& operator=(Controller&&) = delete;

    void AddPanel(std::unique_ptr<api::API> panel, const infra::PanelNodeRuntimeConfig& node_config);
    // Register a static inbound's listener binding so control-plane endpoint
    // conflict checks cover both static inbounds and panel nodes uniformly.
    void AddStaticEndpoint(const app::PortBinding& binding);
    void Start();
    // Main-executor only. Stop is terminal; join waits every started loop.
    void RequestStop() noexcept;
    net::awaitable<void> AsyncJoin();
    // After AsyncJoin and session drain, while Worker control queues and DNS
    // remain open. Reports final deltas once; a failed report drops them.
    // Throws only when a Worker collection fails.
    net::awaitable<void> FlushTraffic();

    struct NodeStatsInfo {
        std::string panel_name;
        std::string panel_host;
        std::string node_type;
        int         node_id      = 0;
        std::string network;
        uint16_t    port         = 0;
        size_t      total_users  = 0;
        size_t      online_users = 0;
        uint64_t    bytes_up     = 0;
        uint64_t    bytes_down   = 0;
    };
    [[nodiscard]] std::vector<NodeStatsInfo> GetNodeStats() const;

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

}  // namespace controller

