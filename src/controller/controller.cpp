#include "controller/controller.hpp"
#include "app/worker_batch.hpp"
#include "common/monitor_loop.hpp"
#include "node_transaction.hpp"
#include "api/api.hpp"
#include "app/prepared_inbound.hpp"
#include "app/user_store.hpp"
#include "app/outbound_handler.hpp"
#include "app/worker.hpp"
#include "app/tcp_probe_listeners.hpp"
#include "common/asio_types.hpp"
#include "common/ascii.hpp"
#include "common/constants.hpp"
#include "routing/dispatcher.hpp"
#include "infra/config.hpp"
#include "infra/log.hpp"
#include <asio/bind_cancellation_slot.hpp>
#include <asio/co_spawn.hpp>
#include <asio/this_coro.hpp>
#include <asio/thread_pool.hpp>
#include <asio/use_awaitable.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <exception>
#include <format>
#include <iterator>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace controller {

namespace {

[[nodiscard]] transport::StreamSettings MapPanelStreamSettings(
    const infra::PanelConfig& panel_config,
    const api::NodeInfo& node_config) {
    transport::StreamSettings stream;
    stream.network_mode = transport::ParseNetworkMode(node_config.TransportProtocol);
    stream.http.force_http2 = common::EqualsAsciiCI(node_config.TransportProtocol, "h2");

    // The panel permits local TLS termination; the protocol's registered
    // requirement and node setting decide whether this inbound uses it.
    if (node_config.EnableReality) {
        stream.security_mode = transport::SecurityMode::Reality;
        stream.reality = node_config.Reality;
    } else if (ShouldEnableInboundTls(panel_config, node_config)) {
        stream.security_mode = transport::SecurityMode::Tls;
        stream.tls.cert_file = panel_config.TLSCert;
        stream.tls.key_file = panel_config.TLSKey;
        stream.tls.server_name = node_config.TLSServerName;
        stream.tls.pem = panel_config.TLSPem;
    }

    // Fill the transport sub-config first: normalization derives cached
    // fields (gRPC request path, XHTTP path, Host) from it.
    switch (stream.network_mode) {
    case transport::NetworkMode::Ws:
        stream.ws.path = node_config.Path;
        if (!node_config.Host.empty()) {
            stream.ws.headers.emplace(
                "host",
                node_config.Host);
        }
        break;
    case transport::NetworkMode::HttpUpgrade:
        stream.http_upgrade.path = node_config.Path;
        stream.http_upgrade.host = node_config.Host;
        break;
    case transport::NetworkMode::Http:
        stream.http.path = node_config.Path;
        stream.http.host = node_config.Host;
        break;
    case transport::NetworkMode::Grpc:
        stream.grpc.service_name = node_config.ServiceName;
        stream.grpc.authority = node_config.Host;
        break;
    case transport::NetworkMode::XHttp:
        stream.xhttp.path = node_config.Path;
        stream.xhttp.host = node_config.Host;
        break;
    default:
        break;
    }

    stream = transport::NormalizeStreamSettings(stream);
    if (stream.network_mode == transport::NetworkMode::Unsupported ||
        stream.security_mode == transport::SecurityMode::Unsupported) {
        throw std::invalid_argument("panel inbound has unsupported stream settings");
    }
    return stream;
}
}  // namespace

std::vector<infra::InboundUserSpec> MapPanelUsers(
    const api::NodeInfo& node_config,
    std::span<const api::UserInfo> users) {
    std::vector<infra::InboundUserSpec> specs;
    specs.reserve(users.size());
    for (const auto& user : users) {
        specs.push_back(infra::InboundUserSpec{
            .user_id = user.UID,
            .email = user.Email,
            .credential = user.UUID,
            .flow = user.Flow.empty() ? node_config.Flow : user.Flow,
            .speed_limit = user.SpeedLimit,
            .device_limit = user.DeviceLimit,
        });
    }
    return specs;
}

infra::InboundSpec MapPanelInbound(
    const infra::PanelConfig& panel_config,
    const api::NodeInfo& node_config,
    std::span<const api::UserInfo> users) {
    const int node_id = panel_config.NodeIDs.Front();
    std::string tag = common::BuildPanelNodeTag(
        panel_config.Name, node_id, node_config.NodeType, node_config.Port);
    std::vector<std::string> all_tags{tag, std::string(common::kNode)};
    routing::OutboundSelectionPolicy outbound_policy{routing::RouteWithFallback(tag)};
    return infra::InboundSpec{
        .tag = std::move(tag),
        .all_tags = std::move(all_tags),
        .accounting_key = common::BuildPanelNodeAccountingKey(panel_config.Name, node_id),
        .protocol = node_config.NodeType,
        .listen = panel_config.ListenIP,
        .port = node_config.Port,
        .proxy_protocol = panel_config.ProxyProtocol,
        .settings = infra::InboundProtocolSettings{
            .method = node_config.CypherMethod,
            .identity_password = node_config.ShadowsocksServerKey,
            .ss2022_user_key = infra::Ss2022UserKey::UuidDerived,
            .padding_scheme = node_config.PaddingScheme,
            .vless_decryption = std::string(common::kNone),
            .hysteria_up_mbps = node_config.HysteriaUpMbps,
            .hysteria_down_mbps = node_config.HysteriaDownMbps,
        },
        .users = MapPanelUsers(node_config, users),
        .stream_settings = MapPanelStreamSettings(panel_config, node_config),
        .sniffing = routing::SniffConfig{},
        .outbound_policy = std::move(outbound_policy),
    };
}
}  // namespace controller

struct controller::Controller::Impl : std::enable_shared_from_this<controller::Controller::Impl> {
    struct PanelRuntime;
    class NodeRuntime;
    Impl(net::io_context& io_context,
         const std::vector<std::unique_ptr<app::Worker>>& workers,
         app::TcpProbeListeners& probes);

    void AddPanel(std::unique_ptr<api::API> panel, const infra::PanelConfig& panel_config);
    void AddStaticEndpoint(const app::PortBinding& binding);
    void Start();
    void RequestStop() noexcept;
    net::awaitable<void> AsyncJoin();
    net::awaitable<void> FlushTraffic();

    [[nodiscard]] std::vector<controller::Controller::NodeStatsInfo> GetNodeStats() const;

    net::awaitable<void> PanelPullLoop(PanelRuntime& panel);
    net::awaitable<void> PanelPushLoop(PanelRuntime& panel);
    net::awaitable<void> PanelStatusLoop(const PanelRuntime& panel) const;
    net::awaitable<void> NodeInfoMonitor(PanelRuntime& panel);
    void LogPanelStatus(const PanelRuntime& panel) const;
    net::awaitable<void> UserInfoMonitor(PanelRuntime& panel,
                                         std::string tag);

    net::awaitable<void> CollectTraffic(PanelRuntime& panel);
    net::awaitable<controller::OnlineSnapshot>
    GetOnlineSnapshot(const std::string& tag);
    [[nodiscard]] net::any_io_executor PreparationExecutor();

    net::io_context&                       io_context_;
    const std::vector<std::unique_ptr<app::Worker>>&  workers_;
    app::TcpProbeListeners& probes_;
    bool stopping_ = false;
    controller::NodeMutationGate node_mutations_;

    enum class PanelState {
        Connecting,
        Ready,
        Degraded,
        Unavailable,
    };

    struct NodeStats {
        size_t   online_count = 0;
        uint64_t bytes_up     = 0;
        uint64_t bytes_down   = 0;
    };
    struct PanelRuntime {
        PanelRuntime(std::unique_ptr<api::API> api, const infra::PanelConfig& source,
                     controller::NodeMutationGate& gate, net::any_io_executor executor);

        const std::unique_ptr<api::API> client;
        const infra::PanelConfig config;
        const int node_id;
        const infra::PanelLogContext log_context;
        const std::string accounting_key;
        PanelState state = PanelState::Connecting;
        controller::NodeState node;
        controller::NodeMutationGate::Participant mutation;
        controller::TrafficLedger traffic_ledger;
        NodeStats stats;
        net::steady_timer push_timer;
        std::chrono::steady_clock::time_point next_push =
            std::chrono::steady_clock::time_point::max();
        // Active loops retain Impl, which owns these address-stable entities.
        std::weak_ptr<common::MonitorLoop> pull_loop;
        std::weak_ptr<common::MonitorLoop> push_loop;
        std::weak_ptr<common::MonitorLoop> status_loop;
    };
    struct StaticEndpoint {
        std::string tag;
        transport::EndpointClaim claim;
    };
    std::vector<StaticEndpoint> static_endpoints_;
    std::vector<std::unique_ptr<PanelRuntime>> panels_;
    // CPU-bound sync preparation (user list decoding, credential derivation,
    // inbound/TLS preparation, user snapshot construction) runs on this
    // resident thread and resumes on the controller executor. Each panel sync
    // loop awaits its own job, and panels are fixed before Start, so queued
    // jobs never exceed the panel count. Declared last: joined first.
    std::optional<net::thread_pool> preparation_pool_;
};
namespace controller {

namespace {

// Runs a synchronous preparation on `executor` and resumes the awaiting
// coroutine on its own executor with the value or exception.
template <typename Function>
net::awaitable<std::invoke_result_t<Function&>> RunPreparation(
    net::any_io_executor executor, Function function) {
    using Result = std::invoke_result_t<Function&>;
    co_return co_await net::co_spawn(std::move(executor),
        [function = std::move(function)]() mutable -> net::awaitable<Result> {
            co_return function();
        },
        net::use_awaitable);
}

[[nodiscard]] app::PreparedOutboundConfig BuildPanelAutoOutbound(
    const std::string& tag,
    const infra::PanelConfig& panel_config) {
    const auto strategy = panel_config.EnableDNS
        ? panel_config.DNSType
        : proxy::DomainStrategy::AsIs;
    infra::OutboundSourceConfig source{
        .tag = tag,
        .protocol = std::string(common::kFreedom),
        .settings = infra::FreedomSettings{.domain_strategy = strategy},
        .stream_settings = {},
        // The panel sendIP is the auto outbound Handler's sendThrough.
        .send_through = panel_config.SendIP,
        .passthrough = false,
    };
    auto prepared = app::PrepareOutboundConfig(source);
    if (!prepared) {
        throw std::logic_error("failed to prepare panel auto freedom outbound");
    }
    return std::move(*prepared);
}

[[nodiscard]] uint64_t NextCandidateUsersToken() noexcept {
    static std::atomic<uint64_t> next{1};
    return next.fetch_add(1, std::memory_order_relaxed);
}

// Builds the candidate snapshot from one pull. Credential derivation, inbound,
// TLS preparation and UserStore per-tag index construction run on the
// preparation thread outside NodeMutationGate; temporary PreparedInbound::users
// credentials are released and cleansed immediately before returning.
[[nodiscard]] std::shared_ptr<const controller::NodeSnapshot> PrepareNodeCandidate(
    const infra::PanelConfig& panel_config,
    std::string tag,
    const std::shared_ptr<const controller::NodeSnapshot>& old_state,
    api::NodeInfoFetchResult config_result,
    api::UserListFetchResult users_result,
    bool users_changed) {
    auto candidate = std::make_shared<controller::NodeSnapshot>();
    candidate->config = config_result.not_modified
        ? old_state->config : std::move(*config_result.node_info);
    candidate->config_etag = config_result.not_modified
        ? old_state->config_etag : std::move(config_result.etag);
    candidate->users = users_changed
        ? std::make_shared<const std::vector<api::UserInfo>>(std::move(users_result.users))
        : old_state->users;
    candidate->users_etag = users_changed
        ? std::move(users_result.etag) : old_state->users_etag;
    candidate->rules = config_result.not_modified
        ? old_state->rules
        : std::make_shared<const std::vector<common::DetectRule>>(
              std::move(config_result.rules));
    const bool rebuild_settings = !old_state ||
        controller::NodeConfigChanged(old_state->config, candidate->config);
    if (rebuild_settings) {
        auto prepared_inbound = app::PrepareInbound(
            controller::MapPanelInbound(panel_config, candidate->config, *candidate->users));
        candidate->user_protocol = app::UserProtocolOf(*prepared_inbound.users);
        candidate->preindexed_users = std::make_shared<const app::UserStore::PreparedTagUsers>(
            app::UserStore::BuildTagUsers(*prepared_inbound.users));
        prepared_inbound.users.reset();
        candidate->has_preindexed_users = true;
        candidate->users_token = NextCandidateUsersToken();
        candidate->inbound = std::make_shared<const app::PreparedInbound>(
            std::move(prepared_inbound));
        candidate->outbound = old_state && old_state->tag == tag
            ? old_state->outbound
            : std::make_shared<const app::PreparedOutboundConfig>(
                  BuildPanelAutoOutbound(tag, panel_config));
    } else if (users_changed) {
        // Only the users changed: keep every prepared setting and pre-build the
        // UserStore per-tag index directly without retaining raw UserSet copies.
        auto prepared_users = app::PrepareInboundUsers(
            old_state->inbound->build_request,
            controller::MapPanelUsers(candidate->config, *candidate->users));
        candidate->user_protocol = app::UserProtocolOf(*prepared_users);
        candidate->preindexed_users = std::make_shared<const app::UserStore::PreparedTagUsers>(
            app::UserStore::BuildTagUsers(*prepared_users));
        prepared_users.reset();
        candidate->has_preindexed_users = true;
        candidate->users_token = NextCandidateUsersToken();
        candidate->inbound = old_state->inbound;
        candidate->outbound = old_state->outbound;
    } else {
        candidate->inbound = old_state->inbound;
        candidate->outbound = old_state->outbound;
        candidate->user_protocol = old_state->user_protocol;
        candidate->users_token = old_state->users_token;
        candidate->has_preindexed_users = old_state->has_preindexed_users;
    }
    candidate->tag = std::move(tag);
    return candidate;
}

std::unique_ptr<api::API> ValidatePanelRuntimeArgs(
    std::unique_ptr<api::API> api, const infra::PanelConfig& source) {
    if (!api || source.Name.empty() || source.NodeIDs.Values().size() != 1) {
        throw std::invalid_argument("panel runtime requires a client, a name and one node ID");
    }
    return api;
}

[[nodiscard]] std::string_view ResolvedNodeNetwork(
    const controller::NodeSnapshot& state) noexcept {
    if (state.inbound) {
        return state.inbound->receiver.stream_settings.NetworkName();
    }
    return state.config.TransportProtocol.empty()
        ? common::kTcp
        : std::string_view(state.config.TransportProtocol);
}

// UniProxy push is additive and carries no idempotency key: a delta whose
// report fails or is interrupted is never resent.
void LogDroppedTraffic(const infra::PanelLogContext& log_context,
                       const std::vector<api::UserTraffic>& traffic) {
    if (traffic.empty()) return;
    uint64_t upload = 0;
    uint64_t download = 0;
    for (const auto& user : traffic) {
        upload += static_cast<uint64_t>(user.Upload);
        download += static_cast<uint64_t>(user.Download);
    }
    LOG_PANEL_WARN(log_context, "Traffic dropped: users={} upload={}B download={}B",
                   traffic.size(), upload, download);
}

}  // namespace

}  // namespace controller

class controller::Controller::Impl::NodeRuntime {
public:
    NodeRuntime(net::io_context& io_context,
                const std::vector<std::unique_ptr<app::Worker>>& workers,
                app::TcpProbeListeners& probes,
                PanelRuntime& panel,
                const bool& stopping)
        : io_context_(io_context), workers_(workers), probes_(probes), panel_(panel),
          stopping_(stopping) {}

    net::awaitable<app::UserStore::PublishedSnapshot> Prepare(
        controller::PendingNodePublication& pending,
        controller::NodePublicationChange changed) {
        const auto& next = *pending.candidate;
        const auto* old = pending.previous.get();
        app::WorkerPublication plan{
            .tag = next.tag,
            .previous_tag = old ? std::string_view(old->tag) : std::string_view{},
            .inbound = changed.inbound ? next.inbound.get() : nullptr,
            .outbound = changed.outbound ? next.outbound.get() : nullptr,
            .rules = changed.rules
                ? std::optional<std::shared_ptr<const std::vector<common::DetectRule>>>{next.rules}
                : std::nullopt,
        };

        app::UserStore::PublishedSnapshot users;
        if (changed.users) {
            std::optional<app::UserStore::UserRemoval> removal;
            if (old && old->tag != plan.tag) {
                const auto old_proto = old->user_protocol
                    ? *old->user_protocol
                    : app::UserProtocolOf(*old->inbound->users);
                removal.emplace(app::UserStore::UserRemoval{old_proto, old->tag});
            }
            if (next.preindexed_users) {
                users = app::UserStore::StageTagUsers(plan.tag, *next.preindexed_users, removal);
            } else {
                const app::UserStore::UserUpdate update{plan.tag, *next.inbound->users};
                users = app::UserStore::PrepareUsers(std::span{&update, size_t{1}}, removal);
            }
        }
        app::ThrowIfStopping(stopping_);
        if (plan.inbound) probes_.ReserveRequired(plan.inbound->binding);
        const std::shared_ptr<const app::Publication> gate = pending.gate;
        const auto prepared = co_await app::PreparePublicationOnWorkers(
            workers_, gate, plan, users, stopping_);
        if (prepared.failure != app::InboundInstallFailure::None) {
            LOG_PANEL_WARN(panel_.log_context, "Inbound install failed: stage={} protocol={} tag={}",
                app::InboundInstallFailureName(prepared.failure), next.inbound->binding.protocol, next.tag);
            throw std::runtime_error("candidate inbound preparation failed");
        }
        pending.quic_families = prepared.quic_families;
        co_return users;
    }

    net::awaitable<void> Finish(const controller::PendingNodePublication& pending) {
        const bool committed = pending.gate->Committed();
        co_await app::FinishPublicationOnWorkers(
            io_context_.get_executor(), workers_, committed, stopping_);
        if (pending.inbound_changed) {
            probes_.Finish(pending.previous ? std::string_view(pending.previous->tag) : std::string_view{},
                pending.candidate->inbound->binding, pending.quic_families, committed);
        }
    }

    [[nodiscard]] bool IsStopping() const noexcept { return stopping_; }

private:
    net::io_context& io_context_;
    const std::vector<std::unique_ptr<app::Worker>>& workers_;
    app::TcpProbeListeners& probes_;
    PanelRuntime& panel_;
    const bool& stopping_;
};
namespace controller {

Controller::Controller(net::io_context& io_context,
                       const std::vector<std::unique_ptr<app::Worker>>& workers,
                       app::TcpProbeListeners& probes)
    : impl_(std::make_shared<Impl>(io_context, workers, probes)) {}

Controller::~Controller() = default;

void Controller::AddPanel(std::unique_ptr<api::API> panel,
                          const infra::PanelConfig& panel_config) {
    impl_->AddPanel(std::move(panel), panel_config);
}

void Controller::AddStaticEndpoint(const app::PortBinding& binding) {
    impl_->AddStaticEndpoint(binding);
}

void Controller::Start() {
    impl_->Start();
}

void Controller::RequestStop() noexcept {
    impl_->RequestStop();
}

net::awaitable<void> Controller::AsyncJoin() {
    return impl_->AsyncJoin();
}

net::awaitable<void> Controller::FlushTraffic() {
    return impl_->FlushTraffic();
}

std::vector<Controller::NodeStatsInfo> Controller::GetNodeStats() const {
    return impl_->GetNodeStats();
}

Controller::Impl::Impl(net::io_context& io_context,
                       const std::vector<std::unique_ptr<app::Worker>>& workers,
                       app::TcpProbeListeners& probes)
    : io_context_(io_context)
    , workers_(workers)
    , probes_(probes) {}

Controller::Impl::PanelRuntime::PanelRuntime(
    std::unique_ptr<api::API> api, const infra::PanelConfig& source,
    controller::NodeMutationGate& gate, net::any_io_executor executor)
    : client(ValidatePanelRuntimeArgs(std::move(api), source))
    , config(source)
    , node_id(config.NodeIDs.Front())
    , log_context{config.Name, config.APIHost, node_id, config.NodeType}
    , accounting_key(common::BuildPanelNodeAccountingKey(config.Name, node_id))
    , mutation(gate, executor, node)
    , push_timer(std::move(executor)) {}

void Controller::Impl::AddPanel(std::unique_ptr<api::API> panel,
                                const infra::PanelConfig& panel_config) {
    app::ThrowIfStopping(stopping_);
    // Construct the complete entity before publishing it to the owner.
    auto runtime = std::make_unique<PanelRuntime>(
        std::move(panel), panel_config, node_mutations_, io_context_.get_executor());
    panels_.push_back(std::move(runtime));
}

void Controller::Impl::AddStaticEndpoint(const app::PortBinding& binding) {
    app::ThrowIfStopping(stopping_);
    static_endpoints_.push_back(StaticEndpoint{
        .tag = binding.tag,
        .claim = transport::EndpointClaim{
            .port = binding.port,
            .listen = binding.listen,
            .uses_tcp = binding.tcp_listener == app::TcpListenerMode::Required,
            .uses_udp = app::RegisteredDatagramTransport(binding.protocol) != app::DatagramTransport::None,
        },
    });
}

net::any_io_executor Controller::Impl::PreparationExecutor() {
    if (!preparation_pool_) throw std::logic_error("panel preparation requires a started controller");
    return preparation_pool_->get_executor();
}

void Controller::Impl::Start() {
    if (stopping_) return;
    node_mutations_.Seal();
    if (!preparation_pool_ && !panels_.empty()) preparation_pool_.emplace(1);
    enum class LoopKind { Pull, Push, Status };
    for (auto& entry : panels_) {
        auto* panel = entry.get();
        for (const auto kind : {LoopKind::Pull, LoopKind::Push, LoopKind::Status}) {
            auto& slot = kind == LoopKind::Pull
                ? panel->pull_loop
                : (kind == LoopKind::Push ? panel->push_loop : panel->status_loop);
            if (!slot.expired()) continue;
            const std::string_view suffix = kind == LoopKind::Pull
                ? "pull"
                : (kind == LoopKind::Push ? "push" : "status");
            const auto name = std::format("{}/{} {}",
                panel->config.Name, panel->node_id, suffix);
            auto self = shared_from_this();
            auto loop = std::make_shared<common::MonitorLoop>(
                io_context_.get_executor(), name,
                [self, panel, kind] {
                    switch (kind) {
                        case LoopKind::Pull: return self->PanelPullLoop(*panel);
                        case LoopKind::Push: return self->PanelPushLoop(*panel);
                        case LoopKind::Status: return self->PanelStatusLoop(*panel);
                    }
                    return self->PanelStatusLoop(*panel);
                },
                [self, panel, kind](std::string_view loop_name, std::exception_ptr failure) {
                    if (self->stopping_ && !failure) return;
                    if (kind == LoopKind::Pull) {
                        panel->state = PanelState::Unavailable;
                        if (self->stopping_) {
                            self->node_mutations_.Abandon(panel->mutation);
                        }
                    }
                    if (!failure) {
                        LOG_PANEL_WARN(panel->log_context, "Panel monitor stopped unexpectedly: loop={}", loop_name);
                        return;
                    }
                    try {
                        std::rethrow_exception(failure);
                    } catch (const std::exception& error) {
                        LOG_PANEL_ERROR(panel->log_context, "Panel monitor failed: loop={} reason={}", loop_name, error.what());
                    } catch (...) {
                        LOG_PANEL_ERROR(panel->log_context, "Panel monitor failed: loop={} reason=unknown exception", loop_name);
                    }
                });
            slot = loop;
            loop->Start();
        }
    }
}

void Controller::Impl::RequestStop() noexcept {
    if (stopping_) return;
    stopping_ = true;
    node_mutations_.Close();
    for (const auto& panel : panels_) {
        panel->push_timer.cancel();
        if (auto loop = panel->pull_loop.lock()) loop->RequestStop();
        if (auto loop = panel->push_loop.lock()) loop->RequestStop();
        if (auto loop = panel->status_loop.lock()) loop->RequestStop();
    }
}

net::awaitable<void> Controller::Impl::AsyncJoin() {
    co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
    for (const auto& panel : panels_) {
        if (auto loop = panel->pull_loop.lock()) co_await loop->AsyncJoin();
        if (auto loop = panel->push_loop.lock()) co_await loop->AsyncJoin();
        if (auto loop = panel->status_loop.lock()) co_await loop->AsyncJoin();
    }
    if (preparation_pool_) {
        preparation_pool_->join();
    }
}

std::vector<Controller::NodeStatsInfo> Controller::Impl::GetNodeStats() const {
    std::vector<NodeStatsInfo> result;
    result.reserve(panels_.size());
    for (const auto& panel : panels_) {
        if (!panel->node.committed) continue;
        const auto& state = *panel->node.committed;

        NodeStatsInfo info;
        info.panel_name  = panel->config.Name;
        info.panel_host  = panel->config.APIHost;
        info.node_type   = panel->config.NodeType;
        info.node_id     = panel->node_id;
        info.network      = std::string(ResolvedNodeNetwork(state));
        info.port       = state.config.Port;
        info.total_users  = state.users ? state.users->size() : 0;
        info.online_users = panel->stats.online_count;
        info.bytes_up     = panel->stats.bytes_up;
        info.bytes_down   = panel->stats.bytes_down;
        result.push_back(std::move(info));
    }
    return result;
}

net::awaitable<void> Controller::Impl::PanelPullLoop(
    PanelRuntime& panel) {
    using Clock = std::chrono::steady_clock;
    const auto& log_context = panel.log_context;
    net::steady_timer timer(io_context_);

    const auto interval = [&](bool pull) {
        if (panel.node.committed) {
            return pull
                ? controller::PanelInterval(
                      panel.node.committed->config.PullInterval,
                      common::kPanelPullInterval)
                : controller::PanelInterval(
                      panel.node.committed->config.PushInterval,
                      common::kPanelPushInterval);
        }
        return std::chrono::seconds(
            pull ? common::kPanelPullInterval
                 : common::kPanelPushInterval);
    };

    size_t cleanup_retries = 0;
    for (;;) {
        if (stopping_) co_return;
        const bool had_pending_cleanup = panel.node.HasPendingCleanup();
        try {
            co_await NodeInfoMonitor(panel);
        } catch (const std::exception& e) {
            if (stopping_) throw;
            panel.state = PanelState::Unavailable;
            LOG_PANEL_ERROR(log_context, "Panel sync unavailable: operation=pull reason={}", e.what());
            if (panel.node.HasPendingCleanup()) {
                LOG_PANEL_ERROR(log_context, "Panel sync requires recovery: pending runtime cleanup");
            }
        } catch (...) {
            if (stopping_) throw;
            panel.state = PanelState::Unavailable;
            LOG_PANEL_ERROR(log_context, "Panel sync unavailable: operation=pull reason=unknown error");
            if (panel.node.HasPendingCleanup()) {
                LOG_PANEL_ERROR(log_context, "Panel sync requires recovery: pending runtime cleanup");
            }
        }

        const auto now = Clock::now();
        std::chrono::seconds pull_delay = interval(true);
        if (panel.node.HasPendingCleanup()) {
            pull_delay = cleanup_retries == 0
                ? std::chrono::seconds::zero()
                : std::min(interval(true), std::chrono::seconds(1));
            ++cleanup_retries;
        } else {
            cleanup_retries = 0;
        }

        if (panel.node.committed) {
            const auto scheduled_push = now + interval(false);
            const auto previous_push = panel.next_push;
            if (panel.next_push == Clock::time_point::max()) {
                panel.next_push = scheduled_push;
            } else {
                panel.next_push = std::min(panel.next_push, scheduled_push);
            }
            if (panel.next_push < previous_push ||
                (had_pending_cleanup && !panel.node.HasPendingCleanup())) {
                panel.push_timer.cancel();
            }
        } else if (panel.next_push != Clock::time_point::max()) {
            panel.next_push = Clock::time_point::max();
            panel.push_timer.cancel();
        }

        timer.expires_at(now + pull_delay);
        auto [wait_ec] = co_await timer.async_wait(net::as_tuple(net::use_awaitable));
        if (wait_ec && stopping_) co_return;
    }
}

net::awaitable<void> Controller::Impl::PanelPushLoop(
    PanelRuntime& panel) {
    using Clock = std::chrono::steady_clock;
    const auto& log_context = panel.log_context;
    const auto push_interval = [&] {
        return panel.node.committed
            ? controller::PanelInterval(
                  panel.node.committed->config.PushInterval,
                  common::kPanelPushInterval)
            : std::chrono::seconds(common::kPanelPushInterval);
    };

    for (;;) {
        if (stopping_) co_return;
        const auto now = Clock::now();
        if (!panel.node.committed ||
            panel.node.HasPendingCleanup() ||
            panel.next_push == Clock::time_point::max()) {
            panel.push_timer.expires_at(Clock::time_point::max());
            auto [wait_ec] = co_await panel.push_timer.async_wait(
                net::as_tuple(net::use_awaitable));
            if (wait_ec && stopping_) co_return;
            continue;
        }
        if (now < panel.next_push) {
            panel.push_timer.expires_at(panel.next_push);
            auto [wait_ec] = co_await panel.push_timer.async_wait(
                net::as_tuple(net::use_awaitable));
            if (wait_ec && stopping_) co_return;
            continue;
        }

        const std::string tag = panel.node.committed->tag;
        try {
            co_await UserInfoMonitor(panel, tag);
        } catch (const std::exception& e) {
            if (stopping_) throw;
            LOG_PANEL_WARN(log_context, "Panel report unavailable: operation=push reason={}", e.what());
        } catch (...) {
            if (stopping_) throw;
            LOG_PANEL_WARN(log_context, "Panel report unavailable: operation=push reason=unknown error");
        }
        panel.next_push = Clock::now() + push_interval();
    }
}

net::awaitable<void> Controller::Impl::PanelStatusLoop(const PanelRuntime& panel) const {
    using Clock = std::chrono::steady_clock;
    constexpr auto interval = std::chrono::seconds(common::kPanelStatusLogInterval);
    auto next_status = Clock::now();
    net::steady_timer timer(io_context_);
    for (;;) {
        if (stopping_) co_return;
        // Read the last committed state on the controller executor. No snapshot
        // reference crosses the wait, and no network request delays this loop.
        LogPanelStatus(panel);
        next_status += interval;
        const auto now = Clock::now();
        if (next_status <= now) {
            // Keep the fixed cadence without emitting a burst for missed ticks.
            next_status += interval * ((now - next_status) / interval + 1);
        }
        timer.expires_at(next_status);
        co_await timer.async_wait(net::use_awaitable);
    }
}

net::awaitable<void> Controller::Impl::NodeInfoMonitor(PanelRuntime& panel) {
    const int node_id = panel.node_id;
    const auto& panel_name = panel.config.Name;
    const auto& log_context = panel.log_context;

    NodeRuntime runtime(io_context_, workers_, probes_, panel, stopping_);

    if (panel.node.HasPendingCleanup()) {
        auto lease = co_await node_mutations_.Acquire(panel.mutation);
        app::ThrowIfStopping(stopping_);
        co_await controller::CleanPendingNodeRuntime(runtime, panel.node);
    }
    app::ThrowIfStopping(stopping_);
    const auto old_state = panel.node.committed;
    auto config_result = co_await panel.client->GetNodeInfo(
        old_state ? old_state->config_etag : std::string{});
    app::ThrowIfStopping(stopping_);
    if (!config_result.Ok()) {
        throw std::runtime_error(common::ErrorMessage(config_result.error, config_result.error_msg));
    }

    if (config_result.not_modified && !old_state) {
        throw std::runtime_error("node not modified without a committed snapshot");
    }
    const api::NodeInfo& fetched_config = config_result.not_modified
        ? old_state->config : *config_result.node_info;
    const std::string& protocol = fetched_config.NodeType;
    const std::string tag = common::BuildPanelNodeTag(
        panel_name, node_id, protocol, fetched_config.Port);

    const bool transitioning = !old_state ||
        controller::NodeConfigChanged(old_state->config, fetched_config);
    if (old_state && transitioning) {
        LOG_PANEL_INFO(log_context, "Panel configuration changed; recreating inbound");
    }

    auto users_result = co_await panel.client->GetUserList(
        old_state ? old_state->users_etag : std::string{}, PreparationExecutor());
    app::ThrowIfStopping(stopping_);
    if (!users_result.Ok()) {
        if (!config_result.not_modified) {
            throw std::runtime_error(common::ErrorMessage(
                users_result.error, users_result.error_msg));
        }
        LOG_PANEL_WARN(log_context, "Panel sync degraded: operation=pull resource=users reason={}",
                 users_result.error_msg.empty()
                    ? common::ErrorCodeToString(users_result.error)
                    : users_result.error_msg);
    } else if (users_result.not_modified) {
        if (!old_state) {
            throw std::runtime_error(
                "panel returned users not modified without a committed user snapshot");
        }
    }

    const bool users_ok = users_result.Ok();
    const bool users_changed = users_ok && !users_result.not_modified;
    if (!transitioning && config_result.not_modified && !users_changed) {
        panel.state = users_ok ? PanelState::Ready : PanelState::Degraded;
        co_return;
    }
    // Candidate data and authentication payloads are complete before
    // entering the transaction's first runtime mutation.
    std::shared_ptr<const controller::NodeSnapshot> next = co_await RunPreparation(
        PreparationExecutor(),
        [&panel_config = panel.config, tag, old_state, users_changed,
         config = std::move(config_result), users = std::move(users_result)]() mutable {
            return PrepareNodeCandidate(panel_config, tag, old_state,
                std::move(config), std::move(users), users_changed);
        });
    app::ThrowIfStopping(stopping_);
    // Hold fair admission before checking endpoints: another panel may
    // commit or retain recovery reservations while this one waits.
    auto lease = co_await node_mutations_.Acquire(panel.mutation);
    app::ThrowIfStopping(stopping_);
    if (panel.node.HasPendingCleanup()) {
        throw std::logic_error("node admission requires completed local cleanup");
    }
    const transport::EndpointClaim candidate_claim{
        .port = next->inbound->binding.port,
        .listen = next->inbound->binding.listen,
        .uses_tcp = next->inbound->binding.tcp_listener == app::TcpListenerMode::Required,
        .uses_udp = app::RegisteredDatagramTransport(next->inbound->binding.protocol) !=
                    app::DatagramTransport::None,
    };
    for (const auto& existing : static_endpoints_) {
        if (existing.claim.ConflictsWith(candidate_claim)) {
            throw std::runtime_error(std::format(
                "panel listener endpoint conflict tag={} owner={} port={}",
                next->tag, existing.tag, existing.claim.port));
        }
    }
    for (const auto& other : panels_) {
        if (other.get() != &panel &&
            other->node.ConflictsWithEndpoint(other->config.ListenIP, candidate_claim)) {
            throw std::runtime_error(std::format(
                "panel listener endpoint conflict owner={}/{} port={}",
                other->config.Name, other->node_id, next->config.Port));
        }
    }
    co_await controller::ApplyNodeChange(runtime, panel.node, std::move(next));
    app::ThrowIfStopping(stopping_);
    if (transitioning) {
        LOG_PANEL_INFO(log_context, "Panel configuration ready: tag={} replaced={}",
            tag, old_state ? "yes" : "no");
    }
    panel.state = users_ok ? PanelState::Ready : PanelState::Degraded;
}

void Controller::Impl::LogPanelStatus(const PanelRuntime& panel) const {
    const auto& log_context = panel.log_context;
    const std::string_view state_text = [&]() -> std::string_view {
        switch (panel.state) {
            case PanelState::Connecting: return "connecting";
            case PanelState::Ready: return "ready";
            case PanelState::Degraded: return "degraded";
            case PanelState::Unavailable: return "unavailable";
        }
        return "unavailable";
    }();
    const std::string_view runtime_text = panel.node.committed ? "ready" : "stopped";

    if (!panel.node.committed) {
        LOG_PANEL_INFO(log_context, "Panel status: state={} inbound={} protocol={}",
            state_text, runtime_text, panel.config.NodeType);
        return;
    }

    const auto& committed_state = *panel.node.committed;
    const auto& protocol = committed_state.config.NodeType;
    const auto pull_interval = controller::PanelInterval(
        committed_state.config.PullInterval,
        common::kPanelPullInterval);
    const auto push_interval = controller::PanelInterval(
        committed_state.config.PushInterval,
        common::kPanelPushInterval);
    LOG_PANEL_INFO(log_context,
        "Panel status: state={} inbound={} protocol={} port={} network={} users={} rules={} pull={}s push={}s",
        state_text,
        runtime_text,
        protocol,
        committed_state.config.Port,
        ResolvedNodeNetwork(committed_state),
        committed_state.users ? committed_state.users->size() : 0,
        committed_state.rules ? committed_state.rules->size() : 0,
        pull_interval.count(),
        push_interval.count());
}

namespace {
net::awaitable<void> TakeWorkerTraffic(
    app::Worker& worker, std::string_view key, app::UserTrafficCounters& out) {
    out = co_await worker.PostControlCall([&worker, key] {
        return worker.TakeTraffic(key);
    });
}
}  // namespace

net::awaitable<void>
Controller::Impl::CollectTraffic(PanelRuntime& panel) {
    // Fan out traffic takes across all Workers in parallel on the control
    // channel without letting stopping_ short-circuit final shutdown flushes.
    // Every Worker delta already destructively taken is merged into
    // panel.traffic_ledger BEFORE any partial failure propagates.
    std::vector<app::UserTrafficCounters> per_worker(workers_.size());
    std::exception_ptr failure;
    try {
        std::vector<net::awaitable<void>> tasks;
        tasks.reserve(workers_.size());
        const std::string_view key(panel.accounting_key);
        for (size_t i = 0; i < workers_.size(); ++i) {
            tasks.push_back(TakeWorkerTraffic(*workers_[i], key, per_worker[i]));
        }
        co_await app::RunAwaitableBatch(io_context_.get_executor(), std::move(tasks));
    } catch (...) {
        failure = std::current_exception();
    }
    for (const auto& taken : per_worker) {
        panel.traffic_ledger.MergeWorkerDelta(taken);
    }
    if (failure) std::rethrow_exception(failure);
}

net::awaitable<void> Controller::Impl::FlushTraffic() {
    co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
    std::exception_ptr failure;
    for (const auto& panel : panels_) {
        try {
            co_await CollectTraffic(*panel);
        } catch (const std::exception& error) {
            if (!failure) failure = std::current_exception();
            LOG_PANEL_ERROR(panel->log_context, "Final traffic collection failed: {}", error.what());
        } catch (...) {
            if (!failure) failure = std::current_exception();
            LOG_PANEL_ERROR(panel->log_context, "Final traffic collection failed: unknown error");
        }
        auto traffic = panel->traffic_ledger.TakeForReport();
        if (traffic.empty()) continue;
        bool accepted = false;
        try {
            accepted = co_await panel->client->ReportUserTraffic(traffic);
        } catch (const std::exception& error) {
            LOG_PANEL_WARN(panel->log_context, "Final traffic report failed: {}", error.what());
        }
        if (!accepted) LogDroppedTraffic(panel->log_context, traffic);
    }
    if (failure) std::rethrow_exception(failure);
}

net::awaitable<controller::OnlineSnapshot>
Controller::Impl::GetOnlineSnapshot(const std::string& tag) {
    auto per_worker = co_await app::PostToEachWorker(io_context_.get_executor(), workers_, stopping_,
        [&tag](app::Worker& worker, size_t) {
            return worker.PostCall([&worker, t = std::string_view(tag)] {
                return worker.GetOnlineDevices(t);
            });
        });
    app::ThrowIfStopping(stopping_);

    size_t total_online = 0;
    for (const auto& online : per_worker) {
        total_online += online.size();
    }

    std::vector<app::OnlineDevice> devices;
    devices.reserve(total_online);
    for (auto& online : per_worker) {
        devices.insert(devices.end(),
                       std::make_move_iterator(online.begin()),
                       std::make_move_iterator(online.end()));
    }
    co_return controller::BuildOnlineSnapshot(std::move(devices));
}

net::awaitable<void> Controller::Impl::UserInfoMonitor(PanelRuntime& panel,
                                                       std::string tag) {
    const auto& log_context = panel.log_context;

    app::ThrowIfStopping(stopping_);
    auto& ns = panel.stats;
    std::vector<api::UserTraffic> traffic;
    bool collected = false;
    try {
        // Stop does not interrupt the per-Worker takes; any partial take stays
        // staged in panel.traffic_ledger for the next push or FlushTraffic().
        co_await net::co_spawn(io_context_, CollectTraffic(panel),
            net::bind_cancellation_slot(net::cancellation_slot{}, net::use_awaitable));
        collected = true;
    } catch (const std::exception& e) {
        if (stopping_) throw;
        LOG_PANEL_WARN(log_context, "Traffic collection failed: operation=push reason={}", e.what());
    }
    app::ThrowIfStopping(stopping_);
    bool traffic_ok = false;
    if (collected) {
        traffic = panel.traffic_ledger.TakeForReport();
        try {
            // An empty push still clears the panel's previous online-user count.
            traffic_ok = co_await panel.client->ReportUserTraffic(traffic);
        } catch (const std::exception& e) {
            if (stopping_) {
                LogDroppedTraffic(log_context, traffic);
                throw;
            }
            LOG_PANEL_WARN(log_context, "Traffic report failed: operation=push reason={}", e.what());
        }
        if (traffic_ok) {
            for (const auto& user : traffic) {
                ns.bytes_up += static_cast<uint64_t>(user.Upload);
                ns.bytes_down += static_cast<uint64_t>(user.Download);
            }
            LOG_PANEL_DEBUG(log_context, "Traffic report accepted: users={}", traffic.size());
        } else {
            LogDroppedTraffic(log_context, traffic);
        }
    }
    app::ThrowIfStopping(stopping_);

    const size_t traffic_users = traffic.size();
    std::vector<api::UserTraffic>{}.swap(traffic);
    auto online = co_await GetOnlineSnapshot(tag);
    ns.online_count = online.user_count;

    app::ThrowIfStopping(stopping_);
    bool online_ok = false;
    try {
        online_ok = co_await panel.client->ReportNodeOnlineUsers(online.entries);
        app::ThrowIfStopping(stopping_);
    } catch (const std::exception& e) {
        if (stopping_) throw;
        LOG_PANEL_WARN(log_context, "Online report failed: operation=push reason={}", e.what());
    }

    const bool report_ok = traffic_ok && online_ok;
    LOG_PANEL_INFO(log_context,
        "Panel report: state={} operation=push traffic={} traffic_users={} online={} online_users={} devices={}",
        report_ok ? "ok" : "degraded",
        traffic_ok ? "ok" : "failed",
        traffic_users,
        online_ok ? "ok" : "failed",
        online.user_count,
        online.entries.size());
    co_return;
}

}  // namespace controller

