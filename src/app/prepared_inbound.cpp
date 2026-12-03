#include "app/prepared_inbound.hpp"

#include "app/worker_batch.hpp"
#include "infra/config.hpp"
#include "app/worker.hpp"
#include "common/constants.hpp"
#include "infra/config_types.hpp"
#include "transport/stream_settings.hpp"
#include "transport/transport_security.hpp"
#include <stdexcept>
#include <utility>
#include <variant>


namespace app {

std::shared_ptr<const UserSet> PrepareInboundUsers(
    const BuildRequest& request,
    std::span<const infra::InboundUserSpec> users) {
    auto prepared = BuildUsers(request, users);
    if (!prepared) {
        throw std::invalid_argument(
            "inbound '" + request.tag + "' has invalid users");
    }
    const size_t count = std::visit(
        [](const auto& values) { return values.size(); }, *prepared);
    if (count != users.size()) {
        throw std::invalid_argument(
            "inbound '" + request.tag + "' has an incomplete user snapshot");
    }
    return std::make_shared<const UserSet>(std::move(*prepared));
}

PreparedInbound PrepareInbound(const infra::InboundSpec& spec) {
    if (!HasProxy(spec.protocol)) {
        throw std::invalid_argument(
            "inbound '" + spec.tag + "' has unsupported protocol '" +
            spec.protocol + "'");
    }
    transport::StreamSettings stream_settings = spec.stream_settings;
    auto build_request = PrepareBuildRequest(
        spec.protocol, spec.tag, spec.settings, stream_settings);
    if (!build_request) {
        throw std::invalid_argument(
            "inbound '" + spec.tag + "' has invalid protocol settings");
    }
    auto users = PrepareInboundUsers(*build_request, spec.users);

    if (RegisteredDatagramTransport(spec.protocol) != DatagramTransport::Quic) {
        transport::TransportSecurity::Prepare(stream_settings, transport::StreamEndpointRole::Inbound);
    }
    // XHTTP 会话命名空间按入站 tag 隔离，配置准备期一次推导，Worker 只读。
    if (stream_settings.IsXHttp()) {
        auto& ns = stream_settings.xhttp.session_namespace;
        std::string prefixed;
        prefixed.reserve(spec.tag.size() + 1 + ns.size());
        prefixed.append(spec.tag);
        prefixed.push_back('\0');
        prefixed.append(ns);
        ns = std::move(prefixed);
    }

    return PreparedInbound{
        .binding = PortBinding{
            .port = spec.port,
            .protocol = spec.protocol,
            .tag = spec.tag,
            .listen = spec.listen,
            .tcp_listener = RegisteredTcpListenerMode(spec.protocol),
        },
        .receiver = MakeReceiverSettings(
            spec.tag,
            spec.all_tags,
            spec.protocol,
            std::move(stream_settings),
            spec.sniffing,
            spec.proxy_protocol,
            spec.outbound_policy,
            spec.accounting_key),
        .build_request = std::move(*build_request),
        .users = std::move(users),
    };
}

namespace {

infra::StaticInboundConfig MakeTestInboundConfig() {
    infra::StaticInboundConfig source;
    source.protocol = common::kDefaultNodeProtocol;
    source.tags.emplace_back(common::kTestInboundTag);
    source.port = common::kTestPort;
    // The ordinary StreamSettings and SniffConfig defaults are already normalized.
    source.users.push_back(infra::InboundUserSpec{
        .user_id = 0,
        .email = "test@example.com",
        .credential = std::string(common::kTestVmessUuid),
        .flow = {},
        .speed_limit = 0,
        .device_limit = 0,
    });
    return source;
}

// Static-only mapping: tag fallback, outbound selection and the per-user
// email default. Everything else passes through unchanged.
infra::InboundSpec StaticInboundSpec(infra::StaticInboundConfig source) {
    std::string tag = source.tags.empty()
        ? common::BuildProtocolPortTag(source.protocol, source.port)
        : source.tags.front();
    std::vector<std::string> all_tags = source.tags.empty()
        ? std::vector<std::string>{tag}
        : std::move(source.tags);
    routing::OutboundSelectionPolicy outbound_policy = source.outbound_tag
        ? routing::OutboundSelectionPolicy{routing::ForceOutbound(*source.outbound_tag)}
        : (source.routing_enabled
            ? routing::OutboundSelectionPolicy{routing::RouteWithFallback(
                std::string(common::kDirect))}
            : routing::OutboundSelectionPolicy{routing::ForceOutbound(
                std::string(common::kDirect))});
    if (RegisteredProtocolTraits(source.protocol).mailbox_email_defaults_to_tag) {
        for (auto& user : source.users) {
            if (user.email.empty()) user.email = tag;
        }
    }
    return infra::InboundSpec{
        .tag = std::move(tag),
        .all_tags = std::move(all_tags),
        .accounting_key = {},
        .protocol = std::move(source.protocol),
        .listen = std::move(source.listen),
        .port = source.port,
        .proxy_protocol = source.proxy_protocol,
        .settings = std::move(source.settings),
        .users = std::move(source.users),
        .stream_settings = std::move(source.stream_settings),
        .sniffing = std::move(source.sniffing),
        .outbound_policy = std::move(outbound_policy),
    };
}

}  // namespace

std::vector<PreparedInbound> PrepareStartupInbounds(
    std::vector<infra::StaticInboundConfig> sources, bool enable_test_mode) {
    if (enable_test_mode) sources.push_back(MakeTestInboundConfig());
    const auto validation = infra::ValidateStaticInboundSemantics(sources);
    if (!validation.Ok()) {
        throw std::invalid_argument("startup inbound " + validation.Message());
    }
    std::vector<PreparedInbound> prepared;
    prepared.reserve(sources.size());
    for (auto& source : sources) {
        auto inbound = PrepareInbound(StaticInboundSpec(std::move(source)));
        if (UserSetEmpty(*inbound.users)) {
            throw std::invalid_argument(
                "static inbound '" + inbound.binding.tag + "' has no valid users");
        }
        prepared.push_back(std::move(inbound));
    }

    return prepared;
}

std::string_view InboundInstallFailureName(InboundInstallFailure failure) noexcept {
    switch (failure) {
        case InboundInstallFailure::None: return "none";
        case InboundInstallFailure::Register: return "register";
        case InboundInstallFailure::TcpListen: return "tcp-listen";
        case InboundInstallFailure::UdpListen: return "udp-listen";
    }
    return "unknown";
}

net::awaitable<PublicationPreparation> PreparePublicationOnWorkers(
    std::span<const std::unique_ptr<Worker>> workers,
    const std::shared_ptr<const Publication>& publication,
    const WorkerPublication& candidate,
    const UserStore::PublishedSnapshot& users,
    const bool& stopping) {
    ThrowIfStopping(stopping);
    std::vector<UserStore::WorkerView> views;
    if (users) {
        views.reserve(workers.size());
        for (size_t i = 0; i < workers.size(); ++i) {
            views.push_back(UserStore::PrepareWorkerView(users));
        }
    }
    PublicationPreparation prepared;
    for (size_t i = 0; i < workers.size(); ++i) {
        ThrowIfStopping(stopping);
        auto& worker = *workers[i];
        auto view = users ? std::move(views[i]) : UserStore::WorkerView{};
        const auto result = co_await worker.PostCall(
            [&worker, &publication, &candidate, view = std::move(view)]() mutable {
                return worker.PreparePublication(publication, candidate, std::move(view));
            });
        if (result.failure != InboundInstallFailure::None) co_return result;
        if (i != 0 && result.quic_families != prepared.quic_families) {
            co_return PublicationPreparation{InboundInstallFailure::UdpListen};
        }
        prepared = result;
    }
    co_return prepared;
}

net::awaitable<void> FinishPublicationOnWorkers(
    net::any_io_executor executor,
    std::span<const std::unique_ptr<Worker>> workers,
    bool commit,
    const bool& stopping) {
    co_await PostToEachWorker(std::move(executor), workers, stopping,
        [commit](Worker& worker, size_t) {
            return worker.PostTask(worker.FinishPublication(commit));
        });
}

}  // namespace app

