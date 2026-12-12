#include "app/prepared_inbound.hpp"

#include "app/worker_batch.hpp"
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
    const auto listeners = RegisteredListeners(spec.protocol);
    if (!listeners) {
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

    if (listeners->datagram != transport::DatagramTransport::Quic) {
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
            .listeners = *listeners,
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
    const auto prepare = [&](Worker& worker, size_t i) {
        auto view = users ? std::move(views[i]) : UserStore::WorkerView{};
        return worker.PostCall([&worker, &publication, &candidate, view = std::move(view)]() mutable {
            return worker.PreparePublication(publication, candidate, std::move(view));
        });
    };
    if (!candidate.inbound ||
        candidate.inbound->binding.listeners.datagram != transport::DatagramTransport::Quic) {
        auto results = co_await PostToEachWorker(
            co_await net::this_coro::executor, workers, stopping, prepare);
        for (const auto& result : results) {
            if (result.failure != InboundInstallFailure::None) co_return result;
        }
        co_return PublicationPreparation{};
    }
    PublicationPreparation prepared;
    for (size_t i = 0; i < workers.size(); ++i) {
        ThrowIfStopping(stopping);
        const auto result = co_await prepare(*workers[i], i);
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
    const Publication& publication,
    const bool& stopping) {
    co_await PostToEachWorker(std::move(executor), workers, stopping,
        [&publication](Worker& worker, size_t) {
            return worker.PostControlCall([&worker, &publication] {
                worker.FinishPublication(publication);
            });
        });
}

}  // namespace app

