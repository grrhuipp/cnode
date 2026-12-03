#pragma once

#include "common/asio_types.hpp"
#include "common/hash.hpp"
#include "infra/runtime_config_types.hpp"
#include "proxy/outbound.hpp"
#include "transport/outbound_target_builder.hpp"
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>
#include <unordered_map>
namespace infra {

struct OutboundSourceConfig;

}  // namespace infra

namespace common {

class AwaitableTaskGroup;

}  // namespace common
namespace app {

class DNSWorker;
struct RelayConfig;

struct OutboundProtocolSettings {
protected:
    ~OutboundProtocolSettings() noexcept = default;
};

template <typename T>
struct TypedOutboundProtocolSettings final : OutboundProtocolSettings {
    explicit TypedOutboundProtocolSettings(T v) : value(std::move(v)) {}
    T value;
};

// Constructs the protocol instance for one Worker: its native reactor and
// resident task group (joined before the Worker's teardown). Dialing goes
// through the owning Handler's OutboundDialer, never through creator state.
struct PreparedOutboundCreator {
    using CreateFn = std::unique_ptr<::proxy::Outbound> (*)(
        std::string_view tag,
        const std::shared_ptr<const OutboundProtocolSettings>& settings,
        ::net::io_context& io_context,
        ::common::AwaitableTaskGroup& tasks);

    std::shared_ptr<const OutboundProtocolSettings> settings;
    CreateFn create_fn = nullptr;

    PreparedOutboundCreator() noexcept = default;
    PreparedOutboundCreator(
        std::shared_ptr<const OutboundProtocolSettings> s,
        CreateFn fn) noexcept
        : settings(std::move(s))
        , create_fn(fn) {}

    [[nodiscard]] explicit operator bool() const noexcept {
        return create_fn != nullptr;
    }

    [[nodiscard]] std::unique_ptr<::proxy::Outbound> operator()(
        std::string_view tag,
        ::net::io_context& io_context,
        ::common::AwaitableTaskGroup& tasks) const {
        return create_fn(tag, settings, io_context, tasks);
    }
};

template <typename State, auto Fn>
[[nodiscard]] PreparedOutboundCreator MakePreparedOutboundCreator(State state) {
    using Decayed = std::decay_t<State>;
    using Holder = TypedOutboundProtocolSettings<Decayed>;
    return PreparedOutboundCreator{
        std::make_shared<const Holder>(std::move(state)),
        +[](std::string_view tag,
            const std::shared_ptr<const OutboundProtocolSettings>& base,
            ::net::io_context& io_context,
            ::common::AwaitableTaskGroup& tasks) -> std::unique_ptr<::proxy::Outbound> {
            const auto* holder = static_cast<const Holder*>(base.get());
            return Fn(tag, std::shared_ptr<const Decayed>(base, &holder->value),
                      io_context, tasks);
        }};
}

// Xray core.OutboundHandlerConfig after preparation: tag, sender settings and
// the protocol constructor. Immutable once published.
struct PreparedOutboundConfig {
    std::string tag;
    std::string protocol;
    transport::OutboundSenderSettings sender;
    PreparedOutboundCreator create;
};
// What a protocol contributes to its Handler: the protocol constructor and the
// sender settings with its stream defaults applied. The top-level sendThrough
// of the source config overrides the protocol's default bind.
struct PreparedOutboundProxy {
    PreparedOutboundCreator create;
    transport::OutboundSenderSettings sender;
};

// Cold-path registration API. Proxyman receives an already normalized
// source config and produces an immutable prepared handler constructor.
void RegisterProxy(
    std::string_view protocol,
    std::optional<PreparedOutboundProxy> (*)(
        const infra::OutboundSourceConfig& config));

[[nodiscard]] std::optional<PreparedOutboundConfig> PrepareOutboundConfig(
    const infra::OutboundSourceConfig& config);

// Prepared configs are runtime invariants. Construction failures throw;
// callers must not continue with a partially installed outbound handler.
// `tasks` must outlive the protocol instance and join everything it starts.
[[nodiscard]] std::unique_ptr<::proxy::Outbound> NewProxy(
    const PreparedOutboundConfig& config,
    ::net::io_context& io_context,
    ::common::AwaitableTaskGroup& tasks);

// ============================================================================
// Handler - Xray app/proxyman/outbound.Handler
//
// One concrete handler per outbound tag per Worker. It owns the prepared
// configuration (sender settings), the tag's OutboundDialer and the protocol
// instance.
// ============================================================================
class OutboundHandler final {
public:
    // The protocol instance and dialer live in the owning Worker (reactor, DNS
    // client and resident task group outlive the handler).
    OutboundHandler(PreparedOutboundConfig config, net::io_context& io_context,
                    app::DNSWorker& dns, std::chrono::seconds dial_timeout,
                    common::AwaitableTaskGroup& tasks);
    ~OutboundHandler();
    OutboundHandler(const OutboundHandler&) = delete;
    OutboundHandler& operator=(const OutboundHandler&) = delete;

    // The caller keeps this handler alive until the returned awaitable completes.
    // Process is final; the protocol can only prepare endpoints for common relay.
    [[nodiscard]] net::awaitable<proxy::OutboundProcessResult> Dispatch(
        common::Context& ctx,
        transport::Link inbound,
        const infra::TimeoutsConfig& timeouts,
        app::StatsShard& stats,
        const app::RelayConfig& relay_config,
        common::MultiBufferBatch&& first_payload);

private:
    // Destroyed in reverse order: the protocol instance before the dialer,
    // the dialer before the sender settings it borrows from config_.
    const PreparedOutboundConfig config_;
    transport::OutboundDialer dialer_;
    std::unique_ptr<::proxy::Outbound> proxy_;
};

// ============================================================================
// HandlerRegistry - Xray app/proxyman/outbound.Manager，每个 Worker 一份
//
// Candidate handlers stay private to the Worker until the publication gate
// selects them. A retired tag is reachable only from its admitted sessions.
// Existing request handles keep their selected outbound alive independently.
// ============================================================================
class OutboundHandlerRegistry final {
public:
    // 任一配置非法、tag 重复或协议构造失败都直接抛出，不留下部分发布。
    OutboundHandlerRegistry(const std::vector<PreparedOutboundConfig>& configurations,
                            net::io_context& io_context, app::DNSWorker& dns,
                            std::chrono::seconds dial_timeout, common::AwaitableTaskGroup& tasks);
    ~OutboundHandlerRegistry();
    OutboundHandlerRegistry(const OutboundHandlerRegistry&) = delete;
    OutboundHandlerRegistry& operator=(const OutboundHandlerRegistry&) = delete;

    [[nodiscard]] std::shared_ptr<OutboundHandler> GetHandler(
        std::string_view tag, bool use_candidate = false,
        std::string_view inbound_tag = {}) const noexcept;

    void Prepare(const PreparedOutboundConfig* configuration, std::string_view previous_tag);
    void Finish(bool commit) noexcept;
    void ReleaseRetired(std::string_view tag) noexcept;

private:
    struct Entry {
        std::shared_ptr<OutboundHandler> handler;
        bool retired = false;
    };
    using HandlerMap = std::unordered_map<
        std::string, Entry, common::TransparentStringHash, common::TransparentStringEq>;

    [[nodiscard]] std::shared_ptr<OutboundHandler> Instantiate(
        const PreparedOutboundConfig& configuration) const;

    net::io_context& io_context_;
    app::DNSWorker& dns_;
    const std::chrono::seconds dial_timeout_;
    common::AwaitableTaskGroup& tasks_;
    HandlerMap handlers_;
    HandlerMap::value_type* replacement_ = nullptr;
    Entry* retiring_ = nullptr;
    std::shared_ptr<OutboundHandler> candidate_;
};

}  // namespace app
