#pragma once

#include "app/inbound_handler.hpp"
#include "app/user_store.hpp"
#include "common/asio_types.hpp"
#include "transport/inbound_listen.hpp"
#include "transport/quic_listener.hpp"
#include <cstdint>
#include <atomic>
#include <chrono>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>


namespace infra {

struct InboundSpec;
struct InboundUserSpec;
struct StaticInboundConfig;

}  // namespace infra
namespace common {
struct DetectRule;
}  // namespace common

namespace app {

class Worker;
struct PreparedOutboundConfig;

// ============================================================================
// PortBinding - 端口绑定描述（Worker 独立监听时传递）
// ============================================================================
struct PortBinding {
    uint16_t    port     = 0;
    std::string protocol;           // "vmess" / "trojan"
    std::string tag;                // inbound tag
    transport::InboundListen listen;
    transport::ListenerCapabilities listeners{};

    [[nodiscard]] transport::EndpointClaim Claim() const noexcept {
        return listeners.Claim(port, listen);
    }
};

// Cold-path result shared by static and panel sources. Every field is
// immutable after preparation; Workers copy only what they install.
struct PreparedInbound {
    PortBinding binding;
    ReceiverSettings receiver;
    BuildRequest build_request;
    std::shared_ptr<const UserSet> users;
};

// The single inbound builder: protocol settings, users, transport security,
// receiver settings and port binding. Throws std::invalid_argument on any
// invalid field; has no UserStore or Worker side effects.
[[nodiscard]] PreparedInbound PrepareInbound(const infra::InboundSpec& spec);

// Rebuilds only the users of an already prepared inbound. Every user must be
// accepted; a partial authentication snapshot is rejected.
[[nodiscard]] std::shared_ptr<const UserSet> PrepareInboundUsers(
    const BuildRequest& request,
    std::span<const infra::InboundUserSpec> users);

// Map every static source (plus the test inbound) to InboundSpec, validate the
// complete set, then prepare each through the shared inbound builder.
// Preparation has no UserStore or Worker side effects.
[[nodiscard]] std::vector<PreparedInbound> PrepareStartupInbounds(
    std::vector<infra::StaticInboundConfig> sources, bool enable_test_mode);


// All candidate resources are ready before the controller releases this gate.
// Workers only read it while transitioning; after finalization their local
// published resources are the sole steady-state read path.
class Publication final : public transport::QuicPublicationGate {
public:
    enum class Decision : uint8_t { Preparing, Committed, RolledBack };

    // 只有控制面写一次终态；Worker 取得决定后即可收尾，不必等这次通知先到。
    [[nodiscard]] Decision Outcome() const noexcept {
        return decision_.load(std::memory_order_acquire);
    }
    [[nodiscard]] bool Committed() const noexcept override {
        return Outcome() == Decision::Committed;
    }
    // Read only after an acquire observation of Committed().
    [[nodiscard]] std::chrono::steady_clock::time_point RetirementDeadline() const noexcept override {
        return retirement_deadline_;
    }
    void Commit(UserStore::PublishedSnapshot users = {}) noexcept {
        if (users) UserStore::CommitSnapshot(std::move(users));
        retirement_deadline_ = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        decision_.store(Decision::Committed, std::memory_order_release);
    }
    void Rollback() noexcept {
        decision_.store(Decision::RolledBack, std::memory_order_release);
    }

private:
    std::atomic<Decision> decision_{Decision::Preparing};
    std::chrono::steady_clock::time_point retirement_deadline_;
};

struct WorkerPublication {
    std::string_view tag;
    std::string_view previous_tag;
    const PreparedInbound* inbound = nullptr;
    const PreparedOutboundConfig* outbound = nullptr;
    std::optional<std::shared_ptr<const std::vector<common::DetectRule>>> rules;
};

enum class InboundInstallFailure : uint8_t {
    None,
    Register,
    TcpListen,
    UdpListen,
};

[[nodiscard]] std::string_view InboundInstallFailureName(InboundInstallFailure failure) noexcept;
struct PublicationPreparation {
    InboundInstallFailure failure = InboundInstallFailure::None;
    uint8_t quic_families = 0;
};


// Inbound binding must preserve Worker order for the SO_REUSEPORT QUIC group.
// The plan, publication and immutable user snapshot outlive every accepted
// operation. A null snapshot leaves all Worker-local user leases untouched.
net::awaitable<PublicationPreparation> PreparePublicationOnWorkers(
    std::span<const std::unique_ptr<Worker>> workers,
    const std::shared_ptr<const Publication>& publication,
    const WorkerPublication& candidate,
    const UserStore::PublishedSnapshot& users,
    const bool& stopping);

// Complete the selected outcome on all Workers, including partial preparations.
// May be retried without affecting the live publication.
net::awaitable<void> FinishPublicationOnWorkers(
    net::any_io_executor executor,
    std::span<const std::unique_ptr<Worker>> workers,
    const Publication& publication,
    const bool& stopping);

}  // namespace app
