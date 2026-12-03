#include "app/worker.hpp"
#include "app/worker_extension.hpp"
#include "app/group_coordinator.hpp"
#include "app/prepared_inbound.hpp"
#include "app/rate_limiter.hpp"
#include "app/request_load.hpp"
#include "app/tcp_probe_listeners.hpp"
#include "transport/quic_listener.hpp"
#include "common/awaitable_task_group.hpp"
#include "app/stats.hpp"
#include "common/allocator.hpp"
#include "common/session.hpp"
#include "common/rule.hpp"
#include "common/ip_address.hpp"
#include "common/hash.hpp"
#include "infra/log.hpp"
#include "app/user_store.hpp"
#include "udp_ingress.hpp"
#include "app/dns.hpp"
#include "transport/datagram_socket.hpp"
#include "transport/tcp_stream.hpp"
#include "transport/async_delay.hpp"
#include "app/router.hpp"
#include "common/defaults.hpp"
#include "common/error.hpp"
#include "app/inbound_handler.hpp"
#include "proxy/inbound.hpp"
#include "app/default_dispatcher.hpp"
#include "app/outbound_handler.hpp"
#include <asio/bind_executor.hpp>
#include <asio/ip/v6_only.hpp>
#include <unordered_map>
#include <sys/socket.h>
#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstring>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <system_error>
#include <asio/as_tuple.hpp>
#include <asio/bind_cancellation_slot.hpp>
#include <asio/cancellation_signal.hpp>
#include <asio/steady_timer.hpp>
#include <asio/post.hpp>
#include <asio/redirect_error.hpp>
#include <asio/co_spawn.hpp>
#include <string>
#include <vector>


namespace app {

namespace {

struct TcpProbeSocket : std::enable_shared_from_this<TcpProbeSocket> {
    explicit TcpProbeSocket(net::io_context& io) : acceptor(io), retry(io) {}

    void Accept() noexcept {
        try {
            acceptor.async_accept([self = shared_from_this()](IoErrorCode error, tcp::socket socket) {
                if (!self->acceptor.is_open() || error == net::error::operation_aborted) return;
                if (!error) {
                    socket.close(error);
                    self->Accept();
                    return;
                }
                self->Retry();
            });
        } catch (const std::exception&) {
            Close();
        }
    }

    void Retry() noexcept {
        try {
            retry.expires_after(std::chrono::milliseconds(100));
            retry.async_wait([self = shared_from_this()](IoErrorCode error) {
                if (!error && self->acceptor.is_open()) self->Accept();
            });
        } catch (const std::exception&) {
            Close();
        }
    }

    void Close() noexcept {
        IoErrorCode ignored;
        acceptor.close(ignored);
        retry.cancel();
    }

    tcp::acceptor acceptor;
    net::steady_timer retry;
};

// 同一监听 tag 的数据报入口成对持有“活跃 + 退役”两个位置（原生 UDP 与 QUIC 两个调用方）。
// 退役入口在其全部原生任务实际结束前保持存活，之后才释放。
template <class Ingress>
struct RetirableIngress {
    std::unique_ptr<Ingress> active;
    std::unique_ptr<Ingress> retiring;

    void RequestStop() noexcept {
        if (active) active->RequestStop();
        if (retiring) retiring->RequestStop();
    }

    net::awaitable<void> AsyncJoin() {
        if (active) co_await active->AsyncJoin();
        if (retiring) co_await retiring->AsyncJoin();
    }

    // 活跃入口移入退役位并立即停止接入；退役位已被占用说明上一次退役未收束。
    void BeginRetire(const char* phase) noexcept {
        if (!active) return;
        if (retiring) common::FailRuntime(phase, "occupied retiring ingress slot");
        retiring = std::move(active);
        retiring->RequestStop();
    }

    // 等待退役入口的全部任务实际结束后释放；join 失败无法安全回收，直接终止进程。
    net::awaitable<void> JoinRetired(const char* phase) {
        if (!retiring) co_return;
        retiring->RequestStop();
        try {
            co_await retiring->AsyncJoin();
        } catch (const std::exception& error) {
            common::FailRuntime(phase, error.what());
        } catch (...) {
            common::FailRuntime(phase, "unknown ingress join failure");
        }
        retiring.reset();
    }
};

}  // namespace

struct TcpProbeListeners::State {
    struct Probe {
        std::string tag;
        tcp::endpoint endpoint;
        std::shared_ptr<TcpProbeSocket> socket;
    };
    net::io_context& io;
    std::vector<Probe> probes;
    std::vector<PortBinding> reservations;
    bool stopping = false;

    static bool Overlaps(const tcp::endpoint& endpoint, const PortBinding& binding) noexcept {
        return endpoint.port() == binding.port &&
            std::ranges::any_of(binding.listen.Candidates(), [&](const auto& address) {
                const auto local = endpoint.address();
                return local.is_v4() == address.is_v4() &&
                    (local == address || local.is_unspecified() || address.is_unspecified());
            });
    }

    void Refresh() {
        if (stopping) return;
        for (auto& probe : probes) {
            if (probe.socket && probe.socket->acceptor.is_open()) continue;
            if (std::ranges::any_of(reservations, [&](const auto& binding) {
                    return Overlaps(probe.endpoint, binding);
                })) continue;

            auto socket = std::make_shared<TcpProbeSocket>(io);
            IoErrorCode error;
            socket->acceptor.open(probe.endpoint.protocol(), error);
            if (!error && probe.endpoint.address().is_v6())
                socket->acceptor.set_option(net::ip::v6_only(true), error);
            if (!error)
                socket->acceptor.set_option(net::socket_base::reuse_address(true), error);
            // Deliberately no SO_REUSEPORT: bind either acquires the endpoint
            // exclusively or loses to the existing TCP listener, even at the same UID.
            if (!error) socket->acceptor.bind(probe.endpoint, error);
            if (!error) socket->acceptor.listen(net::socket_base::max_listen_connections, error);
            if (error) {
                LOG_WARN("TCP probe listener skipped tag={} endpoint={} > {}", probe.tag,
                    common::FormatEndpointForLog(
                        common::AddressText(probe.endpoint.address()).View(), probe.endpoint.port()),
                    error.message());
                continue;
            }
            socket->Accept();
            probe.socket = std::move(socket);
        }
    }
};

TcpProbeListeners::TcpProbeListeners(net::io_context& io)
    : state_(new State{.io = io, .probes = {}, .reservations = {}}) {}

TcpProbeListeners::~TcpProbeListeners() { RequestStop(); }

void TcpProbeListeners::ReserveRequired(const PortBinding& binding) {
    if (state_->stopping || binding.tcp_listener != TcpListenerMode::Required) return;
    state_->reservations.push_back(binding);
    for (auto& probe : state_->probes) {
        if (!probe.socket || !State::Overlaps(probe.endpoint, binding)) continue;
        std::exchange(probe.socket, {})->Close();
    }
}

void TcpProbeListeners::Finish(std::string_view previous_tag, const PortBinding& binding,
                               uint8_t quic_families, bool commit) noexcept {
    if (state_->stopping) return;
    std::erase_if(state_->reservations, [&](const auto& item) { return item.tag == binding.tag; });
    try {
        if (commit) {
            std::erase_if(state_->probes, [&](auto& probe) {
                if (probe.tag != previous_tag && probe.tag != binding.tag) return false;
                if (probe.socket) probe.socket->Close();
                return true;
            });
            if (binding.tcp_listener == TcpListenerMode::AcceptClose) {
                for (const auto& address : binding.listen.Candidates()) {
                    if (quic_families & (address.is_v4() ? 1 : 2))
                        state_->probes.push_back({binding.tag, tcp::endpoint(address, binding.port), {}});
                }
            }
        }
        state_->Refresh();
    } catch (const std::exception& error) {
        try { LOG_WARN("TCP probe listener skipped tag={} > {}", binding.tag, error.what()); }
        catch (const std::bad_alloc&) {} // An optional probe cannot fail an already committed listener.
    }
}

void TcpProbeListeners::RequestStop() noexcept {
    if (std::exchange(state_->stopping, true)) return;
    for (auto& probe : state_->probes) {
        if (probe.socket) probe.socket->Close();
    }
    state_->probes.clear();
    state_->reservations.clear();
}

}  // namespace app

struct app::Worker::ListenerSlot {
    struct SocketBinding {
        uint16_t port;
        transport::InboundListen listen;
        [[nodiscard]] bool UsesSameSocket(const app::PortBinding& candidate) const noexcept {
            return port == candidate.port && listen == candidate.listen;
        }
    };
    // Registry owns active slots; listener frames lease retired slots until
    // their native close completions finish. No per-request slot leases.
    std::shared_ptr<app::InboundHandler> handler;
    app::DatagramSessionEnvironment datagram_environment;
    app::DatagramSessionEnvironment staged_environment;
    app::DatagramSessionEnvironment old_udp_environment;
    app::UserStore::WorkerView old_udp_users;
    const app::Publication* publication = nullptr;
    bool tcp_enabled = true;
    bool udp_enabled = true;
    bool staged_tcp = false;
    bool staged_udp = false;
    uint8_t quic_families = 0;
    std::optional<net::steady_timer> retirement;

    [[nodiscard]] bool Committed() const noexcept {
        return publication && publication->Committed();
    }
    [[nodiscard]] std::shared_ptr<app::InboundHandler> TcpHandler() const noexcept {
        if (!Committed()) return tcp_enabled ? handler : nullptr;
        if (!staged_tcp) return nullptr;
        return staged_environment.handler ? staged_environment.handler : handler;
    }
    std::vector<std::shared_ptr<tcp::acceptor>> tcp_acceptors;
    RetirableIngress<app::UdpIngress> udp;
    RetirableIngress<transport::QuicListener> quic;
    std::optional<SocketBinding> tcp_binding;
    std::optional<SocketBinding> udp_binding;

    void CloseTcpAcceptors() noexcept {
        auto acceptors = std::move(tcp_acceptors);
        tcp_acceptors.clear();
        for (auto& acceptor : acceptors) {
            if (!acceptor) continue;
            IoErrorCode ec;
            acceptor->close(ec);
        }
    }
};

struct app::Worker::ListenerState {
    using SlotPtr = std::shared_ptr<ListenerSlot>;
    using ListenerSlotMap = std::unordered_map<
        std::string, SlotPtr, common::TransparentStringHash, common::TransparentStringEq>;

    ListenerSlotMap listener_slots;
    struct PreparedListener {
        SlotPtr previous;
        ListenerSlotMap::node_type candidate;
        std::string previous_tag;
        bool had_tcp = false;
        bool had_udp = false;
        bool had_quic = false;
        bool tcp = false;
        bool udp = false;
        bool quic = false;
    };
    std::optional<PreparedListener> prepared;
    std::vector<SlotPtr> retired;
    size_t retirement_tasks = 0;
    uint64_t udp_resource_drops = 0;
    size_t udp_receive_loops = 0;
    size_t tcp_tasks = 0;
    bool stopping = false;
    struct TaskCancellation final : common::CancellationSubscription {
        explicit TaskCancellation(ListenerState& state) : owner(state), next(state.tasks) {
            if (next) next->previous = this;
            state.tasks = this;
        }
        ~TaskCancellation() {
            Unsubscribe();
            if (previous) previous->next = next;
            else owner.tasks = next;
            if (next) next->previous = previous;
        }
        ListenerState& owner;
        TaskCancellation* previous = nullptr;
        TaskCancellation* next = nullptr;
        net::cancellation_signal signal;
        transport::TcpStream* stream = nullptr;
    private:
        void OnCancellation(common::Cancellation cancellation) noexcept override {
            if (cancellation.terminal) stream = nullptr;
            else if (stream) Resubscribe(stream->Cancellation());
        }
    };
    TaskCancellation* tasks = nullptr;
    net::steady_timer changed;
    explicit ListenerState(net::io_context& io)
        : changed(io, std::chrono::steady_clock::time_point::max()) {}
    void NotifyCompletion() { changed.cancel(); }
    void Spawn(app::Worker& worker, net::awaitable<void> task, bool listener,
               std::unique_ptr<TaskCancellation> registration) {
        auto cancel_slot = registration->signal.slot();
        ++tcp_tasks;
        try {
            net::co_spawn(worker.io_context_,
                std::move(task),
                net::bind_cancellation_slot(cancel_slot,
                    [this, &worker, listener, registration = std::move(registration)](
                        std::exception_ptr error) mutable {
                        registration.reset();
                        --tcp_tasks;
                        NotifyCompletion();
                        if (!error) return;
                        try { std::rethrow_exception(error); }
                        catch (const IoSystemError& failure) {
                            if (failure.code() == net::error::operation_aborted ||
                                (!listener && failure.code() == net::error::eof)) return;
                        } catch (...) {}
                        if (listener) worker.ReportFailure(error);
                        else {
                            try {
                                try { std::rethrow_exception(error); }
                                catch (const std::exception& failure) {
                                    LOG_ERROR("TCP task failed worker={} > {}", worker.id_, failure.what());
                                } catch (...) {
                                    LOG_ERROR("TCP task failed worker={} > unknown error", worker.id_);
                                }
                            } catch (...) {} // Reporting must not fail completion under memory pressure.
                        }
                    }));
        } catch (...) {
            --tcp_tasks;
            throw;
        }
    }

    [[nodiscard]] bool StartListening(app::Worker& worker, const app::PortBinding& binding,
                                      const SlotPtr& slot);
    [[nodiscard]] bool StartUdpListening(
        app::Worker& worker,
        const app::PortBinding& binding,
        std::unique_ptr<proxy::PacketInbound> handler,
        const SlotPtr& slot);
    [[nodiscard]] bool StartQuicListening(app::Worker& worker,
        const app::PortBinding& binding, const SlotPtr& slot);
    enum class DatagramRetirement { ReplacedEndpoint, RemovedTransport, ReplacedHandler };
    void DrainDatagramSlot(app::Worker& worker, const SlotPtr& slot,
                           std::chrono::steady_clock::time_point deadline, DatagramRetirement mode);
    net::awaitable<void> JoinDatagramRetirement(SlotPtr slot, DatagramRetirement mode);

    net::awaitable<void> AcceptLoop(
        app::Worker& worker,
        std::string tag,
        std::shared_ptr<tcp::acceptor> acceptor,
        SlotPtr slot);

    static net::awaitable<void> ProcessReceivedConnection(
        app::Worker& worker,
        std::shared_ptr<app::InboundHandler> inbound_handler,
        TaskCancellation& registration,
        tcp::socket socket, tcp::endpoint remote_ep);

    net::awaitable<void> UdpReceiveLoop(
        app::Worker& worker,
        app::UdpIngress::SocketPtr sock,
        app::UdpIngress::SocketStatePtr socket_state,
        SlotPtr listener_slot,
        app::UdpIngress* expected_ingress);

private:
    [[nodiscard]] bool HasBindingConflict(
        const app::Worker& worker,
        const app::PortBinding& binding,
        bool tcp,
        const ListenerSlot* same = nullptr) const;
    [[nodiscard]] static bool OpenAndBindUdpSocket(
        const app::Worker& worker,
        std::string_view listener_kind,
        udp::socket& socket,
        const net::ip::address& address,
        std::string_view listen_addr,
        uint16_t port,
        bool dual_stack);
};

// 冷路径变更槽位守卫：同一时刻只允许一个冷变更，结束时唤醒等待排空的观察者。
class app::Worker::ColdMutation {
public:
    ColdMutation(bool& active, ListenerState& listeners)
        : active_(active), listeners_(listeners) {
        if (active_) {
            throw std::system_error(
                std::make_error_code(std::errc::device_or_resource_busy),
                "Worker cold mutation busy");
        }
        active_ = true;
    }
    ~ColdMutation() {
        active_ = false;
        listeners_.NotifyCompletion();
    }
    ColdMutation(const ColdMutation&) = delete;
    ColdMutation& operator=(const ColdMutation&) = delete;

private:
    bool& active_;
    ListenerState& listeners_;
};

// Worker-owned listeners, configuration publication and admission ledgers.
// Every TCP, QUIC and native UDP request dispatches within its session domain.
struct app::Worker::RuntimeState {
    RuntimeState(net::io_context& io_context,
                 const app::WorkerRuntimeConfig& runtime_config,
                 app::StatsShard& stats_ref,
                 app::DNSWorker& dns_worker)
        : io_context(io_context)
        , startup_config(std::make_unique<app::WorkerRuntimeConfig>(runtime_config))
        , timeouts(runtime_config.timeouts)
        , initial_user_view(app::UserStore::PrepareWorkerView(
              app::UserStore::CaptureSnapshot()))
        , stats(stats_ref)
        , request_load(runtime_config.pressure_threshold,
                       runtime_config.pressure_idle_timeout,
                       &stats_ref.active_load_connections)
        , dns(dns_worker)
        , listener_state(std::make_unique<ListenerState>(io_context))
        {}

    ~RuntimeState() {
        transport::DatagramSocket::UnbindActiveCountMirror(&stats.udp_sockets);
        if (udp_association_reclaimer) udp_association_reclaimer->Stop();
    }

    void Start(app::Worker& worker);

    net::io_context& io_context;
    // Prepared control-plane data is consumed once, never retained by requests
    // or copied to mirror the manager's live handler set.
    std::unique_ptr<const app::WorkerRuntimeConfig> startup_config;
    const infra::TimeoutsConfig timeouts;
    app::UserStore::WorkerView initial_user_view;
    std::shared_ptr<const app::Publication> publication;
    bool users_staged = false;
    app::StatsShard& stats;
    app::RequestLoadState request_load;
    app::DNSWorker& dns;
    std::unique_ptr<common::ResidentTaskGroup> outbound_tasks;
    std::unique_ptr<app::OutboundHandlerRegistry> outbound_handlers;
    std::unique_ptr<app::DefaultDispatcher> dispatcher;

    // Constructed on this Worker's executor; outlives managers, retired
    // listeners and their request guards. Runtime teardown stays on that thread.
    std::shared_ptr<app::ConnectionLimiter> connection_limiter;
    std::optional<UserOnlineTracker> online_users;
    std::optional<app::AdmissionEnvironment> admission;

    // Declared before the row owners: Stop precedes their teardown, but the
    // reclaimer remains alive while all map-owned hooks are unlinked.
    std::unique_ptr<app::UdpAssociationReclaimer> udp_association_reclaimer;
    app::UdpResourceBudget udp_resource_budget;
    std::unique_ptr<ListenerState> listener_state;
    std::unique_ptr<app::InboundHandlerRegistry> inbound_handlers;
    std::unique_ptr<app::SessionTrackingState> session_tracking;
    std::shared_ptr<const app::Router> router;
    std::unique_ptr<common::DetectRulePolicy> detect_rule_policy;
    bool started = false;
    bool cold_mutation_active = false;
};

namespace app {

namespace {

constexpr auto kAcceptErrorBackoff = std::chrono::milliseconds(5);
constexpr auto kAcceptResourceBackoff = std::chrono::milliseconds(100);

std::string BuildListenerKey(std::string_view tag, std::string_view listen, uint16_t port) {
    std::string key;
    key.reserve(tag.size() + listen.size() + 12);
    key.append(tag);
    key.push_back('|');
    key.append(listen);
    key.push_back('|');
    char port_text[5];
    const auto [end, error] = std::to_chars(port_text, port_text + sizeof(port_text), port);
    (void)error;
    key.append(port_text, end);
    return key;
}
}  // namespace

// ============================================================================
// Worker 构造 / 析构
// ============================================================================

Worker::Worker(uint32_t id, net::io_context& io_context,
               const WorkerRuntimeConfig& runtime_config, StatsShard& stats,
               app::DNSWorker& dns_worker,
               std::shared_ptr<GroupCoordinator> coordinator)
    : id_(id)
    , io_context_(io_context)
    , runtime_(std::make_unique<RuntimeState>(
          io_context, runtime_config, stats, dns_worker))
    , mailbox_(std::make_unique<WorkerMailbox>(
          runtime_->io_context,
          common::kWorkerMailboxCapacity))
    , group_coordinator_(std::move(coordinator)) {
    if (!group_coordinator_)
        throw std::invalid_argument("Worker requires a group coordinator");
    group_coordinator_->RegisterWorker();
    runtime_->connection_limiter = ConnectionLimiter::Acquire(RateLimitConfig{
        .max_connections = runtime_config.limits.max_connections,
        .max_conn_per_ip = runtime_config.limits.max_connections_per_ip,
        .ip_ban = runtime_config.limits.ip_ban,
    }, group_coordinator_);
}

Worker::~Worker() = default;

void Worker::StartRuntime() {
    if (stop_requested_.load(std::memory_order_acquire))
        throw IoSystemError(net::error::operation_aborted);
    transport::DatagramSocket::BindActiveCountMirror(&runtime_->stats.udp_sockets);
    runtime_->Start(*this);
    if (runtime_->initial_user_view) {
        UserStore::InstallWorkerView(
            std::move(runtime_->initial_user_view));
    }
}

void Worker::SetFailureHandler(void* context, FailureHandler handler) noexcept {
    failure_context_ = context;
    failure_handler_ = handler;
}

void Worker::ThrowIfStopping() const {
    if (stop_requested_.load(std::memory_order_acquire) ||
        drain_requested_.load(std::memory_order_relaxed) ||
        !runtime_ || runtime_->listener_state->stopping)
        throw IoSystemError(net::error::operation_aborted);
}

Worker::ColdMutation Worker::BeginColdMutation() {
    ThrowIfStopping();
    return ColdMutation(runtime_->cold_mutation_active, *runtime_->listener_state);
}

void Worker::RunEventLoop() noexcept {
    const infra::Log::WorkerAccessScope access_log(id_);
    for (;;) {
        try {
            io_context_.run();
            if (!runtime_) return;
            ReportFailure(std::make_exception_ptr(
                std::runtime_error("worker event loop returned with live runtime")));
            io_context_.restart();
        } catch (...) {
            ReportFailure(std::current_exception());
        }
    }
}

void Worker::ReportFailure(std::exception_ptr error) noexcept {
    RequestDrain();
    if (failure_handler_) failure_handler_(failure_context_, std::move(error));
    else common::FailRuntime("worker-failure", "no runtime failure owner");
}

void Worker::RequestDrain() noexcept {
    if (drain_requested_.exchange(true, std::memory_order_acq_rel)) return;
    try {
        net::post(io_context_, [this] {
            BeginStopOnWorker();
            if (runtime_) runtime_->listener_state->NotifyCompletion();
        });
    } catch (...) {
        common::FailRuntime("worker-drain", "cannot post reserved lifecycle notification");
    }
}

net::awaitable<void> Worker::DrainRuntimeTask() {
    co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
    if (!runtime_) co_return;
    BeginStopOnWorker();
    auto& listeners = *runtime_->listener_state;
    while (runtime_->cold_mutation_active) {
        IoErrorCode ec;
        co_await listeners.changed.async_wait(net::redirect_error(net::use_awaitable, ec));
    }
    while (listeners.retirement_tasks) {
        IoErrorCode ec;
        co_await listeners.changed.async_wait(net::redirect_error(net::use_awaitable, ec));
    }
    std::vector<ListenerState::SlotPtr> slots;
    slots.reserve(listeners.listener_slots.size());
    for (auto& [tag, slot] : listeners.listener_slots) {
        (void)tag;
        if (slot) slots.push_back(slot);
    }
    if (listeners.prepared && listeners.prepared->candidate &&
        listeners.prepared->candidate.mapped() != listeners.prepared->previous)
        slots.push_back(listeners.prepared->candidate.mapped());
    for (const auto& slot : slots) {
        co_await slot->udp.AsyncJoin();
        co_await slot->quic.AsyncJoin();
    }
    while (listeners.tcp_tasks || listeners.udp_receive_loops) {
        IoErrorCode ec;
        co_await listeners.changed.async_wait(net::redirect_error(net::use_awaitable, ec));
    }
    // Drain cross-Worker extension sessions (e.g. XUDP flows outliving parents).
    co_await JoinWorkerExtensionSessions(io_context_);
}

net::awaitable<void> Worker::AsyncDrain() {
    co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
    co_await net::co_spawn(io_context_, DrainRuntimeTask(), net::use_awaitable);
}

void Worker::RequestStop() noexcept {
    if (stop_requested_.exchange(true, std::memory_order_acq_rel)) return;
    mailbox_->CloseAdmission();
    try {
        net::post(io_context_, [this] {
            stop_notification_delivered_ = true;
            BeginStopOnWorker();
            if (runtime_) runtime_->listener_state->NotifyCompletion();
        });
    } catch (...) {
        common::FailRuntime("worker-stop", "cannot post reserved lifecycle notification");
    }
}

void Worker::BeginStopOnWorker() noexcept {
    if (!runtime_) return;
    auto& listeners = *runtime_->listener_state;
    if (listeners.stopping) return;
    listeners.stopping = true;
    const auto stop_slot = [](const ListenerState::SlotPtr& slot) {
        slot->CloseTcpAcceptors();
        slot->udp.RequestStop();
        slot->quic.RequestStop();
        if (slot->retirement) slot->retirement->cancel();
    };
    for (const auto& [tag, slot] : listeners.listener_slots) stop_slot(slot);
    for (const auto& slot : listeners.retired) stop_slot(slot);
    if (listeners.prepared && listeners.prepared->candidate)
        stop_slot(listeners.prepared->candidate.mapped());
    for (auto* task = listeners.tasks; task; task = task->next) {
        if (task->stream) task->stream->Cancel();
        task->signal.emit(net::cancellation_type::all);
    }
    StopWorkerExtensionSessions(io_context_);
}

net::awaitable<void> Worker::StopRuntimeTask() {
    co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
    if (!runtime_) co_return;
    BeginStopOnWorker();
    while (!stop_notification_delivered_) {
        IoErrorCode ec;
        co_await runtime_->listener_state->changed.async_wait(
            net::redirect_error(net::use_awaitable, ec));
    }
    // Cold mutation frames may hold slot references across UDP retirement.
    // They must finish before traversing or destroying those stable slots.
    co_await mailbox_->AsyncJoinAccepted();
    co_await DrainRuntimeTask();
    runtime_->outbound_handlers.reset();
    if (runtime_->outbound_tasks) {
        runtime_->outbound_tasks->Cancel();
        co_await runtime_->outbound_tasks->AsyncJoin();
    }
    // Every connection and listener of this Worker has ended; stop registered
    // cross-Worker extension meshes and join their residual tasks.
    StopWorkerExtensionMeshes(io_context_);
    co_await JoinWorkerExtensionTasks(io_context_);
    co_await transport::TimeoutScheduler::AsyncReleaseForIoContext(io_context_);
    UserStore::ClearWorkerView();
    runtime_.reset();
    group_coordinator_.reset();
}

net::awaitable<void> Worker::AsyncJoin() {
    if (joined_) co_return;
    RequestStop();
    co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
    co_await net::co_spawn(io_context_, StopRuntimeTask(), net::use_awaitable);
    joined_ = true;
}

// ============================================================================
// 初始化
// ============================================================================

void Worker::RuntimeState::Start(Worker& worker) {
    if (started) {
        return;
    }

    auto& scheduler = transport::TimeoutScheduler::ForIoContext(io_context);
    udp_association_reclaimer =
        std::make_unique<app::UdpAssociationReclaimer>(
            scheduler, &worker,
            +[](void* ctx, std::exception_ptr error) {
                static_cast<Worker*>(ctx)->ReportFailure(std::move(error));
            });
    session_tracking = std::make_unique<app::SessionTrackingState>();
    detect_rule_policy = std::make_unique<common::DetectRulePolicy>();
    const auto* config = startup_config.get();
    if (!connection_limiter) {
        connection_limiter = ConnectionLimiter::Acquire(RateLimitConfig{
            .max_connections = config->limits.max_connections,
            .max_conn_per_ip = config->limits.max_connections_per_ip,
            .ip_ban = config->limits.ip_ban,
        }, worker.group_coordinator_);
    }
    online_users.emplace(*worker.group_coordinator_);
    admission.emplace(*worker.group_coordinator_, *connection_limiter, *online_users, stats);
    inbound_handlers = std::make_unique<InboundHandlerRegistry>(*admission);
    router = config->router
        ? config->router
        : std::make_shared<const app::Router>(infra::RoutingConfig{}, nullptr);
    LOG_DEBUG("router initialized worker={} rules={}",
              worker.id_, router->RuleCount());
    outbound_tasks = std::make_unique<common::ResidentTaskGroup>(io_context.get_executor());
    outbound_handlers = std::make_unique<OutboundHandlerRegistry>(
        config->outbounds, io_context, dns, timeouts.DialTimeout(), *outbound_tasks);
    dispatcher = std::make_unique<app::DefaultDispatcher>(
        *router, *outbound_handlers, *detect_rule_policy,
        *session_tracking, dns, request_load);
    started = true;
    startup_config.reset();
}

// ============================================================================
// SO_REUSEPORT 监听管理（仅在 Worker io_context 上调用）
// ============================================================================

bool Worker::ListenerState::HasBindingConflict(
    const Worker& worker,
    const PortBinding& binding,
    bool tcp,
    const ListenerSlot* same) const {
    const auto overlaps = [&](const SlotPtr& slot) {
        if (slot.get() == same) return false;
        const auto& existing = tcp ? slot->tcp_binding : slot->udp_binding;
        return existing && existing->port == binding.port &&
            existing->listen.Overlaps(binding.listen);
    };
    for (const auto& [tag, slot] : listener_slots) {
        if (!overlaps(slot)) continue;
        LOG_ERROR("{} listener conflict worker={} tag={} owner={} port={}",
                  tcp ? "TCP" : "UDP", worker.id_, binding.tag, tag, binding.port);
        return true;
    }
    return std::ranges::any_of(retired, overlaps);
}

bool Worker::ListenerState::OpenAndBindUdpSocket(
    const Worker& worker,
    std::string_view listener_kind,
    udp::socket& socket,
    const net::ip::address& address,
    std::string_view listen_addr,
    uint16_t port,
    bool dual_stack) {
    const udp::endpoint endpoint(address, port);
    IoErrorCode error;
    std::string_view operation = "open";
    socket.open(endpoint.protocol(), error);
    if (!error && address.is_v6()) {
        operation = "set IPV6_V6ONLY";
        socket.set_option(net::ip::v6_only(true), error);
    }
    if (!error) {
        operation = "set SO_REUSEADDR";
        socket.set_option(net::socket_base::reuse_address(true), error);
    }
    if (!error) {
        operation = "SO_REUSEPORT";
        int optval = 1;
        if (::setsockopt(socket.native_handle(), SOL_SOCKET, SO_REUSEPORT,
                         &optval, sizeof(optval)) < 0) {
            error = IoErrorCode(errno, std::system_category());
        }
    }
    if (!error) {
        // The OOM path must consume a datagram without allocating another
        // async operation. Asio's synchronous receive requires user-level
        // nonblocking mode, not merely native_non_blocking.
        operation = "set nonblocking";
        socket.non_blocking(true, error);
    }
    if (!error) {
        operation = "bind";
        socket.bind(endpoint, error);
    }
    if (!error) {
        // Every client of the listener shares this kernel queue; the
        // default holds under a hundred full-size packets. Best effort:
        // the kernel caps it at net.core.rmem_max / net.core.wmem_max.
        constexpr int kListenerSocketBuffer = 4 * 1024 * 1024;
        IoErrorCode ignored;
        socket.set_option(net::socket_base::receive_buffer_size(kListenerSocketBuffer), ignored);
        ignored.clear();
        socket.set_option(net::socket_base::send_buffer_size(kListenerSocketBuffer), ignored);
    }
    if (!error) {
        return true;
    }
    if (dual_stack) {
        LOG_WARN("{} listener operation failed worker={} operation={} endpoint={} > {}; continuing dual-stack bind",
                 listener_kind, worker.id_, operation,
                 common::FormatEndpointForLog(listen_addr, port),
                 error.message());
    } else {
        LOG_ERROR("{} listener operation failed worker={} operation={} endpoint={} > {}",
                  listener_kind, worker.id_, operation,
                  common::FormatEndpointForLog(listen_addr, port),
                  error.message());
    }
    return false;
}

bool Worker::ListenerState::StartListening(
    Worker& worker, const PortBinding& binding, const SlotPtr& slot) {
    if (HasBindingConflict(worker, binding, true, slot.get())) return false;

    ListenerSlot::SocketBinding committed_binding{binding.port, binding.listen};
    struct PreparedListener {
        std::string key;
        std::shared_ptr<tcp::acceptor> acceptor;
    };
    std::vector<PreparedListener> prepared_listeners;

    const auto listen_candidates = binding.listen.Candidates();
    prepared_listeners.reserve(listen_candidates.size());
    size_t bound_count = 0;

    for (const auto& addr : listen_candidates) {
        const common::AddressText listen_text(addr);
        const auto listen_addr = listen_text.View();
        IoErrorCode ec;

        tcp::endpoint ep(addr, binding.port);
        auto listener_key = BuildListenerKey(binding.tag, listen_addr, binding.port);
        auto candidate_acceptor = std::make_shared<tcp::acceptor>(worker.runtime_->io_context);

        auto fail_candidate = [&](std::string_view op, std::string_view msg) -> bool {
            IoErrorCode close_ec;
            candidate_acceptor->close(close_ec);
            if (listen_candidates.size() > 1) {
                LOG_WARN("TCP listener operation failed worker={} operation={} endpoint={} > {}; continuing dual-stack bind",
                         worker.id_,
                         op,
                         common::FormatEndpointForLog(listen_addr, binding.port),
                         msg);
                return true;
            }
            LOG_ERROR("TCP listener operation failed worker={} operation={} endpoint={} > {}",
                      worker.id_, op,
                      common::FormatEndpointForLog(listen_addr, binding.port),
                      msg);
            return false;
        };

        candidate_acceptor->open(ep.protocol(), ec);
        if (ec) {
            if (fail_candidate("open", ec.message())) continue;
            break;
        }

        if (addr.is_v6()) {
            candidate_acceptor->set_option(net::ip::v6_only(true), ec);
            if (ec) {
                if (fail_candidate("set IPV6_V6ONLY", ec.message())) continue;
                break;
            }
        }

        candidate_acceptor->set_option(net::socket_base::reuse_address(true), ec);
        if (ec) {
            if (fail_candidate("set SO_REUSEADDR", ec.message())) continue;
            break;
        }

        // SO_REUSEPORT：每 Worker 独立 accept，内核负责负载均衡。
        int optval = 1;
        if (::setsockopt(candidate_acceptor->native_handle(), SOL_SOCKET, SO_REUSEPORT,
                         &optval, sizeof(optval)) < 0) {
            if (fail_candidate("SO_REUSEPORT", strerror(errno))) continue;
            break;
        }

        candidate_acceptor->bind(ep, ec);
        if (ec) {
            if (fail_candidate("bind", ec.message())) continue;
            break;
        }

        candidate_acceptor->listen(net::socket_base::max_listen_connections, ec);
        if (ec) {
            if (fail_candidate("listen", ec.message())) continue;
            break;
        }

        prepared_listeners.push_back({std::move(listener_key), std::move(candidate_acceptor)});
        ++bound_count;
    }

    if (bound_count == 0) {
        LOG_ERROR("no TCP listener bound worker={} tag={} protocol={}",
                  worker.id_, binding.tag, binding.protocol);
        return false;
    }

    auto& listener_slot = *slot;
    listener_slot.tcp_acceptors.reserve(prepared_listeners.size());
    for (const auto& prepared : prepared_listeners) {
        listener_slot.tcp_acceptors.push_back(prepared.acceptor);
    }
    listener_slot.tcp_binding = std::move(committed_binding);

    for (auto& prepared : prepared_listeners) {
        const auto& listener_key = prepared.key;
        auto registration = std::make_unique<TaskCancellation>(*this);
        Spawn(worker, AcceptLoop(worker,
                                 std::string(binding.tag),
                                 std::move(prepared.acceptor), slot),
              true, std::move(registration));

        LOG_DEBUG("TCP listener ready worker={} key={} tag={} protocol={} accept=SO_REUSEPORT",
                  worker.id_, listener_key, binding.tag, binding.protocol);
    }
    return true;
}

// ============================================================================
// AcceptLoop — 每个 TCP socket 一个协程，运行在 Worker io_context 上
// ============================================================================

[[gnu::noinline]] net::awaitable<void> SleepAcceptBackoff(
    net::io_context& io, std::chrono::milliseconds backoff) {
    transport::AsyncDelay sleep(io);
    co_await sleep.WaitFor(backoff);
}

net::awaitable<void> Worker::ListenerState::AcceptLoop(
    Worker& worker,
    std::string tag,
    std::shared_ptr<tcp::acceptor> acceptor,
    SlotPtr slot) {
    const auto owns_acceptor = [&]() noexcept {
        return !stopping && acceptor && acceptor->is_open() && slot &&
            std::find(slot->tcp_acceptors.begin(), slot->tcp_acceptors.end(), acceptor) !=
                slot->tcp_acceptors.end();
    };
    while (owns_acceptor()) {

        auto [ec, socket] = co_await acceptor->async_accept(
            net::as_tuple(net::use_awaitable));

        if (!owns_acceptor()) co_return;

        if (ec == io_error::operation_aborted) co_return;
        if (ec) {
            LOG_WARN("TCP accept failed worker={} tag={} > {}", worker.id_, tag, ec.message());
            const auto backoff = common::MapAsioError(ec) == common::ErrorCode::RESOURCE_EXHAUSTED
                ? kAcceptResourceBackoff
                : kAcceptErrorBackoff;
            co_await SleepAcceptBackoff(worker.runtime_->io_context, backoff);
            continue;
        }

        auto inbound_handler = slot->TcpHandler();
        if (!inbound_handler) continue; // Candidate/retiring endpoint is not admitting.

        // A peer that reset before getpeername has no attributable source;
        // per-IP limits and logs must never key it as 0.0.0.0.
        IoErrorCode ep_ec;
        const auto remote_ep = socket.remote_endpoint(ep_ec);
        if (ep_ec) {
            socket.close(ep_ec);
            continue;
        }

        auto registration = std::make_unique<TaskCancellation>(*this);
        auto* registration_ptr = registration.get();
        Spawn(worker,
            ProcessReceivedConnection(
                worker, std::move(inbound_handler), *registration_ptr,
                std::move(socket), remote_ep),
            false, std::move(registration));
    }
}

// ============================================================================
// ProcessReceivedConnection — per-connection 协程
// ============================================================================

net::awaitable<void> Worker::ListenerState::ProcessReceivedConnection(
    Worker& worker,
    std::shared_ptr<InboundHandler> inbound_handler,
    TaskCancellation& registration,
    tcp::socket socket,
    tcp::endpoint remote_ep) {
    app::RequestLoadState::PhysicalConnectionScope physical(worker.runtime_->request_load);
    const auto& listener = inbound_handler->ReceiverSettings();
    auto tcp_stream = std::make_unique<transport::TcpStream>(std::move(socket));
    registration.stream = tcp_stream.get();
    registration.Resubscribe(tcp_stream->Cancellation());
    common::Context ctx;
    ctx.conn_id = common::NewID(worker.id_);
    ctx.worker_id = worker.id_;
    ctx.inbound.tag = listener.inbound_tag;
    if (const auto* route_tags = listener.RouteInboundTags()) {
        ctx.inbound.tags.reserve(route_tags->size());
        for (const auto& tag : *route_tags) ctx.inbound.tags.emplace_back(tag);
    }
    if (const auto local_ep = tcp_stream->LocalEndpoint();
        local_ep && !local_ep->address().is_unspecified()) {
        const auto local_addr = common::NormalizeAddress(local_ep->address());
        ctx.inbound.local_endpoint = tcp::endpoint(local_addr, local_ep->port());
    }
    const auto normalized_remote = common::NormalizeAddress(remote_ep.address());
    ctx.inbound.source_addr = normalized_remote;
    ctx.inbound.source_ip = common::AddressText(normalized_remote).View();
    ctx.inbound.source_port = remote_ep.port();
    LOG_CONN_DEBUG(ctx, "accepted TCP worker={} source={}:{}",
                   worker.id_, ctx.inbound.source_ip, ctx.inbound.source_port);
    co_await inbound_handler->ProcessAcceptedTCP(
        worker.io_context_, *worker.runtime_->dispatcher,
        worker.runtime_->stats, worker.runtime_->request_load,
        worker.runtime_->timeouts, std::move(tcp_stream), ctx,
        &worker.runtime_->dns);
}

// ============================================================================
// 冷路径控制面（主线程经 mailbox 投递到 Worker 线程执行）
// ============================================================================

InboundInstallFailure Worker::PrepareInboundPublication(
    const PreparedInbound& inbound, std::string_view previous_tag, const Publication& publication) {
    auto mutation = BeginColdMutation();
    auto& listeners = *runtime_->listener_state;
    if (listeners.prepared) throw std::logic_error("inbound publication already prepared");
    const auto& binding = inbound.binding;
    const auto previous_it = listeners.listener_slots.find(previous_tag);
    const auto occupied = listeners.listener_slots.find(binding.tag);
    if (occupied != listeners.listener_slots.end() && occupied != previous_it)
        return InboundInstallFailure::Register;
    ListenerState::SlotPtr previous = previous_it == listeners.listener_slots.end()
        ? nullptr : previous_it->second;
    if ((previous && previous->retirement) ||
        std::ranges::any_of(listeners.retired, [&](const auto& slot) {
            return slot->handler->ReceiverSettings().accounting_key == inbound.receiver.accounting_key;
        }))
        return InboundInstallFailure::Register;

    auto handler = runtime_->inbound_handlers->NewHandler(inbound.build_request);
    if (!handler) return InboundInstallFailure::Register;
    auto candidate_handler = std::make_shared<InboundHandler>(
        inbound.receiver, std::move(handler), *runtime_->admission);
    auto environment = DatagramSessionEnvironment{
        .timeouts = runtime_->timeouts,
        .dispatcher = runtime_->dispatcher.get(),
        .admission = &*runtime_->admission,
        .request_load = &runtime_->request_load,
        .handler = candidate_handler,
        .prepared = std::make_shared<const BuildRequest>(inbound.build_request),
    };
    const bool tcp = binding.tcp_listener == TcpListenerMode::Required;
    const bool quic = RegisteredDatagramTransport(inbound.build_request.protocol) ==
        DatagramTransport::Quic;
    DatagramHandlerBuildResult datagram;
    if (!quic) {
        datagram = runtime_->inbound_handlers->NewDatagramHandler(inbound.build_request);
        if (datagram.status == DatagramHandlerBuildStatus::Failed)
            return InboundInstallFailure::UdpListen;
    }
    const bool udp = datagram.status == DatagramHandlerBuildStatus::Ready;

    const bool same_socket = previous &&
        ((previous->tcp_binding && previous->tcp_binding->UsesSameSocket(binding)) ||
         (previous->udp_binding && previous->udp_binding->UsesSameSocket(binding)));
    if (same_socket && ((quic && previous->udp.active) || (udp && previous->quic.active)))
        return InboundInstallFailure::UdpListen; // A live UDP group cannot switch transport.
    const auto slot = same_socket ? previous : std::make_shared<ListenerSlot>();

    // Allocate the registry node and space for any retired endpoint before
    // opening a new listener or altering the old admission gate.
    ListenerState::ListenerSlotMap nodes;
    nodes.emplace(binding.tag, slot);
    listeners.listener_slots.reserve(listeners.listener_slots.size() + 1);
    listeners.retired.reserve(listeners.retired.size() + 1);
    auto& prepared = listeners.prepared.emplace(ListenerState::PreparedListener{
        .previous = previous,
        .candidate = nodes.extract(binding.tag),
        .previous_tag = std::string(previous_tag),
        .had_tcp = same_socket && previous->tcp_binding.has_value(),
        .had_udp = same_socket && previous->udp.active != nullptr,
        .had_quic = same_socket && previous->quic.active != nullptr,
        .tcp = tcp, .udp = udp, .quic = quic,
    });
    if (previous && previous->udp.active) previous->old_udp_users = UserStore::PinWorkerView();
    if (previous && previous != slot) {
        previous->publication = &publication;
        previous->staged_tcp = false;
        previous->staged_udp = false;
        if (previous->quic.active) previous->quic.active->StageAdmission(publication, true, false);
    }
    slot->publication = &publication;
    slot->tcp_enabled = prepared.had_tcp;
    slot->udp_enabled = prepared.had_udp;
    slot->staged_tcp = tcp;
    slot->staged_udp = udp;
    slot->staged_environment = std::move(environment);

    if (prepared.had_quic) {
        slot->quic.active->StageAdmission(publication, true, quic,
            quic ? MakeQuicCarrierHost(slot->staged_environment) : nullptr);
    }
    if (tcp && !prepared.had_tcp && !listeners.StartListening(*this, binding, slot))
        return InboundInstallFailure::TcpListen;
    if (quic && !prepared.had_quic && !listeners.StartQuicListening(*this, binding, slot))
        return InboundInstallFailure::UdpListen;
    if (udp) {
        if (prepared.had_udp) {
            if (!slot->udp.active->StageHandler(std::move(datagram.handler),
                    *slot->staged_environment.prepared))
                return InboundInstallFailure::UdpListen;
        } else if (!listeners.StartUdpListening(*this, binding,
                       std::move(datagram.handler), slot)) {
            return InboundInstallFailure::UdpListen;
        }
    }
    return InboundInstallFailure::None;
}

uint8_t Worker::PreparedQuicFamilies() const noexcept {
    const auto& prepared = runtime_->listener_state->prepared;
    return prepared && prepared->quic ? prepared->candidate.mapped()->quic_families : 0;
}

net::awaitable<void> Worker::FinishInboundPublication(bool commit) {
    co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
    if (!runtime_ || !runtime_->listener_state->prepared) co_return;
    auto& listeners = *runtime_->listener_state;
    auto mutation = ColdMutation(runtime_->cold_mutation_active, listeners);
    auto& staged = *listeners.prepared;
    const auto& slot = staged.candidate.mapped();
    const auto& previous = staged.previous;
    const bool reused = slot == previous;
    const auto deadline = commit ? slot->publication->RetirementDeadline()
                                 : std::chrono::steady_clock::time_point{};
    slot->publication = nullptr;
    if (slot->quic.active) slot->quic.active->FinishAdmission(commit);
    if (previous && !reused) {
        previous->publication = nullptr;
        if (previous->quic.active) previous->quic.active->FinishAdmission(commit);
    }
    if (staged.had_udp)
        slot->udp.active->FinishHandler(commit, slot->datagram_environment);

    if (!commit) {
        if (previous) previous->old_udp_users.reset();
        slot->staged_environment = {};
        if (!staged.had_tcp) {
            slot->CloseTcpAcceptors();
            slot->tcp_binding.reset();
        }
        if (!staged.had_udp) slot->udp.BeginRetire("udp-candidate-retirement");
        if (!staged.had_quic) slot->quic.BeginRetire("quic-candidate-retirement");
        co_await slot->udp.JoinRetired("udp-candidate-join");
        co_await slot->quic.JoinRetired("quic-candidate-join");
        if (!staged.had_udp && !staged.had_quic) {
            slot->udp_binding.reset();
            slot->quic_families = 0;
        }
        listeners.prepared.reset();
        co_return;
    }

    if (previous && staged.previous_tag != staged.candidate.key()) {
        previous->handler->MarkRetiring(this, [](void* context, std::string_view tag) noexcept {
            static_cast<Worker*>(context)->ReleaseRetiredPublication(tag);
        });
    }
    if (previous && !reused) {
        previous->CloseTcpAcceptors();
        previous->tcp_binding.reset();
        previous->tcp_enabled = false;
        previous->udp_enabled = false;
        if (previous->udp.active || previous->quic.active)
            listeners.DrainDatagramSlot(*this, previous, deadline,
                ListenerState::DatagramRetirement::ReplacedEndpoint);
    } else if (reused) {
        if (!staged.tcp) {
            slot->CloseTcpAcceptors();
            slot->tcp_binding.reset();
        }
        if ((!staged.udp && staged.had_udp) || (!staged.quic && staged.had_quic)) {
            if (staged.had_udp) slot->old_udp_environment = slot->datagram_environment;
            listeners.DrainDatagramSlot(*this, slot, deadline,
                ListenerState::DatagramRetirement::RemovedTransport);
        } else if (staged.had_udp) {
            listeners.DrainDatagramSlot(*this, slot, deadline,
                ListenerState::DatagramRetirement::ReplacedHandler);
        }
    }
    slot->tcp_enabled = staged.tcp;
    slot->udp_enabled = staged.udp;
    slot->handler = slot->staged_environment.handler;
    slot->datagram_environment = std::move(slot->staged_environment);
    if (const auto old = listeners.listener_slots.find(staged.previous_tag);
        old != listeners.listener_slots.end())
        listeners.listener_slots.erase(old);
    listeners.listener_slots.insert(std::move(staged.candidate));
    listeners.prepared.reset();
}

net::awaitable<void> Worker::ListenerState::JoinDatagramRetirement(SlotPtr slot, DatagramRetirement mode) {
    co_await slot->retirement->async_wait(net::as_tuple(net::use_awaitable));
    slot->old_udp_users.reset();
    if (mode == DatagramRetirement::ReplacedHandler) {
        slot->udp.active->ReleasePreviousHandler();
        slot->retirement.reset();
        co_return;
    }
    slot->udp.BeginRetire("udp-publication-retirement");
    slot->quic.BeginRetire("quic-publication-retirement");
    co_await slot->udp.JoinRetired("udp-publication-join");
    co_await slot->quic.JoinRetired("quic-publication-join");
    slot->old_udp_environment = {};
    slot->udp_binding.reset();
    slot->quic_families = 0;
    slot->retirement.reset();
}

void Worker::ListenerState::DrainDatagramSlot(
    Worker& worker, const SlotPtr& slot, std::chrono::steady_clock::time_point deadline,
    DatagramRetirement mode) {
    if (mode == DatagramRetirement::ReplacedEndpoint) retired.push_back(slot);
    slot->retirement.emplace(worker.io_context_, deadline);
    if (stopping) slot->retirement->expires_at(std::chrono::steady_clock::now());
    ++retirement_tasks;
    try {
        net::co_spawn(worker.io_context_, JoinDatagramRetirement(slot, mode),
            [this, &worker, slot, mode](std::exception_ptr error) {
                if (mode == DatagramRetirement::ReplacedEndpoint) std::erase(retired, slot);
                --retirement_tasks;
                NotifyCompletion();
                if (error) worker.ReportFailure(error);
            });
    } catch (...) {
        --retirement_tasks;
        worker.ReportFailure(std::current_exception());
        throw;
    }
}

PublicationPreparation Worker::PreparePublication(
    const std::shared_ptr<const Publication>& publication,
    const WorkerPublication& candidate,
    UserStore::WorkerView users) {
    {
        auto mutation = BeginColdMutation();
        if (runtime_->publication) {
            throw std::logic_error("worker publication requires completed finalization");
        }
        // Retain the gate before touching any stage; a failed stage is also
        // finalized, and worker shutdown may outlive the controller operation.
        runtime_->publication = publication;
        if (candidate.outbound) {
            const auto retiring = candidate.previous_tag != candidate.tag
                ? candidate.previous_tag : std::string_view{};
            runtime_->outbound_handlers->Prepare(candidate.outbound, retiring);
        }
        if (candidate.rules) {
            runtime_->detect_rule_policy->Prepare(candidate.tag, *candidate.rules);
        }
        if (users) {
            UserStore::StageWorkerView(std::move(users), *publication);
            runtime_->users_staged = true;
        }
        runtime_->dispatcher->SetPublication(publication.get());
    }
    if (!candidate.inbound) return {};
    const auto failure = PrepareInboundPublication(
        *candidate.inbound, candidate.previous_tag, *publication);
    return PublicationPreparation{failure, PreparedQuicFamilies()};
}

net::awaitable<void> Worker::FinishPublication(bool commit) {
    co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
    if (!runtime_ || !runtime_->publication) co_return;
    {
        auto mutation = ColdMutation(runtime_->cold_mutation_active, *runtime_->listener_state);
        runtime_->outbound_handlers->Finish(commit);
        runtime_->detect_rule_policy->Finish(commit);
        if (std::exchange(runtime_->users_staged, false)) {
            UserStore::FinishWorkerView(commit);
        }
        runtime_->dispatcher->SetPublication(nullptr);
    }
    co_await FinishInboundPublication(commit);
    runtime_->publication.reset();
}

void Worker::ReleaseRetiredPublication(std::string_view tag) noexcept {
    if (!runtime_ || !runtime_->outbound_handlers) return;
    runtime_->outbound_handlers->ReleaseRetired(tag);
    runtime_->detect_rule_policy->Remove(tag);
}

// ============================================================================
// 数据收集（在 Worker 线程执行）
// ============================================================================

app::UserTrafficCounters Worker::TakeTraffic(std::string_view tag) {
    if (!runtime_ || !runtime_->session_tracking) return app::UserTrafficCounters{};
    return runtime_->session_tracking->TakeTraffic(tag);
}

std::vector<OnlineDevice> Worker::GetOnlineDevices(std::string_view tag) const {
    if (!runtime_ || !runtime_->online_users) return {};
    if (!runtime_->listener_state->listener_slots.contains(tag)) return {};
    return runtime_->online_users->GetOnlineDevices(tag);
}

// ============================================================================
// 运行时资源计数，仅在 Worker executor 上读取。
// ============================================================================

WorkerRuntimeStatsSnapshot Worker::CollectRuntimeStats(bool include_resources) const {
    WorkerRuntimeStatsSnapshot snapshot;
    // Sample Worker-owned transports on their event loop.
    snapshot.udp_sockets = transport::DatagramSocket::ActiveCount();
    snapshot.stats = runtime_->stats.Snapshot();
    snapshot.worker_id = id_;
    snapshot.active_connections = runtime_->request_load.ActiveConnections();
    if (!include_resources) return snapshot;
    auto& resources = snapshot.resources.emplace();
    resources.udp_resource_drops = runtime_->listener_state->udp_resource_drops;
    resources.udp_receive_loops = runtime_->listener_state->udp_receive_loops;
    auto collect_udp = [&](const app::UdpIngress* ingress) {
        if (!ingress) return;
        const auto udp = ingress->GetResourceStats();
        resources.udp_associations += udp.associations;
        resources.udp_closed_associations += udp.closed_associations;
        resources.udp_input_datagrams += udp.input_datagrams;
        resources.udp_input_bytes += udp.input_bytes;
        resources.udp_reply_datagrams += udp.reply_datagrams;
        resources.udp_reply_bytes += udp.reply_bytes;
        resources.udp_reply_senders += udp.active_reply_senders;
        resources.udp_native_dispatches += udp.native_dispatches;
    };
    for (const auto& [tag, slot] : runtime_->listener_state->listener_slots) {
        (void)tag;
        if (slot->udp.active) {
            resources.udp_listeners += slot->udp.active->SocketCount();
            collect_udp(slot->udp.active.get());
        }
        collect_udp(slot->udp.retiring.get());
    }
    const auto timeouts = transport::TimeoutScheduler::ForIoContext(
        runtime_->io_context).GetResourceStats();
    resources.timeout_events = timeouts.active_events;
    resources.timeout_heap_capacity = timeouts.heap_capacity;
    resources.timeout_waiters = timeouts.wait_pending ? 1 : 0;
    return snapshot;
}

// ============================================================================
// UDP 监听（SO_REUSEPORT，与 TCP acceptor 同端口）
//
// 具体的解码、认证和 ban 逻辑委托给统一 Inbound；Worker 只维护监听
// socket 与当前 Worker-local UDP ingress 生命周期。
// ============================================================================

bool Worker::ListenerState::StartQuicListening(
    Worker& worker, const PortBinding& binding, const SlotPtr& slot) {
    // Linux reuseport indices are assigned in UDP bind order. Cold startup
    // and publication bind every participating Worker in Worker ID order.
    if (HasBindingConflict(worker, binding, false, slot.get())) return false;
    auto replacement = NewQuicListener(
        binding.protocol, worker.id_, worker.group_coordinator_->WorkerCount(),
        worker.runtime_->io_context, slot->staged_environment);
    if (!replacement) return false;

    uint8_t families = 0;
    const auto candidates = binding.listen.Candidates();
    for (const auto& address : candidates) {
        const common::AddressText text(address);
        const auto listen_text = text.View();
        auto socket = replacement->MakeSocket();
        if (!OpenAndBindUdpSocket(
                worker, "QUIC", *socket, address, listen_text, binding.port,
                candidates.size() > 1)) {
            if (candidates.size() > 1) continue;
            return false;
        }
        const auto key = BuildListenerKey(
            binding.tag, listen_text, binding.port);
        if (!replacement->AttachSocket(key, std::move(socket))) {
            LOG_ERROR("failed to attach QUIC socket worker={} key={}",
                      worker.id_, key);
            return false;
        }
        families |= address.is_v4() ? 1 : 2;
        LOG_DEBUG("QUIC listener bound worker={} key={} tag={} protocol={}",
                  worker.id_, key, binding.tag, binding.protocol);
    }
    if (families == 0) return false;
    replacement->StageAdmission(*slot->publication, false, true);
    slot->quic.active = std::move(replacement);
    slot->quic_families = families;
    slot->udp_binding = ListenerSlot::SocketBinding{binding.port, binding.listen};
    slot->quic.active->Start();
    return true;
}

bool Worker::ListenerState::StartUdpListening(
    Worker& worker,
    const PortBinding& binding,
    std::unique_ptr<proxy::PacketInbound> handler, const SlotPtr& slot) {
    // TCP and UDP listeners both remain local to the Worker that bound them.
    if (HasBindingConflict(worker, binding, false, slot.get())) return false;

    auto replacement_ingress =
        std::make_unique<app::UdpIngress>(
            binding.tag, std::move(handler), *worker.runtime_->udp_association_reclaimer,
            worker.runtime_->udp_resource_budget, worker.runtime_->io_context);
    struct PreparedSocket {
        std::string key;
        app::UdpIngress::SocketStatePtr state;
        net::awaitable<void> receive;
    };
    std::vector<PreparedSocket> prepared_sockets;

    const auto listen_candidates = binding.listen.Candidates();
    prepared_sockets.reserve(listen_candidates.size());

    for (const auto& addr : listen_candidates) {
        const common::AddressText listen_text(addr);
        const auto listen_addr = listen_text.View();
        auto candidate_sock =
            replacement_ingress->MakeSocket(worker.runtime_->io_context);
        if (!OpenAndBindUdpSocket(
                worker, "UDP", *candidate_sock, addr, listen_addr, binding.port,
                listen_candidates.size() > 1)) {
            if (listen_candidates.size() > 1) continue;
            break;
        }

        auto socket_key = BuildListenerKey(binding.tag, listen_addr, binding.port);
        auto state = replacement_ingress->AttachSocket(std::move(candidate_sock));
        if (!state) {
            LOG_ERROR("failed to attach UDP socket worker={} tag={} key={}",
                      worker.id_, binding.tag, socket_key);
            continue;
        }
        auto receive = UdpReceiveLoop(
            worker, state->socket, state, slot, replacement_ingress.get());
        prepared_sockets.push_back({std::move(socket_key), std::move(state), std::move(receive)});
    }

    if (prepared_sockets.empty()) {
        LOG_ERROR("no UDP listener bound worker={} tag={} protocol={}",
                  worker.id_, binding.tag, binding.protocol);
        return false;
    }

    auto* ingress = replacement_ingress.get();
    slot->udp.active = std::move(replacement_ingress);
    slot->udp_binding = ListenerSlot::SocketBinding{binding.port, binding.listen};
    for (auto& prepared : prepared_sockets) {
        auto completion = [this, &worker, slot, ingress, state = std::move(prepared.state)](
                              std::exception_ptr error) {
            --udp_receive_loops;
            NotifyCompletion();
            if (stopping) {
                if (error && !common::IsOperationCancelled(error)) worker.ReportFailure(error);
                return;
            }
            if (slot->udp.active.get() != ingress || state->owner != ingress)
                return; // Formal retirement; never affect a replacement socket.
            if (!error) error = std::make_exception_ptr(
                std::runtime_error("registered UDP receive loop stopped"));
            worker.ReportFailure(error);
        };
        ++udp_receive_loops;
        try {
            net::co_spawn(worker.runtime_->io_context.get_executor(),
                          std::move(prepared.receive), std::move(completion));
        } catch (...) {
            --udp_receive_loops;
            throw;
        }
        LOG_DEBUG("UDP listener ready worker={} key={} tag={} protocol={} accept=SO_REUSEPORT",
                  worker.id_, prepared.key, binding.tag, binding.protocol);
    }
    return true;
}

// ============================================================================
// UdpReceiveLoop — 通用 UDP 数据报收发主循环（协议无关）
//
// Worker binds current-owner checks and the existing Ingress -> Dispatcher
// entry once. The private loop helper handles bytes only, not request policy.
// This is a normal factory, not a second listener-lifetime coroutine frame.
// ============================================================================

net::awaitable<void> Worker::ListenerState::UdpReceiveLoop(
    Worker& worker,
    app::UdpIngress::SocketPtr sock,
    app::UdpIngress::SocketStatePtr socket_state,
    SlotPtr listener_slot,
    app::UdpIngress* expected_ingress) {
    auto is_owned = [this, listener_slot, expected_ingress](
                        const app::UdpIngress::SocketPtr& socket) noexcept {
        return !stopping && socket && socket->is_open() && listener_slot &&
            listener_slot->udp.active.get() == expected_ingress;
    };
    // 收包回调直接持有该 socket 的本地状态，每个数据报不再按字符串键查表。
    auto process_datagram = [&worker, socket_state = std::move(socket_state),
                            listener_slot = std::move(listener_slot), expected_ingress](
        const udp::endpoint& client_ep, std::span<const uint8_t> received) {
        if (!listener_slot || listener_slot->udp.active.get() != expected_ingress) return;
        const bool committed = listener_slot->Committed();
        const bool enabled = committed ? listener_slot->staged_udp : listener_slot->udp_enabled;
        const auto& environment = committed && enabled && listener_slot->staged_environment.handler
            ? listener_slot->staged_environment
            : listener_slot->old_udp_environment.handler
                ? listener_slot->old_udp_environment : listener_slot->datagram_environment;
        if (!environment.handler) return;
        const auto* receiver = &environment.handler->ReceiverSettings();
        expected_ingress->ProcessDatagram(app::UdpDatagramContext{
            .socket = socket_state.get(),
            .client_endpoint = client_ep,
            .payload = received,
            .receiver = receiver,
            .io_context = worker.runtime_->io_context,
            .worker_id = worker.id_,
            .environment = environment,
            .allow_new_sessions = enabled,
            .previous_environment = committed && enabled && listener_slot->datagram_environment.handler
                && listener_slot->udp_enabled ? &listener_slot->datagram_environment : nullptr,
            .retiring_users = listener_slot->old_udp_users ? &listener_slot->old_udp_users : nullptr,
        });
    };
    return transport::RunUdpReceiveLoop(
        std::move(sock), std::move(is_owned), std::move(process_datagram),
        [this]() noexcept { ++udp_resource_drops; });
}

}  // namespace app

