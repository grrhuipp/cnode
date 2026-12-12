#include "udp_ingress.hpp"
#include "app/relay.hpp"
#include "udp_session_relay.hpp"
#include "app/inbound_handler.hpp"
#include "app/group_coordinator.hpp"
#include "app/request_load.hpp"
#include "common/awaitable_task_group.hpp"
#include "app/inbound_admission.hpp"

#include "common/multi_buffer.hpp"
#include "common/ip_address.hpp"
#include "common/session.hpp"
#include "common/allocator.hpp"
#include "common/hash.hpp"
#include "routing/dispatcher.hpp"
#include "infra/runtime_config_types.hpp"
#include "infra/log.hpp"
#include "transport/async_stream.hpp"

#include <openssl/sha.h>

#include <asio/as_tuple.hpp>
#include <asio/bind_cancellation_slot.hpp>
#include <asio/co_spawn.hpp>
#include <asio/experimental/channel.hpp>
#include <asio/use_awaitable.hpp>
#include <asio/this_coro.hpp>

#include <algorithm>
#include <exception>
#include <limits>
#include <stdexcept>
#include <utility>

namespace app {

std::span<const net::const_buffer>
UdpIngress::PendingUdpReply::SendBuffers() const noexcept {
    return send_buffer.size() == 0
        ? std::span<const net::const_buffer>{}
        : std::span<const net::const_buffer>(&send_buffer, 1);
}

namespace {

void ReportSessionClaimFailure(StatsShard& stats, std::exception_ptr failure) noexcept {
    const auto code = ClassifyInboundAdmissionException(failure);
    (void)RejectInbound(stats, nullptr, code);
    if (code == common::ErrorCode::CANCELLED) return;
    try {
        LOG_NET_WARN("UDP shared session failed > {}", common::ErrorCodeToString(code));
    } catch (...) {
        // Admission already accounted for the error; logging can itself run out of memory.
    }
}

constexpr size_t kMaxQueuedUdpDatagrams = 256;
constexpr size_t kMaxQueuedUdpBytes = 512 * 1024;
// Sessions whose owner the directory is deciding, and datagrams each holds
// meanwhile: one coordinator round trip.
constexpr size_t kMaxPendingSessionClaims = 4096;
constexpr size_t kMaxPendingClaimDatagrams = 32;
// A route is a cache of an ownership decision, not an idle timer. Traffic to
// an already retired owner cannot extend the lease by keeping the cache hot.
constexpr auto kRemoteRouteLease = std::chrono::seconds(30);

// Names a replay-protected session process-wide: the listener (its prepared
// configuration and bound endpoint, the same on every Worker) and the
// authenticated session key.
[[nodiscard]] SessionOwnerKey NativeSessionOwnerKey(
    const UdpSocketState& socket, const ClientSessionKey& client) noexcept {
    constexpr std::string_view kNamespace = "cnode/native-udp-session";
    const auto configuration = static_cast<uint64_t>(
        reinterpret_cast<uintptr_t>(client.configuration));
    const auto bound = PackedUdpEndpoint::From(socket.bound_endpoint);
    const uint64_t session_id = client.session_id.value_or(0);
    SHA256_CTX context;
    SHA256_Init(&context);
    SHA256_Update(&context, kNamespace.data(), kNamespace.size());
    SHA256_Update(&context, &configuration, sizeof(configuration));
    SHA256_Update(&context, bound.address.data(), bound.address.size());
    SHA256_Update(&context, &bound.port, sizeof(bound.port));
    SHA256_Update(&context, &bound.v6, sizeof(bound.v6));
    SHA256_Update(&context, &client.owner.size, sizeof(client.owner.size));
    SHA256_Update(&context, client.owner.bytes.data(), client.owner.size);
    SHA256_Update(&context, &session_id, sizeof(session_id));
    SessionOwnerKey key;
    SHA256_Final(key.data(), &context);
    return key;
}


[[nodiscard]] bool WouldOverflowUdpQueue(
    size_t queued_datagrams,
    size_t queued_bytes,
    size_t payload_size) noexcept {
    return queued_datagrams >= kMaxQueuedUdpDatagrams ||
        payload_size > kMaxQueuedUdpBytes ||
        queued_bytes > kMaxQueuedUdpBytes - payload_size;
}

template <typename SessionRow>
[[nodiscard]] bool ShouldReclaim(
    const SessionRow& session,
    std::chrono::steady_clock::time_point now,
    std::chrono::seconds idle_timeout) noexcept {
    return !session.link || session.link->Closed() ||
        (idle_timeout.count() > 0 && now - session.reclaim_hook.last_active > idle_timeout);
}

template <class Function>
class ScopeExit final {
public:
    explicit ScopeExit(Function function) noexcept
        : function_(std::move(function)) {}
    ~ScopeExit() noexcept {
        if (active_) function_();
    }
    ScopeExit(const ScopeExit&) = delete;
    ScopeExit& operator=(const ScopeExit&) = delete;
    void Release() noexcept { active_ = false; }
private:
    Function function_;
    bool active_ = true;
};

template <class Function>
[[nodiscard]] ScopeExit<Function> MakeScopeExit(Function function) noexcept {
    return ScopeExit<Function>(std::move(function));
}

// Upper bound of what a protocol adds around a reply's payload (SS2022:
// headers, padding and the longest address).
constexpr size_t kReplyEncodingOverhead = 512;

// Waits on a session's channel until signalled or `cancellation` fires.
struct ReplyRoomWait final : common::CancellationSubscription {
    explicit ReplyRoomWait(common::SignalChannel& signal) noexcept : signal(signal) {}
    common::SignalChannel& signal;
    bool cancelled = false;

private:
    void OnCancellation(common::Cancellation) noexcept override {
        cancelled = true;
        common::TrySendNoexcept(signal);
    }
};

}  // namespace

bool UdpIngress::HasReplyRoom(const SocketState& socket, size_t bytes) const noexcept {
    return !WouldOverflowUdpQueue(socket.pending.size(), socket.queued_bytes, bytes);
}

void UdpIngress::WakeEligibleReplyWaiters(SocketState& queue) noexcept {
    size_t projected_datagrams = queue.pending.size();
    size_t projected_bytes = queue.queued_bytes;
    for (auto* waiter = queue.reply_waiters_head; waiter; waiter = waiter->next) {
        if (waiter->woken) {
            ++projected_datagrams;
            projected_bytes = projected_bytes > kMaxQueuedUdpBytes - waiter->needed_bytes
                ? kMaxQueuedUdpBytes
                : projected_bytes + waiter->needed_bytes;
            continue;
        }
        if (WouldOverflowUdpQueue(projected_datagrams, projected_bytes, waiter->needed_bytes)) {
            break;
        }
        waiter->woken = true;
        waiter->session->WakeReplyRoom();
        ++projected_datagrams;
        projected_bytes += waiter->needed_bytes;
    }
}

net::awaitable<bool> UdpIngress::AwaitReplyRoom(
    SocketState& socket, ClientSession& session, size_t needed_bytes) {
    auto& signal = session.EnsureReplyRoomSignal();
    UdpReplyWaiterNode node{
        .session = &session,
        .needed_bytes = std::min(needed_bytes, kMaxQueuedUdpBytes),
        .prev = socket.reply_waiters_tail,
        .next = nullptr,
        .woken = false,
    };
    if (socket.reply_waiters_tail) socket.reply_waiters_tail->next = &node;
    else socket.reply_waiters_head = &node;
    socket.reply_waiters_tail = &node;
    struct Leave {
        SocketState& socket;
        UdpReplyWaiterNode& node;
        bool pass_baton = true;
        ~Leave() noexcept {
            if (node.prev) node.prev->next = node.next;
            else socket.reply_waiters_head = node.next;
            if (node.next) node.next->prev = node.prev;
            else socket.reply_waiters_tail = node.prev;
            node.prev = nullptr;
            node.next = nullptr;
            if (pass_baton && node.woken && socket.owner) {
                UdpIngress::WakeEligibleReplyWaiters(socket);
            }
        }
    } leave{socket, node};
    ReplyRoomWait watch(signal);
    watch.Resubscribe(session.cancellation_);
    if (!watch.cancelled && !session.Closed()) {
        auto [error] = co_await signal.async_receive(
            net::as_tuple(net::use_awaitable));
        if (error) co_return false;
    }
    const bool ready = !watch.cancelled && !session.Closed() && OwnsSocket(socket);
    if (ready) leave.pass_baton = false;
    co_return ready;
}

bool UdpIngress::ReplyRoute::Send(proxy::UDPPacketView packet, const udp::endpoint& endpoint) {
    auto payload = response->Encode(packet);
    if (payload.empty()) return false;
    return owner->SendReply(socket, endpoint, std::move(payload), worker_id);
}

UdpIngress::ClientSession::ClientSession(
    net::io_context& io_context,
    ReplyRoute reply,
    udp::endpoint reply_endpoint,
    proxy::InboundDatagramOwner session_owner,
    UdpResourceBudget& budget,
    UdpResourceBudget::AssociationLease association,
    std::shared_ptr<UdpHandoffRecord> record)
    : association_(std::move(association))
    , budget_(&budget)
    , reader_signal_(io_context, 1)
    , reply_(std::move(reply))
    , reply_endpoint_(std::move(reply_endpoint))
    , session_owner_(std::move(session_owner))
    , handoff_record_(std::move(record)) {}

UdpIngress::ClientSession::~ClientSession() noexcept {
    Close();
    // A replay tombstone needs the association, not the expired weak owner of
    // this make_shared allocation. The implicit weak reference keeps the
    // control block alive until this destructor returns.
    if (handoff_record_ && handoff_record_->session.expired())
        handoff_record_->session.reset();
}

common::CancellationSource& UdpIngress::ClientSession::Cancellation() noexcept {
    return cancellation_;
}

void UdpIngress::ClientSession::SetIdleTimeout(std::chrono::seconds timeout) {
    if (!association_hook_ || !reply_.owner) return;
    association_hook_->idle_timeout = timeout;
    reply_.owner->reclaimer_.Rearm(
        *association_hook_,
        UdpAssociationExpiry(association_hook_->last_active, timeout));
}

std::optional<tcp::endpoint> UdpIngress::ClientSession::LocalEndpoint() const {
    return reply_.socket ? reply_.socket->local_endpoint : std::nullopt;
}

bool UdpIngress::ClientSession::Closed() const noexcept {
    return closed_;
}

bool UdpIngress::ClientSession::Owns(
    const proxy::InboundDatagramOwner& owner) const noexcept {
    return session_owner_.Same(owner);
}

void UdpIngress::ClientSession::UpdateReplyEndpoint(
    udp::endpoint endpoint) noexcept {
    reply_endpoint_ = std::move(endpoint);
}

bool UdpIngress::ClientSession::Push(
    const common::TargetAddress& target,
    common::MultiBuffer payload) {
    const size_t payload_size = payload.byte_size();
    if (Closed()) {
        payload.clear();
        return false;
    }
    // A burst beyond the queue loses datagrams, as UDP may; the session and
    // its outbound stay.
    if (WouldOverflowUdpQueue(
            input_queue_.size(), queued_bytes_, payload_size)) {
        payload.clear();
        return false;
    }

    if (!common::SetUdpTarget(payload, target)) return false;
    auto reservation = budget_->ReservePayload(payload);
    if (!reservation) return false;

    QueuedInput input{std::move(payload), payload_size, std::move(reservation)};
    input_queue_.push_back(std::move(input));
    queued_bytes_ += payload_size;
    if (association_hook_ && association_hook_->socket) {
        ++association_hook_->socket->input_datagrams;
        association_hook_->socket->input_bytes += payload_size;
    }
    WakeReader();
    return true;
}

void UdpIngress::ClientSession::Close() noexcept {
    CloseWithError(common::ErrorCode::OK);
}

bool UdpIngress::ClientSession::TryReadMultiBuffer(common::MultiBuffer& out) noexcept {
    if (input_queue_.empty()) return false;
    auto input = std::move(input_queue_.front());
    const size_t removed = std::min(queued_bytes_, input.bytes);
    queued_bytes_ -= removed;
    input_queue_.pop_front();
    if (association_hook_ && association_hook_->socket) {
        --association_hook_->socket->input_datagrams;
        association_hook_->socket->input_bytes -= removed;
    }
    out = std::move(input.payload);
    return true;
}

net::awaitable<common::MultiBuffer>
UdpIngress::ClientSession::ReadMultiBuffer() {
    while (true) {
        if (common::MultiBuffer payload; TryReadMultiBuffer(payload)) co_return payload;

        if (closed_) {
            if (terminal_error_ == common::ErrorCode::RESOURCE_EXHAUSTED) {
                throw IoSystemError(
                    io_error::no_buffer_space,
                    "UDP client input queue full");
            }
            if (terminal_error_ != common::ErrorCode::OK) {
                throw transport::LinkError(terminal_error_);
            }
            co_return common::MultiBuffer{};
        }

        auto [ec] = co_await reader_signal_.async_receive(
            net::as_tuple(net::use_awaitable));
        if (ec) {
            throw IoSystemError(
                io_error::operation_aborted,
                "UDP client input cancelled");
        }
    }
}

net::awaitable<void>
UdpIngress::ClientSession::WriteMultiBuffer(common::MultiBuffer mb) {
    if (Closed() || !reply_.Valid()) {
        mb.clear();
        throw IoSystemError(
            io_error::operation_aborted,
            "UDP client reply path closed");
    }

    const auto datagram = common::InspectUdpDatagram(mb);
    if (datagram.status == common::UdpDatagramStatus::Empty) {
        mb.clear();
        co_return;
    }
    if (!datagram.Valid()) {
        mb.clear();
        throw IoSystemError(
            io_error::invalid_argument,
            "UDP client reply contains missing or mixed endpoints");
    }

    // The socket's reply queue is shared by its sessions: a burst waits for
    // room, holding back this session's outbound, rather than being lost.
    const size_t needed = datagram.payload_size + kReplyEncodingOverhead;
    while (!reply_.owner->HasReplyRoom(*reply_.socket, needed)) {
        if (!co_await reply_.owner->AwaitReplyRoom(*reply_.socket, *this, needed)) {
            mb.clear();
            throw IoSystemError(io_error::operation_aborted, "UDP client reply path closed");
        }
    }
    // An encoding or queueing failure loses this datagram only. A queued
    // reply is association activity, as in Xray, whose UDP inactivity timer
    // both directions refresh.
    if (reply_.Send(proxy::UDPPacketView{*datagram.target, mb.FrontSpan()}, reply_endpoint_)) {
        if (auto* hook = association_hook_) hook->last_active = std::chrono::steady_clock::now();
    }
    mb.clear();
    co_return;
}

std::optional<UdpIngress::PendingUdpReply> UdpIngress::BeginReplySend(
    SocketState& queue) {
    if (queue.active_id != 0 || queue.pending.empty()) return std::nullopt;
    if (last_reply_id_ == std::numeric_limits<uint64_t>::max())
        throw IoSystemError(io_error::no_buffer_space, "UDP reply send generation exhausted");

    auto& front = queue.pending.front();
    const auto front_bytes = front.payload.FrontSpan();
    std::optional<PendingUdpReply> packet{std::in_place};
    packet->send_buffer = net::buffer(front_bytes.data(), front_bytes.size());
    packet->id = ++last_reply_id_;
    packet->endpoint = std::move(front.endpoint);
    packet->payload = std::move(front.payload);
    packet->reservation = std::move(front.reservation);
    const size_t payload_size = front.payload_size;
    queue.queued_bytes -= payload_size;
    queue.pending.pop_front();
    WakeEligibleReplyWaiters(queue);
    queue.active_id = packet->id;
    queue.active_payload_size = payload_size;
    return packet;
}

void UdpIngress::Link(UdpClientSession& row, SocketState& socket,
                      const ClientSessionKey& client_key, std::chrono::seconds idle_timeout) noexcept {
    auto& hook = row.reclaim_hook;
    hook.owner = this;
    hook.socket = &socket;
    hook.client_key = &client_key;
    hook.idle_timeout = idle_timeout;
    reclaimer_.Register(hook, UdpAssociationExpiry(hook.last_active, idle_timeout),
        [](UdpReclaimHook& entry, UdpReclaimHook::TimePoint now) noexcept {
            auto& association = static_cast<UdpAssociationHook&>(entry);
            association.owner->ReclaimAssociation(association, now);
        });
    row.link->association_hook_ = &row.reclaim_hook;
}

void UdpIngress::SetLocalAssociation(const UdpAssociationHook& hook,
                                     proxy::InboundDatagramAssociation* association) noexcept {
    if (!hook.client_key || !hook.client_key->session_id) return;
    if (!hook.socket) return;
    const auto& key = *hook.client_key;
    auto entry = hook.socket->associations.find(
        proxy::InboundDatagramAssociationKey{key.owner, *key.session_id, key.configuration});
    if (entry != hook.socket->associations.end()) entry->second = association;
}

void UdpIngress::Unlink(UdpClientSession& row) noexcept {
    const auto& hook = row.reclaim_hook;
    if (auto* socket = hook.socket) {
        if (hook.client_key && hook.client_key->session_id) {
            const auto& key = *hook.client_key;
            socket->associations.erase(
                proxy::InboundDatagramAssociationKey{key.owner, *key.session_id, key.configuration});
        }
        if (socket->session_count > 0) --socket->session_count;
        if (!row.link || row.link->Closed()) {
            if (socket->closed_session_count > 0) --socket->closed_session_count;
        }
        if (row.link) {
            socket->input_datagrams -= row.link->input_queue_.size();
            socket->input_bytes -= row.link->queued_bytes_;
        }
    }
    reclaimer_.Unregister(row.reclaim_hook);
    row.reclaim_hook = {};
    if (row.link) row.link->association_hook_ = nullptr;
}

void UdpIngress::ClientSession::CloseWithError(common::ErrorCode error) noexcept {
    if (closed_) {
        return;
    }
    closed_ = true;
    terminal_error_ = error;
    const size_t dropped_datagrams = input_queue_.size();
    const size_t dropped_bytes = queued_bytes_;
    input_queue_.clear();
    queued_bytes_ = 0;
    if (relay_token_ && reply_.owner) reply_.owner->ReleaseOwnedSession(*this);
    // Closure is the row's reclaim event. Re-arm and update socket counters
    // before cancellation callbacks can re-enter the ingress and unlink the row.
    if (auto* hook = association_hook_) {
        if (auto* socket = hook->socket) {
            ++socket->closed_session_count;
            socket->input_datagrams -= dropped_datagrams;
            socket->input_bytes -= dropped_bytes;
        }
        hook->owner->SetLocalAssociation(*hook, nullptr);
        hook->owner->reclaimer_.Rearm(*hook, UdpAssociationHook::TimePoint::min());
    }
    cancellation_.Stop(error);
    WakeReader();
}

UdpIngress::UdpIngress(
    std::string_view tag,
    std::unique_ptr<::proxy::PacketInbound> proxy,
    UdpAssociationReclaimer& reclaimer,
    UdpResourceBudget& budget,
    net::io_context& io_context)
    : tag_(tag)
    , proxy_(std::move(proxy))
    , reclaimer_(reclaimer)
    , budget_(budget)
    , io_context_(io_context)
    , completion_signal_(io_context, 1)
    , relay_(common::FindWorkerMesh<UdpSessionRelay>(io_context)) {}

UdpIngress::~UdpIngress() noexcept {
    if (Busy()) {
        common::FailRuntime("udp-ingress", "destroyed with native dispatch jobs outstanding");
    }
    RequestStop();
}

UdpIngress::ResourceStats UdpIngress::GetResourceStats() const noexcept {
    ResourceStats stats{};
    for (const auto& [identity, socket] : sockets_) {
        (void)identity;
        const auto& queue = *socket;
        stats.associations += queue.session_count;
        stats.closed_associations += queue.closed_session_count;
        stats.input_datagrams += queue.input_datagrams;
        stats.input_bytes += queue.input_bytes;
        stats.reply_datagrams += queue.pending.size();
        stats.reply_bytes += queue.queued_bytes;
        if (queue.active_id != 0) {
            ++stats.active_reply_senders;
            ++stats.reply_datagrams;
            stats.reply_bytes += queue.active_payload_size;
        }
    }
    stats.native_dispatches = outstanding_jobs_;
    return stats;
}

bool UdpIngress::ReplaceHandler(
    std::unique_ptr<::proxy::PacketInbound> proxy) noexcept {
    if (!proxy) {
        return false;
    }
    proxy_ = std::move(proxy);
    return true;
}

bool UdpIngress::StageHandler(std::unique_ptr<::proxy::PacketInbound> proxy,
                              const BuildRequest& configuration) noexcept {
    if (!proxy || previous_proxy_) return false;
    staged_proxy_ = std::move(proxy);
    staged_configuration_ = &configuration;
    return true;
}

void UdpIngress::FinishHandler(bool commit, const DatagramSessionEnvironment& previous) noexcept {
    if (!staged_proxy_) return;
    staged_configuration_ = nullptr;
    if (commit) {
        previous_proxy_ = std::move(proxy_);
        previous_environment_ = previous;
        proxy_ = std::move(staged_proxy_);
    } else {
        staged_proxy_.reset();
    }
}

void UdpIngress::ReleasePreviousHandler() noexcept {
    previous_proxy_.reset();
    previous_environment_ = {};
}

proxy::PacketInbound& UdpIngress::HandlerFor(const UdpDatagramContext& datagram) noexcept {
    if (staged_proxy_ && datagram.environment.prepared.get() == staged_configuration_)
        return *staged_proxy_;
    if (previous_proxy_ && datagram.environment.prepared == previous_environment_.prepared)
        return *previous_proxy_;
    return *proxy_;
}

void UdpIngress::RequestStop() noexcept {
    if (state_ != State::Running) return;
    state_ = State::Stopping;
    while (!sockets_.empty()) {
        CloseSocket(*sockets_.begin()->second);
    }

    CloseMatchingJobs([](const ClientSession&) noexcept { return true; });
    NotifyCompletion();
}

net::awaitable<void> UdpIngress::AsyncJoin() {
    const bool previous_throw_setting = co_await net::this_coro::throw_if_cancelled();
    co_await net::this_coro::throw_if_cancelled(false);
    std::exception_ptr failure;
    const bool observer_conflict = join_observers_ != 0;
    if (!observer_conflict) {
        ++join_observers_;
        struct ReleaseObserver {
            size_t& observers;
            ~ReleaseObserver() { --observers; }
        } release{join_observers_};
        try {
            while (Busy()) {
                auto [ec] = co_await completion_signal_.async_receive(
                    net::as_tuple(asio::bind_cancellation_slot(
                        asio::cancellation_slot{}, net::use_awaitable)));
                if (ec && Busy())
                    throw IoSystemError(ec, "UDP native dispatch join failed");
            }
            if (state_ == State::Stopping)
                state_ = State::Drained;
        } catch (...) {
            failure = std::current_exception();
        }
    }
    co_await net::this_coro::throw_if_cancelled(previous_throw_setting);
    if (observer_conflict)
        throw std::logic_error("UdpIngress AsyncJoin supports one observer");
    if (failure) std::rethrow_exception(failure);
}

void UdpIngress::DetachNativeJob(ClientSession& session) noexcept {
    if (!session.job_registered_) return;
    if (session.job_linked_) {
        if (session.job_previous_)
            session.job_previous_->job_next_ = session.job_next_;
        else if (jobs_ == &session)
            jobs_ = session.job_next_;
        if (session.job_next_)
            session.job_next_->job_previous_ = session.job_previous_;
    }
    session.job_previous_ = nullptr;
    session.job_next_ = nullptr;
    session.job_registered_ = false;
    session.job_linked_ = false;
    if (outstanding_jobs_ == 0) {
        common::FailRuntime("udp-ingress", "native dispatch completion underflow");
    }
    --outstanding_jobs_;
    NotifyCompletion();
}

void UdpIngress::RetireNativeJob(ClientSession& session) noexcept {
    session.job_pin_.reset();
    session.request_.reset();
    DetachNativeJob(session);
}

void UdpIngress::RegisterNativeJob(const ClientSessionPtr& session) {
    session->job_registered_ = true;
    session->job_pin_ = session;
    session->job_previous_ = nullptr;
    session->job_next_ = jobs_;
    session->job_linked_ = true;
    if (jobs_) jobs_->job_previous_ = session.get();
    jobs_ = session.get();
    ++outstanding_jobs_;
}

// One run per association. Admission happens before the first Dispatch;
// packets arriving meanwhile wait in the bounded association queue, and a
// rejection closes the association, dropping them. The frame owns the
// connection reservations and the online-device guard until it ends.
net::awaitable<void> UdpIngress::RunNativeDispatch(ClientSessionPtr client_session) {
    auto& request = *client_session->request_;
    co_await InboundHandler::DispatchNativeAssociation(
        *request.io_context,
        *request.dispatcher,
        request.policy,
        *request.admission,
        *request.request_load,
        request.timeouts,
        std::move(request.profile),
        transport::Link{client_session.get(), client_session.get(), client_session.get()},
        request.context);
    client_session->Close();
}

void UdpIngress::ProcessDatagram(const UdpDatagramContext& datagram) {
    if (state_ != State::Running || !proxy_ ||
        !datagram.socket || !OwnsSocket(*datagram.socket) || datagram.payload.empty()) {
        return;
    }
    if (!datagram.receiver) {
        LOG_NET_DEBUG(
            "UDP datagram rejected worker={} tag={} > missing prepared receiver",
            datagram.worker_id,
            tag_);
        return;
    }
    const auto* old_environment = datagram.previous_environment;
    auto* old_proxy = proxy_.get();
    if (!old_environment && previous_proxy_) {
        old_environment = &previous_environment_;
        old_proxy = previous_proxy_.get();
    }
    if (old_environment && old_environment->prepared != datagram.environment.prepared) {
        const UdpDatagramContext previous{
            .socket = datagram.socket, .client_endpoint = datagram.client_endpoint,
            .payload = datagram.payload,
            .receiver = &old_environment->handler->ReceiverSettings(),
            .io_context = datagram.io_context, .worker_id = datagram.worker_id,
            .environment = *old_environment, .allow_new_sessions = false,
            .retiring_users = datagram.retiring_users,
        };
        if (ProcessDatagramWith(previous, *old_proxy)) return;
    }
    (void)ProcessDatagramWith(datagram, HandlerFor(datagram));
}

bool UdpIngress::ProcessDatagramWith(const UdpDatagramContext& datagram, proxy::PacketInbound& decoder) {
    const std::string_view tag = datagram.receiver->inbound_tag.empty()
        ? std::string_view(tag_) : std::string_view(datagram.receiver->inbound_tag);

    auto& socket = *datagram.socket;
    const auto now = std::chrono::steady_clock::now();

    auto decoded = decoder.Process(proxy::InboundDatagramRequest{
        .tag = tag,
        .payload = datagram.payload,
        .associations = &socket.associations,
        .configuration = datagram.environment.prepared
            ? datagram.environment.prepared->settings.get() : nullptr,
        .worker_id = datagram.worker_id,
        .client_endpoint = datagram.client_endpoint,
        .users = !datagram.allow_new_sessions && datagram.retiring_users
            ? *datagram.retiring_users : datagram.environment.admission->users,
    });
    if (!decoded) {
        const bool rejected_association =
            decoded.error() == common::ErrorCode::PROTOCOL_ASSOCIATION_REJECTED;
        if (!datagram.allow_new_sessions && !rejected_association) return false;
        if (decoded.error() == common::ErrorCode::PROTOCOL_AUTH_FAILED &&
            (::infra::Log::ShouldLog(::infra::LogLevel::WARN) ||
             ::infra::Log::IsInitialized())) {
            // Datagram sources are socket peers, never PROXY protocol clients,
            // so a credential failure is logged without feeding the ban table.
            const auto normalized_client_addr =
                common::NormalizeAddress(datagram.client_endpoint.address());
            common::Context rejected;
            rejected.worker_id = datagram.worker_id;
            rejected.inbound.tag = tag;
            rejected.inbound.source_addr = normalized_client_addr;
            rejected.inbound.source_ip = common::AddressText(normalized_client_addr).View();
            rejected.inbound.source_port = datagram.client_endpoint.port();
            app::LogInboundAuthFailure(
                rejected, "datagram authentication or validation failed");
        }
        (void)app::RejectInbound(datagram.environment.admission->stats, nullptr, decoded.error());
        // A rejected authenticated association cannot be retried as a new one.
        return rejected_association;
    }
    if (decoded->association_policy && decoded->session_id && decoded->packet_id) {
        const auto& prepared = datagram.environment.prepared;
        if (!prepared || !prepared->settings) return false;
        if (decoded->committed_association) {
            const ClientSessionKey key{decoded->session_owner, decoded->session_id, {},
                                       prepared->settings.get()};
            if (auto row = socket.sessions.find(key); row != socket.sessions.end()) {
                if (row->second.link) {
                    auto session = row->second.link;
                    if (session->handoff_record_ && !session->Closed() &&
                        session->handoff_record_->association.get() == decoded->committed_association) {
                        row->second.reclaim_hook.last_active = now;
                        session->UpdateReplyEndpoint(datagram.client_endpoint);
                        (void)session->Push(decoded->target, std::move(decoded->payload));
                    }
                }
            }
            return true;
        }
        if (!decoded->user) return false;
        const UdpHandoffIdentity identity{
            &socket,
            ClientSessionKey{decoded->session_owner, decoded->session_id, {},
                             prepared->settings.get()}};
        if (relay_) {
            if (RouteSessionDatagram(datagram, identity, *decoded)) return true;
        } else if (datagram.environment.admission->coordinator.WorkerCount() > 1) {
            (void)RejectInbound(datagram.environment.admission->stats, nullptr,
                                common::ErrorCode::INTERNAL);
            return true;
        }
        if (!datagram.allow_new_sessions) {
            const auto* record = handoff_directory_.Find(identity);
            const auto known = record ? record->session.lock() : nullptr;
            if (!known || known->Closed()) return false;
        }
        DeliverSessionDatagram(datagram, identity, std::move(*decoded), now);
        return true;
    }
    if (!datagram.allow_new_sessions) {
        const ClientSessionKey key{
            decoded->session_owner, decoded->session_id, datagram.client_endpoint,
            datagram.environment.prepared ? datagram.environment.prepared->settings.get() : nullptr};
        const auto existing = socket.sessions.find(key);
        if (existing == socket.sessions.end() || !existing->second.link ||
            ShouldReclaim(existing->second, now, existing->second.reclaim_hook.idle_timeout)) return false;
    }
    ProcessDecoded(datagram, std::move(*decoded), now);
    return true;
}

void UdpIngress::DeliverSessionDatagram(const UdpDatagramContext& datagram,
    const UdpHandoffIdentity& identity, proxy::InboundDatagramResult decoded,
    std::chrono::steady_clock::time_point now, UdpResourceBudget::AssociationLease association) {
    auto record = handoff_directory_.Claim(
        identity, datagram.environment.prepared->settings, *decoded.association_policy);
    if (!record) return;
    record->socket_pin = datagram.socket->shared_from_this();
    auto release_claim = MakeScopeExit([record]() noexcept {
        record->association->claimed = false;
    });
    if (auto session = record->session.lock()) {
        if (session->Closed() ||
            !record->association->Check(*decoded.packet_id, datagram.worker_id,
                datagram.client_endpoint, proxy::InboundDatagramCheck::Commit)) {
            return;
        }
        session->UpdateReplyEndpoint(datagram.client_endpoint);
        if (auto* hook = session->association_hook_) {
            hook->last_active = now;
        }
        (void)session->Push(decoded.target, std::move(decoded.payload));
        return;
    }
    if (!record->association->Check(*decoded.packet_id, datagram.worker_id,
            datagram.client_endpoint, proxy::InboundDatagramCheck::Commit)) {
        return;
    }
    ProcessDecoded(datagram, std::move(decoded), now, std::move(record), std::move(association));
}

// What a claim holds while the coordinator decides which Worker runs the
// session: the datagrams that arrived meanwhile, and what creating the
// session here needs once the synchronous decode views are gone.
struct UdpIngress::PendingSessionClaim {
    struct Datagram {
        udp::endpoint client;
        uint64_t packet_id = 0;
        common::TargetAddress target;
        common::MultiBuffer payload;
        std::optional<common::ForwardedMetadata> forwarded;
        // The Worker that received it.
        uint32_t source = 0;
        UdpResourceBudget::PayloadReservation reservation{};
    };

    explicit PendingSessionClaim(UdpIngress& ingress) noexcept
        : ingress(ingress), association(ingress.budget_.AcquireAssociation()) {}
    ~PendingSessionClaim() { Release(); }

    UdpIngress& ingress;
    UdpResourceBudget::AssociationLease association;
    SocketStatePtr socket;
    DatagramSessionEnvironment environment;
    const proxy::InboundDatagramAssociationPolicy* policy = nullptr;
    common::UserProfile profile;
    uint32_t worker_id = 0;
    uint64_t token = 0;
    common::RingDeque<Datagram> datagrams;

    void Queue(Datagram datagram) {
        if (datagrams.size() >= kMaxPendingClaimDatagrams) return;
        datagram.reservation = ingress.budget_.ReservePayload(datagram.payload);
        if (datagram.reservation) datagrams.push_back(std::move(datagram));
    }

    void Release() noexcept {
        if (token) {
            ingress.owned_tokens_.erase(token);
            common::MaybeShrinkHashContainer(ingress.owned_tokens_);
            ingress.relay_->ReleaseToken(token);
            while (!datagrams.empty()) {
                const auto source = datagrams.front().source;
                if (source != ingress.relay_->Index()) ingress.relay_->SendGone(source, token);
                datagrams.pop_front();
            }
            token = 0;
        }
        datagrams.clear();
        association = {};
    }
};

bool UdpIngress::RouteSessionDatagram(const UdpDatagramContext& datagram,
    const UdpHandoffIdentity& identity, proxy::InboundDatagramResult& decoded) {
    // A session this Worker runs takes its datagrams here.
    if (const auto* record = handoff_directory_.Find(identity)) {
        if (const auto session = record->session.lock(); session && !session->Closed()) {
            return false;
        }
    }
    const auto& routes = datagram.socket->remote_routes;
    if (const auto route = routes.find(identity.client); route != routes.end()) {
        if (common::SetUdpTarget(decoded.payload, decoded.target)) {
            relay_->Forward(route->second.owner.worker, route->second.owner.token,
                            *decoded.packet_id, datagram.client_endpoint,
                            std::move(decoded.payload));
        }
        return true;
    }
    try {
        if (const auto pending = pending_claims_.find(identity); pending != pending_claims_.end()) {
            pending->second->Queue(PendingSessionClaim::Datagram{
                .client = datagram.client_endpoint, .packet_id = *decoded.packet_id,
                .target = std::move(decoded.target), .payload = std::move(decoded.payload),
                .forwarded = std::move(decoded.forwarded), .source = relay_->Index()});
            return true;
        }
        if (!datagram.allow_new_sessions) return false;
        StartSessionClaim(datagram, identity, decoded);
    } catch (...) {
        ReportSessionClaimFailure(datagram.environment.admission->stats, std::current_exception());
    }
    return true;
}

void UdpIngress::StartSessionClaim(const UdpDatagramContext& datagram,
    const UdpHandoffIdentity& identity, proxy::InboundDatagramResult& decoded) {
    const auto& admission = *datagram.environment.admission;
    if (pending_claims_.size() >= kMaxPendingSessionClaims) {
        (void)RejectInbound(admission.stats, nullptr, common::ErrorCode::RESOURCE_EXHAUSTED);
        return;
    }
    auto claim = std::make_unique<PendingSessionClaim>(*this);
    claim->socket = datagram.socket->shared_from_this();
    claim->environment = datagram.environment;
    claim->policy = decoded.association_policy;
    claim->profile = *decoded.user;
    claim->worker_id = datagram.worker_id;
    claim->Queue(PendingSessionClaim::Datagram{
        .client = datagram.client_endpoint, .packet_id = *decoded.packet_id,
        .target = std::move(decoded.target), .payload = std::move(decoded.payload),
        .forwarded = std::move(decoded.forwarded), .source = relay_->Index()});
    if (claim->datagrams.empty()) return;
    const auto key = NativeSessionOwnerKey(*datagram.socket, identity.client);
    const auto [entry, inserted] = pending_claims_.try_emplace(identity, std::move(claim));
    if (!inserted) return;
    auto& pending = *entry->second;
    ++session_claims_;
    try {
        std::optional<SessionOwner> candidate;
        if (pending.association) {
            // Forwarding may start before the claim returns to this Worker.
            pending.token = relay_->ReserveToken(*this);
            owned_tokens_.try_emplace(pending.token, OwnedToken{.pending = &pending, .session = {}});
            candidate = SessionOwner{relay_->Index(), pending.token};
        }
        net::co_spawn(io_context_, ClaimSessionOwner(admission.coordinator, key, candidate),
            [this, identity, &stats = admission.stats](
                std::exception_ptr failure, SessionClaim result) noexcept {
                if (failure) result = std::move(failure);
                try {
                    ResolveSessionClaim(identity, std::move(result));
                } catch (...) {
                    ReportSessionClaimFailure(stats, std::current_exception());
                }
                --session_claims_;
                NotifyCompletion();
            });
    } catch (...) {
        --session_claims_;
        pending_claims_.erase(entry);
        throw;
    }
}

void UdpIngress::ResolveSessionClaim(const UdpHandoffIdentity& identity, SessionClaim claim) {
    auto pending = std::move(pending_claims_.extract(identity).mapped());
    common::MaybeShrinkHashContainer(pending_claims_);
    if (const auto* failure = std::get_if<std::exception_ptr>(&claim))
        std::rethrow_exception(*failure);
    if (state_ != State::Running || !OwnsSocket(*pending->socket)) return;

    if (const auto* rejection = std::get_if<SessionClaimRejection>(&claim)) {
        if (*rejection != SessionClaimRejection::Cancelled) {
            (void)RejectInbound(pending->environment.admission->stats, nullptr,
                                common::ErrorCode::RESOURCE_EXHAUSTED);
        }
        return;
    }
    if (const auto* owner = std::get_if<SessionOwner>(&claim)) {
        // A retired local socket can still own this key until its release is
        // drained. An existing token never authorizes another local dispatch.
        if (owner->worker == relay_->Index()) return;
        relay_->AddRoute(*pending->socket, identity.client, *pending->environment.prepared,
            *owner, std::chrono::steady_clock::now() + kRemoteRouteLease);
        while (!pending->datagrams.empty()) {
            auto datagram = std::move(pending->datagrams.front());
            pending->datagrams.pop_front();
            if (!common::SetUdpTarget(datagram.payload, datagram.target)) continue;
            relay_->Forward(owner->worker, owner->token, datagram.packet_id,
                            datagram.client, std::move(datagram.payload));
        }
        return;
    }
    auto& ownership = std::get<SessionOwnership>(claim);
    const auto* receiver = pending->environment.handler
        ? &pending->environment.handler->ReceiverSettings() : nullptr;
    if (!receiver || !pending->environment.prepared || !pending->environment.prepared->settings) {
        return;
    }
    std::shared_ptr<ClientSession> session;
    while (!pending->datagrams.empty()) {
        auto datagram = std::move(pending->datagrams.front());
        pending->datagrams.pop_front();
        const UdpDatagramContext context{
            .socket = pending->socket.get(),
            .client_endpoint = datagram.client,
            .payload = {},
            .receiver = receiver,
            .io_context = io_context_,
            .worker_id = pending->worker_id,
            .environment = pending->environment,
        };
        // The local input queue takes its own charge after setting the target.
        datagram.reservation = {};
        DeliverSessionDatagram(context, identity, proxy::InboundDatagramResult{
            .target = std::move(datagram.target),
            .payload = std::move(datagram.payload),
            .forwarded = std::move(datagram.forwarded),
            .session_id = identity.client.session_id,
            .session_owner = identity.client.owner,
            .packet_id = datagram.packet_id,
            .association_policy = pending->policy,
            .user = &pending->profile,
        }, std::chrono::steady_clock::now(), std::move(pending->association));
        if (!session) {
            const auto* record = handoff_directory_.Find(identity);
            session = record ? record->session.lock() : nullptr;
            if (!session || session->Closed()) return;
            owned_tokens_.at(pending->token) = OwnedToken{.pending = nullptr, .session = session};
            session->relay_token_ = std::exchange(pending->token, 0);
            session->ownership_.emplace(std::move(ownership));
        }
        if (datagram.source != relay_->Index() && session->relay_token_ &&
            std::find(session->relay_sources_.begin(), session->relay_sources_.end(),
                      datagram.source) == session->relay_sources_.end()) {
            session->relay_sources_.push_back(datagram.source);
        }
    }
}

void UdpIngress::ReceiveRelayedDatagram(uint32_t from, uint64_t token, uint64_t packet_id,
                                        const udp::endpoint& client,
                                        common::MultiBuffer payload) noexcept {
    const auto found = owned_tokens_.find(token);
    if (found == owned_tokens_.end()) {
        relay_->SendGone(from, token);
        return;
    }
    const auto datagram = common::InspectUdpDatagram(payload);
    if (!datagram.Valid()) return;
    auto* pending = found->second.pending;
    const auto session = found->second.session.lock();
    if (!pending && (!session || session->Closed() || !session->handoff_record_)) {
        relay_->SendGone(from, token);
        return;
    }
    try {
        common::TargetAddress target = *datagram.target;
        if (pending) {
            pending->Queue(PendingSessionClaim::Datagram{
                .client = client, .packet_id = packet_id, .target = std::move(target),
                .payload = std::move(payload), .forwarded = std::nullopt, .source = from});
            return;
        }
        // The path rule of the association treats this Worker's socket as
        // the path, whichever Worker received the datagram.
        if (!session->handoff_record_->association->Check(packet_id, session->reply_.worker_id,
                client, proxy::InboundDatagramCheck::Commit)) {
            return;
        }
        if (auto* hook = session->association_hook_) {
            hook->last_active = std::chrono::steady_clock::now();
        }
        session->UpdateReplyEndpoint(client);
        if (std::find(session->relay_sources_.begin(), session->relay_sources_.end(), from) ==
            session->relay_sources_.end()) {
            session->relay_sources_.push_back(from);
        }
        (void)session->Push(target, std::move(payload));
    } catch (...) {
        auto& stats = pending ? pending->environment.admission->stats : session->request_->admission->stats;
        ReportSessionClaimFailure(stats, std::current_exception());
    }
}

void UdpIngress::ReleaseOwnedSession(ClientSession& session) noexcept {
    const uint64_t token = std::exchange(session.relay_token_, 0);
    session.ownership_.reset();
    if (!relay_) return;
    owned_tokens_.erase(token);
    common::MaybeShrinkHashContainer(owned_tokens_);
    relay_->ReleaseToken(token);
    for (const uint32_t source : session.relay_sources_) relay_->SendGone(source, token);
    session.relay_sources_.clear();
}

void UdpIngress::ProcessDecoded(const UdpDatagramContext& datagram,
    proxy::InboundDatagramResult result, std::chrono::steady_clock::time_point now,
    std::shared_ptr<UdpHandoffRecord> record, UdpResourceBudget::AssociationLease association) {
    auto* decoded = &result;
    auto& socket = *datagram.socket;

    auto client_key_log = [&]() {
        return common::TargetAddress(
            common::NormalizeAddress(datagram.client_endpoint.address()),
            datagram.client_endpoint.port());
    };
    const ClientSessionKey client_session_key{
        decoded->session_owner, decoded->session_id, datagram.client_endpoint,
        datagram.environment.prepared
            ? datagram.environment.prepared->settings.get() : nullptr};
    if (decoded->session_owner.size == 0) {
        LOG_NET_DEBUG(
            "UDP datagram rejected worker={} client={} > missing authenticated session owner",
            datagram.worker_id,
            client_key_log());
        return;
    }

    ClientSessionPtr current_session;
    {
        if (auto row = socket.sessions.find(client_session_key);
            row != socket.sessions.end()) {
            if (ShouldReclaim(
                    row->second, now, row->second.reclaim_hook.idle_timeout)) {
                ReclaimAssociation(row->second.reclaim_hook, now);
                // Synchronous cancellation may retire or replace the listener.
                // The decoded packet cannot create a request for its old socket.
                if (!OwnsSocket(socket)) return;
            } else if (row->second.link && !row->second.link->Closed()) {
                current_session = row->second.link;
                if (current_session->Owns(decoded->session_owner)) {
                    row->second.reclaim_hook.last_active = now;
                }
            }
        }
    }
    const bool need_new_session = !current_session;
    ClientSessionPtr packet_session = std::move(current_session);
    ClientSessionPtr preparation_session;
    auto preparation_guard = MakeScopeExit([&]() noexcept {
        if (preparation_session) preparation_session->Close();
    });

    if (need_new_session) {
        if (!datagram.allow_new_sessions) return;
        if (!decoded->user) {
            LOG_NET_DEBUG(
                "UDP datagram rejected worker={} client={} > missing authenticated user",
                datagram.worker_id,
                client_key_log());
            return;
        }
        auto response = HandlerFor(datagram).CreateDatagramResponse(*decoded);
        if (!response || !*response) {
            LOG_NET_DEBUG("UDP response preparation failed worker={} client={}",
                          datagram.worker_id, client_key_log());
            return;
        }

        if (!OwnsSocket(socket) || state_ != State::Running) return;
        const auto local_endpoint = socket.local_endpoint;

        const uint32_t worker_id = datagram.worker_id;
        auto socket_pin = socket.shared_from_this();
        ReplyRoute reply{
            .socket = socket_pin,
            .response = std::move(*response),
            .owner = this,
            .worker_id = worker_id};
        auto client_session = CreateClientSession(
            socket_pin, client_session_key, datagram.io_context,
            std::move(reply), datagram.client_endpoint,
            decoded->session_owner, now, datagram.environment.timeouts.IdleTimeout(), record,
            std::move(association));
        if (!client_session) return;
        packet_session = client_session;
        preparation_session = client_session;
        if (state_ != State::Running ||
            !OwnsSocket(socket)) {
            client_session->Close();
            return;
        }
        if (record) {
            if (!OwnsSocket(socket)) return;
            socket.associations.insert_or_assign(
                proxy::InboundDatagramAssociationKey{decoded->session_owner, *decoded->session_id,
                    client_session_key.configuration},
                record->association.get());
        }
        client_session->request_.emplace(datagram.receiver->dispatch_policy);
        auto& request = *client_session->request_;
        request.inbound = datagram.environment.handler;
        auto& ctx = request.context;
        ctx.conn_id = common::NewID(datagram.worker_id);
        ctx.worker_id = datagram.worker_id;
        const std::string_view inbound_tag = datagram.receiver->inbound_tag.empty()
            ? std::string_view(tag_)
            : std::string_view(datagram.receiver->inbound_tag);
        ctx.inbound.tag.assign(inbound_tag);
        ctx.inbound.accounting_key.assign(datagram.receiver->accounting_key);
        if (const auto* route_tags = datagram.receiver->RouteInboundTags()) {
            ctx.inbound.tags.reserve(route_tags->size());
            for (const auto& route_tag : *route_tags)
                ctx.inbound.tags.emplace_back(route_tag);
        }
        const auto client_address =
            common::NormalizeAddress(datagram.client_endpoint.address());
        const common::AddressText client_ip(client_address);
        ctx.inbound.source_ip.assign(client_ip.View());
        ctx.inbound.source_addr = client_address;
        ctx.inbound.source_port = datagram.client_endpoint.port();
        ctx.inbound.local_endpoint = local_endpoint;
        request.profile = *decoded->user;
        const auto& env = datagram.environment;
        request.dispatcher = env.dispatcher;
        request.admission = env.admission;
        request.request_load = env.request_load;
        BindInboundRequestTarget(
            ctx,
            InboundRequestTarget{
                common::Network::UDP,
                decoded->target,
                std::move(decoded->forwarded)});
        request.io_context = &datagram.io_context;
        request.timeouts = env.timeouts;
        if (!packet_session->Push(decoded->target, std::move(decoded->payload))) {
            LOG_NET_DEBUG("UDP link enqueue failed worker={} client={}",
                          datagram.worker_id, client_key_log());
            return;
        }
        RegisterNativeJob(client_session);
        try {
            net::co_spawn(
                datagram.io_context.get_executor(),
                RunNativeDispatch(client_session),
                [this, client_session, worker_id](std::exception_ptr error) {
                    client_session->Close();
                    RetireNativeJob(*client_session);
                    if (error) {
                        try {
                            try { std::rethrow_exception(error); }
                            catch (const IoSystemError& failure) {
                                if (failure.code() != net::error::operation_aborted &&
                                    failure.code() != net::error::eof)
                                    LOG_ERROR("UDP completion failed worker={} > {}", worker_id, failure.what());
                            } catch (const std::exception& failure) {
                                LOG_ERROR("UDP completion failed worker={} > {}", worker_id, failure.what());
                            } catch (...) {
                                LOG_ERROR("UDP completion failed worker={} > unknown error", worker_id);
                            }
                        } catch (...) {} // Completion cleanup must survive logging allocation failures.
                    }
                });
        } catch (...) {
            RetireNativeJob(*client_session);
            client_session->Close();
            throw;
        }
        preparation_session.reset();
        preparation_guard.Release();
        return;
    }

    if (!packet_session || packet_session->Closed() ||
        !packet_session->Owns(decoded->session_owner)) {
        decoded->payload.clear();
        return;
    }
    // `last_active` was already updated during the initial lookup.
    packet_session->UpdateReplyEndpoint(datagram.client_endpoint);
    if (!packet_session->Push(decoded->target, std::move(decoded->payload))) {
        LOG_NET_DEBUG("UDP link enqueue failed worker={} client={}",
                         datagram.worker_id, client_key_log());
    }
}

UdpIngress::ReplyEnqueueResult UdpIngress::EnqueueReply(
    const SocketStatePtr& socket, udp::endpoint endpoint, common::MultiBuffer payload) {
    if (!socket || !OwnsSocket(*socket) || state_ != State::Running)
        return ReplyEnqueueResult::Rejected;
    const auto bytes = payload.byte_size();
    if (bytes == 0 || WouldOverflowUdpQueue(socket->pending.size(), socket->queued_bytes, bytes))
        return ReplyEnqueueResult::Rejected;
    auto reservation = budget_.ReservePayload(payload);
    if (!reservation) return ReplyEnqueueResult::Rejected;
    const bool start = !socket->sender_running && socket->active_id == 0;
    socket->pending.push_back(SocketState::QueuedReply{
        std::move(endpoint), std::move(payload), bytes, std::move(reservation)});
    socket->queued_bytes += bytes;
    return start ? ReplyEnqueueResult::StartSend : ReplyEnqueueResult::Queued;
}

std::optional<UdpIngress::PendingUdpReply> UdpIngress::CompleteReplySend(
    SocketState& socket, uint64_t id) {
    if (id == 0 || socket.active_id != id) return std::nullopt;
    socket.active_id = 0;
    socket.active_payload_size = 0;
    return BeginReplySend(socket);
}

void UdpIngress::ClearReplyQueue(SocketState& socket) noexcept {
    socket.pending.clear();
    socket.queued_bytes = 0;
    socket.active_id = 0;
    socket.active_payload_size = 0;
    for (auto* waiter = socket.reply_waiters_head; waiter; waiter = waiter->next) {
        waiter->woken = true;
        waiter->session->WakeReplyRoom();
    }
}

bool UdpIngress::SendReply(const SocketStatePtr& socket, udp::endpoint endpoint,
                          common::MultiBuffer payload, uint32_t worker_id) {
    const auto result = EnqueueReply(socket, std::move(endpoint), std::move(payload));
    if (result == ReplyEnqueueResult::Rejected) return false;
    if (result != ReplyEnqueueResult::StartSend) return true;
    socket->sender_running = true;
    ++reply_senders_;
    try {
        net::co_spawn(io_context_, SendUdpReplies(*this, socket, worker_id),
            [this, socket, worker_id](std::exception_ptr error) {
                socket->sender_running = false;
                --reply_senders_;
                if (error) {
                    ClearReplyQueue(*socket);
                    try {
                        try { std::rethrow_exception(error); }
                        catch (const std::exception& failure) {
                            LOG_ERROR("UDP reply sender failed worker={} > {}", worker_id, failure.what());
                        } catch (...) {
                            LOG_ERROR("UDP reply sender failed worker={} > unknown error", worker_id);
                        }
                    } catch (...) {}
                }
                NotifyCompletion();
            });
    } catch (...) {
        socket->sender_running = false;
        --reply_senders_;
        ClearReplyQueue(*socket);
        NotifyCompletion();
        throw;
    }
    return true;
}

net::awaitable<void> UdpIngress::SendUdpReplies(
    UdpIngress& ingress, SocketStatePtr socket, uint32_t worker_id) {
    auto packet = ingress.BeginReplySend(*socket);
    while (packet && ingress.OwnsSocket(*socket)) {
        auto [ec, bytes] = co_await socket->socket->async_send_to(
            packet->SendBuffers(), packet->endpoint, net::as_tuple(net::use_awaitable));
        // Only a cancelled or closed socket ends the sender. Errors of one
        // destination (EMSGSIZE, ENETUNREACH, EHOSTUNREACH, a netfilter
        // EPERM/EACCES, ENOBUFS, an ICMP-reported ECONNREFUSED) lose that
        // datagram alone: the queue holds every session of this listener.
        if (ec == net::error::operation_aborted || ec == net::error::bad_descriptor) {
            ingress.ClearReplyQueue(*socket);
            co_return;
        }
        if (ec || bytes != packet->payload.byte_size()) {
            LOG_NET_DEBUG("UDP reply dropped worker={} > {}", worker_id,
                          ec ? ec.message() : std::string("short datagram write"));
        }
        packet = ingress.CompleteReplySend(*socket, packet->id);
    }
    ingress.ClearReplyQueue(*socket);
}

void UdpIngress::NotifyCompletion() noexcept {
    if (Busy()) return;
    if (state_ == State::Stopping) state_ = State::Drained;
    if (join_observers_ == 0) return;
    try {
        if (!completion_signal_.try_send(IoErrorCode{}))
            common::FailRuntime("udp-ingress-join", "completion channel full");
    } catch (...) {
        common::FailRuntime("udp-ingress-join", "completion signal failed");
    }
}

UdpIngress::ClientSessionPtr UdpIngress::CreateClientSession(
    const SocketStatePtr& socket, const ClientSessionKey& client_key,
    net::io_context& io_context, ReplyRoute reply, udp::endpoint reply_endpoint,
    proxy::InboundDatagramOwner owner, std::chrono::steady_clock::time_point last_active,
    std::chrono::seconds idle_timeout, std::shared_ptr<UdpHandoffRecord> record,
    UdpResourceBudget::AssociationLease association) {
    if (state_ != State::Running || !socket || !OwnsSocket(*socket) ||
        client_key.owner.size == 0 || !client_key.owner.Same(owner)) return nullptr;
    if (!association) association = budget_.AcquireAssociation();
    if (!association) return nullptr;
    auto session = std::make_shared<ClientSession>(
        io_context, std::move(reply), std::move(reply_endpoint), std::move(owner),
        budget_, std::move(association), record);
    reclaimer_.ReserveRow();
    auto [row, inserted] = socket->sessions.try_emplace(client_key);
    auto previous = std::move(row->second.link);
    if (inserted) {
        ++socket->session_count;
    } else {
        if (!previous || previous->Closed()) {
            if (socket->closed_session_count > 0) --socket->closed_session_count;
        }
        if (previous) {
            socket->input_datagrams -= previous->input_queue_.size();
            socket->input_bytes -= previous->queued_bytes_;
            previous->association_hook_ = nullptr;
        }
        SetLocalAssociation(row->second.reclaim_hook, nullptr);
    }
    row->second.link = session;
    row->second.reclaim_hook.last_active = last_active;
    if (inserted) {
        Link(row->second, *socket, row->first, idle_timeout);
    } else {
        row->second.reclaim_hook.idle_timeout = idle_timeout;
        session->association_hook_ = &row->second.reclaim_hook;
        reclaimer_.Rearm(row->second.reclaim_hook, UdpAssociationExpiry(last_active, idle_timeout));
    }
    if (record) record->session = session;
    if (previous) previous->Close();
    return session;
}

void UdpIngress::ReclaimAssociation(
    UdpAssociationHook& hook, std::chrono::steady_clock::time_point now) noexcept {
    auto* socket = hook.socket;
    if (!socket) return;
    auto row = socket->sessions.find(*hook.client_key);
    if (row == socket->sessions.end() || &row->second.reclaim_hook != &hook) {
        reclaimer_.Unregister(hook);
        return;
    }
    if (!ShouldReclaim(row->second, now, hook.idle_timeout)) {
        reclaimer_.Rearm(hook, UdpAssociationExpiry(hook.last_active, hook.idle_timeout));
        return;
    }
    auto session = row->second.link;
    Unlink(row->second);
    socket->sessions.erase(row);
    common::MaybeShrinkHashContainer(socket->sessions);
    if (session) session->Close();
}

void UdpIngress::CleanupClientSessions(SocketState& socket) noexcept {
    for (auto& [key, row] : socket.sessions) {
        (void)key;
        Unlink(row);
    }
    decltype(socket.sessions) detached;
    detached.swap(socket.sessions);
    for (auto& [key, row] : detached) {
        (void)key;
        if (row.link) row.link->Close();
    }
}

void UdpIngress::CleanupAllClientSessions() noexcept {
    for (;;) {
        const auto found = std::find_if(sockets_.begin(), sockets_.end(),
            [](const auto& entry) { return !entry.second->sessions.empty(); });
        if (found == sockets_.end()) return;
        auto socket = found->second;
        CleanupClientSessions(*socket);
    }
}

UdpIngress::SocketStatePtr UdpIngress::AttachSocket(SocketPtr socket) {
    if (!socket || state_ != State::Running) return nullptr;
    for (const auto& [identity, state] : sockets_) {
        (void)identity;
        if (state->socket == socket) return nullptr;
    }
    auto state = std::make_shared<SocketState>();
    state->owner = this;
    state->socket = std::move(socket);
    IoErrorCode ec;
    const auto local = state->socket->local_endpoint(ec);
    if (!ec && !local.address().is_unspecified())
        state->local_endpoint.emplace(common::NormalizeAddress(local.address()), local.port());
    if (!ec) state->bound_endpoint = local;
    sockets_.emplace(state.get(), state);
    return state;
}

bool UdpIngress::OwnsSocket(const SocketState& socket) const noexcept {
    return socket.owner == this;
}

size_t UdpIngress::SocketCount() const noexcept { return sockets_.size(); }

void UdpIngress::CloseSocket(SocketState& socket) noexcept {
    auto found = sockets_.find(&socket);
    if (found == sockets_.end()) return;
    auto pin = std::move(found->second);
    sockets_.erase(found);
    // Keep the socket identity pinned until completion, but return local
    // budgets immediately and stop accepting relay traffic for this socket.
    for (auto& [identity, pending] : pending_claims_) {
        if (identity.socket == &socket) pending->Release();
    }
    while (!socket.remote_routes.empty()) {
        relay_->RemoveRoute(socket.remote_routes.begin()->second);
    }
    socket.owner = nullptr;
    ClearReplyQueue(socket);
    IoErrorCode ec;
    socket.socket->cancel(ec);
    socket.socket->close(ec);
    CleanupClientSessions(socket);
    CloseMatchingJobs([&socket](const ClientSession& job) noexcept {
        return job.reply_.socket.get() == &socket;
    });
}

template <typename Pred>
void UdpIngress::CloseMatchingJobs(Pred&& match) noexcept {
    ClientSession* notify = nullptr;
    for (auto* job = jobs_; job;) {
        auto* next = job->job_next_;
        if (match(*job)) {
            if (job->job_previous_) job->job_previous_->job_next_ = next;
            else jobs_ = next;
            if (next) next->job_previous_ = job->job_previous_;
            job->job_previous_ = nullptr;
            job->job_next_ = nullptr;
            job->job_linked_ = false;
            job->notification_pin_ = job->job_pin_.lock();
            job->notify_next_ = notify;
            notify = job;
        }
        job = next;
    }
    while (notify) {
        auto* current = notify;
        notify = current->notify_next_;
        current->notify_next_ = nullptr;
        auto session = std::move(current->notification_pin_);
        if (session) session->Close();
    }
}

UdpHandoffRecord* UdpHandoffDirectory::Find(const UdpHandoffIdentity& key) const noexcept {
    const auto found = records_.find(key);
    return found == records_.end() ? nullptr : found->second.get();
}

std::shared_ptr<UdpHandoffRecord> UdpHandoffDirectory::Claim(
    const UdpHandoffIdentity& key,
    std::shared_ptr<const PreparedInboundSettings> configuration,
    const proxy::InboundDatagramAssociationPolicy& policy) {
    using Clock = proxy::InboundDatagramAssociation::Clock;
    if (auto found = records_.find(key); found != records_.end()) {
        auto& record = found->second;
        if (&record->association->Policy() != &policy || record->association->claimed) return {};
        if (record->session.expired() &&
            record->association->ProtectedUntil() != Clock::time_point{} &&
            record->association->ProtectedUntil() < Clock::now()) {
            auto association = policy.create();
            record->association = std::move(association);
            record->configuration = std::move(configuration);
        }
        record->association->claimed = true;
        return record;
    }
    // 满表每次最多检查固定批次；游标跨请求续扫，绝不按包全表遍历。
    const auto now = Clock::now();
    const auto checks = std::min<std::size_t>(64, records_.size());
    for (std::size_t index = 0; records_.size() >= policy.capacity && cursor_ && index < checks; ++index) {
        auto* row = cursor_;
        cursor_ = row->next;
        if (row->association->claimed || !row->session.expired() ||
            row->association->ProtectedUntil() >= now) continue;
        if (row->next == row) cursor_ = nullptr;
        else {
            row->previous->next = row->next;
            row->next->previous = row->previous;
        }
        const auto* identity = std::exchange(row->identity, nullptr);
        row->previous = nullptr;
        row->next = nullptr;
        records_.erase(*identity);
    }
    common::MaybeShrinkHashContainer(records_);
    if (records_.size() >= policy.capacity) return {};
    auto record = std::make_shared<UdpHandoffRecord>(policy);
    record->configuration = std::move(configuration);
    const auto [inserted, accepted] = records_.emplace(key, record);
    if (!accepted) throw std::logic_error("duplicate UDP handoff identity");
    record->identity = &inserted->first;
    if (!cursor_) {
        record->next = record.get();
        record->previous = record.get();
        cursor_ = record.get();
    } else {
        record->next = cursor_;
        record->previous = cursor_->previous;
        cursor_->previous->next = record.get();
        cursor_->previous = record.get();
    }
    return record;
}

}  // namespace app
