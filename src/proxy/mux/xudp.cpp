#include "xudp.hpp"
#include "app/worker_extension.hpp"

#include "app/inbound_handler.hpp"
#include "app/group_coordinator.hpp"
#include "app/inbound_admission.hpp"
#include "common/allocator.hpp"
#include "common/hash.hpp"
#include "common/session.hpp"
#include "infra/runtime_config_types.hpp"
#include "infra/log.hpp"
#include "../inbound_process.hpp"
#include "routing/dispatcher.hpp"
#include "transport/timeout_scheduler.hpp"

#include <asio/as_tuple.hpp>
#include <asio/this_coro.hpp>
#include <asio/use_awaitable.hpp>
#include <openssl/sha.h>

#include <algorithm>
#include <cstring>
#include <exception>
#include <new>
#include <optional>
#include <string_view>
#include <utility>
#include <variant>

namespace proxy {
namespace {

using XudpKey = app::SessionOwnerKey;

// Uplink datagrams a flow holds for its outbound, and replies it holds while
// no sub-session is attached; beyond, datagrams drop.
constexpr size_t kMaxQueuedDatagrams = 256;
constexpr size_t kMaxQueuedBytes = 512 * 1024;
// Concurrent attachments of this Worker's sub-sessions to remote flows.
constexpr size_t kMaxClientSlots = 64 * 1024;

// A Global ID is scoped by the inbound and the identity (ID, email) it
// reports for the authenticated user: another user cannot take a flow over.
// Users an inbound does not tell apart share one scope, as in Xray.
XudpKey MakeXudpKey(const common::Context& ctx, const XudpGlobalId& global_id) noexcept {
    constexpr std::string_view kNamespace = "cnode/xudp";
    const auto& inbound = ctx.inbound;
    const uint64_t tag_size = inbound.tag.size();
    const uint64_t email_size = inbound.user_email.size();
    SHA256_CTX context;
    SHA256_Init(&context);
    SHA256_Update(&context, kNamespace.data(), kNamespace.size());
    SHA256_Update(&context, &tag_size, sizeof(tag_size));
    SHA256_Update(&context, inbound.tag.data(), inbound.tag.size());
    SHA256_Update(&context, &inbound.user_id, sizeof(inbound.user_id));
    SHA256_Update(&context, &email_size, sizeof(email_size));
    SHA256_Update(&context, inbound.user_email.data(), inbound.user_email.size());
    SHA256_Update(&context, global_id.data(), global_id.size());
    XudpKey key;
    SHA256_Final(key.data(), &context);
    return key;
}

// A bounded queue of single-Buffer datagrams.
class DatagramQueue {
public:
    [[nodiscard]] static size_t Charge(const common::MultiBuffer& datagram) noexcept {
        return std::max<size_t>(datagram.byte_size(), common::Buffer::kSize);
    }
    [[nodiscard]] bool HasRoom(const common::MultiBuffer& datagram) const noexcept {
        return queue_.size() < kMaxQueuedDatagrams && Charge(datagram) <= kMaxQueuedBytes - bytes_;
    }
    [[nodiscard]] bool Push(common::MultiBuffer datagram) {
        if (!HasRoom(datagram)) return false;
        const size_t bytes = Charge(datagram);
        queue_.push_back(std::move(datagram));
        bytes_ += bytes;
        return true;
    }
    [[nodiscard]] bool Pop(common::MultiBuffer& datagram) noexcept {
        if (queue_.empty()) return false;
        datagram = std::move(queue_.front());
        queue_.pop_front();
        bytes_ -= std::min(bytes_, Charge(datagram));
        return true;
    }
    void Clear() noexcept {
        queue_.clear();
        bytes_ = 0;
    }

private:
    common::RingDeque<common::MultiBuffer> queue_;
    size_t bytes_ = 0;
};

// Waits on a frame-local channel until signalled or `cancellation` fires.
struct ChannelWait final : common::CancellationSubscription {
    explicit ChannelWait(common::SignalChannel& wake) noexcept : wake(wake) {}
    common::SignalChannel& wake;
    bool cancelled = false;

private:
    void OnCancellation(common::Cancellation) noexcept override {
        cancelled = true;
        common::TrySendNoexcept(wake);
    }
};

// Timer cancellation enqueues the existing wait operation; unlike sending a
// channel value, it needs no new allocation after the waiter was installed.
void WakeAttachment(net::steady_timer* timer) noexcept {
    if (timer) (void)timer->cancel();
}

struct AttachmentWait final : common::CancellationSubscription {
    explicit AttachmentWait(net::steady_timer& wake) noexcept : wake(wake) {}
    net::steady_timer& wake;
    bool cancelled = false;

private:
    void OnCancellation(common::Cancellation) noexcept override {
        cancelled = true;
        WakeAttachment(&wake);
    }
};

}  // namespace

// One XUDP flow, run by the Worker that started it: the outbound dispatch of
// its first sub-session, kept across the sub-sessions that take it over.
class XudpSession final : public transport::MultiBufferReader,
                          public transport::MultiBufferWriter,
                          private transport::TimeoutEvent,
                          public std::enable_shared_from_this<XudpSession> {
public:
    XudpSession(const XudpDispatchEnvironment& environment, const common::Context& sub_ctx,
                const XudpKey& key, XudpRelay* relay, XudpSessionTable& table);
    ~XudpSession() noexcept override;

    common::CancellationSource& Cancellation() noexcept override { return cancellation_; }
    [[nodiscard]] bool Closed() const noexcept { return closed_; }
    [[nodiscard]] bool Pending() const noexcept { return relay_ && !ownership; }
    [[nodiscard]] bool AttachedRemotely() const noexcept { return remote_.has_value(); }

    // Starts the dispatch, owned by the Worker's flow table.
    void Start();
    void Close() noexcept;
    // io_context shutdown without a Worker stop: forgets every attachment
    // without calling it.
    void Abandon() noexcept {
        closed_ = true;
        local_ = nullptr;
        remote_.reset();
        TimeoutEvent::Cancel();
        ownership.reset();
        token = 0;
    }

    void AttachLocal(XudpClient& client);
    void DetachLocal(XudpClient& client) noexcept;
    void AttachRemote(uint32_t from, uint32_t slot, uint64_t generation);
    void DetachRemote() noexcept;
    void PushUplink(common::MultiBuffer datagram) noexcept;
    // A local carrier waits here instead of losing datagrams to a full
    // flow queue: the wait holds back its Mux connection. False once the
    // flow closed or `carrier` (the sub-session's) was cancelled.
    [[nodiscard]] net::awaitable<bool> AwaitUplinkRoom(
        const common::MultiBuffer& datagram, common::CancellationSource& carrier);
    // The common case of AwaitUplinkRoom, without its wait state.
    [[nodiscard]] bool UplinkReady(const common::MultiBuffer& datagram,
                                   const common::CancellationSource& carrier) const noexcept {
        return !closed_ && !carrier.Stopped() && uplink_.HasRoom(datagram);
    }

    net::awaitable<common::MultiBuffer> ReadMultiBuffer() override;
    net::awaitable<void> WriteMultiBuffer(common::MultiBuffer mb) override;
    net::awaitable<void> WriteBuffers(std::span<const net::const_buffer> buffers) override {
        return WriteBuffersAsMultiBuffer(buffers);
    }

    // Set by its creator once the directory names this Worker its owner.
    uint64_t token = 0;
    std::optional<app::SessionOwnership> ownership;

private:
    struct Remote {
        uint32_t from;
        uint32_t slot;
        uint64_t generation;
    };

    void OnTimeout() noexcept override { Close(); }
    net::awaitable<void> Run(std::shared_ptr<XudpSession> self);
    // Ends the current attachment from this side without arming expiry.
    void DetachCurrentAttachment() noexcept;
    void Unattached() noexcept;
    void Deliver(common::MultiBuffer datagram) noexcept;
    void WakeReader() noexcept { common::TrySendNoexcept(reader_signal_); }
    void WakeCarrier() noexcept { common::TrySendNoexcept(room_signal_); }

    net::io_context& io_context_;
    routing::Dispatcher& dispatcher_;
    routing::DispatchPolicy policy_;
    // The initiating carrier can detach while this flow waits to route.
    // Keep its retired publication reachable on the Origin Worker.
    const std::shared_ptr<const app::InboundHandler> inbound_owner_;
    const app::AdmissionEnvironment& admission_;
    app::StatsShard& stats_;
    infra::TimeoutsConfig timeouts_;
    common::Context ctx_;
    XudpKey key_;
    XudpRelay* relay_;
    XudpSessionTable& table_;
    common::SignalChannel reader_signal_;
    common::SignalChannel room_signal_;
    // Woken when the attached sub-session may take a held-back reply.
    common::SignalChannel reply_room_signal_;
    common::CancellationSource cancellation_;
    DatagramQueue uplink_;
    // Replies held while no sub-session is attached.
    DatagramQueue parked_;
    XudpClient* local_ = nullptr;
    std::optional<Remote> remote_;
    bool closed_ = false;
};

net::execution_context::id XudpSessionTable::id;

XudpSessionTable::~XudpSessionTable() {
    common::ExecutionServiceCache<XudpSessionTable>::Invalidate();
}

std::shared_ptr<XudpSession> XudpSessionTable::Find(const XudpKey& key) const {
    const auto found = sessions_.find(key);
    return found == sessions_.end() ? nullptr : found->second;
}

std::shared_ptr<XudpSession> XudpSessionTable::Reserve(
    const XudpDispatchEnvironment& environment, const common::Context& sub_ctx,
    const XudpKey& key, XudpRelay* relay) {
    if (Full()) return {};
    auto flow = std::make_shared<XudpSession>(environment, sub_ctx, key, relay, *this);
    if (!sessions_.try_emplace(key, flow).second) return {};
    return flow;
}

void XudpSessionTable::Erase(const XudpKey& key, const XudpSession* session) noexcept {
    const auto found = sessions_.find(key);
    if (found == sessions_.end() || found->second.get() != session) return;
    sessions_.erase(found);
    common::MaybeShrinkHashContainer(sessions_);
}

void XudpSessionTable::Spawn(net::any_io_executor executor, net::awaitable<void> task,
                             common::CancellationSource& cancellation) {
    if (stopping_) throw IoSystemError(io_error::operation_aborted);
    if (!tasks_) tasks_.emplace(std::move(executor));
    tasks_->Spawn(std::move(task), &cancellation);
}

void XudpSessionTable::RequestStop() noexcept {
    stopping_ = true;
    // Unlink before notifying carriers; their cancellation can re-enter.
    decltype(sessions_) open;
    open.swap(sessions_);
    for (const auto& [key, session] : open) {
        (void)key;
        session->Close();
    }
}

net::awaitable<void> XudpSessionTable::Join() {
    RequestStop();
    if (tasks_) {
        co_await tasks_->AsyncJoin();
        tasks_.reset();
    }
}

void XudpSessionTable::shutdown() {
    common::ExecutionServiceCache<XudpSessionTable>::Invalidate();
    // Without a Worker stop the sub-sessions a flow points to may be gone.
    for (const auto& [key, session] : sessions_) {
        (void)key;
        session->Abandon();
    }
    sessions_.clear();
    tasks_.reset();
}

XudpSession::XudpSession(const XudpDispatchEnvironment& environment,
                         const common::Context& sub_ctx, const XudpKey& key,
                         XudpRelay* relay, XudpSessionTable& table)
    : transport::TimeoutEvent(environment.io_context)
    , io_context_(environment.io_context)
    , dispatcher_(environment.dispatcher)
    , policy_(environment.policy)
    , inbound_owner_(environment.inbound_owner
          ? environment.inbound_owner->weak_from_this().lock() : nullptr)
    , admission_(environment.admission)
    , stats_(environment.stats)
    , timeouts_(environment.timeouts)
    , key_(key)
    , relay_(relay)
    , table_(table)
    , reader_signal_(environment.io_context, 1)
    , room_signal_(environment.io_context, 1)
    , reply_room_signal_(environment.io_context, 1) {
    ctx_.InitSubstreamFrom(sub_ctx);
    app::BindInboundRequestTarget(ctx_, app::InboundRequestTarget{
        common::Network::UDP, sub_ctx.outbound.target, std::nullopt});
}

XudpSession::~XudpSession() noexcept { Close(); }

void XudpSession::Start() {
    table_.Spawn(io_context_.get_executor(), Run(shared_from_this()), cancellation_);
}

net::awaitable<void> XudpSession::Run(std::shared_ptr<XudpSession> self) {
    try {
        // An XUDP sub-session is one Xray link, whatever its packets address.
        routing::DispatchRequest request{transport::Link{this, this}};
        request.udp_carrier = routing::UdpCarrier::PerPacketLink;
        (void)co_await app::DispatchAdmittedSubstream(
            admission_, dispatcher_, io_context_, policy_,
            std::move(request), ctx_, stats_, timeouts_);
    } catch (...) {
        const auto error = app::ClassifyInboundAdmissionException(std::current_exception());
        (void)app::RejectInbound(stats_, nullptr, error);
        if (error != common::ErrorCode::CANCELLED) {
            try {
                LOG_CONN_WARN(ctx_, "XUDP dispatch failed > {}", common::ErrorCodeToString(error));
            } catch (...) {
                // A diagnostic allocation failure must not stop sibling flows.
            }
        }
    }
    self->Close();
}

void XudpSession::Close() noexcept {
    if (closed_) return;
    // The table may hold the last reference it drops below.
    const auto self = weak_from_this().lock();
    closed_ = true;
    TimeoutEvent::Cancel();
    DetachCurrentAttachment();
    cancellation_.Stop(common::ErrorCode::CANCELLED);
    uplink_.Clear();
    parked_.Clear();
    WakeReader();
    WakeCarrier();
    table_.Erase(key_, this);
    ownership.reset();
    if (relay_ && token != 0) relay_->ReleaseToken(std::exchange(token, 0));
}

void XudpSession::DetachCurrentAttachment() noexcept {
    if (auto* client = std::exchange(local_, nullptr)) {
        client->ForgetReplyRoom();
        client->Release();
        common::TrySendNoexcept(reply_room_signal_);
    }
    if (remote_) {
        const auto remote = *std::exchange(remote_, std::nullopt);
        relay_->ForgetAttachment(remote.from, remote.slot, remote.generation);
        relay_->SendDetached(remote.from, remote.slot, remote.generation);
    }
}

void XudpSession::Unattached() noexcept {
    if (closed_) return;
    try {
        if (!ScheduleAfter(std::chrono::duration_cast<std::chrono::milliseconds>(kXudpExpiry))) {
            Close();
        }
    } catch (...) {
        Close();
    }
}

void XudpSession::AttachLocal(XudpClient& client) {
    if (closed_) {
        client.Release();
        return;
    }
    DetachCurrentAttachment();
    TimeoutEvent::Cancel();
    local_ = &client;
    common::MultiBuffer datagram;
    while (parked_.Pop(datagram)) Deliver(std::move(datagram));
}

void XudpSession::DetachLocal(XudpClient& client) noexcept {
    if (local_ != &client) return;
    client.ForgetReplyRoom();
    local_ = nullptr;
    common::TrySendNoexcept(reply_room_signal_);
    Unattached();
}

void XudpSession::AttachRemote(uint32_t from, uint32_t slot, uint64_t generation) {
    if (closed_) {
        relay_->SendDetached(from, slot, generation);
        return;
    }
    relay_->BindAttachment(from, slot, generation, *this);
    DetachCurrentAttachment();
    TimeoutEvent::Cancel();
    remote_ = Remote{from, slot, generation};
    relay_->SendAttached(from, slot, generation);
    common::MultiBuffer datagram;
    while (parked_.Pop(datagram)) Deliver(std::move(datagram));
}

void XudpSession::DetachRemote() noexcept {
    // Publish the acknowledgement before arming the flow's idle expiry.
    DetachCurrentAttachment();
    Unattached();
}

net::awaitable<bool> XudpSession::AwaitUplinkRoom(
    const common::MultiBuffer& datagram, common::CancellationSource& carrier) {
    ChannelWait watch(room_signal_);
    watch.Resubscribe(carrier);
    while (!closed_ && !watch.cancelled && !uplink_.HasRoom(datagram)) {
        auto [error] = co_await room_signal_.async_receive(net::as_tuple(net::use_awaitable));
        if (error) co_return false;
    }
    co_return !closed_ && !watch.cancelled;
}

void XudpSession::PushUplink(common::MultiBuffer datagram) noexcept {
    if (closed_) return;
    try {
        if (uplink_.Push(std::move(datagram))) WakeReader();
    } catch (...) {
        // Allocation failure drops the datagram.
    }
}

void XudpSession::Deliver(common::MultiBuffer datagram) noexcept {
    try {
        if (local_) {
            (void)local_->PushReply(std::move(datagram));
        } else if (remote_) {
            relay_->SendReply(remote_->from, remote_->slot, remote_->generation,
                              std::move(datagram));
        } else {
            (void)parked_.Push(std::move(datagram));
        }
    } catch (...) {
        // Allocation failure drops the datagram.
    }
}

net::awaitable<common::MultiBuffer> XudpSession::ReadMultiBuffer() {
    for (;;) {
        common::MultiBuffer datagram;
        if (uplink_.Pop(datagram)) {
            WakeCarrier();
            co_return datagram;
        }
        if (closed_) co_return common::MultiBuffer{};
        auto [error] = co_await reader_signal_.async_receive(net::as_tuple(net::use_awaitable));
        if (error) throw IoSystemError(io_error::operation_aborted, "XUDP flow input cancelled");
    }
}

net::awaitable<void> XudpSession::WriteMultiBuffer(common::MultiBuffer mb) {
    if (closed_) {
        throw IoSystemError(io_error::operation_aborted, "XUDP flow closed");
    }
    const auto datagram = common::InspectUdpDatagram(mb);
    if (datagram.status == common::UdpDatagramStatus::Empty) co_return;
    if (!datagram.Valid()) {
        throw IoSystemError(io_error::invalid_argument,
                            "XUDP reply contains missing or mixed endpoints");
    }
    // Toward a sub-session of this Worker a reply waits for its Mux
    // connection's UDP budget, as Xray's XUDP writer blocks; toward another
    // Worker or while unattached it is relayed or held without waiting.
    for (;;) {
        if (closed_) throw IoSystemError(io_error::operation_aborted, "XUDP flow closed");
        auto* client = local_;
        if (!client) {
            Deliver(std::move(mb));
            co_return;
        }
        if (client->OfferReply(mb) != XudpReplyOffer::Full) co_return;
        client->AwaitReplyRoom(reply_room_signal_);
        auto [error] = co_await reply_room_signal_.async_receive(net::as_tuple(net::use_awaitable));
        // A client that left was told to forget this waker before it did.
        if (local_ == client) client->ForgetReplyRoom();
        if (error) throw IoSystemError(io_error::operation_aborted, "XUDP reply cancelled");
    }
}

// ---------------------------------------------------------------------------
// XudpRelay

size_t XudpRelay::AttachmentKeyHash::operator()(const AttachmentKey& key) const noexcept {
    return static_cast<size_t>(common::Mix64(
        key.generation ^ (uint64_t{key.from} << 32 | key.slot)));
}

XudpRelay::XudpRelay(net::io_context& io_context, std::shared_ptr<Mesh> mesh, size_t index)
    : peers_(mesh->Size()), endpoint_(*this, io_context, std::move(mesh), index) {}

XudpRelay::~XudpRelay() = default;

void XudpRelay::Stop() noexcept { endpoint_.Stop(); }

void XudpRelay::Shutdown() noexcept {
    endpoint_.Shutdown();
    tokens_.clear();
    attachments_.clear();
    peers_.clear();
}

uint32_t XudpRelay::Index() const noexcept { return static_cast<uint32_t>(endpoint_.Index()); }

uint64_t XudpRelay::ReserveToken(XudpSession& session) {
    const uint64_t token = ++next_token_;
    tokens_.emplace(token, &session);
    return token;
}

void XudpRelay::ReleaseToken(uint64_t token) noexcept {
    tokens_.erase(token);
    common::MaybeShrinkHashContainer(tokens_);
}

void XudpRelay::BindAttachment(uint32_t from, uint32_t slot, uint64_t generation,
                               XudpSession& session) {
    attachments_.emplace(AttachmentKey{from, slot, generation}, &session);
}

void XudpRelay::ForgetAttachment(uint32_t from, uint32_t slot, uint64_t generation) noexcept {
    attachments_.erase(AttachmentKey{from, slot, generation});
    common::MaybeShrinkHashContainer(attachments_);
}

bool XudpRelay::SendControl(uint32_t to, XudpRelayMessage message) noexcept {
    using Result = decltype(endpoint_)::DirectPostResult;
    const auto result = endpoint_.TryPostDirect(to, message);
    if (result == Result::Full) {
        common::FailRuntime("xudp-relay", "reserved attachment capacity exhausted");
    }
    return result == Result::Posted;
}

void XudpRelay::SendAttached(uint32_t to, uint32_t slot, uint64_t generation) noexcept {
    (void)SendControl(to, XudpRelayMessage{
        .kind = XudpRelayKind::Attached, .slot = slot, .generation = generation});
}

void XudpRelay::SendReply(uint32_t to, uint32_t slot, uint64_t generation,
                          common::MultiBuffer datagram) noexcept {
    if (datagram.empty()) return;
    (void)endpoint_.TryPostDirect(to, XudpRelayMessage{
        .kind = XudpRelayKind::Reply, .slot = slot, .generation = generation,
        .payload = datagram.pop_front().release()}, kDatagramWatermark);
}

void XudpRelay::SendDetached(uint32_t to, uint32_t slot, uint64_t generation) noexcept {
    (void)SendControl(to, XudpRelayMessage{
        .kind = XudpRelayKind::Detached, .slot = slot, .generation = generation});
}

XudpRelay::Attachment XudpRelay::Open(uint32_t owner, uint64_t token, XudpClient& client) {
    auto& peer = peers_[owner];
    if (live_slots_ == kMaxClientSlots || peer.live == kClientSlotsPerPeer) {
        throw IoSystemError(io_error::no_buffer_space, "XUDP attachment slots exhausted");
    }
    if (!endpoint_.PrepareDirectPeer(owner)) {
        throw IoSystemError(io_error::operation_aborted, "XUDP relay stopped");
    }
    uint32_t index = peer.free;
    if (index == UINT32_MAX) {
        index = static_cast<uint32_t>(peer.slots.size());
        peer.slots.emplace_back();
    } else {
        peer.free = peer.slots[index].next_free;
    }
    ++peer.live;
    ++live_slots_;
    if (++next_generation_ == 0) ++next_generation_;
    const uint64_t generation = next_generation_;
    peer.slots[index] = ClientSlot{.generation = generation, .client = &client};
    if (!SendControl(owner, XudpRelayMessage{
            .kind = XudpRelayKind::Attach, .slot = index,
            .generation = generation, .token = token})) {
        FreeSlot(owner, index);
        throw IoSystemError(io_error::operation_aborted, "XUDP relay stopped");
    }
    return Attachment{owner, index, generation};
}

net::awaitable<bool> XudpRelay::AwaitAttached(
    const Attachment& attachment, common::CancellationSource& cancellation) {
    auto* slot = SlotFor(attachment.owner, attachment.slot, attachment.generation);
    if (!slot || slot->detached || slot->closed || cancellation.Stopped()) co_return false;
    if (slot->attached) co_return true;
    net::steady_timer wake(endpoint_.Context(), net::steady_timer::time_point::max());
    slot->wake = &wake;
    struct Leave {
        XudpRelay& relay;
        const Attachment& attachment;
        ~Leave() {
            if (auto* slot = relay.SlotFor(attachment.owner, attachment.slot, attachment.generation)) {
                slot->wake = nullptr;
            }
        }
    } leave{*this, attachment};
    AttachmentWait watch(wake);
    watch.Resubscribe(cancellation);
    for (;;) {
        slot = SlotFor(attachment.owner, attachment.slot, attachment.generation);
        if (!slot || slot->detached || slot->closed) co_return false;
        if (slot->attached) co_return true;
        if (watch.cancelled) co_return false;
        (void)co_await wake.async_wait(net::as_tuple(net::use_awaitable));
        if ((co_await net::this_coro::cancellation_state).cancelled() !=
            net::cancellation_type::none) {
            co_return false;
        }
    }
}

void XudpRelay::SendUplink(const Attachment& attachment, common::MultiBuffer datagram) noexcept {
    const auto* slot = SlotFor(attachment.owner, attachment.slot, attachment.generation);
    if (!slot || slot->detached || slot->closed || datagram.empty()) return;
    (void)endpoint_.TryPostDirect(attachment.owner, XudpRelayMessage{
        .kind = XudpRelayKind::Uplink, .slot = attachment.slot,
        .generation = attachment.generation,
        .payload = datagram.pop_front().release()}, kDatagramWatermark);
}

// The slot stays reserved until the flow Worker's Detached ends the
// attachment, so open/close churn toward a Worker that does not drain is
// bounded by the slots rather than by its rate.
void XudpRelay::Close(const Attachment& attachment) noexcept {
    auto* slot = SlotFor(attachment.owner, attachment.slot, attachment.generation);
    if (!slot || slot->closed) return;
    slot->client = nullptr;
    WakeAttachment(std::exchange(slot->wake, nullptr));
    if (slot->detached) {
        FreeSlot(attachment.owner, attachment.slot);
        return;
    }
    slot->closed = true;
    if (!SendControl(attachment.owner, XudpRelayMessage{
            .kind = XudpRelayKind::Detach, .slot = attachment.slot,
            .generation = attachment.generation})) {
        FreeSlot(attachment.owner, attachment.slot);
    }
}

void XudpRelay::FreeSlot(uint32_t owner, uint32_t index) noexcept {
    auto& peer = peers_[owner];
    --live_slots_;
    if (--peer.live == 0 && peer.slots.size() > 64) {
        std::vector<ClientSlot>{}.swap(peer.slots);
        peer.free = UINT32_MAX;
        return;
    }
    peer.slots[index] = ClientSlot{.next_free = std::exchange(peer.free, index)};
}

XudpRelay::ClientSlot* XudpRelay::SlotFor(
    uint32_t owner, uint32_t slot, uint64_t generation) noexcept {
    auto& slots = peers_[owner].slots;
    if (generation == 0 || slot >= slots.size()) return nullptr;
    auto& entry = slots[slot];
    return entry.generation == generation ? &entry : nullptr;
}

void XudpRelay::DetachClient(uint32_t owner, uint32_t index, uint64_t generation) noexcept {
    auto* slot = SlotFor(owner, index, generation);
    if (!slot || slot->detached) return;
    if (slot->closed) {
        FreeSlot(owner, index);
        return;
    }
    slot->detached = true;
    WakeAttachment(slot->wake);
    // A refused client still waiting for attachment may claim again. An
    // accepted client ends its Mux sub-session without issuing another Detach.
    if (slot->attached && slot->client) slot->client->Release();
}

void XudpRelay::ReceivePeerClosed(size_t from) noexcept {
    // The mesh has drained the peer's final control messages. Any remaining
    // clients cannot get a reply, so resolve their attachments locally.
    auto& slots = peers_[from].slots;
    for (uint32_t index = 0; index < slots.size(); ++index) {
        const auto generation = slots[index].generation;
        if (generation == 0) continue;
        DetachClient(static_cast<uint32_t>(from), index, generation);
    }
}

// Every attachment draws exactly one Detached from here: on refusal, when the
// flow lets it go, or acknowledging the client's Detach.
void XudpRelay::ReceiveAttach(uint32_t from, const XudpRelayMessage& message) noexcept {
    const auto found = tokens_.find(message.token);
    if (found == tokens_.end() || found->second->Closed()) {
        SendDetached(from, message.slot, message.generation);
        return;
    }
    try {
        found->second->AttachRemote(from, message.slot, message.generation);
    } catch (const std::bad_alloc&) {
        // A failed binding leaves the existing flow and its carrier intact.
        SendDetached(from, message.slot, message.generation);
    }
}

void XudpRelay::Receive(size_t from, XudpRelayMessage& message) noexcept {
    const auto source = static_cast<uint32_t>(from);
    switch (message.kind) {
    case XudpRelayKind::Attach:
        ReceiveAttach(source, message);
        return;
    case XudpRelayKind::Uplink: {
        const auto found = attachments_.find(
            AttachmentKey{source, message.slot, message.generation});
        if (found == attachments_.end()) return;
        found->second->PushUplink(common::MultiBuffer{
            common::BufferGuard{std::exchange(message.payload, nullptr)}});
        return;
    }
    case XudpRelayKind::Detach: {
        const auto found = attachments_.find(
            AttachmentKey{source, message.slot, message.generation});
        // Unbound: its Detached was already sent when the flow let it go.
        if (found == attachments_.end()) return;
        found->second->DetachRemote();
        return;
    }
    case XudpRelayKind::Attached: {
        auto* slot = SlotFor(source, message.slot, message.generation);
        if (!slot || slot->detached || slot->closed) return;
        slot->attached = true;
        WakeAttachment(slot->wake);
        return;
    }
    case XudpRelayKind::Reply: {
        auto* slot = SlotFor(source, message.slot, message.generation);
        if (!slot || slot->detached || !slot->client) return;
        try {
            (void)slot->client->PushReply(common::MultiBuffer{
                common::BufferGuard{std::exchange(message.payload, nullptr)}});
        } catch (const std::bad_alloc&) {
            // Loss of a reply does not affect its attachment.
        }
        return;
    }
    case XudpRelayKind::Detached:
        DetachClient(source, message.slot, message.generation);
        return;
    }
}

// ---------------------------------------------------------------------------
// Sub-session side

namespace {

// Carries uplink datagrams of the sub-session into `flow` on this Worker
// until the sub-session ends or the flow leaves it.
net::awaitable<void> CarryLocal(std::shared_ptr<XudpSession> flow, XudpClient& client,
                                transport::MultiBufferReader& uplink) {
    if (flow->Closed()) co_return;
    flow->AttachLocal(client);
    if (flow->Closed()) co_return;
    struct Detach {
        XudpSession& flow;
        XudpClient& client;
        ~Detach() { flow.DetachLocal(client); }
    } detach{*flow, client};
    for (;;) {
        auto datagram = co_await uplink.ReadMultiBuffer();
        if (datagram.empty()) break;
        if (!flow->UplinkReady(datagram, uplink.Cancellation()) &&
            !co_await flow->AwaitUplinkRoom(datagram, uplink.Cancellation())) break;
        flow->PushUplink(std::move(datagram));
    }
}

// Same toward a flow of another Worker. False when that Worker refused the
// attachment: its flow ended before the attachment reached it.
net::awaitable<bool> CarryRemote(XudpRelay& relay, uint32_t owner, uint64_t token,
                                 XudpClient& client, transport::MultiBufferReader& uplink) {
    const auto attachment = relay.Open(owner, token, client);
    struct CloseAttachment {
        XudpRelay& relay;
        const XudpRelay::Attachment& attachment;
        ~CloseAttachment() { relay.Close(attachment); }
    } close{relay, attachment};
    if (!co_await relay.AwaitAttached(attachment, uplink.Cancellation())) co_return false;
    for (;;) {
        auto datagram = co_await uplink.ReadMultiBuffer();
        if (datagram.empty()) break;
        relay.SendUplink(attachment, std::move(datagram));
    }
    co_return true;
}

}  // namespace

net::awaitable<XudpSubSessionResult> RunXudpSubSession(
    const XudpDispatchEnvironment& environment, common::Context& sub_ctx,
    XudpGlobalId global_id, XudpClient& client, transport::MultiBufferReader& uplink) {
    using Result = XudpSubSessionResult;
    auto& table = common::ExecutionServiceCache<XudpSessionTable>::Use(environment.io_context);
    auto* relay = common::FindWorkerMesh<XudpRelay>(environment.io_context);
    auto& coordinator = environment.admission.coordinator;
    if (!relay && coordinator.WorkerCount() > 1) co_return Result::Rejected;
    const auto key = MakeXudpKey(sub_ctx, global_id);
    const auto cancellation = co_await net::this_coro::cancellation_state;
    const auto cancelled = [&]() noexcept {
        return table.Stopping() || uplink.Cancellation().Stopped() ||
            cancellation.cancelled() != net::cancellation_type::none;
    };

    // A flow can end between its directory lookup and the attachment.
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (cancelled()) co_return Result::Cancelled;
        auto local = table.Find(key);
        if (local && !local->Pending()) {
            co_await CarryLocal(std::move(local), client, uplink);
            co_return Result::Served;
        }

        // The first local candidate already reserved this key before yielding.
        // A competing carrier may look up its owner but cannot launch a second
        // candidate, or mistake the pending row for an admitted flow.
        const bool competing = static_cast<bool>(local);
        local.reset();
        struct Candidate {
            std::shared_ptr<XudpSession> flow;
            ~Candidate() { if (flow) flow->Close(); }
        } candidate{competing ? nullptr : table.Reserve(environment, sub_ctx, key, relay)};
        auto& flow = candidate.flow;
        if (relay) {
            std::optional<app::SessionOwner> offer;
            if (flow) {
                flow->token = relay->ReserveToken(*flow);
                offer = app::SessionOwner{relay->Index(), flow->token};
            }
            auto claim = co_await app::ClaimSessionOwner(coordinator, key, offer);
            if (const auto* failure = std::get_if<std::exception_ptr>(&claim))
                std::rethrow_exception(*failure);
            if (cancelled()) co_return Result::Cancelled;
            if (const auto* rejection = std::get_if<app::SessionClaimRejection>(&claim)) {
                if (*rejection == app::SessionClaimRejection::Cancelled)
                    co_return Result::Cancelled;
                if (*rejection != app::SessionClaimRejection::NoLocalCapacity)
                    co_return Result::Rejected;
                if (competing || !table.Full() || table.Find(key)) continue;
                co_return Result::PlainUdp;
            }
            if (const auto* owner = std::get_if<app::SessionOwner>(&claim)) {
                if (flow) {
                    flow->Close();
                    flow.reset();
                }
                if (owner->worker == relay->Index()) continue;
                if (co_await CarryRemote(*relay, owner->worker, owner->token, client, uplink))
                    co_return Result::Served;
                if (cancelled()) co_return Result::Cancelled;
                continue;
            }
            flow->ownership.emplace(std::get<app::SessionOwnership>(std::move(claim)));
        } else if (!flow) {
            co_return Result::PlainUdp;
        }

        flow->Start();
        // A later carrier may already have attached through the announced
        // token while our own answer was queued. Do not take it back from it.
        if (flow->AttachedRemotely()) {
            flow.reset();
            co_return Result::Served;
        }
        auto carry = CarryLocal(flow, client, uplink);
        flow.reset();
        co_await std::move(carry);
        co_return Result::Served;
    }
    co_return Result::Rejected;
}

void StopXudpSessions(net::io_context& io_context) noexcept {
    if (net::has_service<XudpSessionTable>(io_context)) {
        net::use_service<XudpSessionTable>(io_context).RequestStop();
    }
}

net::awaitable<void> JoinXudpSessions(net::io_context& io_context) {
    if (net::has_service<XudpSessionTable>(io_context)) {
        co_await net::use_service<XudpSessionTable>(io_context).Join();
    }
}

void RegisterXudpWorkerExtension() {
    app::RegisterWorkerExtension(app::WorkerExtension{
        .install_mesh = [](std::span<net::io_context*> contexts) {
            common::InstallWorkerMesh<XudpRelay>(contexts);
        },
        .stop_sessions = &StopXudpSessions,
        .join_sessions = &JoinXudpSessions,
        .stop_mesh = [](net::io_context& io) noexcept {
            common::StopWorkerMesh<XudpRelay>(io);
        },
    });
}

}  // namespace proxy
