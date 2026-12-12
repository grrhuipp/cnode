#include "mux_server.hpp"
#include "common/mux_codec.hpp"
#include "app/relay.hpp"
#include "app/inbound_admission.hpp"
#include "../inbound_process.hpp"
#include "common/awaitable_task_group.hpp"
#include "app/stats.hpp"
#include "common/address_codec.hpp"
#include "common/allocator.hpp"
#include "common/bounded_stream_input.hpp"
#include "common/multi_buffer.hpp"
#include "common/session.hpp"
#include "routing/dispatcher.hpp"
#include "infra/runtime_config_types.hpp"
#include "infra/log.hpp"
#include "transport/async_stream.hpp"
#include "transport/link.hpp"
#include "xudp.hpp"

#include <asio/as_tuple.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <exception>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <unordered_map>
#include <utility>

namespace proxy {

namespace {

constexpr size_t kMuxQueueHighWaterBytes = 4 * 1024 * 1024;
constexpr size_t kMuxQueueLowWaterBytes  = 2 * 1024 * 1024;
constexpr size_t kMuxQueueEmergencyBytes = 8 * 1024 * 1024;
constexpr size_t kMuxReplyOverhead       = 128;
// Above what one Xray client connection can carry (its MaxConnection is 128),
// so compliant clients never hit it; every accepted sub-session owns a
// dispatch task and outbound resources.
constexpr size_t kMaxConcurrentSubSessions = 1024;

[[nodiscard]] constexpr bool QueueBytesWouldExceed(
    size_t queued,
    size_t incoming,
    size_t limit) noexcept {
    return queued > limit || incoming > limit - queued;
}

struct QueuedUdpInput {
    QueuedUdpInput(common::MultiBuffer p, size_t n) noexcept
        : payload(std::move(p))
        , bytes(n) {}

    common::MultiBuffer payload;
    size_t bytes = 0;
};

struct MuxReply {
    uint16_t session_id = 0;
    bool is_keepalive = false;
    bool is_end = false;
    bool is_error = false;   // END carries OptionError (child refused)
    bool dispatch_done = false;
    bool is_udp = false;     // true -> EncodeKeepUDP (with source endpoint)
    common::MultiBuffer payload;

    [[nodiscard]] size_t PayloadSize() const noexcept {
        return payload.byte_size();
    }
};

class MuxSubSession;

struct ReplyQueueState {
    ReplyQueueState(net::any_io_executor executor, common::SignalChannel& reply_signal) noexcept
        : executor_(std::move(executor))
        , reply_signal_(reply_signal) {}

    common::RingDeque<MuxReply> queue;
    size_t tcp_queued_bytes = 0;
    size_t udp_queued_bytes = 0;
    uint32_t active_sub_loops = 0;
    net::any_io_executor executor_;
    common::SignalChannel& reply_signal_;
    std::optional<common::SignalChannel> input_window_signal_;
    MuxSubSession* waiting_writers_head = nullptr;
    MuxSubSession* udp_waiting_writers_head = nullptr;
    bool running = true;
    bool tcp_overflowed = false;
    bool tcp_backpressured = false;
    bool client_frames_backpressured = false;
    uint64_t udp_dropped = 0;
    size_t sub_input_bytes = 0;

    void AddWaitingWriter(MuxSubSession* writer) noexcept;
    void RemoveWaitingWriter(MuxSubSession* writer) noexcept;
    void WakeWaitingWriters() noexcept;
    void WakeUdpWaitingWriters() noexcept;
    static void WakeWriterList(MuxSubSession*& head) noexcept;

    bool CanPushUdp(size_t payload_bytes) const noexcept {
        if (payload_bytes > kMuxQueueHighWaterBytes - kMuxReplyOverhead) {
            return false;
        }
        return !QueueBytesWouldExceed(
            udp_queued_bytes,
            payload_bytes + kMuxReplyOverhead,
            kMuxQueueHighWaterBytes);
    }

    bool CanPushTcp(size_t payload_bytes, size_t reply_count) const noexcept {
        if (reply_count > kMuxQueueEmergencyBytes / kMuxReplyOverhead) {
            return false;
        }
        const size_t overhead = reply_count * kMuxReplyOverhead;
        if (payload_bytes > kMuxQueueEmergencyBytes - overhead) {
            return false;
        }
        return !QueueBytesWouldExceed(
            tcp_queued_bytes,
            payload_bytes + overhead,
            kMuxQueueEmergencyBytes);
    }

    bool PushTcp(MuxReply&& reply) {
        if (reply.PayloadSize() > kMuxQueueEmergencyBytes - kMuxReplyOverhead) {
            return false;
        }
        const size_t reply_bytes = reply.PayloadSize() + kMuxReplyOverhead;
        if (QueueBytesWouldExceed(
                tcp_queued_bytes, reply_bytes, kMuxQueueEmergencyBytes)) {
            return false;
        }
        queue.push_back(std::move(reply));
        tcp_queued_bytes += reply_bytes;
        if (tcp_queued_bytes >= kMuxQueueHighWaterBytes) {
            tcp_backpressured = true;
        }
        return true;
    }

    void PushControl(MuxReply&& reply) {
        queue.push_back(std::move(reply));
        WakeReplyWriter();
    }

    void PushUdpPrepared(MuxReply&& reply, size_t reply_bytes) {
        queue.push_back(std::move(reply));
        udp_queued_bytes += reply_bytes;
        WakeReplyWriter();
    }

    bool Pop(MuxReply& reply) {
        if (queue.empty()) return false;
        reply = std::move(queue.front());
        queue.pop_front();
        const bool was_tcp = !reply.is_udp;
        if (!reply.is_keepalive && !reply.is_end && !reply.dispatch_done) {
            const size_t reply_bytes = reply.PayloadSize() + kMuxReplyOverhead;
            if (!was_tcp) {
                udp_queued_bytes -= std::min(udp_queued_bytes, reply_bytes);
            } else {
                tcp_queued_bytes -= std::min(tcp_queued_bytes, reply_bytes);
            }
        }
        if (was_tcp && tcp_backpressured && TcpReadWindowOpen()) {
            tcp_backpressured = false;
            WakeWaitingWriters();
        }
        if (!was_tcp && udp_waiting_writers_head) WakeUdpWaitingWriters();
        return true;
    }

    bool ShouldBackpressureTcpReads() const noexcept {
        return tcp_backpressured;
    }

    bool TcpReadWindowOpen() const noexcept {
        return tcp_queued_bytes <= kMuxQueueLowWaterBytes;
    }

    [[nodiscard]] bool Empty() const noexcept {
        return queue.empty();
    }

    void WakeReplyWriter() noexcept {
        (void)reply_signal_.try_send(IoErrorCode{});
    }

    void WakeInputWindow() noexcept {
        if (input_window_signal_) {
            (void)input_window_signal_->try_send(IoErrorCode{});
        }
    }

    net::awaitable<IoErrorCode> WaitInputWindow() {
        if (!input_window_signal_) {
            input_window_signal_.emplace(executor_, 1);
        }
        auto [ec] = co_await input_window_signal_->async_receive(
            net::as_tuple(net::use_awaitable));
        co_return ec;
    }

    void MarkTcpOverflow() noexcept {
        tcp_overflowed = true;
        WakeReplyWriter();
    }

    void AddSubLoop() noexcept {
        ++active_sub_loops;
    }

    void MarkSubLoopDone() noexcept {
        if (active_sub_loops > 0) {
            --active_sub_loops;
        }
        WakeReplyWriter();
    }

    void AddSubInput(size_t bytes) noexcept {
        sub_input_bytes += bytes;
        if (sub_input_bytes >= kMuxQueueHighWaterBytes) {
            client_frames_backpressured = true;
        }
    }

    void ReleaseSubInput(size_t bytes) noexcept {
        sub_input_bytes -= std::min(sub_input_bytes, bytes);
        if (client_frames_backpressured && sub_input_bytes <= kMuxQueueLowWaterBytes) {
            client_frames_backpressured = false;
            WakeInputWindow();
        }
    }

    [[nodiscard]] bool ShouldBackpressureClientFrames() const noexcept {
        return client_frames_backpressured;
    }
};

class SubLoopLease final {
public:
    explicit SubLoopLease(ReplyQueueState& state) noexcept
        : state_(&state) {
        state_->AddSubLoop();
    }

    ~SubLoopLease() noexcept {
        if (state_) {
            state_->MarkSubLoopDone();
        }
    }

    SubLoopLease(const SubLoopLease&) = delete;
    SubLoopLease& operator=(const SubLoopLease&) = delete;

    SubLoopLease(SubLoopLease&& other) noexcept
        : state_(std::exchange(other.state_, nullptr)) {}

    SubLoopLease& operator=(SubLoopLease&&) = delete;

private:
    ReplyQueueState* state_ = nullptr;
};

class MuxSubSession
    : public transport::MultiBufferReader
    , public transport::MultiBufferWriter {
public:
    common::CancellationSource& Cancellation() noexcept override { return cancellation_; }

    MuxSubSession(const MuxSubSession&) = delete;
    MuxSubSession& operator=(const MuxSubSession&) = delete;
    ~MuxSubSession() noexcept override = default;

    void MarkDispatchDone() noexcept {
        dispatch_done_ = true;
        try {
            PushEnd();
        } catch (...) {
            reply_queue_.MarkTcpOverflow();
            Cancel();
        }
    }

    [[nodiscard]] bool IsUdp() const noexcept {
        return is_udp_;
    }

    virtual void PushClientFramePayload(
        common::MultiBuffer mb,
        size_t data_len,
        const common::TargetAddress* packet_target = nullptr) = 0;

    virtual void CloseClientInput() noexcept = 0;

    net::awaitable<void> AsyncShutdownWrite() override {
        PushEnd();
        co_return;
    }

    void Reject() noexcept {
        end_error_ = true;
        Cancel();
    }

    void Cancel() noexcept {
        if (cancelled_) {
            return;
        }
        cancelled_ = true;
        cancellation_.Stop();
        reply_queue_.RemoveWaitingWriter(this);
        WakeOutputWriter();
        CancelInput();
    }

    net::awaitable<void> WriteBuffers(
        std::span<const net::const_buffer> buffers) override {
        return WriteBuffersAsMultiBuffer(buffers);
    }

    common::Context ctx;

protected:
    MuxSubSession(
        net::io_context& io_context,
        uint16_t session_id,
        ReplyQueueState& reply_queue,
        bool is_udp) noexcept
        : session_id_(session_id)
        , reply_queue_(reply_queue)
        , is_udp_(is_udp)
        , executor_(io_context.get_executor()) {}

    virtual void CancelInput() noexcept = 0;

    template <class Blocked>
    net::awaitable<void> WaitForOutputWindow(Blocked blocked) {
        struct WaitingWriterGuard {
            ReplyQueueState& queue;
            MuxSubSession* writer;
            WaitingWriterGuard(ReplyQueueState& q, MuxSubSession* w) noexcept
                : queue(q), writer(w) {
                queue.AddWaitingWriter(writer);
            }
            ~WaitingWriterGuard() noexcept {
                queue.RemoveWaitingWriter(writer);
            }
        };
        while (!cancelled_ && !EndSent() && reply_queue_.running && blocked()) {
            if (!output_signal_) {
                output_signal_.emplace(executor_, 1);
            }
            WaitingWriterGuard guard(reply_queue_, this);
            auto [ec] = co_await output_signal_->async_receive(
                net::as_tuple(net::use_awaitable));
            if (ec) {
                break;
            }
        }
    }

    void WakeOutputWriter() noexcept {
        if (output_signal_) (void)output_signal_->try_send(IoErrorCode{});
        if (room_waker_) (void)room_waker_->try_send(IoErrorCode{});
    }

    [[nodiscard]] bool EndSent() const noexcept {
        return end_sent_;
    }

    void PushEnd() {
        if (!reply_queue_.running) {
            return;
        }
        const bool send_end = !end_sent_;
        const bool notify_dispatch_done =
            dispatch_done_ && !dispatch_done_notified_;
        if (!send_end && !notify_dispatch_done) {
            return;
        }
        MuxReply reply;
        reply.session_id = session_id_;
        reply.is_end = send_end;
        reply.is_error = send_end && end_error_;
        reply.dispatch_done = notify_dispatch_done;
        reply_queue_.PushControl(std::move(reply));
        end_sent_ = end_sent_ || send_end;
        dispatch_done_notified_ =
            dispatch_done_notified_ || notify_dispatch_done;
    }

    const uint16_t session_id_;
    ReplyQueueState& reply_queue_;
    const bool is_udp_ = false;
    bool cancelled_ = false;
    net::any_io_executor executor_;
    common::SignalChannel* room_waker_ = nullptr;

private:
    std::optional<common::SignalChannel> output_signal_;
    MuxSubSession* next_waiting_writer_ = nullptr;
    bool waiting_in_reply_queue_ = false;
    friend struct ReplyQueueState;
    common::CancellationSource cancellation_;
    bool end_sent_ = false;
    bool end_error_ = false;
    bool dispatch_done_ = false;
    bool dispatch_done_notified_ = false;
};

class TcpSubState final : public MuxSubSession {
public:
    TcpSubState(
        net::io_context& io_context,
        uint16_t session_id,
        ReplyQueueState& reply_queue) noexcept
        : MuxSubSession(io_context, session_id, reply_queue, false)
        , input_(io_context.get_executor(), std::numeric_limits<size_t>::max()) {}

    ~TcpSubState() noexcept override {
        Cancel();
    }

    void PushClientFramePayload(
        common::MultiBuffer mb,
        size_t data_len,
        const common::TargetAddress* packet_target) override {
        (void)data_len;
        (void)packet_target;
        const size_t bytes = mb.byte_size();
        if (cancelled_ || input_.Closed() || bytes == 0) {
            mb.clear();
            return;
        }
        input_.PushUnchecked(mb);
        reply_queue_.AddSubInput(bytes);
    }

    void CloseClientInput() noexcept override {
        input_.CloseEof();
    }

    bool TryReadMultiBuffer(common::MultiBuffer& out) noexcept override {
        if (cancelled_ || !input_.TryRead(out)) {
            return false;
        }
        reply_queue_.ReleaseSubInput(out.byte_size());
        return true;
    }

    net::awaitable<common::MultiBuffer> ReadMultiBuffer() override {
        if (cancelled_) {
            throw IoSystemError(io_error::operation_aborted, "Mux sub-session input cancelled");
        }
        common::MultiBuffer fast;
        if (TryReadMultiBuffer(fast)) {
            co_return fast;
        }
        auto read = co_await input_.Read();
        if (!read) {
            throw IoSystemError(io_error::operation_aborted, "Mux sub-session input cancelled");
        }
        if (!read->empty()) {
            reply_queue_.ReleaseSubInput(read->byte_size());
        }
        co_return std::move(*read);
    }

    transport::EofAction ReadEofAction() const noexcept override {
        return transport::EofAction::ShutdownPeerWrite;
    }

    net::awaitable<void> WriteMultiBuffer(common::MultiBuffer mb) override {
        if (reply_queue_.ShouldBackpressureTcpReads()) {
            co_await WaitForOutputWindow(
                [this] { return reply_queue_.ShouldBackpressureTcpReads(); });
        }
        if (cancelled_ || !reply_queue_.running) {
            mb.clear();
            throw IoSystemError(
                io_error::operation_aborted,
                "Mux TCP reply path closed");
        }
        if (EndSent()) {
            mb.clear();
            throw transport::WriteClosed{};
        }

        const size_t payload_bytes = mb.byte_size();
        if (payload_bytes == 0) {
            mb.clear();
            co_return;
        }

        constexpr size_t kMaxFramePayload = std::numeric_limits<uint16_t>::max();
        const size_t reply_count =
            (payload_bytes + kMaxFramePayload - 1) / kMaxFramePayload;
        if (!reply_queue_.CanPushTcp(payload_bytes, reply_count)) {
            reply_queue_.MarkTcpOverflow();
            mb.clear();
            Cancel();
            throw IoSystemError(
                io_error::no_buffer_space,
                "Mux TCP reply queue full");
        }

        while (mb.byte_size() != 0) {
            const size_t chunk_size = std::min(mb.byte_size(), kMaxFramePayload);
            MuxReply reply;
            reply.session_id = session_id_;
            reply.is_end = false;
            reply.is_udp = false;
            if (mb.byte_size() == chunk_size) {
                reply.payload = std::move(mb);
            } else if (!mb.MovePrefixTo(reply.payload, chunk_size)) {
                mb.clear();
                Cancel();
                throw std::bad_alloc();
            }
            if (!reply_queue_.PushTcp(std::move(reply))) {
                reply_queue_.MarkTcpOverflow();
                Cancel();
                mb.clear();
                throw IoSystemError(
                    io_error::no_buffer_space,
                    "Mux TCP reply queue admission changed");
            }
        }
        reply_queue_.WakeReplyWriter();
        mb.clear();
    }

private:
    void CancelInput() noexcept override {
        const size_t discarded = input_.QueuedBytes();
        (void)input_.Abort(common::ErrorCode::CANCELLED);
        if (discarded != 0) {
            reply_queue_.ReleaseSubInput(discarded);
        }
    }

    common::BoundedStreamInput input_;
};

void ReplyQueueState::AddWaitingWriter(MuxSubSession* writer) noexcept {
    if (!writer || writer->waiting_in_reply_queue_) {
        return;
    }
    auto& head = writer->is_udp_ ? udp_waiting_writers_head : waiting_writers_head;
    writer->waiting_in_reply_queue_ = true;
    writer->next_waiting_writer_ = head;
    head = writer;
}

void ReplyQueueState::RemoveWaitingWriter(MuxSubSession* writer) noexcept {
    if (!writer || !writer->waiting_in_reply_queue_) {
        return;
    }
    MuxSubSession** cur = writer->is_udp_ ? &udp_waiting_writers_head : &waiting_writers_head;
    while (*cur) {
        if (*cur == writer) {
            *cur = writer->next_waiting_writer_;
            break;
        }
        cur = &(*cur)->next_waiting_writer_;
    }
    writer->next_waiting_writer_ = nullptr;
    writer->waiting_in_reply_queue_ = false;
}

void ReplyQueueState::WakeWriterList(MuxSubSession*& head) noexcept {
    MuxSubSession* cur = std::exchange(head, nullptr);
    while (cur) {
        MuxSubSession* next = cur->next_waiting_writer_;
        cur->next_waiting_writer_ = nullptr;
        cur->waiting_in_reply_queue_ = false;
        cur->WakeOutputWriter();
        cur = next;
    }
}

void ReplyQueueState::WakeWaitingWriters() noexcept {
    WakeWriterList(waiting_writers_head);
}

void ReplyQueueState::WakeUdpWaitingWriters() noexcept {
    WakeWriterList(udp_waiting_writers_head);
}

class UdpSubState final : public MuxSubSession, public XudpClient {
public:
    UdpSubState(
        net::io_context& io_context,
        uint16_t session_id,
        ReplyQueueState& reply_queue,
        common::TargetAddress default_target) noexcept
        : MuxSubSession(io_context, session_id, reply_queue, true)
        , default_target_(std::move(default_target)) {}

    ~UdpSubState() noexcept override {
        Cancel();
    }

    void PushClientFramePayload(
        common::MultiBuffer mb,
        size_t data_len,
        const common::TargetAddress* packet_target) override {
        if (cancelled_ || input_done_) {
            mb.clear();
            return;
        }
        if (!common::SetUdpTarget(mb, packet_target ? *packet_target : default_target_)) {
            throw std::bad_alloc();
        }
        const size_t charge = std::max(data_len, size_t{common::Buffer::kSize});
        input_queue_.emplace_back(std::move(mb), charge);
        queued_bytes_ += charge;
        reply_queue_.AddSubInput(charge);
        WakeInputReader();
    }

    void CloseClientInput() noexcept override {
        if (input_done_) return;
        input_done_ = true;
        WakeInputReader();
    }

    bool TryReadMultiBuffer(common::MultiBuffer& out) noexcept override {
        if (cancelled_ || input_queue_.empty()) {
            return false;
        }
        auto& input = input_queue_.front();
        const size_t bytes = input.bytes;
        out = std::move(input.payload);
        input_queue_.pop_front();
        queued_bytes_ -= std::min(queued_bytes_, bytes);
        reply_queue_.ReleaseSubInput(bytes);
        return true;
    }

    net::awaitable<common::MultiBuffer> ReadMultiBuffer() override {
        while (!cancelled_) {
            common::MultiBuffer payload;
            if (TryReadMultiBuffer(payload)) {
                co_return payload;
            }
            if (input_done_) {
                co_return common::MultiBuffer{};
            }
            if (!input_signal_) {
                input_signal_.emplace(executor_, 1);
            }
            auto [ec] = co_await input_signal_->async_receive(
                net::as_tuple(net::use_awaitable));
            if (ec) {
                throw IoSystemError(
                    io_error::operation_aborted,
                    "Mux sub-session input cancelled");
            }
        }
        throw IoSystemError(io_error::operation_aborted, "Mux sub-session input cancelled");
    }

    net::awaitable<void> WriteMultiBuffer(common::MultiBuffer mb) override {
        if (const auto datagram = common::InspectUdpDatagram(mb);
            datagram.Valid() && datagram.payload_size <= std::numeric_limits<uint16_t>::max()) {
            const size_t size = datagram.payload_size;
            if (!reply_queue_.CanPushUdp(size)) {
                co_await WaitForOutputWindow(
                    [this, size] { return !reply_queue_.CanPushUdp(size); });
            }
        }
        if (cancelled_ || !reply_queue_.running) {
            throw IoSystemError(
                io_error::operation_aborted,
                "Mux UDP reply path closed");
        }
        if (EndSent()) {
            throw transport::WriteClosed{};
        }
        switch (Enqueue(mb)) {
        case ReplyAdmission::Queued:
            co_return;
        case ReplyAdmission::MixedEndpoints:
            throw IoSystemError(
                io_error::invalid_argument,
                "Mux UDP reply contains missing or mixed endpoints");
        case ReplyAdmission::InvalidTarget:
            throw transport::LinkError(common::ErrorCode::INVALID_ARGUMENT);
        case ReplyAdmission::Full:
            ++reply_queue_.udp_dropped;
            co_return;
        }
    }

    XudpReplyOffer OfferReply(common::MultiBuffer& mb) {
        if (cancelled_ || !reply_queue_.running || EndSent()) {
            mb.clear();
            return XudpReplyOffer::Gone;
        }
        if (Enqueue(mb) == ReplyAdmission::Full) return XudpReplyOffer::Full;
        mb.clear();
        return XudpReplyOffer::Queued;
    }

    void AwaitReplyRoom(common::SignalChannel& waker) noexcept {
        room_waker_ = &waker;
        reply_queue_.AddWaitingWriter(this);
    }

    void ForgetReplyRoom() noexcept {
        reply_queue_.RemoveWaitingWriter(this);
        room_waker_ = nullptr;
    }

    void CountDroppedReply() noexcept { ++reply_queue_.udp_dropped; }

private:
    enum class ReplyAdmission : uint8_t { Queued, MixedEndpoints, InvalidTarget, Full };

    void CancelInput() noexcept override {
        input_done_ = true;
        WakeInputReader();
        input_queue_.clear();
        reply_queue_.ReleaseSubInput(std::exchange(queued_bytes_, 0));
    }

    void WakeInputReader() noexcept {
        if (input_signal_) (void)input_signal_->try_send(IoErrorCode{});
    }

    ReplyAdmission Enqueue(common::MultiBuffer& mb) {
        const auto datagram = common::InspectUdpDatagram(mb);
        if (datagram.status == common::UdpDatagramStatus::Empty) {
            mb.clear();
            return ReplyAdmission::Queued;
        }
        if (!datagram.Valid()) return ReplyAdmission::MixedEndpoints;
        if (!datagram.target->IsValid() ||
            datagram.payload_size > std::numeric_limits<uint16_t>::max()) {
            return ReplyAdmission::InvalidTarget;
        }
        if (!reply_queue_.CanPushUdp(datagram.payload_size)) {
            return ReplyAdmission::Full;
        }
        MuxReply reply;
        reply.session_id = session_id_;
        reply.is_end = false;
        reply.is_udp = true;
        mb.MoveTo(reply.payload);
        reply_queue_.PushUdpPrepared(
            std::move(reply), datagram.payload_size + kMuxReplyOverhead);
        return ReplyAdmission::Queued;
    }

    common::TargetAddress default_target_;
    std::optional<common::SignalChannel> input_signal_;
    common::RingDeque<QueuedUdpInput> input_queue_;
    size_t queued_bytes_ = 0;
    bool input_done_ = false;
};

net::awaitable<void> RunSubDispatch(
    net::io_context& io_context,
    routing::Dispatcher& dispatcher,
    const InboundSettings& settings,
    const app::AdmissionEnvironment& environment,
    MuxSubSession* sub,
    app::StatsShard& stats,
    const infra::TimeoutsConfig& timeouts,
    SubLoopLease sub_loop,
    std::optional<XudpGlobalId> global_id)
{
    (void)sub_loop;
    transport::Link link{
        static_cast<transport::MultiBufferReader*>(sub),
        static_cast<transport::MultiBufferWriter*>(sub)
    };

    try {
        if (global_id) {
            const auto outcome = co_await RunXudpSubSession(
                XudpDispatchEnvironment{io_context, dispatcher, settings.dispatch_policy,
                    environment, stats, timeouts, settings.inbound_owner},
                sub->ctx, *global_id, static_cast<UdpSubState&>(*sub), *sub);
            if (outcome != XudpSubSessionResult::PlainUdp) {
                if (outcome == XudpSubSessionResult::Rejected) {
                    stats.OnError();
                    sub->Reject();
                } else if (outcome == XudpSubSessionResult::Cancelled) {
                    sub->Cancel();
                }
                sub->MarkDispatchDone();
                co_return;
            }
        }
        routing::DispatchRequest request{link};
        request.udp_carrier = routing::UdpCarrier::PerPacketLink;
        if (!co_await app::DispatchAdmittedSubstream(
                environment, dispatcher, io_context, settings.dispatch_policy,
                std::move(request), sub->ctx, stats, timeouts)) {
            sub->Reject();
        }
    } catch (...) {
        const auto error = app::ClassifyInboundAdmissionException(std::current_exception());
        if (error == common::ErrorCode::CANCELLED) {
            sub->Cancel();
        } else {
            sub->Reject();
            (void)app::RejectInbound(stats, nullptr, error);
            try {
                LOG_CONN_WARN(sub->ctx, "Mux sub-session failed > {}", common::ErrorCodeToString(error));
            } catch (...) {
                // Do not let diagnostic allocation failure cancel the carrier.
            }
        }
    }

    sub->MarkDispatchDone();
}

}  // namespace

bool XudpClient::PushReply(common::MultiBuffer datagram) {
    auto& self = static_cast<UdpSubState&>(*this);
    const auto offer = self.OfferReply(datagram);
    if (offer == XudpReplyOffer::Full) self.CountDroppedReply();
    return offer == XudpReplyOffer::Queued;
}

XudpReplyOffer XudpClient::OfferReply(common::MultiBuffer& datagram) {
    return static_cast<UdpSubState&>(*this).OfferReply(datagram);
}

void XudpClient::AwaitReplyRoom(common::SignalChannel& waker) noexcept {
    static_cast<UdpSubState&>(*this).AwaitReplyRoom(waker);
}

void XudpClient::ForgetReplyRoom() noexcept {
    static_cast<UdpSubState&>(*this).ForgetReplyRoom();
}

void XudpClient::Release() noexcept {
    static_cast<UdpSubState&>(*this).Cancel();
}

namespace {

class MuxServerSession final {
public:
    MuxServerSession(net::io_context& io_context, transport::Link client_link,
        transport::AsyncStream& client_control, routing::Dispatcher& dispatcher,
        const InboundSettings& settings, const app::AdmissionEnvironment& environment,
        common::Context& parent_ctx, app::StatsShard& stats, const infra::TimeoutsConfig& timeouts,
        uint32_t pressure_idle_timeout, MuxAllowedNetwork allowed_network)
        : io_context(io_context), client_link(client_link), client_control(client_control),
          dispatcher(dispatcher), settings(settings), environment(environment), parent_ctx(parent_ctx),
          stats(stats), timeouts(timeouts), pressure_idle_timeout(pressure_idle_timeout),
          allowed_network(allowed_network),
          reply_signal(net::any_io_executor(io_context.get_executor()), 1),
          reply_queue(net::any_io_executor(io_context.get_executor()), reply_signal) {}

    MuxServerSession(const MuxServerSession&) = delete;
    MuxServerSession& operator=(const MuxServerSession&) = delete;

    net::awaitable<common::RelayResult> Run() {
        try {
            if (!client_link.Valid()) {
                client_control.CloseAbortive();
                result.error = common::ErrorCode::PROTOCOL_DECODE_FAILED;
                co_return result;
            }
            (void)client_control.ConsumePhaseDeadline();
            client_control.ClearPhaseDeadline();
            auto relay_idle_timeout = timeouts.IdleTimeout();
            if (pressure_idle_timeout > 0) {
                relay_idle_timeout = std::min(
                    relay_idle_timeout, std::chrono::seconds(pressure_idle_timeout));
            }
            client_control.SetIdleTimeout(relay_idle_timeout);
            client_control.SetWriteTimeout(
                std::min(timeouts.WriteTimeout(), relay_idle_timeout));

            co_await common::RunAwaitableTaskGroup(co_await net::this_coro::executor,
                [&](common::AwaitableTaskGroup& tasks) {
                    tasks.Spawn(ReadFrames(tasks));
                    tasks.Spawn(WriteReplies(tasks));
                });

#ifndef NDEBUG
            const uint64_t udp_dropped = reply_queue.udp_dropped;
            if (udp_dropped > 0) {
                LOG_CONN_DEBUG(parent_ctx, "UDP replies dropped={}", udp_dropped);
            }
#endif
        } catch (...) {
            stats.OnError();
            if (result.error == common::ErrorCode::OK) {
                result.error = transport::ClassifyFailure(
                    std::current_exception(), common::ErrorCode::INTERNAL);
            }
        }
        if (result.error != common::ErrorCode::OK) {
            client_control.CloseAbortive();
        }
        co_return result;
    }

private:
    void ShutdownSession(common::AwaitableTaskGroup& tasks, common::ErrorCode error) noexcept {
        if (error != common::ErrorCode::OK && result.error == common::ErrorCode::OK) {
            result.error = error;
        }
        if (!running) {
            return;
        }
        running = false;
        reply_queue.running = false;
        reply_queue.WakeWaitingWriters();
        reply_queue.WakeUdpWaitingWriters();
        reply_queue.WakeReplyWriter();
        reply_queue.WakeInputWindow();
        client_control.Cancel();
        LOG_CONN_DEBUG(parent_ctx, "cleaning up sub_sessions={}", sub_sessions.size());
        for (auto& [sid, sub] : sub_sessions) {
            sub->Cancel();
        }
        tasks.Cancel();
    }

    void RecordClientWriteFailure(const std::exception_ptr& failure) noexcept {
        if (transport::ConsumeWriteSideTimeout(client_control)) {
            if (result.error == common::ErrorCode::OK) {
                result.error = common::ErrorCode::RELAY_TIMEOUT;
            }
        } else if (!common::IsOperationCancelled(failure)) {
            if (result.error == common::ErrorCode::OK) {
                result.error = transport::ClassifyFailure(failure, common::ErrorCode::INTERNAL);
            }
        } else if (result.error == common::ErrorCode::OK) {
            result.error = common::ErrorCode::CANCELLED;
        }
    }

    net::awaitable<bool> WriteFrameToClient(std::span<const uint8_t> frame) {
        const size_t frame_size = frame.size();
        if (frame_size == 0) {
            co_return true;
        }
        std::array<net::const_buffer, 1> buffers{
            net::const_buffer(frame.data(), frame.size())};
        try {
            co_await client_link.writer->WriteBuffers(buffers);
            result.bytes_down += frame_size;
            co_return true;
        } catch (...) {
            RecordClientWriteFailure(std::current_exception());
        }
        co_return false;
    }

    [[nodiscard]] std::optional<size_t> EncodePayloadFrameHeader(MuxReply& reply) {
        const size_t payload_size = reply.PayloadSize();
        if (reply.is_udp) {
            const auto datagram = common::InspectUdpDatagram(reply.payload);
            const size_t header_len = datagram.target == nullptr ? 0 : common::EncodeKeepUDPHeaderTo(
                write_frame_,
                reply.session_id,
                *datagram.target,
                payload_size);
            if (header_len == 0) {
                LOG_CONN_DEBUG(parent_ctx,
                    "UDP reply header encode failed sid={} src={} payload={}B",
                    reply.session_id,
                    datagram.target ? *datagram.target : common::TargetAddress{},
                    payload_size);
                reply.payload.clear();
                return size_t{0};
            }
            return header_len;
        }
        const size_t header_len = common::EncodeKeepDataHeaderTo(
            write_frame_,
            reply.session_id,
            payload_size);
        if (header_len == 0) {
            reply.payload.clear();
            if (result.error == common::ErrorCode::OK) {
                result.error = common::ErrorCode::PROTOCOL_ENCODE_FAILED;
            }
            return std::nullopt;
        }
        return header_len;
    }

    [[gnu::noinline]] void LogRejectedNewFrame(
        bool duplicate_sid,
        bool is_udp,
        common::FrameHeader& hdr) {
        common::Context rejected_ctx;
        rejected_ctx.InitSubstreamFrom(parent_ctx);
        app::BindInboundRequestTarget(
            rejected_ctx,
            app::InboundRequestTarget{
                is_udp ? common::Network::UDP : common::Network::TCP,
                std::move(hdr.target),
                std::move(hdr.forwarded)});
        LOG_CONN_DEBUG(rejected_ctx,
            "refused NEW sid={} active={}",
            hdr.session_id, sub_sessions.size());
        LOG_ACCESS(common::FormatAccessLog(rejected_ctx, common::AccessStatus::Rejected,
            duplicate_sid ? "duplicate stream ID" : "concurrent stream limit"));
    }

    [[gnu::noinline]] void StartSubSession(
        common::AwaitableTaskGroup& tasks,
        bool is_udp,
        common::FrameHeader& hdr,
        common::MultiBuffer&& frame_payload) {
        const uint16_t sid = hdr.session_id;
        std::unique_ptr<MuxSubSession> sub_state;
        if (is_udp) {
            LOG_CONN_DEBUG(parent_ctx,
                "new UDP sid={} target={} data={}B",
                sid, hdr.target, hdr.data_len);
            sub_state = std::make_unique<UdpSubState>(
                io_context,
                sid,
                reply_queue,
                hdr.target);
        } else {
            LOG_CONN_DEBUG(parent_ctx, "new TCP sid={} -> {}",
                sid, hdr.target);
            sub_state = std::make_unique<TcpSubState>(
                io_context, sid, reply_queue);
        }
        sub_state->ctx.InitSubstreamFrom(parent_ctx);
        app::BindInboundRequestTarget(
            sub_state->ctx,
            app::InboundRequestTarget{
                is_udp ? common::Network::UDP : common::Network::TCP,
                std::move(hdr.target),
                std::move(hdr.forwarded)});
        if (hdr.has_data) {
            sub_state->PushClientFramePayload(
                std::move(frame_payload), hdr.data_len);
        }

        auto [insert_it, inserted] = sub_sessions.try_emplace(
            sid, std::move(sub_state));
        (void)inserted;
        MuxSubSession* sub_ptr = insert_it->second.get();

        try {
            tasks.Spawn(RunSubDispatch(
                io_context,
                dispatcher,
                settings,
                environment,
                sub_ptr,
                stats,
                timeouts,
                SubLoopLease{reply_queue},
                is_udp ? hdr.global_id : std::nullopt));
        } catch (...) {
            sub_ptr->Cancel();
            sub_ptr->MarkDispatchDone();
            ShutdownSession(tasks, common::ErrorCode::RESOURCE_EXHAUSTED);
        }
    }

    bool DecodeBufferedFrames(common::AwaitableTaskGroup& tasks) {
        while (running && frame_buf.byte_size() > 0 &&
               !reply_queue.ShouldBackpressureClientFrames() &&
               !reply_queue.tcp_overflowed) {
            auto opt_hdr = common::DecodeFrame(frame_buf);
            if (!opt_hdr) {
                break;
            }
            common::FrameHeader& hdr = *opt_hdr;
            if (hdr.frame_size == 0) {
                LOG_CONN_DEBUG(parent_ctx, "invalid frame");
                ShutdownSession(tasks, common::ErrorCode::PROTOCOL_DECODE_FAILED);
                return false;
            }

            common::MultiBuffer frame_payload;
            const bool should_extract_payload =
                hdr.has_data && hdr.data_len > 0 &&
                hdr.status != common::SessionStatus::KEEPALIVE &&
                (hdr.status == common::SessionStatus::NEW ||
                 (hdr.option & common::kOptionError) == 0);
            if (should_extract_payload) {
                if (frame_buf.DropPrefixBytes(hdr.data_offset) != hdr.data_offset ||
                    !frame_buf.MovePrefixTo(frame_payload, hdr.data_len)) {
                    LOG_CONN_DEBUG(parent_ctx, "payload extraction failed");
                    ShutdownSession(tasks, common::ErrorCode::RESOURCE_EXHAUSTED);
                    return false;
                }
            } else {
                frame_buf.DropPrefixBytes(hdr.frame_size);
            }
            frame_buf.ReleaseIfIdle();

            switch (hdr.status) {
            case common::SessionStatus::KEEPALIVE: {
                MuxReply reply;
                reply.is_keepalive = true;
                reply_queue.PushControl(std::move(reply));
                break;
            }
            case common::SessionStatus::NEW: {
                const bool is_udp = hdr.network == common::NetworkType::UDP;
                if (!is_udp && allowed_network == MuxAllowedNetwork::Udp) {
                    LOG_CONN_WARN(parent_ctx,
                        "mux NEW sid={} carries TCP where only UDP is allowed",
                        hdr.session_id);
                    ShutdownSession(tasks, common::ErrorCode::PROTOCOL_UNSUPPORTED);
                    return false;
                }
                const bool duplicate_sid = sub_sessions.contains(hdr.session_id);
                if (duplicate_sid || sub_sessions.size() >= kMaxConcurrentSubSessions) {
                    const uint16_t sid = hdr.session_id;
                    LogRejectedNewFrame(duplicate_sid, is_udp, hdr);
                    MuxReply reply;
                    reply.session_id = sid;
                    reply.is_end = true;
                    reply.is_error = true;
                    reply_queue.PushControl(std::move(reply));
                    break;
                }
                StartSubSession(tasks, is_udp, hdr, std::move(frame_payload));
                break;
            }
            case common::SessionStatus::KEEP: {
                auto session_it = sub_sessions.find(hdr.session_id);
                MuxSubSession* sub = session_it == sub_sessions.end()
                    ? nullptr
                    : session_it->second.get();
                if (sub && !sub->IsUdp() && hdr.has_target) {
                    ShutdownSession(tasks, common::ErrorCode::PROTOCOL_DECODE_FAILED);
                    return false;
                }
                if (!sub) {
                    break;
                }
                if ((hdr.option & common::kOptionError) != 0) {
                    sub->Cancel();
                    break;
                }
                if (hdr.has_data) {
                    sub->PushClientFramePayload(
                        std::move(frame_payload),
                        hdr.data_len,
                        hdr.has_target ? &hdr.target : nullptr);
                }
                break;
            }
            case common::SessionStatus::END: {
                const uint16_t sid = hdr.session_id;
                auto session_it = sub_sessions.find(sid);
                const bool known_session = session_it != sub_sessions.end();
                if (known_session) {
                    MuxSubSession& sub = *session_it->second;
                    if ((hdr.option & common::kOptionError) != 0) {
                        sub.Cancel();
                    } else {
                        if (hdr.has_data) {
                            sub.PushClientFramePayload(
                                std::move(frame_payload), hdr.data_len);
                        }
                        sub.CloseClientInput();
                    }
                } else {
                    MuxReply reply;
                    reply.session_id = sid;
                    reply.is_end = true;
                    reply_queue.PushControl(std::move(reply));
                }
                break;
            }
            }
        }
        return running;
    }

    net::awaitable<void> ReadFrames(common::AwaitableTaskGroup& tasks) {
        try {
            LOG_CONN_DEBUG(parent_ctx, "starting mux relay");
            while (running) {
                if (!DecodeBufferedFrames(tasks)) {
                    co_return;
                }
                while (running && reply_queue.ShouldBackpressureClientFrames()) {
                    const auto ec = co_await reply_queue.WaitInputWindow();
                    if (ec) {
                        const auto cs = co_await net::this_coro::cancellation_state;
                        ShutdownSession(tasks,
                            cs.cancelled() != net::cancellation_type::none
                                ? common::ErrorCode::CANCELLED
                                : common::ErrorCode::OK);
                        co_return;
                    }
                }
                if (!running) {
                    co_return;
                }
                if (frame_buf.byte_size() > 0 &&
                    !reply_queue.ShouldBackpressureClientFrames() &&
                    !reply_queue.tcp_overflowed) {
                    // Check if frame_buf now has another frame after window reopened.
                    if (common::DecodeFrame(frame_buf)) {
                        continue;
                    }
                }

                common::MultiBuffer read_mb;
                if (!client_link.reader->TryReadMultiBuffer(read_mb)) {
                    read_mb = co_await client_link.reader->ReadMultiBuffer();
                }
                const size_t read_bytes = read_mb.byte_size();
                if (read_bytes == 0) {
                    common::ThrowIfCancelledOnEof(co_await net::this_coro::cancellation_state);
                    if (!running) {
                        co_return;
                    }
                    if (frame_buf.byte_size() != 0) {
                        ShutdownSession(tasks, common::ErrorCode::PROTOCOL_DECODE_FAILED);
                        co_return;
                    }
                    client_input_done = true;
                    for (auto& [sid, sub] : sub_sessions) {
                        sub->CloseClientInput();
                    }
                    reply_queue.WakeReplyWriter();
                    co_return;
                }
                result.bytes_up += read_bytes;
                read_mb.MoveTo(frame_buf);
            }
        } catch (...) {
            common::ErrorCode ec = running
                ? transport::ClassifyFailure(std::current_exception(), common::ErrorCode::INTERNAL)
                : common::ErrorCode::OK;
            if (client_control.ConsumeIdleTimeout()) {
                ec = common::ErrorCode::RELAY_TIMEOUT;
            }
            ShutdownSession(tasks, ec);
        }
    }

    net::awaitable<void> WriteReplies(common::AwaitableTaskGroup& tasks) {
        try {
            while (running) {
                MuxReply reply;
                while (running && reply_queue.Pop(reply)) {
                    if (reply.is_keepalive) {
                        const size_t header_len = common::EncodeKeepAliveTo(
                            std::span<uint8_t>(write_frame_).first<6>());
                        if (!co_await WriteFrameToClient(
                                std::span<const uint8_t>(write_frame_.data(), header_len))) {
                            ShutdownSession(tasks, result.error);
                            co_return;
                        }
                        continue;
                    }
                    if (reply.is_end || reply.dispatch_done) {
                        if (reply.dispatch_done) {
                            sub_sessions.erase(reply.session_id);
                            common::MaybeShrinkHashContainer(sub_sessions, 8);
                        }
                        if (!reply.is_end) {
                            continue;
                        }
                        const size_t header_len = common::EncodeEndTo(
                            std::span<uint8_t>(write_frame_).first<6>(),
                            reply.session_id,
                            reply.is_error);
                        if (!co_await WriteFrameToClient(
                                std::span<const uint8_t>(write_frame_.data(), header_len))) {
                            ShutdownSession(tasks, result.error);
                            co_return;
                        }
                        continue;
                    }

                    const size_t payload_size = reply.PayloadSize();
                    const auto header_len = EncodePayloadFrameHeader(reply);
                    if (!header_len) {
                        ShutdownSession(tasks, result.error);
                        co_return;
                    }
                    if (*header_len == 0) {
                        continue;
                    }
                    const size_t frame_size = *header_len + payload_size;
                    std::array<net::const_buffer, 2> framed;
                    size_t count = 0;
                    framed[count++] = net::const_buffer(write_frame_.data(), *header_len);
                    if (const auto bytes = reply.payload.FrontSpan(); !bytes.empty()) {
                        framed[count++] = net::const_buffer(bytes.data(), bytes.size());
                    }
                    try {
                        co_await client_link.writer->WriteBuffers({framed.data(), count});
                        reply.payload.clear();
                        result.bytes_down += frame_size;
                    } catch (...) {
                        RecordClientWriteFailure(std::current_exception());
                        reply.payload.clear();
                        ShutdownSession(tasks, result.error);
                        co_return;
                    }
                }
                if (!running) {
                    break;
                }
                if (reply_queue.tcp_overflowed) {
                    reply_queue.tcp_overflowed = false;
                    LOG_CONN_DEBUG(parent_ctx,
                        "reply queue overflow: tcp={}B udp={}B items={} emergency_limit={}B",
                        reply_queue.tcp_queued_bytes, reply_queue.udp_queued_bytes,
                        reply_queue.queue.size(), kMuxQueueEmergencyBytes);
                    ShutdownSession(tasks, common::ErrorCode::RESOURCE_EXHAUSTED);
                    break;
                }
                if (client_input_done && reply_queue.Empty() && reply_queue.active_sub_loops == 0) {
                    break;
                }
                auto [ec] = co_await reply_signal.async_receive(
                    net::as_tuple(net::use_awaitable));
                if (ec) {
                    const auto cs = co_await net::this_coro::cancellation_state;
                    ShutdownSession(tasks,
                        cs.cancelled() != net::cancellation_type::none
                            ? common::ErrorCode::CANCELLED
                            : common::ErrorCode::OK);
                    break;
                }
            }
        } catch (...) {
            ShutdownSession(tasks,
                transport::ClassifyFailure(std::current_exception(), common::ErrorCode::INTERNAL));
        }
    }

    net::io_context& io_context;
    transport::Link client_link;
    transport::AsyncStream& client_control;
    routing::Dispatcher& dispatcher;
    const InboundSettings& settings;
    const app::AdmissionEnvironment& environment;
    common::Context& parent_ctx;
    app::StatsShard& stats;
    const infra::TimeoutsConfig& timeouts;
    uint32_t pressure_idle_timeout;
    MuxAllowedNetwork allowed_network;
    common::SignalChannel reply_signal;
    ReplyQueueState reply_queue;
    std::unordered_map<uint16_t, std::unique_ptr<MuxSubSession>> sub_sessions;
    common::MultiBuffer frame_buf;
    std::array<uint8_t, 2 + 4 + 1 + common::kMaxBaseEncodedAddressSize + 2> write_frame_{};
    bool running = true;
    bool client_input_done = false;
    common::RelayResult result;
};

}  // namespace

net::awaitable<common::RelayResult> ServeMuxInbound(
    net::io_context& io_context,
    transport::Link client_link,
    transport::AsyncStream& client_control,
    routing::Dispatcher& dispatcher,
    const InboundSettings& settings,
    const app::AdmissionEnvironment& environment,
    common::Context& parent_ctx,
    app::StatsShard& stats,
    const infra::TimeoutsConfig& timeouts,
    uint32_t pressure_idle_timeout,
    MuxAllowedNetwork allowed_network)
{
    try {
        MuxServerSession session(io_context, client_link, client_control, dispatcher, settings,
            environment, parent_ctx, stats, timeouts, pressure_idle_timeout, allowed_network);
        co_return co_await session.Run();
    } catch (...) {
        stats.OnError();
        client_control.CloseAbortive();
        common::RelayResult result;
        result.error = transport::ClassifyFailure(std::current_exception(), common::ErrorCode::INTERNAL);
        co_return result;
    }
}

}  // namespace proxy
