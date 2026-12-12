#include "../inbound_process.hpp"
#include "../handshake_errors.hpp"
#include "app/relay.hpp"
#include "common/byte_reader.hpp"
#include "common/scoped_cleanse.hpp"
#include "common/awaitable_task_group.hpp"

#include "anytls_codec.hpp"
#include "common/bounded_stream_input.hpp"
#include "proxy/anytls_padding.hpp"
#include "../uot/uot.hpp"
#include "transport/async_write_gate.hpp"
#include "app/stats.hpp"
#include "common/session.hpp"
#include "routing/dispatcher.hpp"
#include "infra/config_types.hpp"
#include "infra/log.hpp"
#include "app/inbound_handler.hpp"
#include "transport/async_stream.hpp"
#include "transport/timeout_scheduler.hpp"
#include "app/user_store.hpp"
#include "common/address_codec.hpp"
#include "common/allocator.hpp"

#include <openssl/crypto.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <unordered_map>

namespace proxy {


namespace {

constexpr size_t kMaxSubStreamQueuedPayloadBytes = proxy::kMaxFramePayload;
// Includes both pending headers and dispatched requests.
constexpr size_t kMaxConcurrentSubstreams = 128;

}  // namespace


namespace {


class AnyTLSDemuxSession;

class AnyTLSSubStream final
    : public transport::MultiBufferReader
    , public transport::MultiBufferWriter {
public:
    common::CancellationSource& Cancellation() noexcept override { return cancellation_; }
    transport::EofAction ReadEofAction() const noexcept override { return transport::EofAction::CloseLink; }
    bool WriteShutdownClosesLink() const noexcept override { return true; }

    bool RemoteClosed() const noexcept { return remote_closed_; }
    bool IsClosed() const noexcept { return write_closed_; }
    bool HasQueuedInput() const noexcept { return input_.HasQueued(); }

    void CheckWrite() const {
        if (cancelled_) throw transport::LinkError(common::ErrorCode::CANCELLED);
        if (write_closed_) throw transport::WriteClosed();
    }

    AnyTLSSubStream(net::io_context& io_context,
                    AnyTLSDemuxSession& session,
                    uint32_t sid)
        : input_(net::any_io_executor(io_context.get_executor()), kMaxSubStreamQueuedPayloadBytes)
        , session_(session)
        , sid_(sid) {}

    ~AnyTLSSubStream() noexcept override {
        Cancel();
    }

    AnyTLSSubStream(const AnyTLSSubStream&) = delete;
    AnyTLSSubStream& operator=(const AnyTLSSubStream&) = delete;

    [[nodiscard]] uint32_t Sid() const noexcept {
        return sid_;
    }

    common::Context ctx;

    [[nodiscard]] bool TryPushInput(common::MultiBuffer& mb) {
        return input_.TryPush(mb, true);
    }

    net::awaitable<void> PushInputSlow(common::MultiBuffer mb) {
        return input_.PushSlow(std::move(mb));
    }

    void CloseRemote() {
        remote_closed_ = true;
        write_closed_ = true;
        input_.CloseEof();
    }

    void Cancel() noexcept {
        if (cancelled_) {
            return;
        }
        cancelled_ = true;
        cancellation_.Stop();
        input_.Abort(common::ErrorCode::CANCELLED);
    }

    [[nodiscard]] bool TryReadMultiBuffer(common::MultiBuffer& out) noexcept override {
        return input_.TryRead(out);
    }

    net::awaitable<common::MultiBuffer> ReadMultiBuffer() override {
        auto result = co_await input_.Read();
        if (!result) {
            throw IoSystemError(
                io_error::operation_aborted,
                "AnyTLS substream cancelled");
        }
        co_return std::move(*result);
    }

    net::awaitable<void> WriteMultiBuffer(common::MultiBuffer mb) override;
    net::awaitable<void> WriteBuffers(std::span<const net::const_buffer> buffers) override;
    net::awaitable<void> AsyncShutdownWrite() override;

private:
    common::CancellationSource cancellation_;
    common::BoundedStreamInput input_;
    AnyTLSDemuxSession& session_; // Run joins all users before destroying the session.
    uint32_t sid_ = 0;
    bool cancelled_ = false;
    bool write_closed_ = false;
    bool remote_closed_ = false;
};

class AnyTLSDemuxSession final {
public:
    AnyTLSDemuxSession(std::unique_ptr<transport::AsyncStream> stream,
                       routing::Dispatcher& dispatcher,
                       const routing::DispatchPolicy& policy,
                       const app::AdmissionEnvironment& environment,
                       net::io_context& io_context,
                       const common::Context& session_ctx,
                       const infra::TimeoutsConfig& timeouts,
                       std::chrono::seconds control_idle_timeout,
                       const AnyTlsPaddingScheme* padding_scheme)
        : stream_(std::move(stream))
        , frame_reader_(*stream_)
        , dispatcher_(dispatcher)
        , policy_(policy)
        , environment_(environment)
        , io_context_(io_context)
        , session_ctx_(session_ctx)
        , timeouts_(timeouts)
        , control_idle_timeout_(control_idle_timeout)
        , padding_scheme_(padding_scheme) {}

    ~AnyTLSDemuxSession() noexcept {
        CancelAll();
    }

    AnyTLSDemuxSession(const AnyTLSDemuxSession&) = delete;
    AnyTLSDemuxSession& operator=(const AnyTLSDemuxSession&) = delete;

    net::awaitable<common::RelayResult> Run();

    net::awaitable<tl::expected<void, common::ErrorCode>>
    WriteFrameSerialized(uint8_t cmd, uint32_t sid, std::span<const uint8_t> payload,
                         AnyTLSSubStream* known_sub = nullptr) {
        std::shared_ptr<AnyTLSSubStream> pinned_sub;
        AnyTLSSubStream* sub = known_sub;
        if (!sub && sid != 0) {
            pinned_sub = FindStream(sid);
            sub = pinned_sub.get();
        }
        struct WriteCancelSubscription final : common::CancellationSubscription {
            transport::AsyncWriteGate& gate;
            transport::AsyncStream* stream = nullptr;
            net::cancellation_signal gate_cancel;
            bool writing = false;
            explicit WriteCancelSubscription(transport::AsyncWriteGate& g) noexcept
                : gate(g) {}
            void OnCancellation(common::Cancellation) noexcept override {
                if (!writing) gate_cancel.emit(net::cancellation_type::terminal);
                else if (stream) stream->Cancel();
            }
        } cancel_sub(write_gate_);
        if (cmd == kCmdSYNACK && sub) {
            cancel_sub.Resubscribe(sub->Cancellation());
        }
        auto write_lease = write_gate_.TryAcquire();
        if (!write_lease) {
            write_lease = co_await write_gate_.Acquire(
                false,
                (cmd == kCmdSYNACK && sub)
                    ? cancel_sub.gate_cancel.slot()
                    : net::cancellation_slot{});
        }
        if (!write_lease || cancelled_ || !stream_) {
            co_return tl::unexpected(common::ErrorCode::CONNECTION_CLOSED);
        }
        if (sub) {
            if (cmd == kCmdFIN && sub->RemoteClosed())
                co_return tl::expected<void, common::ErrorCode>{};
            // The client's own FIN does not waive the acknowledgement its
            // session waits for; only a stream this side gave up does.
            if (cmd == kCmdSYNACK &&
                (sub->Cancellation().Stopped() || (sub->IsClosed() && !sub->RemoteClosed())))
                co_return tl::unexpected(common::ErrorCode::CONNECTION_CLOSED);
        }
        if (cmd == kCmdSYNACK && sub) {
            cancel_sub.stream = stream_.get();
            cancel_sub.writing = true;
        }

        try {
            co_return FinishPhysicalWrite(
                co_await WriteFrame(*stream_, cmd, sid, payload));
        } catch (...) {
            RethrowPhysicalWriteException();
        }
    }

    template <typename Payload>
    net::awaitable<void>
    WriteSubstreamPayload(const AnyTLSSubStream& sub, uint8_t cmd, uint32_t sid, Payload payload) {
        constexpr bool is_multi_buffer = std::is_same_v<Payload, common::MultiBuffer>;
        auto release_payload = [&]() noexcept {
            if constexpr (is_multi_buffer) {
                payload.clear();
            }
        };
        try {
            sub.CheckWrite();
        } catch (...) {
            release_payload();
            throw;
        }
        if constexpr (!is_multi_buffer) {
            bool has_data = false;
            for (const net::const_buffer& buffer : payload) {
                if (buffer.data() && buffer.size() > 0) {
                    has_data = true;
                    break;
                }
            }
            if (!has_data) {
                co_return;
            }
        }
        auto write_lease = write_gate_.TryAcquire();
        if (!write_lease) write_lease = co_await write_gate_.Acquire();
        if (!write_lease || cancelled_ || !stream_) {
            release_payload();
            throw transport::LinkError(common::ErrorCode::CONNECTION_CLOSED);
        }
        try {
            CheckStreamWrite(sid);
        } catch (...) {
            release_payload();
            throw;
        }
        FrameBatch batch;
        auto encoded = batch.Encode(cmd, sid, payload);
        if (!encoded) {
            release_payload();
            throw transport::LinkError(
                FinishPhysicalWrite(tl::unexpected(encoded.error())).error());
        }
        const auto framed = batch.Buffers();
        if (!framed.empty()) {
            try {
                co_await stream_->WriteBuffers(framed);
            } catch (const IoSystemError& e) {
                release_payload();
                throw transport::LinkError(
                    FinishPhysicalWrite(tl::unexpected(common::MapAsioError(e.code()))).error());
            } catch (...) {
                release_payload();
                RethrowPhysicalWriteException();
            }
        }
        release_payload();
    }

    void RemoveStream(uint32_t sid) {
        auto it = streams_.find(sid);
        if (it == streams_.end()) {
            return;
        }
        auto sub = std::move(it->second);
        streams_.erase(it);
        common::MaybeShrinkHashContainer(streams_, 8);
        if (sub) {
            sub->Cancel();
        }
        if (finished_streams_joined_ && streams_.empty()) {
            (void)finished_streams_joined_->try_send(IoErrorCode{});
        }
    }

private:
    tl::expected<void, common::ErrorCode>
    FinishPhysicalWrite(tl::expected<void, common::ErrorCode> result) noexcept {
        if (!result) FailPhysicalWrite(result.error());
        return result;
    }

    [[noreturn]] void RethrowPhysicalWriteException() {
        FailPhysicalWrite(transport::ClassifyFailure(
            std::current_exception(), common::ErrorCode::INTERNAL));
        throw;
    }
    void FailPhysicalWrite(common::ErrorCode error) noexcept {
        // A write completing after retirement only reports its consequences.
        // Preserve the frame loop's error (or clean EOF), not that drain error.
        if (cancelled_) return;
        physical_write_error_ = error;
        CancelAll();
    }
    std::shared_ptr<AnyTLSSubStream> FindStream(uint32_t sid) const {
        const auto it = streams_.find(sid);
        return it == streams_.end() ? nullptr : it->second;
    }

    void CheckStreamWrite(uint32_t sid) const {
        const auto it = streams_.find(sid);
        if (it == streams_.end() || !it->second) throw transport::WriteClosed();
        it->second->CheckWrite();
    }

    void CancelAll() noexcept {
        if (cancelled_) {
            return;
        }
        cancelled_ = true;
        write_gate_.Cancel();
        // Detached before notification. A substream its client already
        // finished owes the target only the bytes queued before that FIN and
        // never writes to this transport again: it keeps its queue and stays
        // registered until its upload ends.
        auto streams = std::exchange(
            streams_,
            std::unordered_map<uint32_t, std::shared_ptr<AnyTLSSubStream>>{});
        for (auto it = streams.begin(); it != streams.end();) {
            if (it->second && it->second->RemoteClosed()) {
                ++it;
                continue;
            }
            const auto sub = std::move(it->second);
            it = streams.erase(it);
            if (sub) {
                sub->Cancel();
            }
        }
        streams_ = std::move(streams);
        if (stream_) {
            frame_reader_.Clear();
            stream_->CloseAbortive();
        }
    }

    // Resumes once every substream CancelAll retained has left the index.
    net::awaitable<void> JoinFinishedStreams() {
        common::SignalChannel joined(net::any_io_executor(io_context_.get_executor()), 1);
        struct Published {
            AnyTLSDemuxSession& session;
            ~Published() noexcept { session.finished_streams_joined_ = nullptr; }
        } published{*this};
        finished_streams_joined_ = &joined;
        (void)co_await joined.async_receive(net::as_tuple(net::use_awaitable));
    }

    net::awaitable<common::RelayResult> RejectSession(std::string_view message, common::ErrorCode error) {
        (void)co_await WriteFrameSerialized(kCmdAlert, 0,
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(message.data()), message.size()));
        common::RelayResult result;
        result.error = error;
        co_return result;
    }

    // Runs one header phase under the substream's absolute handshake budget.
    // The phase and its timer are joined before this returns; an expired
    // budget yields TIMEOUT even when the phase itself completed.
    struct ScopedHandshakeDeadline final : private transport::TimeoutEvent {
        ScopedHandshakeDeadline(AnyTLSSubStream& sub_ref,
                                std::chrono::steady_clock::time_point deadline) noexcept
            : sub(sub_ref), deadline_tp(deadline) {}

        [[nodiscard]] common::ErrorCode Arm(net::io_context& io) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline_tp) {
                timed_out = true;
                sub.Cancel();
                return common::ErrorCode::TIMEOUT;
            }
            const auto remaining =
                std::chrono::ceil<std::chrono::milliseconds>(deadline_tp - now);
            if (!transport::TimeoutScheduler::ForIoContext(io).ScheduleAfter(
                    remaining, *this)) {
                throw IoSystemError(io_error::operation_aborted);
            }
            return common::ErrorCode::OK;
        }

        [[nodiscard]] common::ErrorCode Finish(common::ErrorCode phase_error) noexcept {
            this->Cancel();
            // Ready continuations can run before an already-due timer callback.
            // Do not dispatch a header that completed beyond its absolute budget.
            if (!timed_out && std::chrono::steady_clock::now() >= deadline_tp) {
                timed_out = true;
                sub.Cancel();
            }
            return timed_out ? common::ErrorCode::TIMEOUT : phase_error;
        }

        void OnTimeout() override {
            timed_out = true;
            sub.Cancel();
        }

        AnyTLSSubStream& sub;
        std::chrono::steady_clock::time_point deadline_tp;
        bool timed_out = false;
    };

    struct PreparedSubstream {
        common::ErrorCode error = common::ErrorCode::OK;
        std::optional<UotVersion> uot_version;
        common::MultiBuffer pending;
    };

    net::awaitable<PreparedSubstream> PrepareStream(
        AnyTLSSubStream& sub, std::chrono::steady_clock::time_point opened_at);

    net::awaitable<tl::expected<PreparedRequest, common::ErrorCode>> PrepareUdpSubstream(
        AnyTLSSubStream& sub,
        UotVersion uot_version,
        common::MultiBuffer pending,
        std::chrono::steady_clock::time_point opened_at);
    net::awaitable<common::ErrorCode> ProcessStream(
        AnyTLSSubStream& sub, std::chrono::steady_clock::time_point opened_at);
    net::awaitable<void> RunStream(
        std::shared_ptr<AnyTLSSubStream> sub, std::chrono::steady_clock::time_point opened_at);
    net::awaitable<common::RelayResult> ReadClientSettings(const AnyTlsFrameHeader& header);
    [[nodiscard]] bool TryOpenClientStream(const AnyTlsFrameHeader& header, common::AwaitableTaskGroup& tasks);
    net::awaitable<common::RelayResult> RejectOrRefuseClientStream(const AnyTlsFrameHeader& header);
    net::awaitable<common::RelayResult> ReadFrames(common::AwaitableTaskGroup& tasks);

    std::unique_ptr<transport::AsyncStream> stream_;
    AnyTlsFrameReader frame_reader_;
    routing::Dispatcher& dispatcher_;
    const routing::DispatchPolicy& policy_;
    const app::AdmissionEnvironment& environment_;
    net::io_context& io_context_;
    const common::Context& session_ctx_;
    infra::TimeoutsConfig timeouts_;
    std::chrono::seconds control_idle_timeout_{};
    const AnyTlsPaddingScheme* padding_scheme_ = nullptr;
    transport::AsyncWriteGate write_gate_;
    std::unordered_map<uint32_t, std::shared_ptr<AnyTLSSubStream>> streams_;
    uint32_t last_stream_id_ = 0;
    bool cancelled_ = false;
    common::SignalChannel* finished_streams_joined_ = nullptr;
    std::optional<common::ErrorCode> physical_write_error_;
    std::optional<SessionVersion> session_version_;
};

net::awaitable<void> AnyTLSSubStream::WriteMultiBuffer(common::MultiBuffer mb) {
    return session_.WriteSubstreamPayload(*this, kCmdPSH, sid_, std::move(mb));
}

net::awaitable<void> AnyTLSSubStream::WriteBuffers(std::span<const net::const_buffer> buffers) {
    return session_.WriteSubstreamPayload(*this, kCmdPSH, sid_, buffers);
}

net::awaitable<void> AnyTLSSubStream::AsyncShutdownWrite() {
    if (write_closed_) co_return;
    write_closed_ = true;
    input_.ClearQueued();
    input_.CloseEof();
    if (auto result = co_await session_.WriteFrameSerialized(kCmdFIN, sid_, {}, this); !result)
        throw transport::LinkError(result.error());
}

net::awaitable<tl::expected<PreparedRequest, common::ErrorCode>>
AnyTLSDemuxSession::PrepareUdpSubstream(
    AnyTLSSubStream& sub,
    UotVersion uot_version,
    common::MultiBuffer pending,
    std::chrono::steady_clock::time_point opened_at) {
    std::optional<PreparedRequest> prepared;
    {
        ScopedHandshakeDeadline guard(sub, opened_at + timeouts_.HandshakeTimeout());
        if (const auto arm_err = guard.Arm(io_context_); arm_err != common::ErrorCode::OK) {
            co_return tl::unexpected(arm_err);
        }
        common::ErrorCode phase_error = common::ErrorCode::OK;
        try {
            auto uot_header = co_await ReadUotRequestHeader(
                uot_version, sub, std::move(pending));
            if (!uot_header) {
                phase_error = uot_header.error();
            } else {
                prepared.emplace(std::move(*uot_header));
            }
        } catch (const IoSystemError&) {
            if (!guard.timed_out) throw;
        }
        if (const auto finished = guard.Finish(phase_error);
            finished != common::ErrorCode::OK) {
            co_return tl::unexpected(finished);
        }
    }
    // As for a byte stream: only datagrams sent before the client's FIN
    // justify dispatching an association it already closed.
    if (sub.IsClosed() && prepared->pending.empty() && prepared->initial_decoded.empty() &&
        !sub.HasQueuedInput()) {
        co_return tl::unexpected(common::ErrorCode::CONNECTION_CLOSED);
    }
    co_return std::move(*prepared);
}

net::awaitable<AnyTLSDemuxSession::PreparedSubstream> AnyTLSDemuxSession::PrepareStream(
    AnyTLSSubStream& sub, std::chrono::steady_clock::time_point opened_at) {
    PreparedSubstream out;
    ScopedHandshakeDeadline guard(sub, opened_at + timeouts_.HandshakeTimeout());
    if (const auto arm_err = guard.Arm(io_context_); arm_err != common::ErrorCode::OK) {
        out.error = arm_err;
        co_return out;
    }
    common::ErrorCode phase_error = common::ErrorCode::OK;
    try {
        auto parsed = co_await common::ReadAddress(
            sub, out.pending, common::AddressWireFormat::Socks5, 0,
            {.require_non_empty_domain = true, .allow_metadata = true});
        if (!parsed) {
            phase_error = parsed.error();
        } else {
            out.pending.DropPrefixBytes(parsed->consumed);
            out.uot_version = VersionFromMagicAddress(parsed->target);
            if (!parsed->target.IsValid() && !out.uot_version) {
                phase_error = common::ErrorCode::PROTOCOL_INVALID_ADDRESS;
            } else {
                app::BindInboundRequestTarget(
                    sub.ctx,
                    app::InboundRequestTarget{
                        out.uot_version ? common::Network::UDP : common::Network::TCP,
                        out.uot_version ? common::TargetAddress{} : std::move(parsed->target),
                        std::move(parsed->forwarded)});
                // A stream its client already closed is acknowledged like any
                // other; only a session that can no longer carry the SYNACK
                // leaves it unacknowledged, without failing this phase.
                if (session_version_ == SessionVersion::V2) {
                    if (auto ok = co_await WriteFrameSerialized(kCmdSYNACK, sub.Sid(), {}, &sub);
                        !ok && !sub.RemoteClosed()) {
                        phase_error = ok.error();
                    }
                }
            }
        }
    } catch (const IoSystemError&) {
        if (!guard.timed_out) throw;
    }
    out.error = guard.Finish(phase_error);
    if (out.error != common::ErrorCode::OK) {
        out.pending.clear();
    }
    co_return out;
}

net::awaitable<common::ErrorCode> AnyTLSDemuxSession::ProcessStream(
    AnyTLSSubStream& sub, std::chrono::steady_clock::time_point opened_at) {
    common::Context& ctx = sub.ctx;
    std::optional<UotPacketReader> uot_reader;
    std::optional<UotPacketWriter> uot_writer;
    bool dispatched = false;
    auto outcome = co_await app::DispatchAdmittedSubstream(
        environment_, dispatcher_, io_context_, policy_, ctx,
        environment_.stats, timeouts_,
        [&]() -> net::awaitable<tl::expected<routing::DispatchRequest, common::ErrorCode>> {
            auto prepared = co_await PrepareStream(sub, opened_at);
            if (prepared.error != common::ErrorCode::OK) {
                co_return tl::unexpected(prepared.error);
            }
            // A stream its client already closed is dispatched only to deliver
            // the bytes sent before that FIN; with none it is simply released.
            if (sub.IsClosed() && prepared.pending.empty() && !sub.HasQueuedInput()) {
                co_return tl::unexpected(common::ErrorCode::CONNECTION_CLOSED);
            }
            if (prepared.uot_version) {
                auto uot = co_await PrepareUdpSubstream(
                    sub, *prepared.uot_version, std::move(prepared.pending), opened_at);
                if (!uot) {
                    co_return tl::unexpected(uot.error());
                }
                const bool is_connect = uot->is_connect;
                common::InitialPayload initial_payload(std::move(uot->initial_decoded));
                auto reader_destination = is_connect
                    ? uot->destination : common::TargetAddress{};
                app::BindInboundRequestTarget(ctx, app::InboundRequestTarget{
                    common::Network::UDP, std::move(uot->destination),
                    std::move(uot->forwarded)});
                uot_reader.emplace(sub, is_connect,
                    std::move(reader_destination), std::move(uot->pending));
                uot_writer.emplace(sub, is_connect, ctx.outbound.target);
                routing::DispatchRequest request{
                    transport::Link{&*uot_reader, &*uot_writer},
                    std::move(initial_payload)};
                request.udp_carrier = is_connect
                    ? routing::UdpCarrier::FixedTargetLink
                    : routing::UdpCarrier::StreamAssociation;
                dispatched = true;
                co_return std::move(request);
            }
            dispatched = true;
            co_return routing::DispatchRequest{
                transport::Link{&sub, &sub},
                common::InitialPayload{std::move(prepared.pending)}};
        });
    if (!outcome) {
        if (session_version_ == SessionVersion::V2) {
            constexpr std::string_view message = "connection rejected";
            (void)co_await WriteFrameSerialized(kCmdSYNACK, sub.Sid(),
                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(message.data()), message.size()), &sub);
        }
        co_return common::ErrorCode::BLOCKED;
    }
    co_return dispatched ? common::ErrorCode::OK : outcome->error;
}

net::awaitable<void> AnyTLSDemuxSession::RunStream(
    std::shared_ptr<AnyTLSSubStream> sub, std::chrono::steady_clock::time_point opened_at) {
    common::ErrorCode error = common::ErrorCode::OK;
    try {
        error = co_await ProcessStream(*sub, opened_at);
    } catch (...) {
        error = transport::ClassifyFailure(std::current_exception(), common::ErrorCode::INTERNAL);
    }
    if (error == common::ErrorCode::CONNECTION_CLOSED && sub->RemoteClosed()) error = common::ErrorCode::OK;
    if (error != common::ErrorCode::OK) {
        LOG_CONN_DEBUG(sub->ctx, "stream sid={} ended > {}",
                       sub->Sid(), common::ErrorCodeToString(error));
    }
    // The request owner closes exactly once on every completion path. A remote
    // close is already terminal and produces no FIN reply. A failed FIN write
    // has already cancelled the whole physical session.
    try { co_await sub->AsyncShutdownWrite(); } catch (...) {}
    RemoveStream(sub->Sid());
}

net::awaitable<common::RelayResult> AnyTLSDemuxSession::Run() {
    common::RelayResult result;
    auto read_frames = [&](common::AwaitableTaskGroup& tasks) -> net::awaitable<void> {
        try {
            result = co_await ReadFrames(tasks);
        } catch (...) {
            CancelAll();
            throw; // The group records this failure before cancelling siblings.
        }
        CancelAll();
        // Substreams the client finished before the session ended complete
        // their upload first.
        if (!streams_.empty()) co_await JoinFinishedStreams();
        // Join every logical task, including header preparation and async
        // cleanup, even when the frame loop returns normally.
        tasks.Cancel();
    };
    try {
        co_await common::RunAwaitableTaskGroup(co_await net::this_coro::executor,
            [&](common::AwaitableTaskGroup& tasks) { tasks.Spawn(read_frames(tasks)); });
    } catch (...) {
        if (!physical_write_error_) throw;
    }
    if (result.error == common::ErrorCode::SOCKET_EOF) result.error = common::ErrorCode::OK;
    if (physical_write_error_) result.error = *physical_write_error_;
    co_return result;
}

net::awaitable<common::RelayResult> AnyTLSDemuxSession::ReadClientSettings(const AnyTlsFrameHeader& header) {
    common::RelayResult result;
            if (header.sid != 0 || session_version_)
                co_return co_await RejectSession("invalid or repeated client settings", common::ErrorCode::PROTOCOL_INVALID_COMMAND);
            bool update_padding = false;
            std::optional<common::ErrorCode> settings_error;
            {
                auto text = co_await frame_reader_.ReadText(header.length);
                if (!text) {
                    result.error = proxy::ResolveHandshakeReadFailure(*stream_, text.error());
                    co_return result;
                }
                auto parsed = ParsePeerSettings(*text);
                if (!parsed) {
                    settings_error = parsed.error();
                } else {
                    session_version_ = parsed->version; // Publish once before accepting any SYN.
                    update_padding = padding_scheme_ && !parsed->padding_md5.empty() &&
                        parsed->padding_md5 != padding_scheme_->Digest();
                }
            }
            if (settings_error)
                co_return co_await RejectSession("invalid client settings", *settings_error);
            stream_->ClearPhaseDeadline();
            stream_->SetIdleTimeout(control_idle_timeout_);
            if (session_version_ == SessionVersion::V2) {
                constexpr std::string_view kServerSettings = "v=2";
                if (auto ok = co_await WriteFrameSerialized(kCmdServerSettings, 0,
                        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(kServerSettings.data()), kServerSettings.size())); !ok) {
                    result.error = ok.error();
                    co_return result;
                }
            }
            if (update_padding) {
                if (auto ok = co_await WriteFrameSerialized(kCmdUpdatePaddingScheme, 0,
                        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(padding_scheme_->Raw().data()),
                            padding_scheme_->Raw().size())); !ok) {
                    result.error = ok.error();
                    co_return result;
                }
            }

    co_return result;
}

bool AnyTLSDemuxSession::TryOpenClientStream(
    const AnyTlsFrameHeader& header, common::AwaitableTaskGroup& tasks) {
    const auto sid = header.sid;
    if (!session_version_ || sid <= last_stream_id_ || header.length != 0 ||
        streams_.size() >= kMaxConcurrentSubstreams) {
        return false;
    }
    const auto opened_at = std::chrono::steady_clock::now();
    auto sub = std::make_shared<AnyTLSSubStream>(io_context_, *this, sid);
    sub->ctx.InitSubstreamFrom(session_ctx_);
    sub->ctx.content.network = common::Network::TCP;
    streams_.emplace(sid, sub);
    last_stream_id_ = sid; // Commit after the complete stream was inserted.
    tasks.Spawn(RunStream(std::move(sub), opened_at));
    return true;
}

net::awaitable<common::RelayResult> AnyTLSDemuxSession::RejectOrRefuseClientStream(
    const AnyTlsFrameHeader& header) {
    common::RelayResult result;
    const auto sid = header.sid;
    std::string_view rejection;
    if (!session_version_) rejection = "client did not send its settings";
    else if (sid <= last_stream_id_) rejection = "stream IDs must increase";
    else if (header.length != 0) rejection = "SYN must not carry data";
    if (!rejection.empty()) {
        co_return co_await RejectSession(rejection, common::ErrorCode::PROTOCOL_INVALID_COMMAND);
    }
    app::LogInboundRequestRejected(session_ctx_, "concurrent stream limit");
    last_stream_id_ = sid; // A refused ID is retired, never reusable.
    environment_.stats.OnError();
    if (session_version_ == SessionVersion::V2) {
        constexpr std::string_view message = "concurrent stream limit";
        auto ok = co_await WriteFrameSerialized(kCmdSYNACK, sid,
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(message.data()), message.size()));
        if (!ok) { result.error = ok.error(); co_return result; }
    }
    if (auto ok = co_await WriteFrameSerialized(kCmdFIN, sid, {}); !ok) {
        result.error = ok.error();
        co_return result;
    }
    co_return result;
}

net::awaitable<common::RelayResult> AnyTLSDemuxSession::ReadFrames(common::AwaitableTaskGroup& tasks) {
    common::RelayResult result;
    auto resolve_handshake_error = [&](common::ErrorCode error) noexcept {
        return !session_version_
            ? proxy::ResolveHandshakeReadFailure(*stream_, error)
            : error;
    };
    auto discard_payload = [&](uint16_t length) -> net::awaitable<tl::expected<void, common::ErrorCode>> {
        if (frame_reader_.TryDiscardPayload(length)) {
            co_return tl::expected<void, common::ErrorCode>{};
        }
        co_return co_await frame_reader_.DiscardPayload(length);
    };
    while (!cancelled_) {
        std::optional<AnyTlsFrameHeader> header = frame_reader_.TryReadHeader();
        if (!header) {
            auto awaited = co_await frame_reader_.ReadHeader();
            if (!awaited) {
                result.error = resolve_handshake_error(awaited.error());
                break;
            }
            header.emplace(*awaited);
        }

        if (header->cmd == kCmdSettings) {
            auto settings = co_await ReadClientSettings(*header);
            if (!settings.Ok()) co_return settings;
            continue;
        }
        if (header->cmd == kCmdServerSettings || header->cmd == kCmdUpdatePaddingScheme ||
            header->cmd == kCmdSYNACK)
            co_return co_await RejectSession("server command received from client", common::ErrorCode::PROTOCOL_INVALID_COMMAND);
        if (header->cmd == kCmdHeartRequest || header->cmd == kCmdHeartResponse) {
            if (session_version_ != SessionVersion::V2 || header->sid != 0 || header->length != 0)
                co_return co_await RejectSession("heartbeat requires negotiated v2", common::ErrorCode::PROTOCOL_INVALID_COMMAND);
            if (header->cmd == kCmdHeartRequest) {
                if (auto ok = co_await WriteFrameSerialized(kCmdHeartResponse, 0, {}); !ok) {
                    result.error = ok.error();
                    break;
                }
            }
            continue;
        }
        if (header->cmd == kCmdWaste) {
            if (header->length != 0) {
                if (auto ok = co_await discard_payload(header->length); !ok) {
                    result.error = resolve_handshake_error(ok.error());
                    break;
                }
            }
            continue;
        }

        const uint32_t sid = header->sid;
        if (header->cmd == kCmdSYN) {
            if (!TryOpenClientStream(*header, tasks)) {
                auto rejected = co_await RejectOrRefuseClientStream(*header);
                if (!rejected.Ok()) co_return rejected;
            }
            continue;
        }
        if ((header->cmd != kCmdFIN && header->cmd != kCmdPSH) ||
            sid == 0 || sid > last_stream_id_) {
            if (header->length != 0) {
                if (auto ok = co_await discard_payload(header->length); !ok) {
                    result.error = ok.error();
                    break;
                }
            }
            result.error = common::ErrorCode::PROTOCOL_INVALID_COMMAND;
            break;
        }

        // The dispatcher can retire this stream during any following await.
        // Retain the stream itself, never an iterator into the live index.
        const auto sub = FindStream(sid);
        if (!sub || header->cmd == kCmdFIN || sub->IsClosed()) {
            if (header->length != 0) {
                if (auto ok = co_await discard_payload(header->length); !ok) {
                    result.error = ok.error();
                    break;
                }
            }
            if (sub && header->cmd == kCmdFIN) {
                sub->CloseRemote();
            }
            continue;
        }

        tl::expected<common::MultiBuffer, common::ErrorCode> payload;
        if (!frame_reader_.TryReadPayload(header->length, payload)) {
            payload = co_await frame_reader_.ReadPayload(header->length);
        }
        if (!payload) {
            result.error = payload.error();
            break;
        }

        if (!sub->TryPushInput(*payload)) {
            const auto write_timeout = timeouts_.WriteTimeout();
            if (write_timeout > std::chrono::seconds::zero()) {
                ScopedHandshakeDeadline slow_guard(
                    *sub, std::chrono::steady_clock::now() + write_timeout);
                if (slow_guard.Arm(io_context_) == common::ErrorCode::OK) {
                    co_await sub->PushInputSlow(std::move(*payload));
                }
                if (slow_guard.Finish(common::ErrorCode::OK) == common::ErrorCode::TIMEOUT) {
                    sub->Cancel();
                    if (auto ok = co_await WriteFrameSerialized(kCmdFIN, sid, {}); !ok) {
                        result.error = ok.error();
                        break;
                    }
                }
            } else {
                co_await sub->PushInputSlow(std::move(*payload));
            }
        }
    }

    co_return result;
}

net::awaitable<tl::expected<void, common::ErrorCode>> ReadAuth(
    transport::AsyncStream& stream,
    std::array<uint8_t, 32>& hash) {

    std::array<uint8_t, kAuthPrefixSize> auth{};
    common::ScopedCleanse cleanse_auth{auth};
    if (auto read = co_await proxy::ReadHandshakeExact(
            stream, auth, proxy::HandshakeProgress::NotStarted);
        !read) {
        co_return tl::unexpected(read.error());
    }
    std::copy_n(auth.begin(), hash.size(), hash.begin());
    uint16_t remaining = common::LoadU16BE(&auth[32]);
    OPENSSL_cleanse(auth.data(), auth.size());
    std::array<uint8_t, 512> scratch{};
    while (remaining > 0) {
        const size_t chunk = std::min<size_t>(remaining, scratch.size());
        if (auto ok = co_await proxy::ReadHandshakeExact(
                stream, std::span<uint8_t>(scratch.data(), chunk),
                proxy::HandshakeProgress::Started);
            !ok) {
            co_return tl::unexpected(ok.error());
        }
        remaining = static_cast<uint16_t>(remaining - chunk);
    }
    co_return tl::expected<void, common::ErrorCode>{};
}

}  // namespace
struct AnyTlsInboundSession final : InboundSessionDriver {
    explicit AnyTlsInboundSession(const AnyTlsPaddingScheme* scheme) noexcept
        : padding_scheme(scheme) {}

    AnyTlsInboundSession(const AnyTlsInboundSession&) = delete;
    AnyTlsInboundSession(AnyTlsInboundSession&&) = delete;

    net::awaitable<tl::expected<app::AuthenticatedInbound, common::ErrorCode>>
    Authenticate(transport::AsyncStream& stream,
                 app::InboundAuthentication authentication,
                 proxy::InboundContext& context) {
        auto& ctx = context.session;
        control_idle_timeout = context.timeouts.IdleTimeout();
        if (context.pressure_idle_timeout > 0) {
            control_idle_timeout = std::min(
                control_idle_timeout,
                std::chrono::seconds(context.pressure_idle_timeout));
        }
        std::array<uint8_t, 32> auth_hash{};
        common::ScopedCleanse cleanse_hash{auth_hash};
        if (auto ok = co_await ReadAuth(stream, auth_hash); !ok) {
            co_return tl::unexpected(ok.error());
        }
        const app::KeyedInboundCredential keyed{app::UserProtocol::AnyTls, auth_hash};
        auto credential = authentication.TryVerifyCredentialSync(keyed);
        if (!credential) credential.emplace(co_await authentication.VerifyCredential(keyed));
        if (*credential != common::ErrorCode::OK) co_return tl::unexpected(*credential);
        const auto* user = context.admission.users.FindAnyTlsUserBorrowed(ctx.inbound.tag, auth_hash);
        OPENSSL_cleanse(auth_hash.data(), auth_hash.size());
        if (!user) {
            co_return tl::unexpected(co_await authentication.RejectCredential("no matching credential"));
        }
        const common::UserProfile profile = user->profile;
        stream.SetWriteTimeout(
            std::min(context.timeouts.WriteTimeout(), control_idle_timeout));

        // One physical authentication and device lease; children reserve only
        // their logical-stream admission once a target becomes available.
        ctx.content.network = common::Network::MUX;
        co_return std::move(authentication).Bind(profile, std::nullopt);
    }

    InboundPrepared Prepare(
        std::unique_ptr<transport::AsyncStream>& stream,
        proxy::InboundContext& context) {
        demux.emplace(
            std::move(stream), context.dispatcher, context.settings.dispatch_policy,
            context.admission, context.io_context, context.session,
            context.timeouts, control_idle_timeout, padding_scheme);
        return std::ref(static_cast<InboundSessionDriver&>(*this));
    }

    net::awaitable<common::RelayResult> Run(InboundContext&) override {
        return demux->Run();
    }

    const AnyTlsPaddingScheme* padding_scheme;
    std::chrono::seconds control_idle_timeout{};
    // Constructed only after authentication and device admission succeed.
    std::optional<AnyTLSDemuxSession> demux;
};
AnyTlsInboundHandler::AnyTlsInboundHandler(const app::AdmissionEnvironment& environment,
                 std::shared_ptr<const AnyTlsPaddingScheme> padding_scheme)
    : Inbound(std::in_place_type<AnyTlsInboundHandler>), environment_(environment)
    , padding_scheme_(std::move(padding_scheme)) {}


namespace {
[[nodiscard]] const ::app::AnyTlsInboundSettings* GetAnyTlsSettings(
    const ::app::BuildRequest& req) noexcept {
    return req.settings ? std::get_if<::app::AnyTlsInboundSettings>(req.settings.get()) : nullptr;
}

}  // namespace

void RegisterAnyTlsInbound() {
    ::app::ProxyRegistration reg;
    reg.user_protocol = ::app::UserProtocol::AnyTls;
    reg.traits = {.mailbox_email_defaults_to_tag = true, .requires_tls = true};


    reg.create_tcp_handler =
        [](const ::app::AdmissionEnvironment& environment,
           const ::app::BuildRequest& req) -> std::unique_ptr<::proxy::Inbound> {
            const auto* settings = GetAnyTlsSettings(req);
            if (!settings) {
                return nullptr;
            }
            return std::make_unique<::proxy::AnyTlsInboundHandler>(
                environment,
                settings->padding_scheme);
        };

    reg.prepare_settings =
        [](std::string_view tag, const ::infra::InboundProtocolSettings& config,
           transport::StreamSettings&)
            -> std::optional<std::shared_ptr<
                const ::app::PreparedInboundSettings>> {
            // Text was validated (size and grammar) by infra::ParseAnyTlsPaddingScheme;
            // this only builds the runtime scheme object.
            ::app::AnyTlsInboundSettings settings;
            if (!config.padding_scheme.empty()) {
                auto parsed =
                    ::proxy::ParseAnyTlsPaddingScheme(config.padding_scheme);
                if (!parsed) {
                    LOG_WARN(
                        "AnyTLS inbound '{}': invalid padding scheme", tag);
                    return std::nullopt;
                }
                settings.padding_scheme =
                    std::make_shared<const ::proxy::AnyTlsPaddingScheme>(std::move(*parsed));
            }
            return std::make_shared<const ::app::PreparedInboundSettings>(std::move(settings));
        };

    reg.build_users =
        [](const ::app::BuildRequest& req,
           std::span<const ::infra::InboundUserSpec> specs) {
            return ::proxy::BuildHashedInboundUsers<
                ::app::PreparedAnyTlsUser>(
                "AnyTLS", req, specs,
                [](auto& info, std::string_view credential) {
                    info.password_hash = ::proxy::HashAnyTlsPassword(credential);
                });
        };

    ::app::RegisterProxy(
        ::common::kAnyTLS, std::move(reg));
}
}  // namespace proxy
