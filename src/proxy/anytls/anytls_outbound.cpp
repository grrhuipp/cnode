#include "common/address_codec.hpp"
#include "common/bounded_stream_input.hpp"
#include "common/byte_reader.hpp"
#include "common/awaitable_task_group.hpp"

#include "anytls_codec.hpp"
#include "proxy/anytls_padding.hpp"
#include "../outbound_stream_endpoint.hpp"
#include "../handshake_errors.hpp"
#include "../uot/uot.hpp"
#include "transport/async_write_gate.hpp"
#include "transport/connection_timeouts.hpp"
#include "common/ip_address.hpp"
#include "common/session.hpp"
#include "infra/log.hpp"
#include "common/error.hpp"
#include "infra/config_types.hpp"
#include "app/outbound_handler.hpp"
#include "transport/outbound_target_builder.hpp"
#include "transport/timeout_scheduler.hpp"
#include "transport/link.hpp"
#include "common/scoped_cleanse.hpp"

#include <asio/experimental/channel.hpp>
#include <algorithm>
#include <chrono>
#include <exception>
#include <limits>
#include <stdexcept>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr size_t kMaxLogicalQueuedPayloadBytes = ::proxy::kMaxFramePayload;
// anytls-go Session.OpenStream: a v2 stream with sid >= 2 must see SYNACK
// within 3 s or the whole session closes (proxy/session/session.go).
constexpr std::chrono::seconds kSynAckTimeout{3};

}  // namespace

namespace proxy {


struct AnyTlsOutboundHandler::ClientSession {
    class LogicalStream final {
    public:
        explicit LogicalStream(net::any_io_executor executor)
            : syn_signal_(executor, 1)
            , input_(std::move(executor), kMaxLogicalQueuedPayloadBytes) {}

        ~LogicalStream() noexcept {
            Close(common::ErrorCode::CANCELLED);
        }

        LogicalStream(const LogicalStream&) = delete;
        LogicalStream& operator=(const LogicalStream&) = delete;

        [[nodiscard]] bool TryPushPayload(common::MultiBuffer& mb) {
            return input_.TryPush(mb);
        }

        net::awaitable<void> PushPayloadSlow(common::MultiBuffer mb) {
            // The physical reader owns this payload while capacity is used
            // by the logical queue. Awaiting consumption also stops TLS reads.
            return input_.PushSlow(std::move(mb));
        }

        common::CancellationSource& Cancellation() noexcept { return cancellation_; }

        void CheckWrite() const {
            if (input_.Error() != common::ErrorCode::OK) throw transport::LinkError(input_.Error());
            if (input_.Closed()) throw transport::WriteClosed();
        }

        void CloseRemote() noexcept {
            remote_closed_ = true;
            Close();
        }

        bool BeginLocalClose() noexcept {
            if (input_.Closed()) return false;
            input_.ClearQueued();
            Close();
            return true;
        }

        bool RemoteClosed() const noexcept { return remote_closed_; }

        void Close(common::ErrorCode error = common::ErrorCode::OK) noexcept {
            if (input_.Closed() && (input_.Error() != common::ErrorCode::OK || error == common::ErrorCode::OK)) return;
            // Publish the terminal state before cancellation can re-enter us.
            // An error after FIN discards unread bytes; the first error wins.
            if (error != common::ErrorCode::OK) {
                if (input_.Abort(error)) {
                    cancellation_.Stop(error);
                }
            } else {
                input_.CloseEof();
            }
            WakeOpenWaiter();
        }

        void AckSyn() noexcept {
            syn_acked_ = true;
            WakeOpenWaiter();
        }

        net::awaitable<tl::expected<void, common::ErrorCode>> WaitOpenResult(
            std::chrono::seconds timeout, net::io_context& io_context) {
            auto result = OpenResult();
            if (!result) {
                // The finite wait owns its deadline. ACK, FIN and errors are
                // persistent state; a channel notification is only a wakeup.
                struct OpenDeadline final : transport::TimeoutEvent {
                    OpenDeadline(LogicalStream& owner, net::io_context& io) noexcept
                        : TimeoutEvent(io), owner(owner) {}
                    void OnTimeout() override {
                        if (!owner.OpenResult()) owner.Close(common::ErrorCode::TIMEOUT);
                    }
                    LogicalStream& owner;
                } deadline(*this, io_context);
                if (!deadline.ScheduleAfter(
                        std::chrono::duration_cast<std::chrono::milliseconds>(timeout)))
                    co_return tl::unexpected(common::ErrorCode::CANCELLED);
                do {
                    const auto [ec] = co_await syn_signal_.async_receive(
                        net::as_tuple(net::use_awaitable));
                    if (ec && !OpenResult()) Close(common::ErrorCode::CANCELLED);
                    result = OpenResult();
                } while (!result);
            }
            if (*result != common::ErrorCode::OK) co_return tl::unexpected(*result);
            co_return tl::expected<void, common::ErrorCode>{};
        }

        [[nodiscard]] bool TryReadMultiBuffer(common::MultiBuffer& out) noexcept {
            return input_.TryRead(out);
        }

        net::awaitable<common::MultiBuffer> ReadMultiBuffer() {
            auto payload = co_await input_.Read();
            if (!payload) {
                throw transport::LinkError(payload.error());
            }
            co_return std::move(*payload);
        }

    private:
        std::optional<common::ErrorCode> OpenResult() const noexcept {
            if (input_.Error() != common::ErrorCode::OK) return input_.Error();
            // Clean FIN may precede the ACK. Relay still owns delivery of
            // queued bytes and completion of both application directions.
            if (input_.Closed() || syn_acked_) return common::ErrorCode::OK;
            return std::nullopt;
        }

        void WakeOpenWaiter() noexcept {
            (void)syn_signal_.try_send(IoErrorCode{});
        }

        common::CancellationSource cancellation_;
        common::SignalChannel syn_signal_;
        common::BoundedStreamInput input_;
        bool remote_closed_ = false;
        bool syn_acked_ = false;
    };

    ClientSession(net::io_context& io_context, std::unique_ptr<transport::AsyncStream> s,
                  std::weak_ptr<SessionPool> pool,
                  std::shared_ptr<const AnyTlsPaddingScheme> opening_scheme)
        : io_context_(io_context)
        , stream(std::move(s))
        , pool_(std::move(pool))
        , opening_scheme_(std::move(opening_scheme))
        , scheme_(opening_scheme_)
        , local_endpoint(stream->LocalEndpoint())
        , remote_endpoint(stream->RemoteEndpoint()) {}

    net::io_context& io_context_;
    std::unique_ptr<transport::AsyncStream> stream;
    std::weak_ptr<SessionPool> pool_;
    // Authentication, first settings, and first framed write use one snapshot.
    // Releasing it also records that settings have been sent successfully.
    std::shared_ptr<const AnyTlsPaddingScheme> opening_scheme_;
    std::shared_ptr<const AnyTlsPaddingScheme> scheme_;
    const std::optional<tcp::endpoint> local_endpoint;
    const std::optional<tcp::endpoint> remote_endpoint;
    uint32_t next_sid = 1;
    bool sid_exhausted = false;
    uint32_t packet_index = 1;
    std::optional<SessionVersion> session_version;
    transport::AsyncWriteGate write_gate;
    uint32_t active_sid = 0;
    std::weak_ptr<LogicalStream> active_stream;
    size_t active_streams = 0;
    bool closed = false;
    bool awaiting_heartbeat = false;
    // First terminal cause. The physical loop can fail inline while Adopt
    // starts it, before the request registers its logical stream; requests
    // that then find the session closed report this cause, not a generic close.
    common::ErrorCode close_error = common::ErrorCode::OK;

    [[nodiscard]] bool IsClosed() const noexcept { return closed || !stream; }
    static void PublishPoolPadding(
        const std::weak_ptr<SessionPool>& pool,
        std::shared_ptr<const AnyTlsPaddingScheme> scheme) noexcept;

    [[nodiscard]] common::ErrorCode ClosedError() const noexcept {
        return close_error != common::ErrorCode::OK ? close_error : common::ErrorCode::CONNECTION_CLOSED;
    }

    uint32_t NextPacketIndex() noexcept {
        const auto index = packet_index;
        // Index zero belongs to authentication. Saturate before wrapping into it.
        if (packet_index != UINT32_MAX) ++packet_index;
        return index;
    }

    [[nodiscard]] bool Available() const noexcept {
        return !closed && stream && active_streams == 0 && !sid_exhausted;
    }

    uint32_t AllocateSid() noexcept {
        const uint32_t sid = next_sid;
        if (next_sid == std::numeric_limits<uint32_t>::max()) {
            sid_exhausted = true;
        } else {
            ++next_sid;
        }
        return sid;
    }

    std::shared_ptr<LogicalStream> RegisterLogicalStream(uint32_t sid) {
        auto logical = std::make_shared<LogicalStream>(
            net::any_io_executor(io_context_.get_executor()));
        active_sid = sid;
        active_stream = logical;
        return logical;
    }

    void UnregisterLogicalStream(uint32_t sid) noexcept {
        if (active_sid == sid) {
            active_sid = 0;
            active_stream.reset();
        }
    }

    void CloseAll(common::ErrorCode error) noexcept {
        if (closed) return;
        closed = true;
        close_error = error;
        write_gate.Cancel();
        active_sid = 0;
        // A stream the peer already finished owes its reader only the bytes
        // queued before FIN and no longer depends on this transport: a later
        // physical failure must not turn its clean EOF into a truncation.
        if (auto logical = std::exchange(active_stream, {}).lock();
            logical && !logical->RemoteClosed()) {
            logical->Close(error);
        }
        if (stream) {
            stream->CloseAbortive();
        }
    }

    net::awaitable<tl::expected<void, common::ErrorCode>>
    WriteOpenPacket(std::span<const uint8_t> packet) {
        auto write_lease = write_gate.TryAcquire();
        if (!write_lease) write_lease = co_await write_gate.Acquire();
        if (!write_lease || closed || !stream) {
            co_return tl::unexpected(ClosedError());
        }

        try {
            auto scheme_snapshot = opening_scheme_ ? opening_scheme_ : scheme_;
            const uint32_t this_packet = NextPacketIndex();
            auto ok = co_await WriteAnyTlsPacketWithPadding(
                *stream, scheme_snapshot->RecordFor(this_packet), packet);
            if (!ok) {
                CloseAll(ok.error());
                co_return tl::unexpected(ok.error());
            }
            opening_scheme_.reset();
            co_return tl::expected<void, common::ErrorCode>{};
        } catch (...) {
            // 未知异常按写失败归类：物理写失败不能以读失败形态到达 relay。
            CloseAll(transport::ClassifyFailure(std::current_exception(), common::ErrorCode::RELAY_WRITE_FAILED));
            throw;
        }
    }

    template <typename Payload>
    net::awaitable<void>
    WritePayload(uint32_t sid,
                 LogicalStream& logical,
                 const bool& endpoint_cancelled,
                 size_t& pending_writes,
                 Payload payload) {
        constexpr bool is_multi_buffer = std::is_same_v<Payload, common::MultiBuffer>;
        auto release_payload = [&]() noexcept {
            if constexpr (is_multi_buffer) {
                payload.clear();
            }
        };
        if constexpr (is_multi_buffer) {
            if (payload.byte_size() == 0) {
                payload.clear();
                co_return;
            }
        }
        if (endpoint_cancelled) {
            release_payload();
            throw transport::LinkError(common::ErrorCode::CANCELLED);
        }
        try {
            logical.CheckWrite();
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

        struct PendingWrite {
            size_t& count;
            explicit PendingWrite(size_t& c) noexcept : count(c) { ++count; }
            ~PendingWrite() noexcept { --count; }
            PendingWrite(const PendingWrite&) = delete;
            PendingWrite& operator=(const PendingWrite&) = delete;
        } pending(pending_writes);

        auto write_lease = write_gate.TryAcquire();
        if (!write_lease) write_lease = co_await write_gate.Acquire();
        if (!write_lease || closed || !stream) {
            release_payload();
            const auto err = ClosedError();
            logical.Close(err);
            throw transport::LinkError(err);
        }

        try {
            logical.CheckWrite();
        } catch (...) {
            release_payload();
            throw;
        }

        try {
            const uint32_t this_packet = NextPacketIndex();
            const auto records = scheme_->RecordFor(this_packet);
            if (records.empty()) {
                FrameBatch batch;
                auto encoded = batch.Encode(kCmdPSH, sid, payload);
                if (!encoded) {
                    release_payload();
                    CloseAll(encoded.error());
                    logical.Close(encoded.error());
                    throw transport::LinkError(encoded.error());
                }
                const auto framed = batch.Buffers();
                if (!framed.empty()) {
                    try {
                        co_await stream->WriteBuffers(framed);
                    } catch (const IoSystemError& e) {
                        release_payload();
                        const auto err = common::MapAsioError(e.code());
                        CloseAll(err);
                        logical.Close(err);
                        throw transport::LinkError(err);
                    }
                }
                release_payload();
                co_return;
            }
            const auto scheme_guard = scheme_;
            tl::expected<void, common::ErrorCode> ok;
            if constexpr (is_multi_buffer) {
                ok = co_await WriteAnyTlsMultiBufferAsFramesWithPadding(
                    *stream, *scheme_, this_packet, kCmdPSH, sid, std::move(payload));
            } else {
                ok = co_await WriteAnyTlsBuffersAsFramesWithPadding(
                    *stream, *scheme_, this_packet, kCmdPSH, sid, payload);
            }
            if (!ok) {
                CloseAll(ok.error());
                logical.Close(ok.error());
                throw transport::LinkError(ok.error());
            }
        } catch (const transport::LinkError&) {
            throw;
        } catch (...) {
            release_payload();
            CloseAll(transport::ClassifyFailure(std::current_exception(), common::ErrorCode::RELAY_WRITE_FAILED));
            throw;
        }
    }

    net::awaitable<tl::expected<void, common::ErrorCode>>
    WriteFrameSerialized(uint8_t cmd, uint32_t sid, std::span<const uint8_t> payload) {
        auto write_lease = write_gate.TryAcquire();
        if (!write_lease) write_lease = co_await write_gate.Acquire();
        if (!write_lease || closed || !stream) {
            co_return tl::unexpected(ClosedError());
        }
        if (cmd == kCmdFIN && active_sid == sid) {
            if (auto logical = active_stream.lock(); logical && logical->RemoteClosed())
                co_return tl::expected<void, common::ErrorCode>{};
        }

        struct ControlWriteDeadline {
            transport::AsyncStream& target;
            explicit ControlWriteDeadline(transport::AsyncStream& s) noexcept : target(s) {
                try { target.SetWriteTimeout(std::chrono::seconds(common::kWriteTimeout)); } catch (...) {}
            }
            ~ControlWriteDeadline() {
                try { target.SetWriteTimeout(std::chrono::seconds::zero()); } catch (...) {}
            }
        } control_deadline{*stream};

        try {
            auto ok = co_await WriteFrame(*stream, cmd, sid, payload);
            if (!ok) {
                CloseAll(ok.error());
                co_return tl::unexpected(ok.error());
            }
            co_return tl::expected<void, common::ErrorCode>{};
        } catch (...) {
            CloseAll(transport::ClassifyFailure(std::current_exception(), common::ErrorCode::RELAY_WRITE_FAILED));
            throw;
        }
    }

    net::awaitable<void> Run() {
        AnyTlsFrameReader frame_reader(*stream);
        auto discard_payload = [&](uint16_t length) -> net::awaitable<tl::expected<void, common::ErrorCode>> {
            if (frame_reader.TryDiscardPayload(length)) {
                co_return tl::expected<void, common::ErrorCode>{};
            }
            co_return co_await frame_reader.DiscardPayload(length);
        };
        while (!closed && stream) {
            std::optional<AnyTlsFrameHeader> header = frame_reader.TryReadHeader();
            if (!header) {
                auto awaited = co_await frame_reader.ReadHeader();
                if (!awaited) {
                    CloseAll(awaited.error());
                    co_return;
                }
                header.emplace(*awaited);
            }

            const bool supports_v2 = session_version == SessionVersion::V2;
            if (header->cmd == kCmdSettings || header->cmd == kCmdSYN ||
                ((header->cmd == kCmdServerSettings || header->cmd == kCmdUpdatePaddingScheme) && header->sid != 0) ||
                ((header->cmd == kCmdHeartRequest || header->cmd == kCmdHeartResponse) &&
                    (!supports_v2 || header->sid != 0 || header->length != 0)) ||
                (header->cmd == kCmdSYNACK && (!supports_v2 || header->sid == 0))) {
                CloseAll(common::ErrorCode::PROTOCOL_INVALID_COMMAND);
                co_return;
            }

            awaiting_heartbeat = false;
            if (header->sid == 0) {
                switch (header->cmd) {
                    case kCmdWaste:
                        if (header->length != 0) {
                            if (auto ok = co_await discard_payload(header->length); !ok) {
                                CloseAll(ok.error());
                                co_return;
                            }
                        }
                        break;
                    case kCmdServerSettings: {
                        if (session_version) {
                            CloseAll(common::ErrorCode::PROTOCOL_INVALID_COMMAND);
                            co_return;
                        }
                        auto text = co_await frame_reader.ReadText(header->length);
                        if (!text) { CloseAll(text.error()); co_return; }
                        auto parsed = ParsePeerSettings(*text);
                        if (!parsed) { CloseAll(parsed.error()); co_return; }
                        session_version = parsed->version;
                        break;
                    }
                    case kCmdUpdatePaddingScheme: {
                        if (header->length > 0) {
                            auto text = co_await frame_reader.ReadText(header->length);
                            if (!text) {
                                CloseAll(text.error());
                                co_return;
                            }
                            if (!closed) {
                                if (auto parsed = ParseAnyTlsPaddingScheme(*text)) {
                                    scheme_ = std::make_shared<const AnyTlsPaddingScheme>(
                                        std::move(*parsed));
                                    PublishPoolPadding(pool_, scheme_);
                                }
                            }
                        }
                        break;
                    }
                    case kCmdHeartResponse:
                        break;
                    case kCmdHeartRequest:
                        if (auto ok = co_await WriteFrameSerialized(kCmdHeartResponse, 0, {}); !ok) {
                            CloseAll(ok.error());
                            co_return;
                        }
                        break;
                    case kCmdAlert: {
                        if (header->length != 0) {
                            (void)co_await discard_payload(header->length);
                        }
                        CloseAll(common::ErrorCode::PROTOCOL_DECODE_FAILED);
                        co_return;
                    }
                    default:
                        CloseAll(common::ErrorCode::PROTOCOL_INVALID_COMMAND);
                        co_return;
                }
                continue;
            }

            if ((header->sid >= next_sid && !sid_exhausted) ||
                (header->cmd != kCmdSYNACK && header->cmd != kCmdWaste &&
                 header->cmd != kCmdPSH && header->cmd != kCmdFIN &&
                 header->cmd != kCmdAlert)) {
                CloseAll(common::ErrorCode::PROTOCOL_INVALID_COMMAND);
                co_return;
            }

            std::shared_ptr<LogicalStream> logical;
            if (active_sid == header->sid) {
                logical = active_stream.lock();
                if (!logical) active_sid = 0;
            }
            if (!logical) {
                if (header->length != 0) {
                    if (auto ok = co_await discard_payload(header->length); !ok) {
                        CloseAll(ok.error());
                        co_return;
                    }
                }
                continue;
            }

            // A failed payload read leaves the physical stream at an unknown
            // frame boundary, so it retires the session, not only this stream.
            switch (header->cmd) {
                case kCmdSYNACK:
                    if (header->length > 0) {
                        if (auto ok = co_await discard_payload(header->length); !ok) {
                            CloseAll(ok.error());
                            co_return;
                        }
                        logical->Close(common::ErrorCode::PROTOCOL_DECODE_FAILED);
                    } else {
                        logical->AckSyn();
                    }
                    break;
                case kCmdWaste:
                    if (header->length != 0) {
                        if (auto ok = co_await discard_payload(header->length); !ok) {
                            CloseAll(ok.error());
                            co_return;
                        }
                    }
                    break;
                case kCmdPSH: {
                    tl::expected<common::MultiBuffer, common::ErrorCode> payload;
                    if (!frame_reader.TryReadPayload(header->length, payload)) {
                        payload = co_await frame_reader.ReadPayload(header->length);
                    }
                    if (!payload) {
                        CloseAll(payload.error());
                        co_return;
                    }
                    if (!logical->TryPushPayload(*payload)) {
                        co_await logical->PushPayloadSlow(std::move(*payload));
                    }
                    break;
                }
                case kCmdFIN:
                    if (header->length != 0) {
                        if (auto ok = co_await discard_payload(header->length); !ok) {
                            CloseAll(ok.error());
                            co_return;
                        }
                    }
                    logical->CloseRemote();
                    break;
                case kCmdAlert: {
                    if (header->length != 0) {
                        if (auto ok = co_await discard_payload(header->length); !ok) {
                            CloseAll(ok.error());
                            co_return;
                        }
                    }
                    logical->Close(common::ErrorCode::PROTOCOL_DECODE_FAILED);
                    break;
                }
                default:
                    CloseAll(common::ErrorCode::PROTOCOL_INVALID_COMMAND);
                    co_return;
            }
        }
    }
};

// Stable admission-namespace pool. A checkout is busy before any
// suspension. The host owns only pool metadata and task completion accounting;
// every reader, writer and negotiated state belongs to the physical domain.
class AnyTlsOutboundHandler::SessionPool final
    : public std::enable_shared_from_this<SessionPool>
    , public transport::TimeoutEvent {
    using Clock = std::chrono::steady_clock;

    struct IdleEntry {
        std::shared_ptr<ClientSession> session;
        Clock::time_point idle_since;
    };

    static void Close(const std::shared_ptr<ClientSession>& session,
                      common::ErrorCode error = common::ErrorCode::CANCELLED) noexcept {
        if (!session) return;
        session->CloseAll(error);
    }

public:
    class Lease {
    public:
        Lease() = default;
        Lease(const Lease&) = delete;
        Lease& operator=(const Lease&) = delete;
        Lease(Lease&& other) noexcept = default;
        Lease& operator=(Lease&& other) noexcept {
            if (this != &other) {
                Discard();
                pool_ = std::move(other.pool_);
                session_ = std::move(other.session_);
                reusable_ = std::exchange(other.reusable_, false);
            }
            return *this;
        }
        ~Lease() noexcept { Discard(); }

        [[nodiscard]] const std::shared_ptr<ClientSession>& Get() const noexcept { return session_; }

        void Reuse() noexcept { reusable_ = true; }

    private:
        friend class SessionPool;
        Lease(std::shared_ptr<SessionPool> pool, std::shared_ptr<ClientSession> session) noexcept
            : pool_(std::move(pool)), session_(std::move(session)) {}
        void Discard() noexcept {
            if (!pool_ || !session_) return;
            auto pool = std::move(pool_);
            auto session = std::move(session_);
            if (reusable_) pool->Release(session);
            else pool->Remove(session);
        }
        std::shared_ptr<SessionPool> pool_;
        std::shared_ptr<ClientSession> session_;
        bool reusable_ = false;
    };

    SessionPool(net::io_context& io_context, common::AwaitableTaskGroup& owner_tasks,
                Clock::duration check, Clock::duration timeout,
                size_t minimum, std::string_view name)
        : TimeoutEvent(io_context)
        , tasks_(owner_tasks)
        , check_interval_(check)
        , idle_timeout_(timeout)
        , minimum_idle_(minimum)
        , tag_(name)
        , padding_(DefaultAnyTlsPaddingScheme()) {
        if (check <= Clock::duration::zero() || timeout <= Clock::duration::zero()) {
            throw std::invalid_argument("AnyTLS session intervals must be positive");
        }
    }
    SessionPool(const SessionPool&) = delete;
    SessionPool& operator=(const SessionPool&) = delete;

    void PublishPadding(std::shared_ptr<const AnyTlsPaddingScheme> scheme) noexcept {
        if (!retired_ && scheme) padding_ = std::move(scheme);
    }

    template<class Accept>
    [[nodiscard]] Lease AcquireIf(Accept&& accept) {
        CheckActive();
        Prune();
        for (size_t i = idle_.size(); i-- > 0;) {
            if (accept(*idle_[i].session)) {
                auto session = std::move(idle_[i].session);
                for (size_t j = i; j + 1 < idle_.size(); ++j) {
                    idle_[j] = std::move(idle_[j + 1]);
                }
                idle_.pop_back();
                busy_.push_back(session);
                return Lease(this->shared_from_this(), std::move(session));
            }
        }
        return {};
    }

    [[nodiscard]] Lease Acquire() {
        CheckActive();
        Prune();
        if (!idle_.empty()) {
            auto session = std::move(idle_.back().session);
            idle_.pop_back();
            busy_.push_back(session);
            return Lease(this->shared_from_this(), std::move(session));
        }
        return {};
    }

    [[nodiscard]] Lease Adopt(std::shared_ptr<ClientSession> session) {
        try {
            CheckActive();
            if (!session) {
                throw std::invalid_argument("cannot adopt a closed AnyTLS session");
            }
            busy_.push_back(session);
            if (!Valid()) Schedule();
            Start(session);
            return Lease(this->shared_from_this(), std::move(session));
        } catch (...) {
            Remove(session);
            throw;
        }
    }

    net::awaitable<tl::expected<Lease, common::ErrorCode>> AcquireOrDial(
        common::Context& ctx,
        transport::OutboundDialer& dialer,
        const infra::AnyTlsSettings& settings,
        const infra::TimeoutsConfig& timeouts);

    void Retire() noexcept {
        retired_ = true;
        Cancel();
        std::vector<std::shared_ptr<ClientSession>> closing_busy;
        closing_busy.swap(busy_);
        common::RingDeque<IdleEntry> closing_idle;
        closing_idle.swap(idle_);
        for (const auto& session : closing_busy) Close(session);
        while (!closing_idle.empty()) {
            const auto session = std::move(closing_idle.front().session);
            closing_idle.pop_front();
            Close(session);
        }
    }

private:
    void CheckActive() const {
        if (failure_) std::rethrow_exception(failure_);
        if (retired_) throw std::logic_error("AnyTLS session pool is retired");
    }

    void Remove(const std::shared_ptr<ClientSession>& session) noexcept {
        const auto closing = session;
        for (size_t i = 0; i < busy_.size(); ++i) {
            if (busy_[i] == session) {
                busy_[i] = std::move(busy_.back());
                busy_.pop_back();
                break;
            }
        }
        for (size_t i = 0; i < idle_.size(); ++i) {
            if (idle_[i].session == session) {
                for (size_t j = i; j + 1 < idle_.size(); ++j) {
                    idle_[j] = std::move(idle_[j + 1]);
                }
                idle_.pop_back();
                break;
            }
        }
        StopIfEmpty();
        Close(closing);
    }

    void Start(const std::shared_ptr<ClientSession>& session) {
        tasks_.Spawn(RunPhysical(this->shared_from_this(), session));
    }

    // A resident group child must contain every failure: an escaping
    // exception would stop all physical sessions of this Worker.
    static net::awaitable<void> RunPhysical(std::shared_ptr<SessionPool> owner,
                                            std::shared_ptr<ClientSession> session) {
        std::exception_ptr failure;
        try {
            auto cancellation = co_await net::this_coro::cancellation_state;
            cancellation.slot().assign([session](net::cancellation_type type) {
                if (type != net::cancellation_type::none) Close(session);
            });
            struct ClearSlot {
                net::cancellation_slot slot;
                ~ClearSlot() { slot.clear(); }
            } clear{cancellation.slot()};
            co_await session->Run();
        } catch (...) {
            failure = std::current_exception();
        }
        const common::ErrorCode error = failure ? transport::ClassifyFailure(failure, common::ErrorCode::INTERNAL)
                                        : common::ErrorCode::CONNECTION_CLOSED;
        // A loop that returned or threw must never remain reusable.
        // CloseAll retains the first terminal cause.
        Close(session, error);
        owner->Remove(session);
        if (failure && error != common::ErrorCode::CANCELLED &&
            error != common::ErrorCode::CONNECTION_CLOSED && error != common::ErrorCode::SOCKET_EOF) {
            try {
                LOG_WARN("AnyTLS outbound '{}': physical session task failed: {}",
                    owner->tag_, common::ErrorCodeToString(error));
            } catch (...) {}
        }
    }

    void Release(const std::shared_ptr<ClientSession>& session) noexcept {
        bool was_busy = false;
        for (size_t i = 0; i < busy_.size(); ++i) {
            if (busy_[i] == session) {
                busy_[i] = std::move(busy_.back());
                busy_.pop_back();
                was_busy = true;
                break;
            }
        }
        if (retired_ || !was_busy || !session || session->closed) {
            Remove(session);
            return;
        }
        try {
            idle_.push_back({session, Clock::now()});
        } catch (...) {
            StopIfEmpty();
            Close(session);
        }
    }

    static net::awaitable<void> ProbeIdleSession(std::shared_ptr<ClientSession> session) {
        try {
            (void)co_await session->WriteFrameSerialized(kCmdHeartRequest, 0, {});
        } catch (...) {}
    }

    void Prune(bool probe_retained = false) noexcept {
        const auto now = Clock::now();
        while (idle_.size() > minimum_idle_ &&
               now - idle_.front().idle_since >= idle_timeout_) {
            const auto closing = std::move(idle_.front().session);
            idle_.pop_front();
            Close(closing);
        }
        if (probe_retained && minimum_idle_ > 0) {
            for (size_t i = idle_.size(); i-- > 0;) {
                auto& entry = idle_[i];
                if (!entry.session || entry.session->closed) {
                    const auto closing = std::move(entry.session);
                    for (size_t j = i; j + 1 < idle_.size(); ++j) {
                        idle_[j] = std::move(idle_[j + 1]);
                    }
                    idle_.pop_back();
                    Close(closing);
                    continue;
                }
                if (entry.session->session_version == SessionVersion::V2 &&
                    now - entry.idle_since >= idle_timeout_) {
                    if (entry.session->awaiting_heartbeat) {
                        const auto closing = std::move(entry.session);
                        for (size_t j = i; j + 1 < idle_.size(); ++j) {
                            idle_[j] = std::move(idle_[j + 1]);
                        }
                        idle_.pop_back();
                        Close(closing, common::ErrorCode::TIMEOUT);
                    } else {
                        entry.session->awaiting_heartbeat = true;
                        try {
                            tasks_.Spawn(ProbeIdleSession(entry.session));
                        } catch (...) {
                            entry.session->awaiting_heartbeat = false;
                        }
                    }
                }
            }
        }
        StopIfEmpty();
    }

    void StopIfEmpty() noexcept {
        if (!busy_.empty() || !idle_.empty()) return;
        Cancel();
        std::vector<std::shared_ptr<ClientSession>>{}.swap(busy_);
        idle_.clear();
    }

    void Schedule() {
        if (!ScheduleAfter(std::chrono::ceil<std::chrono::milliseconds>(check_interval_)))
            throw IoSystemError(io_error::operation_aborted);
    }

    void OnTimeout() noexcept override {
        // Pruning can drop the last indexed session and notify its users.
        // Keep this event's owner alive until rescheduling has finished.
        const auto self = this->shared_from_this();
        if (retired_) return;
        try {
            Prune(true);
            if (!busy_.empty() || !idle_.empty()) Schedule();
        } catch (...) {
            failure_ = std::current_exception();
            Retire();
            try {
                LOG_ERROR("AnyTLS outbound '{}': idle session scheduler failed", tag_);
            } catch (...) {}
        }
    }

    common::AwaitableTaskGroup& tasks_;
    const Clock::duration check_interval_;
    const Clock::duration idle_timeout_;
    const size_t minimum_idle_;
    const std::string tag_;
    std::vector<std::shared_ptr<ClientSession>> busy_;
    common::RingDeque<IdleEntry> idle_;
    std::shared_ptr<const AnyTlsPaddingScheme> padding_;
    bool retired_ = false;
    std::exception_ptr failure_;
};

void AnyTlsOutboundHandler::ClientSession::PublishPoolPadding(
    const std::weak_ptr<SessionPool>& pool,
    std::shared_ptr<const AnyTlsPaddingScheme> scheme) noexcept {
    if (auto owner = pool.lock()) owner->PublishPadding(std::move(scheme));
}

struct AnyTlsOutboundHandler::LogicalStreamLease {
    bool& reusable;
    std::shared_ptr<ClientSession> session;
    std::shared_ptr<ClientSession::LogicalStream> logical;
    uint32_t sid = 0;
    bool cleaned = false;

    LogicalStreamLease(
        bool& reusable,
        std::shared_ptr<ClientSession> session,
        std::shared_ptr<ClientSession::LogicalStream> logical,
        uint32_t sid) noexcept
        : reusable(reusable)
        , session(std::move(session))
        , logical(std::move(logical))
        , sid(sid) {
        ++this->session->active_streams;
    }

    ~LogicalStreamLease() noexcept { Cleanup(common::ErrorCode::CANCELLED); }

    LogicalStreamLease(const LogicalStreamLease&) = delete;
    LogicalStreamLease& operator=(const LogicalStreamLease&) = delete;

    void Finish(common::ErrorCode error) noexcept {
        Cleanup(error);
        reusable = error == common::ErrorCode::OK && session->Available();
    }

private:
    void Cleanup(common::ErrorCode error) noexcept {
        if (cleaned) return;
        cleaned = true;
        session->UnregisterLogicalStream(sid);
        logical->Close(error);
        if (session->active_streams > 0) --session->active_streams;
    }
};
namespace {

net::awaitable<tl::expected<std::unique_ptr<transport::AsyncStream>, common::ErrorCode>>
DialPhysicalSession(
    transport::OutboundDialer& dialer,
    const infra::AnyTlsSettings& settings,
    const transport::OutboundDialer::OrderedBind* ordered_bind,
    std::chrono::seconds handshake_timeout,
    const AnyTlsPaddingScheme& opening_scheme,
    common::Context& ctx) {
    auto dialed = co_await dialer.Dial(ctx, settings.server, ordered_bind);
    if (!dialed) {
        co_return tl::unexpected(dialed.error());
    }

    auto new_stream = std::move(*dialed);

    new_stream->SetIdleTimeout(handshake_timeout);
    auto deadline = new_stream->StartPhaseDeadline(handshake_timeout);

    const uint16_t auth_padding_size = opening_scheme.SampleAuthPaddingSize();

    const size_t auth_packet_size = ::proxy::kAuthPrefixSize + static_cast<size_t>(auth_padding_size);
    std::array<uint8_t, 256> inline_auth{};
    std::vector<uint8_t> heap_auth;
    common::ScopedCleanse cleanse_auth_packet{inline_auth, heap_auth};
    uint8_t* auth_ptr = inline_auth.data();
    if (auth_packet_size > inline_auth.size()) {
        heap_auth.assign(auth_packet_size, uint8_t{0});
        auth_ptr = heap_auth.data();
    }
    std::copy(settings.password_hash.begin(), settings.password_hash.end(), auth_ptr);
    common::StoreU16BE(auth_ptr + 32, auth_padding_size);

    tl::expected<void, common::ErrorCode> ok;
    try {
        ok = co_await WriteAll(
            *new_stream,
            std::span<const uint8_t>(auth_ptr, auth_packet_size));
    } catch (...) {
        new_stream->CloseAbortive();
        throw;
    }
    if (!ok) {
        const bool timed_out =
            proxy::ConsumeOutboundHandshakeTimeout(*new_stream, deadline);
        new_stream->CloseAbortive();
        co_return tl::unexpected(timed_out ? common::ErrorCode::TIMEOUT : ok.error());
    }
    co_return std::move(new_stream);
}

tl::expected<void, common::ErrorCode> BuildOpenPacket(
    OpenPacketBuffer& packet,
    uint32_t sid,
    bool is_udp,
    const common::TargetAddress& original_target,
    common::ForwardedMetadataView forwarded,
    const AnyTlsPaddingScheme* opening_scheme) {
    const common::TargetAddress uot_magic_target = is_udp
        ? common::TargetAddress(proxy::kMagicAddress, 0)
        : common::TargetAddress{};
    const common::TargetAddress& stream_target = is_udp ? uot_magic_target : original_target;
    std::array<uint8_t, common::kMaxEncodedAddressSize> target{};
    const size_t target_size = (stream_target.IsValid() ||
        proxy::VersionFromMagicAddress(stream_target))
        ? common::EncodeAddressTo(stream_target, target.data(), target.size(),
                          common::AddressWireFormat::Socks5, forwarded) : 0;
    if (target_size == 0) {
        return tl::unexpected(common::ErrorCode::INVALID_ARGUMENT);
    }

    if (opening_scheme) {
        const std::string_view settings = opening_scheme->ClientSettings();
        auto settings_frame = packet.AppendFrame(
            kCmdSettings,
            0,
            std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(settings.data()), settings.size()));
        if (!settings_frame) {
            return tl::unexpected(settings_frame.error());
        }
    }
    auto syn_frame = packet.AppendFrame(kCmdSYN, sid, {});
    auto target_frame = packet.AppendFrame(
        kCmdPSH,
        sid,
        std::span<const uint8_t>(target.data(), target_size));
    if (!syn_frame || !target_frame) {
        return tl::unexpected(common::ErrorCode::PROTOCOL_ENCODE_FAILED);
    }
    if (is_udp) {
        auto request = proxy::EncodeUotRequest(true, original_target, forwarded);
        if (!request) {
            return tl::unexpected(request.error());
        }
        auto request_frame = packet.AppendFrame(
            kCmdPSH,
            sid,
            request->span());
        if (!request_frame) {
            return tl::unexpected(request_frame.error());
        }
    }
    return tl::expected<void, common::ErrorCode>{};
}

}  // namespace



AnyTlsOutboundHandler::~AnyTlsOutboundHandler() noexcept {
    if (pool_) pool_->Retire();
}

net::awaitable<tl::expected<AnyTlsOutboundHandler::SessionPool::Lease, common::ErrorCode>>
AnyTlsOutboundHandler::SessionPool::AcquireOrDial(
    common::Context& ctx,
    transport::OutboundDialer& dialer,
    const infra::AnyTlsSettings& settings,
    const infra::TimeoutsConfig& timeouts) {
    const auto ordered_bind = dialer.SelectOrderedBind(ctx);
    auto opening_scheme = padding_;
    auto transport_lease = ordered_bind
        ? AcquireIf([&](const ClientSession& physical) {
            const auto& remote = physical.remote_endpoint;
            const auto& local = physical.local_endpoint;
            if (!remote || !local) return false;
            const auto& selected = remote->address().is_v6()
                ? ordered_bind->v6 : ordered_bind->v4;
            return !selected.address ||
                common::NormalizeAddress(local->address()) == *selected.address;
        })
        : Acquire();
    if (transport_lease.Get()) {
        co_return transport_lease;
    }
    auto dialed = co_await DialPhysicalSession(dialer, settings,
        ordered_bind ? &*ordered_bind : nullptr, timeouts.HandshakeTimeout(),
        *opening_scheme, ctx);
    if (!dialed) {
        co_return tl::unexpected(dialed.error());
    }
    auto session = std::make_shared<ClientSession>(
        dialer.IoContext(), std::move(*dialed), this->weak_from_this(),
        std::move(opening_scheme));
    co_return Adopt(session);
}

struct AnyTlsOutboundHandler::Session final : OutboundSession {
    struct LogicalEndpoint final : transport::MultiBufferReader,
                                   transport::MultiBufferWriter,
                                   transport::LinkControl {
        using Timeouts = transport::ConnectionTimeouts<LogicalEndpoint>;

        struct PendingWrite {
            size_t& count;
            explicit PendingWrite(size_t& count) noexcept : count(count) { ++count; }
            ~PendingWrite() noexcept { --count; }
            PendingWrite(const PendingWrite&) = delete;
            PendingWrite& operator=(const PendingWrite&) = delete;
        };

        ClientSession& session;
        ClientSession::LogicalStream& logical;
        Timeouts timeouts;
        uint32_t sid = 0;
        size_t pending_writes = 0;
        bool cancelled = false;

        LogicalEndpoint(net::io_context& io, ClientSession& session,
                        ClientSession::LogicalStream& logical,
                        uint32_t sid)
            : session(session)
            , logical(logical)
            , timeouts(io, *this)
            , sid(sid) {}
        ~LogicalEndpoint() noexcept override {
            timeouts.Stop();
        }

        void OnTimeout(common::ErrorCode reason) noexcept {
            CancelWithReason(reason);
        }

        void CancelWithReason(common::ErrorCode reason) noexcept {
            cancelled = true;
            timeouts.Stop();
            logical.Close(reason);
            // A partial serialized frame cannot be reused by another request.
            // Relay's post-join Cancel alone must not retire a healthy session.
            if (pending_writes != 0) session.CloseAll(reason);
        }

        [[nodiscard]] bool TryReadMultiBuffer(common::MultiBuffer& out) noexcept override {
            if (!logical.TryReadMultiBuffer(out)) return false;
            timeouts.TouchActivity();
            return true;
        }

        net::awaitable<common::MultiBuffer> ReadMultiBuffer() override {
            timeouts.TouchActivity();
            return logical.ReadMultiBuffer();
        }

        transport::EofAction ReadEofAction() const noexcept override {
            return transport::EofAction::CloseLink;
        }
        bool WriteShutdownClosesLink() const noexcept override { return true; }

        net::awaitable<void> WriteMultiBufferWithTimeout(common::MultiBuffer mb) {
            std::optional<transport::OperationTimeoutScope<Timeouts, false>> guard;
            if (!cancelled && !timeouts.Stopped()) {
                guard.emplace(timeouts, true);
            }
            co_await session.WritePayload(sid, logical, cancelled, pending_writes, std::move(mb));
            timeouts.TouchActivity();
        }

        net::awaitable<void> WriteBuffersWithTimeout(std::span<const net::const_buffer> buffers) {
            std::optional<transport::OperationTimeoutScope<Timeouts, false>> guard;
            if (!cancelled && !timeouts.Stopped()) {
                guard.emplace(timeouts, true);
            }
            co_await session.WritePayload(sid, logical, cancelled, pending_writes, buffers);
            timeouts.TouchActivity();
        }

        net::awaitable<void> WriteMultiBuffer(common::MultiBuffer mb) override {
            timeouts.TouchActivity();
            if (timeouts.HasWriteTimeout()) {
                return WriteMultiBufferWithTimeout(std::move(mb));
            }
            return session.WritePayload(sid, logical, cancelled, pending_writes, std::move(mb));
        }

        net::awaitable<void> WriteBuffers(std::span<const net::const_buffer> buffers) override {
            timeouts.TouchActivity();
            if (timeouts.HasWriteTimeout()) {
                return WriteBuffersWithTimeout(buffers);
            }
            return session.WritePayload(sid, logical, cancelled, pending_writes, buffers);
        }

        net::awaitable<void> AsyncShutdownWrite() override {
            if (!cancelled && logical.BeginLocalClose()) {
                PendingWrite pending(pending_writes);
                std::optional<transport::OperationTimeoutScope<Timeouts, false>> guard;
                if (!timeouts.Stopped()) {
                    guard.emplace(timeouts, true);
                }
                if (auto ok = co_await session.WriteFrameSerialized(kCmdFIN, sid, {}); !ok) {
                    throw transport::LinkError(ok.error());
                }
            }
        }

        common::CancellationSource& Cancellation() noexcept override {
            return logical.Cancellation();
        }

        void SetIdleTimeout(std::chrono::seconds timeout) noexcept override {
            if (cancelled) return;
            try {
                timeouts.SetIdleTimeout(timeout);
            } catch (const std::bad_alloc&) {
                CancelWithReason(common::ErrorCode::RESOURCE_EXHAUSTED);
            } catch (...) {
                CancelWithReason(common::ErrorCode::INTERNAL);
            }
        }

        void SetWriteTimeout(std::chrono::seconds timeout) noexcept override {
            if (cancelled) return;
            try {
                timeouts.SetWriteTimeout(timeout);
            } catch (const std::bad_alloc&) {
                CancelWithReason(common::ErrorCode::RESOURCE_EXHAUSTED);
            } catch (...) {
                CancelWithReason(common::ErrorCode::INTERNAL);
            }
        }

        transport::PhaseDeadlineToken StartPhaseDeadline(std::chrono::seconds timeout) override {
            if (timeout <= std::chrono::seconds::zero()) {
                timeouts.ClearPhaseDeadline();
                return transport::PhaseDeadlineToken::Unbounded();
            }
            if (cancelled || timeouts.Stopped()) return {};
            return timeouts.StartPhaseDeadline(timeout);
        }

        void ClearPhaseDeadline() noexcept override {
            timeouts.ClearPhaseDeadline();
        }

        bool ConsumeTimeout() noexcept override {
            bool expired = timeouts.ConsumeWriteTimeout();
            expired = timeouts.ConsumeIdleTimeout() || expired;
            expired = timeouts.ConsumePhaseDeadline() || expired;
            return expired;
        }

        void Cancel() noexcept override {
            CancelWithReason(common::ErrorCode::CANCELLED);
        }

        void Close() noexcept override { timeouts.Stop(); }
        void CloseAbortive() noexcept override { timeouts.Stop(); }

        [[nodiscard]] transport::Link AsLink() noexcept {
            return {this, this, this};
        }
    };

    using UotEndpoint = proxy::UotFramedEndpoint<LogicalEndpoint>;
    static constexpr bool reset_cancellation = true;
    OutboundPrepareContext& context;
    AnyTlsOutboundHandler& owner;
    SessionPool::Lease transport_lease;
    ClientSession* session = nullptr;
    bool reusable = false;
    std::optional<LogicalStreamLease> logical_lease;
    std::optional<LogicalEndpoint> endpoint;
    std::optional<UotEndpoint> uot;

    Session(OutboundPrepareContext& context, AnyTlsOutboundHandler& owner) noexcept
        : context(context), owner(owner) {}

    net::awaitable<OutboundPrepareResult> Prepare() {
        auto& [ctx, dialer, timeouts] = context;
        auto acquired = co_await owner.pool_->AcquireOrDial(
            ctx, dialer, *owner.settings_, timeouts);
        if (!acquired) co_return tl::unexpected(acquired.error());
        transport_lease = std::move(*acquired);
        session = transport_lease.Get().get();
        if (!session || !session->stream) {
            co_return tl::unexpected(common::ErrorCode::INTERNAL);
        }
        if (session->IsClosed()) co_return tl::unexpected(session->ClosedError());
        if (session->next_sid != 1) {
            LOG_CONN_DEBUG(ctx, "reusing idle session sid={}", session->next_sid);
            dialer.RecordConnected(ctx, *session->stream);
        }
        if (session->sid_exhausted) {
            co_return tl::unexpected(common::ErrorCode::RESOURCE_EXHAUSTED);
        }

        auto& stream = *session->stream;
        const uint32_t sid = session->AllocateSid();
        logical_lease.emplace(reusable, transport_lease.Get(),
                              session->RegisterLogicalStream(sid), sid);
        auto& logical = *logical_lease->logical;
        const bool is_udp = ctx.content.network == common::Network::UDP;
        const auto& target = ctx.outbound.target;
        stream.SetIdleTimeout(timeouts.HandshakeTimeout());
        auto deadline = stream.StartPhaseDeadline(timeouts.HandshakeTimeout());
        {
            OpenPacketBuffer open_packet;
            auto built = BuildOpenPacket(
                open_packet, sid, is_udp, target, dialer.ForwardedMetadata(ctx),
                session->opening_scheme_.get());
            if (!built) {
                stream.SetIdleTimeout(std::chrono::seconds(0));
                stream.ClearPhaseDeadline();
                session->CloseAll(built.error());
                co_return tl::unexpected(built.error());
            }
            if (auto ok = co_await session->WriteOpenPacket(open_packet.Span()); !ok) {
                const bool timed_out = proxy::ConsumeOutboundHandshakeTimeout(stream, deadline);
                const auto error = timed_out ? common::ErrorCode::TIMEOUT : ok.error();
                stream.SetIdleTimeout(std::chrono::seconds(0));
                stream.Cancel();
                logical.Close(error);
                co_return tl::unexpected(error);
            }
        }
        if (sid >= 2 && session->session_version == SessionVersion::V2) {
            if (auto ok = co_await logical.WaitOpenResult(kSynAckTimeout, dialer.IoContext()); !ok) {
                const bool timed_out = proxy::ConsumeOutboundHandshakeTimeout(stream, deadline);
                const auto error = timed_out ? common::ErrorCode::TIMEOUT : ok.error();
                stream.SetIdleTimeout(std::chrono::seconds(0));
                session->CloseAll(error);
                co_return tl::unexpected(error);
            }
        }
        // Clear handshake deadlines before entering steady-state relay so a
        // pooled physical carrier is never left with request-scoped timers.
        stream.SetIdleTimeout(std::chrono::seconds(0));
        stream.ClearPhaseDeadline();
        endpoint.emplace(dialer.IoContext(), *session, logical, sid);
        if (is_udp) {
            uot.emplace(*endpoint, true, target);
            co_return uot->AsLink();
        }
        co_return endpoint->AsLink();
    }

    void Finalize(const OutboundProcessResult& result, const std::exception_ptr& failure) {
        if (logical_lease && !failure && result) {
            logical_lease->Finish(result->error);
        }
        uot.reset();
        endpoint.reset();
        logical_lease.reset();
        session = nullptr;
        if (reusable) transport_lease.Reuse();
    }
};

AnyTlsOutboundHandler::AnyTlsOutboundHandler(std::string_view tag,
                 net::io_context& io_context,
                 std::shared_ptr<const infra::AnyTlsSettings> settings,
                 common::AwaitableTaskGroup& tasks)
    : Outbound(std::in_place_type<AnyTlsOutboundHandler>)
    , settings_(std::move(settings))
    , pool_(std::make_shared<SessionPool>(
          io_context, tasks, settings_->idle_session_check_interval,
          settings_->idle_session_timeout, settings_->min_idle_sessions, tag)) {}

void RegisterAnyTlsOutbound() {
    ::app::RegisterProxy(
    ::common::kAnyTLS,
    [](const ::infra::OutboundSourceConfig& cfg)
        -> std::optional<::app::PreparedOutboundProxy> {
        const auto* settings = std::get_if<::infra::AnyTlsSettings>(&cfg.settings);
        if (!settings) return std::nullopt;
        auto next_hop = ::proxy::PrepareNextHop(
            cfg,
            settings->server,
            ::transport::OutboundStreamDefaults{
                .require_tls = true,
                .fallback_server_name = {},
                .alpn = {},
            });
        return ::app::PreparedOutboundProxy{
            .create = ::app::MakePreparedOutboundCreator<
                ::infra::AnyTlsSettings,
                +[](std::string_view tag,
                    std::shared_ptr<const ::infra::AnyTlsSettings> state,
                    ::net::io_context& io_context,
                    ::common::AwaitableTaskGroup& tasks) -> std::unique_ptr<::proxy::Outbound> {
                    return std::make_unique<::proxy::AnyTlsOutboundHandler>(
                        tag, io_context, std::move(state), tasks);
                }>(*settings),
            .sender = std::move(next_hop.sender),
        };
    });
}

}  // namespace proxy
