#pragma once

#include "transport/quic_listener.hpp"
#include "app/inbound_handler.hpp"
#include "app/rate_limiter.hpp"
#include "common/allocator.hpp"
#include "common/multi_buffer.hpp"
#include "common/hash.hpp"
#include "common/session.hpp"
#include "app/user_online_tracker.hpp"
#include "common/asio_types.hpp"

#include "common/target_address.hpp"
#include "transport/async_stream.hpp"
#include "transport/hysteria_wire.hpp"
#include <asio/steady_timer.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>

#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <cstddef>
#include <unordered_map>

namespace common {

class AwaitableTaskGroup;

}  // namespace common
struct ngtcp2_cid;
namespace app { struct ReceiverSettings; }

namespace transport {

class InboundTransportStreamHandler;
class SslContext;

void PrepareHysteriaServerSecurity(HysteriaVersion version, StreamSettings& stream_settings);

[[nodiscard]] inline const HysteriaSettings* GetSettings(
    const app::BuildRequest& request) noexcept {
    return request.settings ? std::get_if<HysteriaSettings>(request.settings.get()) : nullptr;
}
inline constexpr size_t kServerConnectionIdLength = 18;
// A routing prefix leaves the remainder of the server CID unpredictable.
void EncodeWorkerServerCid(ngtcp2_cid& cid, size_t length, uint32_t worker_id) noexcept;

// 在 SO_REUSEPORT 监听组上挂载按 DCID 内嵌 worker_id 投递的 CBPF 程序。
[[nodiscard]] bool AttachQuicReuseportBpf(int fd, uint32_t worker_count) noexcept;

// RFC 9000 §17.2：连接 ID 至多 20 字节。
inline constexpr size_t kMaxConnectionIdLength = 20;

struct ConnectionId {
    std::array<uint8_t, kMaxConnectionIdLength> bytes{};
    uint8_t size = 0;
    explicit ConnectionId(const ngtcp2_cid& cid) noexcept;
    ConnectionId(const uint8_t* data, size_t length) noexcept
        : size(static_cast<uint8_t>(std::min(length, kMaxConnectionIdLength))) {
        if (size != 0) std::memcpy(bytes.data(), data, size);
    }
    bool operator==(const ConnectionId&) const noexcept = default;
};

struct ConnectionIdHash {
    size_t operator()(const ConnectionId& id) const noexcept {
        uint64_t a = 0;
        uint64_t b = 0;
        uint32_t c = 0;
        std::memcpy(&a, id.bytes.data(), sizeof(a));
        std::memcpy(&b, id.bytes.data() + 8, sizeof(b));
        std::memcpy(&c, id.bytes.data() + 16, sizeof(c));
        uint64_t h = (a ^ 0x9e3779b97f4a7c15ULL) +
            ((b ^ 0xbf58476d1ce4e5b9ULL) * 0x94d049bb133111ebULL);
        h ^= (static_cast<uint64_t>(c) << 8) | id.size;
        h ^= h >> 30;
        h *= 0xbf58476d1ce4e5b9ULL;
        h ^= h >> 27;
        h *= 0x94d049bb133111ebULL;
        h ^= h >> 31;
        return static_cast<size_t>(h);
    }
};

class HysteriaConnection;
struct HysteriaSocketState;
struct HysteriaAdmission {
    explicit HysteriaAdmission(app::DatagramSessionEnvironment value);
    app::DatagramSessionEnvironment environment;
    const HysteriaSettings* settings;
    const SslContext* ssl_context;
};



class QuicStreamState final {
public:
    static constexpr size_t kMaxQueuedInputBytes = 512 * 1024;

    QuicStreamState(net::io_context& io_context, int64_t stream_id,
                    std::weak_ptr<HysteriaConnection> owner);

    [[nodiscard]] net::io_context& IoContext() const noexcept { return io_context_; }
    common::CancellationSource& Cancellation() noexcept { return cancellation_; }
    [[nodiscard]] bool PushInput(std::span<const uint8_t> data, bool fin);
    // Bytes received but not yet read; the transport inspects a request
    // prefix here before deciding who reads the stream.
    [[nodiscard]] const common::MultiBuffer& PendingInput() noexcept;
    void DiscardInput(size_t bytes) noexcept;
    void OnStreamClosed() noexcept;
    void RemoteReset() noexcept;
    void Cancel() noexcept;
    net::awaitable<size_t> Read(net::mutable_buffer buffer);
    net::awaitable<common::MultiBuffer> ReadMultiBuffer();
    [[nodiscard]] bool TryReadMultiBuffer(common::MultiBuffer& out) noexcept;
    net::awaitable<void> WriteMultiBuffer(common::MultiBuffer payload);
    [[nodiscard]] bool TryWriteMultiBuffer(common::MultiBuffer& payload) noexcept;
    void ShutdownWrite() noexcept;
    void CheckWriteOpen() const;
    // A notification is only a hint: the connection must recheck its queue
    // and stream identity after every wait. ACKs broadcast to current waiters;
    // shutdown/reset/cancel also wake them, but make the wait fail.
    net::awaitable<void> WaitWritable();
    void NotifyWritable() noexcept;

    [[nodiscard]] bool Open() const noexcept { return !cancelled_; }
    [[nodiscard]] bool Cancelled() const noexcept { return cancelled_; }
    // Application completion does not retire transport output: queued bytes
    // and FIN remain owned by the connection until native stream closure.
    [[nodiscard]] bool DuplexFinished() const noexcept {
        return !cancelled_ && input_done_ && input_chunks_.empty() && write_done_;
    }

private:
    struct OutputWait final {
        explicit OutputWait(net::any_io_executor executor)
            : ready(std::move(executor), 0) {}
        OutputWait(const OutputWait&) = delete;
        OutputWait& operator=(const OutputWait&) = delete;
        OutputWait(OutputWait&&) = delete;
        OutputWait& operator=(OutputWait&&) = delete;

        common::SignalChannel ready;
        size_t waiters = 0;
    };

    void AcknowledgeInput(size_t bytes) noexcept;
    void Abort(bool cancel_transport) noexcept;
    void WakeReader() noexcept;

    net::io_context& io_context_;
    int64_t stream_id_;
    std::weak_ptr<HysteriaConnection> owner_;
    common::SignalChannel input_signal_;
    // Borrowed only while writers actually wait; idle streams retain no node.
    std::unique_ptr<OutputWait> output_wait_;
    common::RingDeque<common::MultiBuffer> input_chunks_;
    size_t input_bytes_ = 0;
    bool input_done_ = false;
    bool write_done_ = false;
    bool cancelled_ = false;
    common::CancellationSource cancellation_;
};

// One Hysteria TCP request stream handed to the inbound handler.
class QuicStream final : public AsyncStream {
public:
    // |state| must be non-null.
    explicit QuicStream(std::shared_ptr<QuicStreamState> state);
    ~QuicStream() noexcept override;
    common::CancellationSource& Cancellation() noexcept override { return state_->Cancellation(); }

    net::awaitable<size_t> AsyncRead(net::mutable_buffer buffer) override;
    net::awaitable<common::MultiBuffer> ReadMultiBuffer() override;
    [[nodiscard]] bool TryReadMultiBuffer(common::MultiBuffer& out) noexcept override;
    net::awaitable<void> WriteMultiBuffer(common::MultiBuffer payload) override;
    [[nodiscard]] bool TryWriteMultiBuffer(common::MultiBuffer& payload) noexcept override;
    net::awaitable<void> WriteBuffers(
        std::span<const net::const_buffer> buffers) override;
    void ShutdownWrite() override;
    void Cancel() noexcept override;
    void Close() override;
    void CloseAbortive() override;
    [[nodiscard]] int NativeHandle() const override { return -1; }
    [[nodiscard]] bool IsOpen() const override;

protected:
    StreamPhaseDeadline* LogicalPhaseDeadline() noexcept override { return &deadline_; }

private:
    std::shared_ptr<QuicStreamState> state_;
    StreamPhaseDeadline deadline_;
    bool closed_ = false;
};

// Outcome of handing one UDP message to the QUIC connection.
enum class HysteriaUdpSend : uint8_t {
    Sent,
    // The connection's datagram queue is full: wait for room and retry.
    Full,
    // The message cannot be sent at all and is dropped.
    Dropped,
};

// One Hysteria UDP session handed to the inbound handler. Every read yields
// one reassembled datagram tagged with its target; every write sends one
// datagram to the target it carries. Byte-stream I/O is not supported.
// The owning connection keeps a raw pointer while the session is registered;
// destruction unregisters it, and connection close detaches it first.
class UdpSessionStream final : public AsyncStream {
public:
    // Bounds queued Buffer data capacity, not only the datagrams' payload sizes.
    static constexpr size_t kMaxQueuedBytes = 64 * common::Buffer::kSize;

    UdpSessionStream(net::io_context& io_context, uint32_t session_id,
                     std::weak_ptr<HysteriaConnection> owner);
    ~UdpSessionStream() noexcept override;

    [[nodiscard]] bool CanAcceptBytes(size_t total_bytes) const noexcept;
    [[nodiscard]] bool Push(const common::TargetAddress& target, std::span<const uint8_t> payload);
    [[nodiscard]] bool PushMultiBuffer(const common::TargetAddress& target, common::MultiBuffer packet);
    void Detach() noexcept;
    // The connection drained datagrams: a reply waiting for room retries.
    void WakeWriter() noexcept;

    transport::EofAction ReadEofAction() const noexcept override {
        return transport::EofAction::WaitForPeer;
    }
    net::awaitable<size_t> AsyncRead(net::mutable_buffer buffer) override;
    net::awaitable<void> WriteBuffers(std::span<const net::const_buffer> buffers) override;
    net::awaitable<common::MultiBuffer> ReadMultiBuffer() override;
    [[nodiscard]] bool TryReadMultiBuffer(common::MultiBuffer& out) noexcept override;
    net::awaitable<void> WriteMultiBuffer(common::MultiBuffer packet) override;
    [[nodiscard]] bool TryWriteMultiBuffer(common::MultiBuffer& packet) noexcept override;
    void ShutdownWrite() override {}
    void Cancel() noexcept override;
    void Close() override;
    [[nodiscard]] int NativeHandle() const override { return -1; }
    [[nodiscard]] bool IsOpen() const override { return !closed_; }

protected:
    StreamPhaseDeadline* LogicalPhaseDeadline() noexcept override { return &deadline_; }

private:
    void WakeReader() noexcept;

    uint32_t session_id_;
    std::weak_ptr<HysteriaConnection> owner_;
    common::SignalChannel signal_;
    common::SignalChannel room_signal_;
    common::RingDeque<common::MultiBuffer> input_;
    size_t queued_buffer_count_ = 0;
    bool cancelled_ = false;
    bool closed_ = false;
    StreamPhaseDeadline deadline_;
};
// Worker-local sockets, receive staging and native send ownership; connection
// expiry rides the Worker's TimeoutScheduler. Each accepted QUIC connection
// stays on its accepting Worker, shared by all its TCP streams and UDP
// sessions; listeners never transfer received payloads or move their shared
// sockets.
class HysteriaIngress final : public QuicListener {
public:
    HysteriaIngress(uint32_t worker_id, uint32_t worker_count, net::io_context& io_context,
                   app::DatagramSessionEnvironment environment);
    ~HysteriaIngress() noexcept;

    HysteriaIngress(const HysteriaIngress&) = delete;
    HysteriaIngress& operator=(const HysteriaIngress&) = delete;

    [[nodiscard]] SocketPtr MakeSocket() override;
    [[nodiscard]] SocketPtr AttachSocket(
        std::string_view socket_key, SocketPtr socket) override;
    void StageAdmission(const app::Publication& publication, bool before_commit,
                        bool after_commit,
                        const app::DatagramSessionEnvironment* replacement) override;
    void FinishAdmission(bool commit) noexcept override;

    void Start() override;
    void RequestStop() noexcept override;
    net::awaitable<void> AsyncJoin() override;

private:
    friend class HysteriaConnection;

    void Spawn(net::awaitable<void> task);
    enum class SocketOutput : uint8_t {
        Accepted,  // Sent, queued, or dropped by a nonfatal socket error.
        Full,      // Dropped: the shared queue is full; see AwaitSocketRoom.
        Closed,    // The socket is gone or the listener is stopping.
    };
    [[nodiscard]] SocketOutput Queue(HysteriaSocketState& socket, std::span<const uint8_t> data,
                                     const udp::endpoint& remote,
                                     HysteriaConnection& connection, bool terminal = false);
    [[nodiscard]] SocketOutput QueueGso(HysteriaSocketState& socket, std::span<const uint8_t> data,
                                        uint16_t segment_size, const udp::endpoint& remote,
                                        HysteriaConnection& connection);
    // True when |socket|'s queue is full; |connection| then stops writing and
    // is resumed once the queue drains.
    [[nodiscard]] bool AwaitSocketRoom(HysteriaSocketState& socket, HysteriaConnection& connection);
    void ResumeBlockedConnections(HysteriaSocketState& socket) noexcept;
    void QueueFlush(HysteriaConnection& connection) noexcept;
    void ScheduleFlush(HysteriaConnection& connection) noexcept;
    void UnlinkPendingFlush(HysteriaConnection& connection) noexcept;
    void DrainPendingFlushes() noexcept;
    net::awaitable<void> FlushLoop();
    void Associate(const ngtcp2_cid& cid, std::shared_ptr<HysteriaConnection> connection);
    void Dissociate(const ngtcp2_cid& cid) noexcept;
    void DissociateAll(HysteriaConnection& connection) noexcept;
    HysteriaSocketState* Resolve(const udp::endpoint& local) noexcept;
    net::awaitable<void> ReceiveLoop(std::shared_ptr<HysteriaSocketState> socket);
    void ProcessPacket(HysteriaSocketState& socket, const udp::endpoint& remote,
                       std::span<const uint8_t> packet, uint64_t now_ns, bool defer_flush);
    net::awaitable<void> SendLoop(std::shared_ptr<HysteriaSocketState> socket);

    std::shared_ptr<const HysteriaAdmission> admission;
    std::shared_ptr<const HysteriaAdmission> staged_admission;
    const app::Publication* publication = nullptr;
    bool accepting = true;
    bool staged_accepting = false;
    std::optional<std::chrono::steady_clock::time_point> retirement_deadline;
    std::unordered_map<HysteriaConnection*, std::shared_ptr<HysteriaConnection>> sessions;
    uint32_t worker_id;
    uint32_t worker_count;
    net::io_context& io;
    std::unordered_map<std::string,
        std::shared_ptr<HysteriaSocketState>, common::TransparentStringHash, common::TransparentStringEq> sockets;
    std::unordered_map<
        ConnectionId, std::shared_ptr<HysteriaConnection>, ConnectionIdHash> connections;
    HysteriaConnection* pending_flush_head_ = nullptr;
    HysteriaConnection* pending_flush_tail_ = nullptr;
    size_t pending_flush_count_ = 0;
    common::SignalChannel flush_signal;
    bool flush_scheduled_ = false;
    // AsyncJoin 的唤醒信号：每个已启动任务结束时取消一次等待。
    net::steady_timer changed;
    size_t tasks = 0;
    bool stopping = false;
    bool started = false;
};


}  // namespace transport
