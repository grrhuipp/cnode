#pragma once

#include "hysteria_ingress.hpp"
#include "common/allocator.hpp"
#include "transport/timeout_scheduler.hpp"
#include "transport/transport_stack.hpp"

#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <openssl/ssl.h>

#include <bitset>
#include <chrono>
#include <limits>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

namespace transport {

inline constexpr size_t kHysteriaMaxStreamHeaderBytes = 8192;
inline constexpr size_t kHysteriaMaxUdpSessions = 256;
inline constexpr size_t kHysteriaMaxPendingFragments = 64;
// 丢片无法补齐原包，必须限制孤片在长连接中的滞留，而非等待连接关闭。
inline constexpr ngtcp2_duration kHysteriaUdpFragmentIdleTimeout = 5 * NGTCP2_SECONDS;
inline constexpr ngtcp2_duration kHysteriaUdpFragmentLifetime = 15 * NGTCP2_SECONDS;
inline constexpr size_t kHysteriaMaxQueuedDatagrams = 1024;
// 完整 HY 报文预算为 1100B，给最小 1200B QUIC 路径保留封包开销。
inline constexpr size_t kHysteriaMaxUdpMessageSize = 1100;
inline constexpr size_t kHysteriaUdpDatagramFrameOverhead = 3; // type + 至多两字节 LEN。
inline constexpr size_t kHysteriaUdpFrameBudget =
    kHysteriaMaxUdpMessageSize + kHysteriaUdpDatagramFrameOverhead;
inline constexpr size_t kHysteriaMaxStreamOutputBytes = 512 * 1024;
inline constexpr size_t kHysteriaMaxConnectionOutputBytes = 4 * 1024 * 1024;
static_assert(kHysteriaMaxStreamOutputBytes <= UINT32_MAX);
inline constexpr size_t kHysteriaImmediateFlushThresholdBytes = 48 * 1024;
inline constexpr size_t kHysteriaMaxQuicRxPacketBytes = 2048;
inline constexpr size_t kHysteriaMaxTxUdpPayloadSize = NGTCP2_MAX_PMTUD_UDP_PAYLOAD_SIZE;
inline constexpr uint64_t kHysteriaMaxConnectionData = 8 * 1024 * 1024;
inline constexpr uint64_t kHysteriaMaxStreamData = QuicStreamState::kMaxQueuedInputBytes;
inline constexpr uint64_t kHysteriaMaxStreams = 1024;

[[nodiscard]] inline std::chrono::steady_clock::time_point HysteriaTimePointFromTimestamp(
    ngtcp2_tstamp ts) noexcept {
    constexpr auto max_ns = static_cast<ngtcp2_tstamp>(
        std::chrono::nanoseconds::max().count());
    if (ts >= max_ns) return std::chrono::steady_clock::time_point::max();
    return std::chrono::steady_clock::time_point(
        std::chrono::nanoseconds(static_cast<int64_t>(ts)));
}

[[nodiscard]] inline ngtcp2_tstamp HysteriaTimestamp() noexcept {
    return static_cast<ngtcp2_tstamp>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
}

[[nodiscard]] inline ngtcp2_tstamp HysteriaUdpFragmentDeadline(
    ngtcp2_tstamp now, ngtcp2_duration delay) noexcept {
    const auto maximum = std::numeric_limits<ngtcp2_tstamp>::max();
    return maximum - now < delay ? maximum : now + delay;
}

[[nodiscard]] inline common::MultiBuffer CopyHysteriaPacket(std::span<const uint8_t> bytes) {
    common::MultiBuffer output;
    if (!output.AppendSpan(bytes)) throw std::bad_alloc();
    return output;
}

// 连接与内嵌超时事件地址固定；监听器和在途协程持有连接，交付的逻辑流只弱引用它。
class HysteriaConnection final
    : public std::enable_shared_from_this<HysteriaConnection>
    , private TimeoutEvent {
public:
    static std::shared_ptr<HysteriaConnection> Create(
        HysteriaIngress& listener,
        HysteriaSocketState& socket,
        const udp::endpoint& remote,
        const ngtcp2_pkt_hd& header,
        const std::shared_ptr<const QuicCarrierHost>& host);
    ~HysteriaConnection() noexcept { Close(); }
    HysteriaConnection(const HysteriaConnection&) = delete;
    HysteriaConnection& operator=(const HysteriaConnection&) = delete;
    void Feed(HysteriaSocketState& socket, const udp::endpoint& remote,
              std::span<const uint8_t> packet, ngtcp2_tstamp now, bool defer_flush);
    void OnExpiry();
    [[nodiscard]] ngtcp2_tstamp Expiry() const noexcept {
        return std::min(fragment_expiry_, core_ && core_->quic
            ? ngtcp2_conn_get_expiry(core_->quic) : std::numeric_limits<ngtcp2_tstamp>::max());
    }
    [[nodiscard]] bool Closed() const noexcept { return closed_; }
    void Close() noexcept;
    [[nodiscard]] net::io_context& Reactor() const noexcept;
    net::awaitable<void> ReservePhysicalAdmission();
    [[nodiscard]] std::shared_ptr<QuicStreamState> QueueStreamOutput(
        int64_t stream_id, common::MultiBuffer& payload);
    void ConsumeStream(int64_t stream_id, size_t bytes) noexcept;
    void ShutdownStreamWrite(int64_t stream_id) noexcept;
    void CancelStream(int64_t stream_id) noexcept;
    void WakeConnectionOutputWaiters() noexcept;
    [[nodiscard]] HysteriaUdpSend SendUdpMessage(uint32_t session_id,
                                                 const common::TargetAddress& target,
                                                 std::span<const uint8_t> payload);
    // `session` waits for the datagram queue to drain; woken once it does.
    void AwaitDatagramRoom(UdpSessionStream& session);
    void ForgetDatagramWaiter(UdpSessionStream& session) noexcept;
    void CloseUdpSession(uint32_t session_id) noexcept;

private:
    friend class HysteriaIngress;
    struct H3Request {
        std::string method;
        std::string path;
        std::string authority;
        std::string auth;
    };
    struct StreamRecord {
        explicit StreamRecord(int64_t id, std::shared_ptr<QuicStreamState> state_value)
            : stream_id(id), state(std::move(state_value)) {}
        int64_t stream_id = -1;
        std::shared_ptr<QuicStreamState> state;
        common::RingDeque<common::MultiBuffer> output;
        size_t queued_bytes = 0;
        size_t unsent_stream_bytes = 0;
        uint32_t output_index = 0;
        uint32_t output_offset = 0;
        StreamRecord* output_previous = nullptr;
        StreamRecord* output_next = nullptr;
        uint32_t pending_output_bytes = 0;
        uint32_t v1_udp_session_id = 0;
        bool fin_pending = false;
        bool flow_blocked = false;
        bool raw = false;
        bool delivered = false;
    };
    void ScheduleStreamOutput(StreamRecord& stream) noexcept;
    void UnscheduleStreamOutput(StreamRecord& stream) noexcept;
    struct Core {
        Core() = default;
        ~Core() {
            if (quic) ngtcp2_conn_del(quic);
            if (http) nghttp3_conn_del(http);
            if (ssl) SSL_free(ssl);
        }
        ngtcp2_conn* quic = nullptr;
        nghttp3_conn* http = nullptr;
        SSL* ssl = nullptr;
        ngtcp2_crypto_conn_ref conn_ref{};
        struct PathBinding {} path_binding;
        HysteriaSocketState* default_socket = nullptr;
        udp::endpoint local;
        udp::endpoint remote;
        ngtcp2_cid server_cid{};
        ngtcp2_tstamp last_ts = 0;
        std::unordered_map<int64_t, StreamRecord> streams;
        StreamRecord* next_output_stream = nullptr;
        size_t unsent_stream_bytes = 0;
        size_t total_queued_output_bytes = 0;
        common::RingDeque<int64_t> output_waiters;
        bool wake_output_waiters = false;
        std::unordered_map<int64_t, H3Request> h3_requests;
        common::RingDeque<std::vector<uint8_t>> datagrams;
        std::unordered_map<uint32_t, UdpSessionStream*> udp_sessions;
    };
    struct StagedFragment {
        uint8_t id = 0;
        std::vector<uint8_t> payload;
    };
    struct PendingFragments {
        common::TargetAddress target;
        common::MultiBuffer in_order;
        std::vector<StagedFragment> out_of_order;
        std::bitset<256> received_fragments;
        uint16_t next_in_order = 0;
        uint8_t count = 0;
        uint8_t received = 0;
        size_t bytes = 0;
        ngtcp2_tstamp deadline = 0;
        ngtcp2_tstamp expires_at = 0;
    };
    enum class PhysicalAdmission : uint8_t { Pending, Admitted, Rejected };
    enum class AdmitResult : uint8_t { Admitted, AuthFailed, Limited, DeviceLimited };
    HysteriaConnection(HysteriaIngress& listener,
                       HysteriaSocketState& socket,
                       const udp::endpoint& remote,
                       const std::shared_ptr<const QuicCarrierHost>& host);
    static ngtcp2_conn* GetConn(ngtcp2_crypto_conn_ref* ref) {
        return static_cast<HysteriaConnection*>(ref->user_data)->core_->quic;
    }
    bool Initialize(const ngtcp2_pkt_hd& header);
    net::awaitable<void> Run();
    net::awaitable<void> WaitClosed();
    HysteriaSocketState* OutputSocket(const ngtcp2_path& path) const noexcept;
    // Consume queued stream output, ACK/control frames, and datagrams cleanly;
    // any flush error closes the connection instead of leaving queued state half-handled.
    void FlushOrClose(ngtcp2_tstamp now) noexcept;
    void PublishExpiry(ngtcp2_tstamp now) noexcept;
    [[nodiscard]] ngtcp2_tstamp SyncTimestamp(ngtcp2_tstamp ts) noexcept {
        if (ts > core_->last_ts) core_->last_ts = ts;
        return core_->last_ts;
    }
    void OnTimeout() override;
    // The socket queue drained: run timers that came due meanwhile and write.
    void ResumeOutput();
    void InitializeBaseContext(const udp::endpoint& remote);
    void Flush();
    void Flush(ngtcp2_tstamp now);
    bool TrySendImmediateDatagram(
        std::span<const uint8_t> header, std::span<const uint8_t> payload);
    void Refuse() noexcept;
    void SpawnOwned(net::awaitable<void> task);
    void OnStreamData(uint32_t flags, int64_t stream_id, std::span<const uint8_t> data);
    void StartRawStream(int64_t stream_id, StreamRecord& stream);
    void OpenV1UdpSession(int64_t stream_id, StreamRecord& stream, size_t header_bytes);
    net::awaitable<void> DeliverStream(std::unique_ptr<AsyncStream> stream,
                                       InboundTransportMetadata metadata);
    net::awaitable<void> DeliverMessageChannel(std::unique_ptr<InboundMessageChannel> channel,
                                               InboundTransportMetadata metadata);
    net::awaitable<AdmitResult> AdmitConnection(std::string_view credential);
    net::awaitable<void> RunV1Control(int64_t stream_id);
    net::awaitable<void> AuthenticateV2(int64_t stream_id);
    bool SetupHttp3();
    void SubmitHttpStatus(int64_t stream_id, std::string_view status, bool authenticated);
    void OnHttpHeader(int64_t stream_id, int32_t token, nghttp3_rcbuf* name, nghttp3_rcbuf* value);
    void ProcessUdpMessage(const HysteriaUdpMessage& message);
    void ExpireUdpFragments(ngtcp2_tstamp now) noexcept;
    void DeliverUdpMultiBuffer(uint32_t session_id, const common::TargetAddress& target,
                               common::MultiBuffer packet);
    void DeliverUdpPacket(uint32_t session_id, const common::TargetAddress& target,
                          std::span<const uint8_t> payload);
    static int ReceiveStreamData(ngtcp2_conn*, uint32_t flags, int64_t stream_id,
        uint64_t, const uint8_t* data, size_t length, void* user_data, void*) {
        static_cast<HysteriaConnection*>(user_data)->OnStreamData(flags, stream_id, {data, length});
        return 0;
    }
    static int AckStreamData(ngtcp2_conn*, int64_t stream_id, uint64_t offset,
        uint64_t length, void* user_data, void*);
    static int OpenStream(ngtcp2_conn*, int64_t stream_id, void* user_data);
    static int CloseStream(ngtcp2_conn*, uint32_t flags, int64_t stream_id,
        uint64_t, void* user_data, void*);
    static int ResetStream(ngtcp2_conn*, int64_t stream_id, uint64_t, uint64_t, void*, void*);
    static int StopSending(ngtcp2_conn*, int64_t stream_id, uint64_t, void*, void*);
    static void Random(uint8_t*, size_t, const ngtcp2_rand_ctx*);
    static int NewConnectionId(ngtcp2_conn*, ngtcp2_cid*, uint8_t*, size_t, void*);
    static int RemoveConnectionId(ngtcp2_conn*, const ngtcp2_cid*, void*);
    static int UpdateKey(ngtcp2_conn*, uint8_t*, uint8_t*, ngtcp2_crypto_aead_ctx*, uint8_t*,
        ngtcp2_crypto_aead_ctx*, uint8_t*, const uint8_t*, const uint8_t*, size_t, void*);
    static int ExtendMaxStreams(ngtcp2_conn*, uint64_t maximum, void* user_data) {
        auto& self = *static_cast<HysteriaConnection*>(user_data);
        if (self.core_->http) {
            nghttp3_conn_set_max_client_streams_bidi(self.core_->http, maximum);
            self.http_write_pending_ = true;
        }
        return 0;
    }
    static int ExtendMaxStreamData(ngtcp2_conn*, int64_t stream_id, uint64_t,
        void* user_data, void*) {
        auto& self = *static_cast<HysteriaConnection*>(user_data);
        bool raw_stream = false;
        if (auto it = self.core_->streams.find(stream_id); it != self.core_->streams.end()) {
            it->second.flow_blocked = false;
            raw_stream = it->second.raw;
            self.ScheduleStreamOutput(it->second);
        }
        if (!raw_stream && self.core_->http) {
            self.http_write_pending_ = true;
            return nghttp3_conn_unblock_stream(self.core_->http, stream_id);
        }
        return 0;
    }
    static int ReceiveCryptoData(ngtcp2_conn*, ngtcp2_encryption_level, uint64_t,
        const uint8_t*, size_t, void*);
    static int HandshakeCompleted(ngtcp2_conn*, void*);
    static int ReceiveTxKey(ngtcp2_conn*, ngtcp2_encryption_level, void*);
    static int ReceiveDatagram(ngtcp2_conn*, uint32_t, const uint8_t*, size_t, void*);
    static int PathValidated(ngtcp2_conn*, uint32_t, const ngtcp2_path*, const ngtcp2_path*,
        ngtcp2_path_validation_result, void*);

    HysteriaIngress* listener_;
    std::shared_ptr<const QuicCarrierHost> host_;
    std::vector<ConnectionId> connection_ids_;
    common::AwaitableTaskGroup* tasks_ = nullptr;
    common::SignalChannel closed_signal_;
    std::optional<Core> core_;
    std::shared_ptr<common::Context> base_context_;
    std::unique_ptr<common::SignalChannel> physical_ready_;
    std::unique_ptr<QuicCarrierLease> carrier_lease_;
    std::unique_ptr<QuicAuthenticatedSessionLease> session_lease_;
    std::shared_ptr<InboundTransportStreamHandler> stream_sink_;
    std::unordered_map<uint64_t, PendingFragments> fragments_;
    ngtcp2_tstamp fragment_expiry_ = std::numeric_limits<ngtcp2_tstamp>::max();
    ngtcp2_tstamp scheduled_expiry_ = std::numeric_limits<ngtcp2_tstamp>::max();
    HysteriaConnection* pending_flush_prev_ = nullptr;
    HysteriaConnection* pending_flush_next_ = nullptr;
    uint32_t next_udp_session_id_ = 1;
    uint16_t next_udp_packet_id_ = 0;
    PhysicalAdmission physical_ = PhysicalAdmission::Pending;
    bool admitting_ = false;
    bool authenticated_ = false;
    bool http_write_pending_ = false;
    bool in_flush_list_ = false;
    bool stats_open_ = false;
    bool in_ngtcp2_callback_ = false;
    bool gso_supported_ = true;
    bool closed_ = false;
    // Socket whose full queue this connection waits on; compared only, never
    // dereferenced. While set, due timers wait for the socket's resume.
    const HysteriaSocketState* output_wait_ = nullptr;
    // UDP sessions whose replies wait for room in the datagram queue.
    std::vector<UdpSessionStream*> datagram_waiters_;
};

}  // namespace transport
