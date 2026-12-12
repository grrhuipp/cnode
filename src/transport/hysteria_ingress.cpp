#include "hysteria_ingress.hpp"
#include "hysteria_connection.hpp"
#include "common/allocator.hpp"
#include "common/awaitable_task_group.hpp"
#include "common/defaults.hpp"
#include "common/hash.hpp"
#include "common/ip_address.hpp"
#include "common/multi_buffer.hpp"
#include "common/session.hpp"
#include "infra/log.hpp"
#include "transport/datagram_socket.hpp"
#include "transport/link.hpp"
#include "transport/quic_listener.hpp"
#include "transport/timeout_scheduler.hpp"
#include "transport/tls_stream.hpp"
#include "transport/transport_security.hpp"
#include "transport/transport_stack.hpp"

#include <asio/as_tuple.hpp>
#include <asio/bind_cancellation_slot.hpp>
#include <asio/co_spawn.hpp>
#include <asio/post.hpp>
#include <asio/steady_timer.hpp>
#include <asio/this_coro.hpp>
#include <asio/use_awaitable.hpp>
#include <linux/filter.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <openssl/mem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace transport {

size_t WriteQuicRefusal(
    std::span<uint8_t> datagram, uint32_t version,
    std::span<const uint8_t> client_dcid, std::span<const uint8_t> client_scid) noexcept {
    // RFC 9000 §14.1 按整个 UDP 数据报计算最小长度，而非其中一个合包的长度。
    if (datagram.size() < 1200 || client_dcid.empty() ||
        client_dcid.size() > NGTCP2_MAX_CIDLEN || client_scid.size() > NGTCP2_MAX_CIDLEN) {
        return 0;
    }
    ngtcp2_cid dcid, scid;
    ngtcp2_cid_init(&dcid, client_scid.data(), client_scid.size());
    ngtcp2_cid_init(&scid, client_dcid.data(), client_dcid.size());
    ngtcp2_ssize written;
    if (version == NGTCP2_PROTO_VER_V1 || version == NGTCP2_PROTO_VER_V2) {
        written = ngtcp2_crypto_write_connection_close(
            datagram.data(), datagram.size(), version, &dcid, &scid,
            NGTCP2_CONNECTION_REFUSED, nullptr, 0);
    } else {
        // Draft-29 不具备当前版本的 Initial 密钥，按 RFC 9000 §6 返回版本协商。
        constexpr std::array versions{NGTCP2_PROTO_VER_V1, NGTCP2_PROTO_VER_V2};
        uint8_t unused = 0;
        RAND_bytes(&unused, 1);
        written = ngtcp2_pkt_write_version_negotiation(
            datagram.data(), datagram.size(), unused, dcid.data, dcid.datalen,
            scid.data, scid.datalen, versions.data(), versions.size());
    }
    if (written <= 0) {
        LOG_WARN("QUIC refusal encoding failed version={} error={}", version, written);
        return 0;
    }
    return static_cast<size_t>(written);
}

ConnectionId::ConnectionId(const ngtcp2_cid& cid) noexcept
    : ConnectionId(cid.data, cid.datalen) {}

namespace {
constexpr uint32_t kCidWorkerMask = 0x3ff;
constexpr uint32_t kServerCidMarker = 0xa55aac00;
static_assert(common::kMaxWorkers <= kCidWorkerMask + 1);
static_assert((kServerCidMarker & kCidWorkerMask) == 0);
} // namespace

void EncodeWorkerServerCid(ngtcp2_cid& cid, size_t length, uint32_t worker_id) noexcept {
    cid.datalen = length;
    if (length >= sizeof(uint32_t)) {
        const uint32_t prefix = kServerCidMarker | worker_id;
        cid.data[0] = static_cast<uint8_t>(prefix >> 24);
        cid.data[1] = static_cast<uint8_t>(prefix >> 16);
        cid.data[2] = static_cast<uint8_t>(prefix >> 8);
        cid.data[3] = static_cast<uint8_t>(prefix);
    }
}

bool AttachQuicReuseportBpf(int fd, uint32_t worker_count) noexcept {
    if (worker_count == 0 || worker_count > common::kMaxWorkers) return false;
    // Linux numbers UDP reuseport sockets in bind order. A return outside the
    // group delegates selection to the kernel's flow hash (reuseport(7)).
    // Bounds-check before loading: a failed classic BPF load returns index 0.
    std::array<sock_filter, 19> instructions{{
        {BPF_LD | BPF_W | BPF_LEN, 0, 0, 0},
        {BPF_JMP | BPF_JGE | BPF_K, 0, 16, 1 + kServerConnectionIdLength},
        {BPF_LD | BPF_B | BPF_ABS, 0, 0, 0},
        {BPF_JMP | BPF_JSET | BPF_K, 2, 0, 0x80}, // long header
        {BPF_LD | BPF_W | BPF_ABS, 0, 0, 1},
        {BPF_JMP | BPF_JA, 0, 0, 5}, // common prefix check
        {BPF_LD | BPF_W | BPF_LEN, 0, 0, 0},
        {BPF_JMP | BPF_JGE | BPF_K, 0, 10, 7 + kServerConnectionIdLength},
        {BPF_LD | BPF_B | BPF_ABS, 0, 0, 5},
        {BPF_JMP | BPF_JEQ | BPF_K, 0, 8, kServerConnectionIdLength},
        {BPF_LD | BPF_W | BPF_ABS, 0, 0, 6},
        {BPF_ST, 0, 0, 0},
        {BPF_ALU | BPF_AND | BPF_K, 0, 0, ~kCidWorkerMask},
        {BPF_JMP | BPF_JEQ | BPF_K, 0, 4, kServerCidMarker},
        {BPF_LD | BPF_W | BPF_MEM, 0, 0, 0},
        {BPF_ALU | BPF_AND | BPF_K, 0, 0, kCidWorkerMask},
        {BPF_JMP | BPF_JGE | BPF_K, 1, 0, worker_count},
        {BPF_RET | BPF_A, 0, 0, 0},
        {BPF_RET | BPF_K, 0, 0, UINT32_MAX},
    }};
    sock_fprog program{
        .len = static_cast<unsigned short>(instructions.size()),
        .filter = instructions.data(),
    };
    return ::setsockopt(fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF,
                        &program, sizeof(program)) == 0;
}

namespace {

// 同一 Worker 监听 socket 上所有连接共享的发送队列上限。队列满是瞬时拥塞而非
// 连接错误：写出方暂停，排空到一半后按登记顺序恢复（同 quic-go sendQueue）。
constexpr size_t kMaxQueuedSocketPackets = 1024;
constexpr size_t kResumeQueuedSocketPackets = kMaxQueuedSocketPackets / 2;
constexpr size_t kMaxConnections = 65536;
constexpr size_t kMaxGsoPayloadBytesV4 = 65507;
constexpr size_t kMaxGsoPayloadBytesV6 = 65527;
constexpr size_t kMaxGsoSegments = 45;

struct MiFreeDeleter {
    void operator()(uint8_t* ptr) const noexcept {
        mi_free(ptr);
    }
};

[[nodiscard]] bool SameSockaddr(const ngtcp2_addr& a, const ngtcp2_addr& b) noexcept {
    return a.addrlen == b.addrlen && a.addr && b.addr &&
           std::memcmp(a.addr, b.addr, a.addrlen) == 0;
}

[[nodiscard]] ngtcp2_addr MakeAddress(const udp::endpoint& endpoint) noexcept {
    return ngtcp2_addr{
        const_cast<sockaddr*>(endpoint.data()),
        static_cast<socklen_t>(endpoint.size())};
}

[[nodiscard]] std::optional<udp::endpoint> EndpointFromAddress(
    const ngtcp2_addr& address) {
    if (!address.addr) return std::nullopt;
    const auto family = address.addr->sa_family;
    const size_t expected = family == AF_INET ? sizeof(sockaddr_in)
        : family == AF_INET6 ? sizeof(sockaddr_in6) : 0;
    if (expected == 0 || address.addrlen != expected) return std::nullopt;
    udp::endpoint endpoint;
    std::memcpy(endpoint.data(), address.addr, expected);
    endpoint.resize(expected);
    return endpoint;
}

}  // namespace

struct HysteriaSocketState final {
    explicit HysteriaSocketState(net::io_context& io)
        : changed(io, 1) {}
    HysteriaIngress::SocketPtr socket;
    udp::endpoint local;
    udp::endpoint remote;
    struct Output {
        common::BufferGuard data;
        udp::endpoint remote;
        std::shared_ptr<HysteriaConnection> connection;
        bool terminal = false;
    };
    common::RingDeque<Output> output;
    // Connections paused by a full |output|; each resumes once it drains.
    // Registration requires a full queue, so SendLoop always reaches the
    // resume threshold afterwards and empties this list.
    std::vector<std::weak_ptr<HysteriaConnection>> blocked;
    common::SignalChannel changed;
    uint64_t receive_batch_now_ns = 0;
    bool gso_supported = true;
};

HysteriaConnection::HysteriaConnection(
    HysteriaIngress& listener,
    HysteriaSocketState& socket,
    const udp::endpoint& remote,
    const std::shared_ptr<const QuicCarrierHost>& host)
    : TimeoutEvent(listener.io)
    , listener_(&listener)
    , host_(host)
    , closed_signal_(listener.io.get_executor(), 1)
    , core_(std::in_place) {
    core_->default_socket = &socket;
    core_->local = socket.local;
    core_->remote = remote;
    InitializeBaseContext(remote);
}

net::io_context& HysteriaConnection::Reactor() const noexcept {
    return listener_->io;
}

std::shared_ptr<HysteriaConnection> HysteriaConnection::Create(
    HysteriaIngress& listener,
    HysteriaSocketState& socket,
    const udp::endpoint& remote,
    const ngtcp2_pkt_hd& header,
    const std::shared_ptr<const QuicCarrierHost>& host) {
    auto connection = std::shared_ptr<HysteriaConnection>(
        new HysteriaConnection(listener, socket, remote, host));
    if (!connection->Initialize(header)) return nullptr;
    try {
        listener.Associate(header.dcid, connection);
        listener.Associate(connection->core_->server_cid, connection);
        listener.sessions.emplace(connection.get(), connection);
        host->OnConnectionAccepted();
        connection->stats_open_ = true;
        listener.task_group_.Spawn([](std::shared_ptr<HysteriaConnection> conn) -> net::awaitable<void> {
            struct SessionGuard {
                std::shared_ptr<HysteriaConnection> conn;
                ~SessionGuard() noexcept {
                    auto* owner = conn->listener_;
                    conn->Close();
                    owner->sessions.erase(conn.get());
                    common::MaybeShrinkHashContainer(owner->sessions);
                }
            } guard{conn};
            try {
                co_await conn->Run();
            } catch (...) {
                if (!common::IsOperationCancelled(std::current_exception())) {
                    LOG_ERROR("Hysteria connection task failed worker={}", conn->listener_->worker_id);
                }
            }
        }(connection));
    } catch (...) {
        connection->Close();
        listener.sessions.erase(connection.get());
        common::MaybeShrinkHashContainer(listener.sessions);
        throw;
    }
    return connection;
}

void HysteriaConnection::Random(uint8_t* data, size_t length, const ngtcp2_rand_ctx*) {
    if (RAND_bytes(data, length) != 1) std::terminate();
}

int HysteriaConnection::NewConnectionId(ngtcp2_conn*, ngtcp2_cid* cid, uint8_t* token,
    size_t length, void* user_data) {
    auto& self = *static_cast<HysteriaConnection*>(user_data);
    if (RAND_bytes(cid->data, length) != 1) return NGTCP2_ERR_CALLBACK_FAILURE;
    EncodeWorkerServerCid(*cid, length, self.listener_->worker_id);
    if (RAND_bytes(token, NGTCP2_STATELESS_RESET_TOKENLEN) != 1)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    try { self.listener_->Associate(*cid, self.shared_from_this()); }
    catch (...) { return NGTCP2_ERR_CALLBACK_FAILURE; }
    return 0;
}

int HysteriaConnection::RemoveConnectionId(ngtcp2_conn*, const ngtcp2_cid* cid,
    void* user_data) {
    auto& self = *static_cast<HysteriaConnection*>(user_data);
    self.listener_->Dissociate(*cid);
    std::erase(self.connection_ids_, ConnectionId(*cid));
    return 0;
}

int HysteriaConnection::UpdateKey(ngtcp2_conn* conn, uint8_t* rx_secret,
    uint8_t* tx_secret, ngtcp2_crypto_aead_ctx* rx_ctx, uint8_t* rx_iv,
    ngtcp2_crypto_aead_ctx* tx_ctx, uint8_t* tx_iv,
    const uint8_t* current_rx, const uint8_t* current_tx, size_t secret_length,
    void*) {
    std::array<uint8_t, 64> rx_key{}, tx_key{};
    const int rc = ngtcp2_crypto_update_key(conn, rx_secret, tx_secret, rx_ctx,
        rx_key.data(), rx_iv, tx_ctx, tx_key.data(), tx_iv,
        current_rx, current_tx, secret_length);
    OPENSSL_cleanse(rx_key.data(), rx_key.size());
    OPENSSL_cleanse(tx_key.data(), tx_key.size());
    return rc;
}

int HysteriaConnection::ReceiveCryptoData(ngtcp2_conn* conn,
    ngtcp2_encryption_level level, uint64_t offset, const uint8_t* data,
    size_t datalen, void* user_data) {
    auto& self = *static_cast<HysteriaConnection*>(user_data);
    if (!self.core_ || !self.core_->ssl) {
        if (datalen == 0) return 0;
        ngtcp2_conn_set_tls_alert(conn, SSL_AD_UNEXPECTED_MESSAGE);
        return NGTCP2_ERR_CRYPTO;
    }
    return ngtcp2_crypto_recv_crypto_data_cb(
        conn, level, offset, data, datalen, user_data);
}

int HysteriaConnection::HandshakeCompleted(ngtcp2_conn* conn, void* user_data) {
    auto& self = *static_cast<HysteriaConnection*>(user_data);
    if (self.core_ && self.core_->ssl) {
        SSL_free(self.core_->ssl);
        self.core_->ssl = nullptr;
        ngtcp2_conn_set_tls_native_handle(conn, nullptr);
    }
    return 0;
}

int HysteriaConnection::ReceiveTxKey(ngtcp2_conn*, ngtcp2_encryption_level level,
    void* user_data) {
    auto& self = *static_cast<HysteriaConnection*>(user_data);
    return level == NGTCP2_ENCRYPTION_LEVEL_1RTT &&
           self.host_->Settings().version == HysteriaVersion::V2 && !self.SetupHttp3()
        ? NGTCP2_ERR_CALLBACK_FAILURE : 0;
}

int HysteriaConnection::ReceiveDatagram(ngtcp2_conn*, uint32_t flags,
    const uint8_t* data, size_t length, void* user_data) {
    auto& self = *static_cast<HysteriaConnection*>(user_data);
    if ((flags & NGTCP2_DATAGRAM_FLAG_0RTT) || !self.authenticated_)
        return 0;
    auto message = ParseUdpMessage(self.host_->Settings().version, {data, length});
    if (message) self.ProcessUdpMessage(*message);
    return 0;
}

void HysteriaConnection::InitializeBaseContext(const udp::endpoint& remote) {
    base_context_ = std::make_shared<common::Context>();
    base_context_->conn_id = common::NewID(listener_->worker_id);
    base_context_->worker_id = listener_->worker_id;
    host_->PopulateInboundContext(*base_context_);
    const auto& local = core_->local;
    if (!local.address().is_unspecified()) {
        base_context_->inbound.local_endpoint =
            tcp::endpoint(common::NormalizeAddress(local.address()), local.port());
    }
    const auto source = common::NormalizeAddress(remote.address());
    base_context_->inbound.source_addr = source;
    base_context_->inbound.source_ip = common::AddressText(source).View();
    base_context_->inbound.source_port = remote.port();
}

bool HysteriaConnection::Initialize(const ngtcp2_pkt_hd& header) {
    core_->server_cid.datalen = kServerConnectionIdLength;
    if (RAND_bytes(core_->server_cid.data, core_->server_cid.datalen) != 1)
        return false;
    EncodeWorkerServerCid(core_->server_cid, kServerConnectionIdLength, listener_->worker_id);
    ngtcp2_callbacks callbacks{};
    callbacks.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
    callbacks.recv_crypto_data = &ReceiveCryptoData;
    callbacks.handshake_completed = &HandshakeCompleted;
    callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
    callbacks.recv_stream_data = &ReceiveStreamData;
    callbacks.acked_stream_data_offset = &AckStreamData;
    callbacks.stream_open = &OpenStream;
    callbacks.stream_close = &CloseStream;
    callbacks.rand = &Random;
    callbacks.get_new_connection_id = &NewConnectionId;
    callbacks.remove_connection_id = &RemoveConnectionId;
    callbacks.update_key = &UpdateKey;
    callbacks.stream_reset = &ResetStream;
    callbacks.extend_max_remote_streams_bidi = &ExtendMaxStreams;
    callbacks.extend_max_stream_data = &ExtendMaxStreamData;
    callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
    callbacks.stream_stop_sending = &StopSending;
    callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    callbacks.recv_tx_key = &ReceiveTxKey;
    callbacks.recv_datagram = &ReceiveDatagram;
    callbacks.path_validation = &PathValidated;

    ngtcp2_settings quic_settings;
    ngtcp2_settings_default(&quic_settings);
    core_->last_ts = HysteriaTimestamp();
    quic_settings.initial_ts = core_->last_ts;
    quic_settings.cc_algo = NGTCP2_CC_ALGO_BBR;
    quic_settings.max_tx_udp_payload_size = kHysteriaMaxTxUdpPayloadSize;
    quic_settings.max_stream_window = kHysteriaMaxStreamData;
    quic_settings.handshake_timeout =
        static_cast<ngtcp2_duration>(host_->HandshakeTimeout().count()) * NGTCP2_SECONDS;

    ngtcp2_transport_params parameters;
    ngtcp2_transport_params_default(&parameters);
    parameters.max_udp_payload_size = kHysteriaMaxQuicRxPacketBytes;
    parameters.initial_max_stream_data_bidi_local = kHysteriaMaxStreamData;
    parameters.initial_max_stream_data_bidi_remote = kHysteriaMaxStreamData;
    parameters.initial_max_stream_data_uni = kHysteriaMaxStreamData;
    parameters.initial_max_data = kHysteriaMaxConnectionData;
    parameters.initial_max_streams_bidi = kHysteriaMaxStreams;
    parameters.initial_max_streams_uni = 16;
    parameters.max_idle_timeout =
        static_cast<ngtcp2_duration>(host_->IdleTimeout().count()) * NGTCP2_SECONDS;
    // RFC 9221 §3/§5：V1 客户端仅按对端通告值分片；放不进路径 MTU
    // 的帧会卡住 quic-go 的发送队列。V2 可按路径分片，沿用推荐值。
    parameters.max_datagram_frame_size = host_->Settings().version == HysteriaVersion::V1
        ? kHysteriaUdpFrameBudget : 65535;
    parameters.active_connection_id_limit = 4;
    parameters.original_dcid_present = 1;
    parameters.original_dcid = header.dcid;

    auto local = MakeAddress(core_->local);
    auto remote = MakeAddress(core_->remote);
    ngtcp2_path path{local, remote, &core_->path_binding};
    if (ngtcp2_conn_server_new(
            &core_->quic, &header.scid, &core_->server_cid, &path,
            header.version, &callbacks, &quic_settings, &parameters,
            nullptr, this) != 0)
        return false;

    core_->conn_ref = {&GetConn, this};
    auto* tls = host_->ServerSslContext().AcquireNative();
    if (!tls) return false;
    core_->ssl = SSL_new(tls);
    if (!core_->ssl) return false;
    SSL_set_shed_handshake_config(core_->ssl, 1);
    SSL_set_app_data(core_->ssl, &core_->conn_ref);
    SSL_set_accept_state(core_->ssl);
    ngtcp2_conn_set_tls_native_handle(core_->quic, core_->ssl);
    return true;
}

void HysteriaConnection::SpawnOwned(net::awaitable<void> task) {
    tasks_->Spawn([](std::shared_ptr<HysteriaConnection> owner, net::awaitable<void> request)
        -> net::awaitable<void> {
        try { co_await std::move(request); }
        catch (const std::exception& error) {
            if (!owner->closed_)
                LOG_CONN_DEBUG(*owner->base_context_, "Hysteria request ended > {}", error.what());
        } catch (...) {
            if (!owner->closed_)
                LOG_CONN_DEBUG(*owner->base_context_, "Hysteria request ended > unknown failure");
        }
    }(shared_from_this(), std::move(task)));
}

net::awaitable<void> HysteriaConnection::Run() {
    std::exception_ptr failure;
    struct PhysicalConnectionScope {
        const QuicCarrierHost& host;
        explicit PhysicalConnectionScope(const QuicCarrierHost& value) noexcept : host(value) {
            host.OnPhysicalConnectionOpened();
        }
        ~PhysicalConnectionScope() noexcept {
            host.OnPhysicalConnectionClosed();
        }
    } physical(*host_);
    try {
        co_await common::RunAwaitableTaskGroup(Reactor().get_executor(), [&](common::AwaitableTaskGroup& tasks) {
            tasks_ = &tasks;
            tasks.Spawn(WaitClosed());
            tasks.Spawn(ReservePhysicalAdmission());
        });
    } catch (...) { failure = std::current_exception(); }
    Close();
    tasks_ = nullptr;
    core_.reset();
    if (failure) std::rethrow_exception(failure);
}

net::awaitable<void> HysteriaConnection::WaitClosed() {
    if (!closed_) {
        auto [error] = co_await closed_signal_.async_receive(
            net::as_tuple(net::use_awaitable));
        (void)error;
    }
    Close();
    if (tasks_) tasks_->Cancel();
}

HysteriaSocketState* HysteriaConnection::OutputSocket(const ngtcp2_path& path) const noexcept {
    if (path.user_data != &core_->path_binding) return nullptr;
    auto local = EndpointFromAddress(path.local);
    return local ? listener_->Resolve(*local) : nullptr;
}

void HysteriaConnection::PublishExpiry(ngtcp2_tstamp now) noexcept {
    if (closed_) return;
    const auto deadline = Expiry();
    if (deadline == std::numeric_limits<ngtcp2_tstamp>::max()) {
        if (Valid()) TimeoutEvent::Cancel();
        scheduled_expiry_ = std::numeric_limits<ngtcp2_tstamp>::max();
        return;
    }
    // A due timer only asks to write; while the socket queue is full that
    // would spin. The socket's resume runs the expired timers instead.
    if (output_wait_ && deadline <= now) {
        if (Valid()) TimeoutEvent::Cancel();
        scheduled_expiry_ = std::numeric_limits<ngtcp2_tstamp>::max();
        return;
    }
    if (Valid() && deadline == scheduled_expiry_) return;
    const auto effective = deadline > now ? deadline : now;
    try {
        if (!ScheduleAt(HysteriaTimePointFromTimestamp(effective))) {
            Close();
            return;
        }
        scheduled_expiry_ = deadline;
    } catch (...) {
        Close();
    }
}

void HysteriaConnection::OnTimeout() {
    // 到期回调可能关闭连接，整个回调期间固定其寿命。
    scheduled_expiry_ = std::numeric_limits<ngtcp2_tstamp>::max();
    auto keep_alive = shared_from_this();
    try {
        OnExpiry();
    } catch (...) {
        const auto reason = transport::ClassifyFailure(
            std::current_exception(), common::ErrorCode::INTERNAL);
        Close();
        host_->OnError();
        try {
            LOG_ERROR("Hysteria expiry failed worker={} > {}",
                      listener_->worker_id, common::ErrorCodeToString(reason));
        } catch (...) {}
    }
}

int HysteriaConnection::PathValidated(ngtcp2_conn*, uint32_t,
    const ngtcp2_path* path, const ngtcp2_path*,
    ngtcp2_path_validation_result result, void* user_data) {
    auto& self = *static_cast<HysteriaConnection*>(user_data);
    if (result != NGTCP2_PATH_VALIDATION_RESULT_SUCCESS || !path) return 0;
    auto local = EndpointFromAddress(path->local);
    auto remote = EndpointFromAddress(path->remote);
    if (local && remote) {
        self.core_->local = *local;
        self.core_->remote = *remote;
        self.core_->default_socket = self.listener_->Resolve(*local);
        self.gso_supported_ = true;
        try {
            LOG_CONN_DEBUG(*self.base_context_,
                "QUIC path validated worker={} remote={}:{} path_evidence=challenge",
                self.listener_->worker_id,
                common::AddressText(remote->address()).View(), remote->port());
        } catch (...) {}
    }
    return 0;
}

void HysteriaConnection::Feed(HysteriaSocketState& socket, const udp::endpoint& remote,
                      std::span<const uint8_t> packet, ngtcp2_tstamp now, bool defer_flush) {
    if (!core_ || closed_) return;
    now = SyncTimestamp(now);
    auto local_addr = MakeAddress(socket.local);
    auto remote_addr = MakeAddress(remote);
    ngtcp2_path path{local_addr, remote_addr, &core_->path_binding};
    ngtcp2_pkt_info packet_info{};
    const bool foreign_path = (&socket != core_->default_socket && socket.local != core_->local) ||
                              remote != core_->remote;
    uint64_t packets_received = 0;
    if (foreign_path) {
        ngtcp2_conn_info info{};
        ngtcp2_conn_get_conn_info(core_->quic, &info);
        packets_received = info.pkt_recv;
    }
    in_ngtcp2_callback_ = true;
    const int result = ngtcp2_conn_read_pkt(
        core_->quic, &path, &packet_info, packet.data(), packet.size(), now);
    in_ngtcp2_callback_ = false;
    if (result != 0) {
        if (result != NGTCP2_ERR_DRAINING && result != NGTCP2_ERR_IDLE_CLOSE)
            host_->OnError();
        Close();
        return;
    }
    if (foreign_path) {
        ngtcp2_conn_info info{};
        ngtcp2_conn_get_conn_info(core_->quic, &info);
        if (info.pkt_recv == packets_received) {
            try {
                LOG_DEBUG("QUIC path packet rejected receiving_worker={} remote={}:{} reason=no-path-evidence",
                    listener_->worker_id, common::AddressText(remote.address()).View(), remote.port());
            } catch (...) {}
            return;
        }
        const auto* selected = ngtcp2_conn_get_path(core_->quic);
        auto selected_local = EndpointFromAddress(selected->local);
        auto selected_remote = EndpointFromAddress(selected->remote);
        if (selected_local && selected_remote &&
            (*selected_local != core_->local || *selected_remote != core_->remote)) {
            core_->local = *selected_local;
            core_->remote = *selected_remote;
            core_->default_socket = (*selected_local == socket.local)
                ? &socket : listener_->Resolve(*selected_local);
            gso_supported_ = true;
            try {
                LOG_CONN_DEBUG(*base_context_,
                    "QUIC path updated worker={} remote={}:{} path_evidence=reused",
                    listener_->worker_id,
                    common::AddressText(selected_remote->address()).View(),
                    selected_remote->port());
            } catch (...) {}
        }
    }
    if (defer_flush) listener_->QueueFlush(*this);
    else Flush(now);
}

void HysteriaConnection::OnExpiry() {
    if (!core_ || closed_) return;
    const auto now = SyncTimestamp(HysteriaTimestamp());
    if (fragment_expiry_ <= now) ExpireUdpFragments(now);
    if (ngtcp2_conn_get_expiry(core_->quic) > now) {
        PublishExpiry(now);
        return;
    }
    in_ngtcp2_callback_ = true;
    const int result = ngtcp2_conn_handle_expiry(core_->quic, now);
    in_ngtcp2_callback_ = false;
    if (result != 0) {
        Close();
        return;
    }
    Flush(now);
}

void HysteriaConnection::ResumeOutput() {
    if (!core_ || closed_) return;
    const auto now = SyncTimestamp(HysteriaTimestamp());
    if (ngtcp2_conn_get_expiry(core_->quic) <= now) {
        OnExpiry();
        return;
    }
    Flush(now);
}

void HysteriaConnection::ScheduleStreamOutput(StreamRecord& stream) noexcept {
    if (stream.output_next != nullptr || !stream.state->Open() || stream.flow_blocked ||
        (stream.output_index == stream.output.size() && !stream.fin_pending))
        return;
    if (!core_->next_output_stream) {
        stream.output_previous = &stream;
        stream.output_next = &stream;
        core_->next_output_stream = &stream;
        return;
    }
    auto* head = core_->next_output_stream;
    auto* tail = head->output_previous;
    stream.output_previous = tail;
    stream.output_next = head;
    tail->output_next = &stream;
    head->output_previous = &stream;
}

void HysteriaConnection::UnscheduleStreamOutput(StreamRecord& stream) noexcept {
    if (!stream.output_next) return;
    if (stream.output_next == &stream) {
        core_->next_output_stream = nullptr;
    } else {
        stream.output_previous->output_next = stream.output_next;
        stream.output_next->output_previous = stream.output_previous;
        if (core_->next_output_stream == &stream)
            core_->next_output_stream = stream.output_next;
    }
    stream.output_previous = nullptr;
    stream.output_next = nullptr;
}

void HysteriaConnection::WakeConnectionOutputWaiters() noexcept {
    if (!core_ || closed_ || core_->output_waiters.empty() ||
        core_->total_queued_output_bytes >= kHysteriaMaxConnectionOutputBytes) {
        return;
    }
    size_t available = kHysteriaMaxConnectionOutputBytes - core_->total_queued_output_bytes;
    while (!core_->output_waiters.empty()) {
        const int64_t id = core_->output_waiters.front();
        auto it = core_->streams.find(id);
        if (it == core_->streams.end() || it->second.pending_output_bytes == 0) {
            core_->output_waiters.pop_front();
            continue;
        }
        const size_t need = it->second.pending_output_bytes;
        if (need > available && core_->total_queued_output_bytes > 0) {
            break;
        }
        core_->output_waiters.pop_front();
        it->second.pending_output_bytes = 0;
        available -= std::min(available, need);
        it->second.state->NotifyWritable();
    }
}

std::shared_ptr<QuicStreamState> HysteriaConnection::QueueStreamOutput(
    int64_t stream_id, common::MultiBuffer& payload) {
    if (!core_ || closed_)
        throw transport::LinkError(common::ErrorCode::CONNECTION_CLOSED);
    auto it = core_->streams.find(stream_id);
    if (it == core_->streams.end())
        throw transport::LinkError(common::ErrorCode::CONNECTION_CLOSED);
    auto& stream = it->second;
    stream.state->CheckWriteOpen();
    const size_t bytes = payload.byte_size();
    if (bytes > kHysteriaMaxStreamOutputBytes)
        throw transport::LinkError(common::ErrorCode::RESOURCE_EXHAUSTED);
    if (stream.queued_bytes > kHysteriaMaxStreamOutputBytes - bytes) return stream.state;
    if (bytes > 0 && stream.queued_bytes > 0 &&
        core_->total_queued_output_bytes > kHysteriaMaxConnectionOutputBytes - bytes) {
        const bool already_waiting = stream.pending_output_bytes != 0;
        stream.pending_output_bytes = static_cast<uint32_t>(bytes);
        if (!already_waiting) {
            core_->output_waiters.push_back(stream_id);
        }
        return stream.state;
    }
    stream.pending_output_bytes = 0;
    if (bytes != 0) {
        stream.output.push_back(std::move(payload));
        stream.unsent_stream_bytes += bytes;
        core_->unsent_stream_bytes += bytes;
        core_->total_queued_output_bytes += bytes;
    }
    stream.queued_bytes += bytes;
    ScheduleStreamOutput(stream);
    if (core_->unsent_stream_bytes >= kHysteriaImmediateFlushThresholdBytes) {
        FlushOrClose(HysteriaTimestamp());
        if (closed_) throw transport::LinkError(common::ErrorCode::CONNECTION_CLOSED);
    } else {
        listener_->ScheduleFlush(*this);
    }
    return nullptr;
}

void HysteriaConnection::ConsumeStream(int64_t stream_id, size_t bytes) noexcept {
    if (!core_ || closed_) return;
    ngtcp2_conn_extend_max_stream_offset(core_->quic, stream_id, bytes);
    ngtcp2_conn_extend_max_offset(core_->quic, bytes);
    listener_->ScheduleFlush(*this);
}

void HysteriaConnection::ShutdownStreamWrite(int64_t stream_id) noexcept {
    if (!core_ || closed_) return;
    auto it = core_->streams.find(stream_id);
    if (it == core_->streams.end()) return;
    it->second.fin_pending = true;
    ScheduleStreamOutput(it->second);
    listener_->ScheduleFlush(*this);
}

void HysteriaConnection::CancelStream(int64_t stream_id) noexcept {
    if (!core_ || closed_) return;
    std::shared_ptr<QuicStreamState> state;
    uint32_t v1_udp_session_id = 0;
    {
        auto it = core_->streams.find(stream_id);
        if (it != core_->streams.end()) {
            UnscheduleStreamOutput(it->second);
            core_->unsent_stream_bytes -=
                std::exchange(it->second.unsent_stream_bytes, 0);
            core_->total_queued_output_bytes -= std::min(
                core_->total_queued_output_bytes,
                std::exchange(it->second.queued_bytes, 0));
            it->second.pending_output_bytes = 0;
            v1_udp_session_id = std::exchange(it->second.v1_udp_session_id, 0);
            state = it->second.state;
        }
    }
    if (v1_udp_session_id != 0) CloseUdpSession(v1_udp_session_id);
    if (state) state->RemoteReset();
    WakeConnectionOutputWaiters();
    if (closed_) return;
    ngtcp2_conn_shutdown_stream(core_->quic, 0, stream_id, 0);
    listener_->ScheduleFlush(*this);
}

int HysteriaConnection::AckStreamData(ngtcp2_conn*, int64_t stream_id, uint64_t,
    uint64_t length, void* user_data, void*) {
    auto& self = *static_cast<HysteriaConnection*>(user_data);
    if (self.core_->http &&
        (!ngtcp2_is_bidi_stream(stream_id) ||
         (!self.core_->h3_requests.empty() && self.core_->h3_requests.contains(stream_id))))
        return nghttp3_conn_add_ack_offset(
            self.core_->http, stream_id, length) == 0
            ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
    auto it = self.core_->streams.find(stream_id);
    if (it == self.core_->streams.end() || length == 0) return 0;
    auto& stream = it->second;
    // ngtcp2 reports the newly acknowledged contiguous prefix, even when wire
    // ACKs arrive out of order (ngtcp2_callbacks::acked_stream_data_offset).
    size_t released = static_cast<size_t>(length);
    const size_t stream_released = std::min(stream.queued_bytes, released);
    stream.queued_bytes -= stream_released;
    self.core_->total_queued_output_bytes -=
        std::min(self.core_->total_queued_output_bytes, stream_released);
    while (released != 0 && !stream.output.empty()) {
        const size_t dropped =
            stream.output.front().DropPrefixBytes(released);
        released -= dropped;
        if (stream.output_index == 0)
            stream.output_offset -= static_cast<uint32_t>(
                std::min<size_t>(stream.output_offset, dropped));
        if (stream.output.front().empty()) {
            stream.output.pop_front();
            if (stream.output_index != 0) --stream.output_index;
        }
        if (dropped == 0) break;
    }
    if (stream.pending_output_bytes == 0 || stream.queued_bytes == 0) {
        stream.pending_output_bytes = 0;
        stream.state->NotifyWritable();
    }
    if (!self.core_->output_waiters.empty()) {
        self.core_->wake_output_waiters = true;
    }
    return 0;
}

int HysteriaConnection::OpenStream(ngtcp2_conn*, int64_t stream_id, void* user_data) {
    auto& self = *static_cast<HysteriaConnection*>(user_data);
    if (!ngtcp2_is_bidi_stream(stream_id)) return 0;
    auto state = std::make_shared<QuicStreamState>(
        self.Reactor(), stream_id, self.weak_from_this());
    auto [it, inserted] = self.core_->streams.try_emplace(
        stream_id, stream_id, std::move(state));
    if (!inserted) return NGTCP2_ERR_CALLBACK_FAILURE;
    const auto version = self.host_->Settings().version;
    if (version == HysteriaVersion::V1 && stream_id == 0) {
        self.SpawnOwned(self.RunV1Control(stream_id));
    } else if (version == HysteriaVersion::V2 && !self.authenticated_) {
        self.core_->h3_requests.try_emplace(stream_id);
    } else {
        it->second.raw = true;
        if (self.authenticated_) self.StartRawStream(stream_id, it->second);
    }
    return 0;
}

int HysteriaConnection::CloseStream(ngtcp2_conn* conn, uint32_t flags, int64_t stream_id,
    uint64_t app_error_code, void* user_data, void*) {
    auto& self = *static_cast<HysteriaConnection*>(user_data);
    auto h3_it = self.core_->h3_requests.empty()
        ? self.core_->h3_requests.end()
        : self.core_->h3_requests.find(stream_id);
    if (self.core_->http &&
        (!ngtcp2_is_bidi_stream(stream_id) ||
         h3_it != self.core_->h3_requests.end())) {
        const int result = nghttp3_conn_close_stream(
            self.core_->http, stream_id, app_error_code);
        if (result != 0 && result != NGHTTP3_ERR_STREAM_NOT_FOUND)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        self.http_write_pending_ = true;
    }
    std::shared_ptr<QuicStreamState> state;
    uint32_t v1_udp_session_id = 0;
    if (auto it = self.core_->streams.find(stream_id);
        it != self.core_->streams.end()) {
        self.UnscheduleStreamOutput(it->second);
        self.core_->unsent_stream_bytes -=
            std::exchange(it->second.unsent_stream_bytes, 0);
        self.core_->total_queued_output_bytes -=
            std::min(self.core_->total_queued_output_bytes, it->second.queued_bytes);
        v1_udp_session_id = it->second.v1_udp_session_id;
        state = std::move(it->second.state);
        self.core_->streams.erase(it);
        common::MaybeShrinkHashContainer(self.core_->streams, 8);
    }
    if (v1_udp_session_id != 0) {
        self.CloseUdpSession(v1_udp_session_id);
    }
    if (h3_it != self.core_->h3_requests.end()) {
        self.core_->h3_requests.erase(h3_it);
        common::MaybeShrinkHashContainer(self.core_->h3_requests, 8);
    }
    if (state) {
        if (conn != nullptr &&
            (flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET) == 0) {
            state->OnStreamClosed();
        } else {
            state->RemoteReset();
        }
    }
    self.WakeConnectionOutputWaiters();
    if (conn && ngtcp2_is_bidi_stream(stream_id) &&
        !ngtcp2_conn_is_local_stream(conn, stream_id))
        ngtcp2_conn_extend_max_streams_bidi(conn, 1);
    return 0;
}

int HysteriaConnection::ResetStream(ngtcp2_conn*, int64_t stream_id, uint64_t,
    uint64_t, void* user_data, void*) {
    // RESET_STREAM is not stream_close: ngtcp2 may still borrow output for
    // the opposite direction until its actual close callback.
    auto& self = *static_cast<HysteriaConnection*>(user_data);
    if (self.core_->http &&
        (!ngtcp2_is_bidi_stream(stream_id) ||
         (!self.core_->h3_requests.empty() && self.core_->h3_requests.contains(stream_id)))) {
        self.http_write_pending_ = true;
        return nghttp3_conn_shutdown_stream_read(self.core_->http, stream_id) == 0
            ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
    }
    self.CancelStream(stream_id);
    return 0;
}

int HysteriaConnection::StopSending(ngtcp2_conn*, int64_t stream_id, uint64_t,
    void* user_data, void*) {
    // This callback reports local read shutdown, not a peer STOP_SENDING.
    auto& self = *static_cast<HysteriaConnection*>(user_data);
    if (self.core_->http &&
        (!ngtcp2_is_bidi_stream(stream_id) ||
         (!self.core_->h3_requests.empty() && self.core_->h3_requests.contains(stream_id)))) {
        self.http_write_pending_ = true;
        return nghttp3_conn_shutdown_stream_read(self.core_->http, stream_id) == 0
            ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
    }
    self.CancelStream(stream_id);
    return 0;
}

void HysteriaConnection::Flush() {
    Flush(HysteriaTimestamp());
}

void HysteriaConnection::FlushOrClose(ngtcp2_tstamp now) noexcept {
    try {
        Flush(now);
    } catch (...) {
        Close();
        host_->OnError();
    }
}

void HysteriaConnection::Flush(ngtcp2_tstamp now) {
    if (!core_ || closed_ || in_ngtcp2_callback_) return;
    if (core_->wake_output_waiters) {
        core_->wake_output_waiters = false;
        WakeConnectionOutputWaiters();
    }
    now = SyncTimestamp(now);
    // ngtcp2 can retire streams while encoding packets as well as receiving
    // them. Credit and cancellation callbacks must not start a nested write.
    in_ngtcp2_callback_ = true;
    struct RefreshExpiry {
        HysteriaConnection& connection;
        ngtcp2_tstamp now;
        bool wrote_packets = false;
        ~RefreshExpiry() {
            if (connection.core_ && connection.core_->quic) {
                if (wrote_packets) {
                    ngtcp2_conn_update_pkt_tx_time(connection.core_->quic, now);
                }
                connection.in_ngtcp2_callback_ = false;
                connection.PublishExpiry(now);
            } else {
                connection.in_ngtcp2_callback_ = false;
            }
        }
    } refresh{*this, now};

    const size_t max_pkt_len = std::clamp<size_t>(
        ngtcp2_conn_get_max_tx_udp_payload_size2(core_->quic),
        NGTCP2_MAX_UDP_PAYLOAD_SIZE, kHysteriaMaxTxUdpPayloadSize);
    const size_t packet_limit = std::clamp<size_t>(
        ngtcp2_conn_get_send_quantum2(core_->quic) / max_pkt_len, 1, 64);
    // Every nonfatal write error removes one app/HTTP candidate until a
    // credit event. Include HTTP/3's three local unidirectional streams,
    // so exhausting blocked candidates still reaches a transport-only write.
    const size_t attempt_limit = packet_limit + core_->streams.size() +
        core_->h3_requests.size() + 3;
    const auto local = MakeAddress(core_->local);
    const auto remote = MakeAddress(core_->remote);
    // Room is checked before ngtcp2 builds each packet: a packet it built is
    // already counted in flight, so pausing beats dropping it.
    auto* default_socket =
        (core_->default_socket && core_->default_socket->socket &&
         core_->default_socket->socket->is_open())
            ? core_->default_socket
            : listener_->Resolve(core_->local);
    core_->default_socket = default_socket;

    const uint64_t cwnd_left = ngtcp2_conn_get_cwnd_left2(core_->quic);
    const size_t cwnd_packets = cwnd_left == 0 ? 1
        : static_cast<size_t>(std::min<uint64_t>(1 + (cwnd_left - 1) / max_pkt_len, packet_limit));
    const size_t queued_budget =
        (default_socket && default_socket->output.size() < kMaxQueuedSocketPackets)
            ? (kMaxQueuedSocketPackets - default_socket->output.size()) : 0;
    const bool multi_packet_expected =
        core_->unsent_stream_bytes > max_pkt_len - 64 ||
        core_->datagrams.size() > 1 ||
        (core_->http && http_write_pending_);
    const size_t max_gso_total = core_->local.address().is_v6()
        ? kMaxGsoPayloadBytesV6 : kMaxGsoPayloadBytesV4;
    const size_t max_batch_segments = std::min<size_t>({
        packet_limit, cwnd_packets, kMaxGsoSegments,
        max_gso_total / max_pkt_len, queued_budget});
    const bool want_gso = gso_supported_ && max_batch_segments > 1 && default_socket &&
        default_socket->output.empty() && default_socket->gso_supported &&
        multi_packet_expected;
    std::unique_ptr<uint8_t, MiFreeDeleter> gso_storage;
    if (want_gso) {
        gso_storage.reset(static_cast<uint8_t*>(
            common::TryAllocateProcessRaw(max_batch_segments * max_pkt_len, 64)));
    }
    uint8_t* batch_buf = gso_storage.get();
    std::array<uint8_t, kHysteriaMaxTxUdpPayloadSize> single_packet;

    HysteriaSocketState* batch_socket = nullptr;
    udp::endpoint batch_remote;
    bool batch_is_default_remote = false;
    size_t batch_bytes = 0;
    size_t batch_segments = 0;
    uint16_t batch_gso_size = 0;

    const auto submit_batch = [&]() -> HysteriaIngress::SocketOutput {
        if (batch_segments == 0) return HysteriaIngress::SocketOutput::Accepted;
        HysteriaSocketState* submitted = batch_socket;
        const udp::endpoint& target_remote =
            batch_is_default_remote ? core_->remote : batch_remote;
        const auto res = batch_segments == 1
            ? listener_->Queue(*submitted, {batch_buf, batch_bytes}, target_remote, *this)
            : listener_->QueueGso(*submitted, {batch_buf, batch_bytes},
                                  batch_gso_size, target_remote, *this);
        batch_socket = nullptr;
        batch_is_default_remote = false;
        batch_bytes = 0;
        batch_segments = 0;
        batch_gso_size = 0;
        if ((submitted && (!submitted->output.empty() || !submitted->gso_supported)) ||
            (default_socket && (!default_socket->output.empty() || !default_socket->gso_supported)) ||
            !gso_supported_) {
            batch_buf = nullptr;
        }
        return res;
    };

    const auto resolve_tx_target = [&](const ngtcp2_path& write_path,
                                       bool& is_default_remote,
                                       udp::endpoint& alt_remote) noexcept -> HysteriaSocketState* {
        HysteriaSocketState* out_socket =
            (default_socket && SameSockaddr(write_path.local, local))
                ? default_socket
                : OutputSocket(write_path);
        if (!out_socket) return nullptr;
        if (SameSockaddr(write_path.remote, remote)) {
            is_default_remote = true;
            return out_socket;
        }
        auto ep = EndpointFromAddress(write_path.remote);
        if (!ep) return nullptr;
        is_default_remote = false;
        alt_remote = *ep;
        return out_socket;
    };
    const auto finish_batch = [&]() {
        if (batch_segments != 0 && !closed_) {
            if (submit_batch() == HysteriaIngress::SocketOutput::Closed) Close();
        }
    };
    const auto queue_written_packet = [&](const ngtcp2_path& write_path,
                                          uint8_t* pkt_ptr, size_t pkt_len) -> bool {
        refresh.wrote_packets = true;
        bool is_default_remote = false;
        udp::endpoint alt_remote;
        auto* output_socket = resolve_tx_target(write_path, is_default_remote, alt_remote);
        if (!output_socket) {
            (void)submit_batch();
            Close();
            return false;
        }
        const udp::endpoint& target_remote = is_default_remote ? core_->remote : alt_remote;
        if (!batch_buf) {
            const auto queued = listener_->Queue(
                *output_socket, {pkt_ptr, pkt_len}, target_remote, *this);
            if (queued == HysteriaIngress::SocketOutput::Closed) {
                Close();
                return false;
            }
            return queued != HysteriaIngress::SocketOutput::Full;
        }
        if (batch_segments == 0) {
            batch_socket = output_socket;
            batch_is_default_remote = is_default_remote;
            if (!is_default_remote) batch_remote = alt_remote;
            batch_gso_size = static_cast<uint16_t>(pkt_len);
            batch_bytes = pkt_len;
            batch_segments = 1;
            if (batch_segments >= max_batch_segments) {
                const auto res = submit_batch();
                if (res == HysteriaIngress::SocketOutput::Closed) {
                    Close();
                    return false;
                }
                if (res == HysteriaIngress::SocketOutput::Full) return false;
            }
            return true;
        }
        const bool same_remote =
            (is_default_remote && batch_is_default_remote) ||
            (!is_default_remote && !batch_is_default_remote && alt_remote == batch_remote);
        if (output_socket == batch_socket && same_remote &&
            pkt_len <= batch_gso_size && batch_bytes + pkt_len <= max_gso_total) {
            batch_bytes += pkt_len;
            ++batch_segments;
            if (pkt_len < batch_gso_size || batch_segments >= max_batch_segments) {
                const auto res = submit_batch();
                if (res == HysteriaIngress::SocketOutput::Closed) {
                    Close();
                    return false;
                }
                if (res == HysteriaIngress::SocketOutput::Full) return false;
            }
            return true;
        }
        const auto prev_res = submit_batch();
        if (prev_res == HysteriaIngress::SocketOutput::Closed) {
            Close();
            return false;
        }
        if (prev_res == HysteriaIngress::SocketOutput::Full || !batch_buf) {
            const auto tail_res = listener_->Queue(
                *output_socket, {pkt_ptr, pkt_len}, target_remote, *this);
            if (tail_res == HysteriaIngress::SocketOutput::Closed) {
                Close();
                return false;
            }
            if (prev_res == HysteriaIngress::SocketOutput::Full ||
                tail_res == HysteriaIngress::SocketOutput::Full) {
                return false;
            }
            return true;
        }
        std::memmove(batch_buf, pkt_ptr, pkt_len);
        batch_socket = output_socket;
        batch_is_default_remote = is_default_remote;
        if (!is_default_remote) batch_remote = alt_remote;
        batch_gso_size = static_cast<uint16_t>(pkt_len);
        batch_bytes = pkt_len;
        batch_segments = 1;
        return true;
    };

    size_t packets = 0;
    for (size_t attempt = 0;
         attempt < attempt_limit && packets < packet_limit; ++attempt) {
        if (default_socket &&
            default_socket->output.size() + batch_segments >= kMaxQueuedSocketPackets) {
            finish_batch();
            if (closed_ || listener_->AwaitSocketRoom(*default_socket, *this)) return;
        } else if (default_socket && listener_->AwaitSocketRoom(*default_socket, *this)) {
            finish_batch();
            return;
        }
        int64_t stream_id = -1;
        int fin = 0;
        std::array<ngtcp2_vec, 16> vectors{};
        size_t vector_count = 0;
        bool http_data = false;
        std::array<nghttp3_vec, 16> http_vectors{};
        if (core_->http && http_write_pending_) {
            const auto count = nghttp3_conn_writev_stream(
                core_->http, &stream_id, &fin,
                http_vectors.data(), http_vectors.size());
            if (count < 0) {
                Close();
                return;
            }
            vector_count = static_cast<size_t>(count);
            for (size_t i = 0; i < vector_count; ++i)
                vectors[i] = {http_vectors[i].base, http_vectors[i].len};
            http_data = stream_id >= 0;
            if (!http_data) {
                http_write_pending_ = false;
            }
        }
        StreamRecord* stream_ptr = nullptr;
        if (!http_data && core_->next_output_stream != nullptr) {
            stream_ptr = core_->next_output_stream;
            stream_id = stream_ptr->stream_id;
            const bool has_unsent = stream_ptr->output_index < stream_ptr->output.size();
            if (!stream_ptr->state->Open() || stream_ptr->flow_blocked ||
                (!has_unsent && !stream_ptr->fin_pending)) {
                UnscheduleStreamOutput(*stream_ptr);
                continue;
            }
            core_->next_output_stream = stream_ptr->output_next;
            fin = stream_ptr->fin_pending && !has_unsent;
            size_t skip = stream_ptr->output_offset;
            for (size_t output_index = stream_ptr->output_index;
                 output_index < stream_ptr->output.size(); ++output_index) {
                auto bytes = stream_ptr->output[output_index].FrontSpan();
                if (skip >= bytes.size()) {
                    skip -= bytes.size();
                    continue;
                }
                bytes = bytes.subspan(skip);
                skip = 0;
                vectors[vector_count++] = ngtcp2_vec{
                    const_cast<uint8_t*>(bytes.data()), bytes.size()};
                if (vector_count == vectors.size()) break;
            }
        }
        ngtcp2_path_storage write_path{};
        ngtcp2_path_storage_init(
            &write_path, local.addr, local.addrlen, remote.addr, remote.addrlen,
            &core_->path_binding);
        ngtcp2_pkt_info packet_info{};
        uint8_t* const write_buf = batch_buf ? (batch_buf + batch_bytes) : single_packet.data();
        if (!core_->datagrams.empty()) {
            auto& datagram = core_->datagrams.front();
            ngtcp2_vec vector{datagram.data(), datagram.size()};
            int accepted_datagram = 0;
            const auto written = ngtcp2_conn_writev_datagram(
                core_->quic, &write_path.path, &packet_info, write_buf, max_pkt_len,
                &accepted_datagram, NGTCP2_WRITE_DATAGRAM_FLAG_NONE, 0,
                &vector, 1, now);
            if (written < 0) {
                if (written == NGTCP2_ERR_INVALID_STATE) {
                    finish_batch();
                    return;
                }
                Close();
                return;
            }
            if (accepted_datagram) {
                core_->datagrams.pop_front();
                // Woken senders retry on their own turn of the event loop.
                for (auto* waiter : datagram_waiters_) waiter->WakeWriter();
                datagram_waiters_.clear();
                if (datagram_waiters_.capacity() > 32) {
                    std::vector<UdpSessionStream*>{}.swap(datagram_waiters_);
                }
            }
            if (written == 0) {
                finish_batch();
                return;
            }
            if (!queue_written_packet(write_path.path, write_buf, static_cast<size_t>(written))) {
                return;
            }
            ++packets;
            continue;
        }
        ngtcp2_ssize accepted = -1;
        uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_NONE;
        if (fin) flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
        const auto written = ngtcp2_conn_writev_stream(
            core_->quic, &write_path.path, &packet_info, write_buf, max_pkt_len,
            &accepted, flags, stream_id, vectors.data(), vector_count, now);
        if (written == 0) {
            finish_batch();
            return;
        }
        if (written == NGTCP2_ERR_STREAM_DATA_BLOCKED ||
            written == NGTCP2_ERR_STREAM_SHUT_WR ||
            written == NGTCP2_ERR_STREAM_NOT_FOUND) {
            if (http_data) {
                if (written == NGTCP2_ERR_STREAM_DATA_BLOCKED)
                    nghttp3_conn_block_stream(core_->http, stream_id);
                else
                    nghttp3_conn_shutdown_stream_write(core_->http, stream_id);
            } else if (stream_ptr) {
                if (written == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
                    stream_ptr->flow_blocked = true;
                    UnscheduleStreamOutput(*stream_ptr);
                } else {
                    auto state = stream_ptr->state;
                    core_->unsent_stream_bytes -=
                        std::exchange(stream_ptr->unsent_stream_bytes, 0);
                    UnscheduleStreamOutput(*stream_ptr);
                    state->RemoteReset();
                }
            }
            continue;
        }
        if (written < 0) {
            Close();
            return;
        }
        // A packet carrying only ACK/control frames has accepted == -1;
        // neither an application FIN nor HTTP/3's write offset can commit.
        if (accepted >= 0) {
            if (http_data) {
                if (nghttp3_conn_add_write_offset(
                        core_->http, stream_id,
                        static_cast<size_t>(accepted)) != 0) {
                    Close();
                    return;
                }
            } else if (stream_ptr) {
                auto& stream = *stream_ptr;
                const size_t consumed = static_cast<size_t>(accepted);
                stream.unsent_stream_bytes -=
                    std::min(stream.unsent_stream_bytes, consumed);
                core_->unsent_stream_bytes -=
                    std::min(core_->unsent_stream_bytes, consumed);
                size_t remaining = consumed;
                while (remaining != 0) {
                    const size_t available =
                        stream.output[stream.output_index].byte_size() - stream.output_offset;
                    if (remaining < available) {
                        stream.output_offset += static_cast<uint32_t>(remaining);
                        break;
                    }
                    remaining -= available;
                    ++stream.output_index;
                    stream.output_offset = 0;
                }
                if (fin) stream.fin_pending = false;
                if (stream.output_index == stream.output.size() && !stream.fin_pending)
                    UnscheduleStreamOutput(stream);
            }
        }
        if (!queue_written_packet(write_path.path, write_buf, static_cast<size_t>(written))) {
            return;
        }
        ++packets;
    }
    finish_batch();
}

void HysteriaConnection::Close() noexcept {
    if (closed_) return;
    closed_ = true;
    listener_->UnlinkPendingFlush(*this);
    scheduled_expiry_ = std::numeric_limits<ngtcp2_tstamp>::max();
    TimeoutEvent::Cancel();
    ExpireUdpFragments(std::numeric_limits<ngtcp2_tstamp>::max());
    if (core_) {
        // Native QUIC still borrows output until Run drains I/O and destroys
        // Core. Closing only cancels application work and releases input.
        for (auto& [id, stream] : core_->streams) {
            (void)id;
            stream.state->RemoteReset();
        }
        auto udp_sessions = std::move(core_->udp_sessions);
        core_->udp_sessions.clear();
        for (auto& [session_id, session] : udp_sessions) {
            (void)session_id;
            session->Detach();
        }
        core_->datagrams.clear();
        for (auto* waiter : datagram_waiters_) waiter->WakeWriter();
        datagram_waiters_.clear();
        if (datagram_waiters_.capacity() > 32) {
            std::vector<UdpSessionStream*>{}.swap(datagram_waiters_);
        }
        core_->h3_requests.clear();
        core_->output_waiters.clear();
        core_->wake_output_waiters = false;
        core_->next_output_stream = nullptr;
        core_->unsent_stream_bytes = 0;
        core_->total_queued_output_bytes = 0;
        listener_->DissociateAll(*this);
    }
    if (physical_ready_) common::TrySendNoexcept(*physical_ready_);
    if (stats_open_) {
        host_->OnConnectionClosed();
        stats_open_ = false;
    }
    stream_sink_.reset();
    session_lease_.reset();
    carrier_lease_.reset();
    common::TrySendNoexcept(closed_signal_);
}

net::awaitable<void> HysteriaConnection::ReservePhysicalAdmission() {
    auto lease = co_await host_->ReserveCarrier(*base_context_);
    if (closed_) co_return;
    if (!lease) {
        physical_ = PhysicalAdmission::Rejected;
        if (physical_ready_) common::TrySendNoexcept(*physical_ready_);
        Refuse();
        co_return;
    }
    carrier_lease_ = std::move(lease);
    physical_ = PhysicalAdmission::Admitted;
    if (physical_ready_) common::TrySendNoexcept(*physical_ready_);
}

// Physical admission refused: send one CONNECTION_CLOSE with the transport
// error CONNECTION_REFUSED (RFC 9000 §20.1, the server refusing a new
// connection), then drop all state as TCP closes a refused socket. ngtcp2
// encodes it at the handshake levels the peer can read (RFC 9000 §10.2.3).
// No closing period is kept: a retransmission finds no connection.
void HysteriaConnection::Refuse() noexcept {
    if (closed_) return;
    if (core_ && core_->quic &&
        !ngtcp2_conn_in_closing_period(core_->quic) &&
        !ngtcp2_conn_in_draining_period(core_->quic)) {
        ngtcp2_ccerr error;
        ngtcp2_ccerr_default(&error);
        ngtcp2_ccerr_set_transport_error(&error, NGTCP2_CONNECTION_REFUSED, nullptr, 0);
        std::array<uint8_t, NGTCP2_MAX_UDP_PAYLOAD_SIZE> packet{};
        auto local = MakeAddress(core_->local);
        auto remote = MakeAddress(core_->remote);
        ngtcp2_path path{local, remote, &core_->path_binding};
        ngtcp2_pkt_info packet_info{};
        const auto written = ngtcp2_conn_write_connection_close(
            core_->quic, &path, &packet_info, packet.data(), packet.size(),
            &error, SyncTimestamp(HysteriaTimestamp()));
        if (written > 0) {
            try {
                if (auto* socket = OutputSocket(path))
                    (void)listener_->Queue(*socket,
                        std::span<const uint8_t>(packet.data(), static_cast<size_t>(written)),
                        core_->remote, *this, true);
            } catch (const std::bad_alloc&) {
                // The close frame is advisory; state is dropped regardless.
            }
        }
    }
    Close();
}

bool HysteriaConnection::TrySendImmediateDatagram(
    std::span<const uint8_t> header, std::span<const uint8_t> payload) {
    if (!core_ || closed_ || in_ngtcp2_callback_) return false;
    auto* default_socket =
        (core_->default_socket && core_->default_socket->socket &&
         core_->default_socket->socket->is_open())
            ? core_->default_socket
            : listener_->Resolve(core_->local);
    core_->default_socket = default_socket;
    // A full socket queue defers the datagram to the connection's own queue.
    if (default_socket && listener_->AwaitSocketRoom(*default_socket, *this)) return false;
    const auto now = SyncTimestamp(HysteriaTimestamp());
    in_ngtcp2_callback_ = true;
    struct RefreshExpiry {
        HysteriaConnection& connection;
        ngtcp2_tstamp now;
        bool wrote_packets = false;
        ~RefreshExpiry() {
            if (connection.core_ && connection.core_->quic) {
                if (wrote_packets) {
                    ngtcp2_conn_update_pkt_tx_time(connection.core_->quic, now);
                }
                connection.in_ngtcp2_callback_ = false;
                connection.PublishExpiry(now);
            } else {
                connection.in_ngtcp2_callback_ = false;
            }
        }
    } refresh{*this, now};
    auto local = MakeAddress(core_->local);
    auto remote = MakeAddress(core_->remote);
    ngtcp2_path_storage write_path{};
    ngtcp2_path_storage_init(
        &write_path, local.addr, local.addrlen, remote.addr, remote.addrlen,
        &core_->path_binding);
    ngtcp2_pkt_info packet_info{};
    const size_t max_pkt_len = std::clamp<size_t>(
        ngtcp2_conn_get_max_tx_udp_payload_size2(core_->quic),
        NGTCP2_MAX_UDP_PAYLOAD_SIZE, kHysteriaMaxTxUdpPayloadSize);
    std::array<uint8_t, kHysteriaMaxTxUdpPayloadSize> packet;
    std::array<ngtcp2_vec, 2> vectors{{
        {const_cast<uint8_t*>(header.data()), header.size()},
        {const_cast<uint8_t*>(payload.data()), payload.size()},
    }};
    const size_t vec_count = payload.empty() ? 1 : 2;
    int accepted_datagram = 0;
    const auto written = ngtcp2_conn_writev_datagram(
        core_->quic, &write_path.path, &packet_info, packet.data(), max_pkt_len,
        &accepted_datagram, NGTCP2_WRITE_DATAGRAM_FLAG_NONE, 0,
        vectors.data(), vec_count, now);
    if (written < 0) {
        if (written != NGTCP2_ERR_INVALID_STATE) Close();
        return written != NGTCP2_ERR_INVALID_STATE;
    }
    if (written > 0) {
        refresh.wrote_packets = true;
        auto* output_socket =
            (default_socket && SameSockaddr(write_path.path.local, local))
                ? default_socket
                : OutputSocket(write_path.path);
        std::optional<udp::endpoint> resolved_remote;
        const udp::endpoint* output_remote = nullptr;
        if (SameSockaddr(write_path.path.remote, remote)) {
            output_remote = &core_->remote;
        } else {
            resolved_remote = EndpointFromAddress(write_path.path.remote);
            if (resolved_remote) output_remote = &*resolved_remote;
        }
        if (!output_socket || !output_remote) {
            Close();
            return true;
        }
        HysteriaIngress::SocketOutput queued = HysteriaIngress::SocketOutput::Closed;
        try {
            queued = listener_->Queue(*output_socket,
                std::span<const uint8_t>(packet.data(), static_cast<size_t>(written)),
                *output_remote, *this);
        } catch (...) {
            Close();
            host_->OnError();
            return true;
        }
        if (queued == HysteriaIngress::SocketOutput::Closed) {
            Close();
            return true;
        }
    }
    return accepted_datagram != 0;
}

HysteriaIngress::HysteriaIngress(
    uint32_t worker_id_value,
    uint32_t worker_count_value,
    net::io_context& io_value,
    std::shared_ptr<const QuicCarrierHost> host_value)
    : host(std::move(host_value))
    , worker_id(worker_id_value)
    , worker_count(worker_count_value)
    , io(io_value)
    , flush_signal(io_value.get_executor(), 1)
    , task_group_(io_value.get_executor()) {
    if (!host) throw std::invalid_argument("missing Hysteria carrier host");
    if (worker_count == 0 || worker_count > common::kMaxWorkers || worker_id >= worker_count)
        throw std::invalid_argument("invalid Hysteria listener worker");
}

void HysteriaIngress::StageAdmission(const QuicPublicationGate& candidate,
                                     bool before_commit,
                                     bool after_commit,
                                     std::shared_ptr<const QuicCarrierHost> replacement) {
    if (replacement) staged_host = std::move(replacement);
    accepting = before_commit;
    staged_accepting = after_commit;
    publication = &candidate;
}

void HysteriaIngress::FinishAdmission(bool commit) noexcept {
    const auto* gate = std::exchange(publication, nullptr);
    if (!gate) return;
    if (commit) {
        accepting = staged_accepting;
        if (!accepting) retirement_deadline = gate->RetirementDeadline();
        if (staged_host) host = std::move(staged_host);
    }
    staged_host.reset();
}

HysteriaIngress::~HysteriaIngress() noexcept { RequestStop(); }

void HysteriaIngress::Spawn(net::awaitable<void> task) {
    task_group_.Spawn([this](net::awaitable<void> inner) -> net::awaitable<void> {
        try {
            co_await std::move(inner);
        } catch (const std::exception& failure) {
            if (!stopping && !common::IsOperationCancelled(std::current_exception())) {
                LOG_ERROR("Hysteria task failed worker={} > {}", worker_id, failure.what());
            }
        } catch (...) {
            if (!stopping && !common::IsOperationCancelled(std::current_exception())) {
                LOG_ERROR("Hysteria task failed worker={} > unknown error", worker_id);
            }
        }
    }(std::move(task)));
}

HysteriaIngress::SocketOutput HysteriaIngress::Queue(
    HysteriaSocketState& socket, std::span<const uint8_t> data,
    const udp::endpoint& remote, HysteriaConnection& connection, bool terminal) {
    if (stopping || !socket.socket || !socket.socket->is_open()) return SocketOutput::Closed;
    if (socket.output.empty()) {
        IoErrorCode error;
        (void)socket.socket->send_to(net::buffer(data.data(), data.size()), remote, 0, error);
        if (!error) return SocketOutput::Accepted;
        if (error == net::error::operation_aborted) return SocketOutput::Closed;
        if (error != net::error::would_block && error != net::error::try_again) {
            return SocketOutput::Accepted;
        }
    }
    // A terminal CONNECTION_CLOSE is advisory and never waits for room.
    if (terminal ? socket.output.size() >= kMaxQueuedSocketPackets
                 : AwaitSocketRoom(socket, connection))
        return SocketOutput::Full;
    common::BufferGuard buf{common::Buffer::New(data.size())};
    if (!buf) return SocketOutput::Full;
    if (!data.empty()) {
        std::memcpy(buf->Tail().data(), data.data(), data.size());
        buf->Produce(data.size());
    }
    socket.output.push_back({
        std::move(buf),
        remote, connection.shared_from_this(), terminal});
    (void)socket.changed.try_send(IoErrorCode{});
    return SocketOutput::Accepted;
}

HysteriaIngress::SocketOutput HysteriaIngress::QueueGso(
    HysteriaSocketState& socket, std::span<const uint8_t> data,
    uint16_t segment_size, const udp::endpoint& remote, HysteriaConnection& connection) {
    if (stopping || !socket.socket || !socket.socket->is_open()) return SocketOutput::Closed;
    if (segment_size == 0 || data.size() <= segment_size ||
        !socket.output.empty() || !socket.gso_supported || !connection.gso_supported_) {
        if (segment_size == 0 || data.size() <= segment_size) {
            return Queue(socket, data, remote, connection);
        }
        for (size_t off = 0; off < data.size(); off += segment_size) {
            const size_t len = std::min<size_t>(segment_size, data.size() - off);
            const auto res = Queue(socket, data.subspan(off, len), remote, connection);
            if (res != SocketOutput::Accepted) return res;
        }
        return SocketOutput::Accepted;
    }

    iovec iov{const_cast<uint8_t*>(data.data()), data.size()};
    alignas(struct cmsghdr) char control[CMSG_SPACE(sizeof(uint16_t))]{};
    msghdr msg{};
    msg.msg_name = const_cast<sockaddr*>(remote.data());
    msg.msg_namelen = static_cast<socklen_t>(remote.size());
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    auto* cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_UDP;
    cmsg->cmsg_type = UDP_SEGMENT;
    cmsg->cmsg_len = CMSG_LEN(sizeof(uint16_t));
    std::memcpy(CMSG_DATA(cmsg), &segment_size, sizeof(segment_size));

    ssize_t sent = 0;
    do {
        sent = ::sendmsg(static_cast<int>(socket.socket->native_handle()), &msg, MSG_DONTWAIT);
    } while (sent < 0 && errno == EINTR);
    if (sent >= 0) return SocketOutput::Accepted;

    const int err = errno;
    if (err == EBADF || err == ECANCELED) return SocketOutput::Closed;
    if (err == ENOPROTOOPT || err == EOPNOTSUPP) {
        socket.gso_supported = false;
    } else if (err == EIO || err == EINVAL) {
        connection.gso_supported_ = false;
    }
    if (err == EAGAIN || err == EWOULDBLOCK || err == EMSGSIZE ||
        !socket.gso_supported || !connection.gso_supported_) {
        for (size_t off = 0; off < data.size(); off += segment_size) {
            const size_t len = std::min<size_t>(segment_size, data.size() - off);
            const auto res = Queue(socket, data.subspan(off, len), remote, connection);
            if (res != SocketOutput::Accepted) return res;
        }
        return SocketOutput::Accepted;
    }
    return SocketOutput::Accepted;
}

bool HysteriaIngress::AwaitSocketRoom(
    HysteriaSocketState& socket, HysteriaConnection& connection) {
    if (socket.output.size() < kMaxQueuedSocketPackets) return false;
    if (connection.output_wait_ != &socket) {
        socket.blocked.push_back(connection.weak_from_this());
        connection.output_wait_ = &socket;
    }
    return true;
}

void HysteriaIngress::ResumeBlockedConnections(HysteriaSocketState& socket) noexcept {
    auto blocked = std::exchange(socket.blocked, {});
    for (auto& entry : blocked) {
        auto connection = entry.lock();
        // A connection that moved to another socket waits there instead.
        if (!connection || connection->output_wait_ != &socket) continue;
        connection->output_wait_ = nullptr;
        try {
            connection->ResumeOutput();
        } catch (...) {
            connection->Close();
            connection->host_->OnError();
        }
    }
}

void HysteriaIngress::Associate(
    const ngtcp2_cid& cid, std::shared_ptr<HysteriaConnection> connection) {
    const auto id = ConnectionId(cid);
    if (std::find(connection->connection_ids_.begin(), connection->connection_ids_.end(), id) ==
        connection->connection_ids_.end()) {
        if (connection->connection_ids_.size() >= 32)
            throw std::runtime_error("QUIC CID capacity exceeded");
        connection->connection_ids_.push_back(id);
    }
    auto [it, inserted] = connections.emplace(id, connection);
    if (!inserted && it->second != connection)
        throw std::runtime_error("QUIC local CID collision");
}

void HysteriaIngress::Dissociate(const ngtcp2_cid& cid) noexcept {
    connections.erase(ConnectionId(cid));
    common::MaybeShrinkHashContainer(connections);
}

void HysteriaIngress::DissociateAll(HysteriaConnection& connection) noexcept {
    for (const auto& id : connection.connection_ids_) {
        connections.erase(id);
    }
    connection.connection_ids_.clear();
    common::MaybeShrinkHashContainer(connections);
}

HysteriaSocketState* HysteriaIngress::Resolve(const udp::endpoint& local) noexcept {
    for (auto& [key, socket] : sockets) {
        (void)key;
        if (socket->local == local && socket->socket && socket->socket->is_open())
            return socket.get();
    }
    return nullptr;
}

void HysteriaIngress::QueueFlush(HysteriaConnection& connection) noexcept {
    if (stopping || connection.closed_ || connection.in_flush_list_) return;
    connection.in_flush_list_ = true;
    ++pending_flush_count_;
    connection.pending_flush_prev_ = pending_flush_tail_;
    connection.pending_flush_next_ = nullptr;
    if (pending_flush_tail_) pending_flush_tail_->pending_flush_next_ = &connection;
    else pending_flush_head_ = &connection;
    pending_flush_tail_ = &connection;
}

void HysteriaIngress::ScheduleFlush(HysteriaConnection& connection) noexcept {
    if (stopping || connection.closed_) return;
    QueueFlush(connection);
    if (!flush_scheduled_) {
        flush_scheduled_ = true;
        (void)flush_signal.try_send(IoErrorCode{});
    }
}

void HysteriaIngress::UnlinkPendingFlush(HysteriaConnection& connection) noexcept {
    if (!connection.in_flush_list_) return;
    if (connection.pending_flush_prev_) {
        connection.pending_flush_prev_->pending_flush_next_ = connection.pending_flush_next_;
    } else {
        pending_flush_head_ = connection.pending_flush_next_;
    }
    if (connection.pending_flush_next_) {
        connection.pending_flush_next_->pending_flush_prev_ = connection.pending_flush_prev_;
    } else {
        pending_flush_tail_ = connection.pending_flush_prev_;
    }
    connection.pending_flush_prev_ = nullptr;
    connection.pending_flush_next_ = nullptr;
    connection.in_flush_list_ = false;
    --pending_flush_count_;
}

void HysteriaIngress::DrainPendingFlushes() noexcept {
    flush_scheduled_ = false;
    size_t budget = pending_flush_count_;
    if (budget == 0) return;
    const auto now = stopping ? ngtcp2_tstamp{0} : HysteriaTimestamp();
    while (budget-- != 0 && pending_flush_head_) {
        auto* connection = pending_flush_head_;
        UnlinkPendingFlush(*connection);
        if (stopping) continue;
        auto keep_alive = connection->shared_from_this();
        if (!connection->Closed() && connection->core_ && connection->core_->quic) {
            connection->FlushOrClose(now);
        }
    }
    if (pending_flush_head_ && !stopping && !flush_scheduled_) {
        flush_scheduled_ = true;
        (void)flush_signal.try_send(IoErrorCode{});
    }
}

net::awaitable<void> HysteriaIngress::FlushLoop() {
    while (!stopping) {
        auto [error] = co_await flush_signal.async_receive(
            net::as_tuple(net::use_awaitable));
        if (stopping || error) co_return;
        DrainPendingFlushes();
    }
}

net::awaitable<void> HysteriaIngress::ReceiveLoop(std::shared_ptr<HysteriaSocketState> socket) {
    return RunUdpReceiveLoop(socket->socket,
        [this, socket](const std::shared_ptr<udp::socket>& current) noexcept {
            return !stopping && socket->socket == current && current && current->is_open();
        },
        [this, socket](const udp::endpoint& remote, std::span<const uint8_t> packet) {
            if (socket->receive_batch_now_ns == 0) {
                socket->receive_batch_now_ns = HysteriaTimestamp();
            }
            ProcessPacket(*socket, remote, packet, socket->receive_batch_now_ns, true);
        },
        [this]() noexcept { host->OnError(); },
        kHysteriaMaxQuicRxPacketBytes,
        [this, socket]() noexcept {
            socket->receive_batch_now_ns = 0;
            DrainPendingFlushes();
        });
}

void HysteriaIngress::ProcessPacket(
    HysteriaSocketState& socket, const udp::endpoint& remote, std::span<const uint8_t> packet,
    uint64_t now_ns, bool defer_flush) {
    if (packet.empty()) return;
    const bool committed = publication && publication->Committed();
    const auto deadline = committed && !staged_accepting
        ? std::optional{publication->RetirementDeadline()} : retirement_deadline;
    // Closing any member swaps in the group's last socket. No member may
    // process old packets once another Worker is allowed to close its socket.
    if (deadline && std::chrono::steady_clock::now() >= *deadline) return;
    ngtcp2_version_cid version_cid{};
    if (ngtcp2_pkt_decode_version_cid(&version_cid, packet.data(), packet.size(),
                                     kServerConnectionIdLength) != 0 ||
        version_cid.dcidlen > NGTCP2_MAX_CIDLEN) return;
    const ConnectionId cid(version_cid.dcid, version_cid.dcidlen);
    auto found = connections.find(cid);
    auto connection = found == connections.end() ? nullptr : found->second;
    if (!connection) {
        if ((packet[0] & 0x80) == 0) return;
        if (!(committed ? staged_accepting : accepting)) return;
        if (connections.size() >= kMaxConnections) {
            LOG_DEBUG("Hysteria listener connection capacity reached worker={}", worker_id);
            return;
        }
        ngtcp2_pkt_hd header{};
        if (ngtcp2_accept(&header, packet.data(), packet.size()) != 0) return;
        connection = HysteriaConnection::Create(*this, socket, remote, header,
            committed && staged_host ? staged_host : host);
        if (!connection) return;
    }
    if (connection->core_ && connection->core_->quic && !connection->Closed())
        connection->Feed(socket, remote, packet, now_ns, defer_flush);
}

net::awaitable<void> HysteriaIngress::SendLoop(std::shared_ptr<HysteriaSocketState> socket) {
    constexpr size_t kSendBatchMax = 64;
    while (!stopping && socket->socket && socket->socket->is_open()) {
        while (!socket->output.empty() && !stopping) {
            auto& front = socket->output.front();
            if (!front.connection || !front.connection->Closed() || front.terminal) break;
            socket->output.pop_front();
            if (!socket->blocked.empty() && socket->output.size() <= kResumeQueuedSocketPackets) {
                ResumeBlockedConnections(*socket);
            }
        }
        if (stopping || !socket->socket || !socket->socket->is_open()) co_return;
        if (socket->output.empty()) {
            auto [error] = co_await socket->changed.async_receive(
                net::as_tuple(net::use_awaitable));
            if (error && stopping) co_return;
            continue;
        }
        std::array<iovec, kSendBatchMax> iovs{};
        std::array<mmsghdr, kSendBatchMax> msgs{};
        size_t batch = 0;
        const size_t available = std::min(socket->output.size(), kSendBatchMax);
        for (; batch < available; ++batch) {
            const auto& item = socket->output[batch];
            if (item.connection && item.connection->Closed() && !item.terminal) {
                break;
            }
            const auto bytes = item.data ? item.data->Bytes() : std::span<const uint8_t>{};
            iovs[batch] = iovec{const_cast<uint8_t*>(bytes.data()), bytes.size()};
            msgs[batch].msg_hdr.msg_name = const_cast<sockaddr*>(item.remote.data());
            msgs[batch].msg_hdr.msg_namelen = static_cast<socklen_t>(item.remote.size());
            msgs[batch].msg_hdr.msg_iov = &iovs[batch];
            msgs[batch].msg_hdr.msg_iovlen = 1;
        }
        bool blocked = false;
        if (batch > 0) {
            int sent = 0;
            const int fd = static_cast<int>(socket->socket->native_handle());
            do {
                sent = ::sendmmsg(fd, msgs.data(), static_cast<unsigned int>(batch), MSG_DONTWAIT);
            } while (sent < 0 && errno == EINTR);
            if (sent > 0) {
                for (int i = 0; i < sent; ++i) {
                    socket->output.pop_front();
                }
                if (!socket->blocked.empty() && socket->output.size() <= kResumeQueuedSocketPackets) {
                    ResumeBlockedConnections(*socket);
                }
            } else {
                const int err = sent == 0 ? EAGAIN : errno;
                if (err == EBADF || err == ECANCELED) co_return;
                if (err == EAGAIN || err == EWOULDBLOCK) {
                    blocked = true;
                } else {
                    socket->output.pop_front();
                    if (!socket->blocked.empty() && socket->output.size() <= kResumeQueuedSocketPackets) {
                        ResumeBlockedConnections(*socket);
                    }
                }
            }
        }
        if (stopping || !socket->socket || !socket->socket->is_open()) co_return;
        if (blocked) {
            auto [wait_ec] = co_await socket->socket->async_wait(
                udp::socket::wait_write, net::as_tuple(net::use_awaitable));
            if (wait_ec == net::error::operation_aborted) co_return;
        } else if (!socket->output.empty()) {
            co_await net::post(io, net::use_awaitable);
        }
    }
}

QuicListenerResourceStats HysteriaIngress::GetResourceStats() const noexcept {
    QuicListenerResourceStats stats;
    stats.sockets = sockets.size();
    stats.sessions = sessions.size();
    stats.connection_ids = connections.size();
    for (const auto& [key, socket] : sockets) {
        (void)key;
        if (socket) stats.queued_packets += socket->output.size();
    }
    return stats;
}

HysteriaIngress::SocketPtr HysteriaIngress::MakeSocket() {
    return std::make_shared<udp::socket>(io);
}

HysteriaIngress::SocketPtr HysteriaIngress::AttachSocket(
    std::string_view socket_key, SocketPtr socket) {
    if (!socket || !socket->is_open() || started || stopping)
        return {};
    if (!AttachQuicReuseportBpf(socket->native_handle(), worker_count)) {
        const IoErrorCode error(errno, std::system_category());
        LOG_ERROR("QUIC reuseport filter attachment failed worker={} key={} > {}",
                  worker_id, socket_key, error.message());
        return {};
    }
    auto state = std::make_shared<HysteriaSocketState>(io);
    state->socket = std::move(socket);
    IoErrorCode error;
    state->local = state->socket->local_endpoint(error);
    if (error) return {};
    state->socket->non_blocking(true, error);
    if (error) return {};
    // RFC 9000 §14.3 requires PMTUD probe datagrams to forbid IP fragmentation.
    const int fd = static_cast<int>(state->socket->native_handle());
    if (state->local.address().is_v6()) {
#if defined(IPV6_MTU_DISCOVER) && defined(IPV6_PMTUDISC_PROBE)
        int val = IPV6_PMTUDISC_PROBE;
        if (::setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &val, sizeof(val)) != 0) {
#ifdef IPV6_PMTUDISC_DO
            val = IPV6_PMTUDISC_DO;
            (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &val, sizeof(val));
#endif
        }
#endif
#ifdef IPV6_DONTFRAG
        int dontfrag = 1;
        (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &dontfrag, sizeof(dontfrag));
#endif
    } else {
#if defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_PROBE)
        int val = IP_PMTUDISC_PROBE;
        if (::setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &val, sizeof(val)) != 0) {
#ifdef IP_PMTUDISC_DO
            val = IP_PMTUDISC_DO;
            (void)::setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &val, sizeof(val));
#endif
        }
#endif
    }
    auto [it, inserted] = sockets.try_emplace(
        std::string(socket_key), state);
    return inserted ? it->second->socket : SocketPtr{};
}

void HysteriaIngress::Start() {
    if (started || stopping) return;
    started = true;
    Spawn(FlushLoop());
    for (auto& [key, socket] : sockets) {
        (void)key;
        Spawn(ReceiveLoop(socket));
        Spawn(SendLoop(socket));
    }
}

void HysteriaIngress::RequestStop() noexcept {
    if (stopping) return;
    stopping = true;
    IoErrorCode ignored;
    flush_signal.cancel();
    DrainPendingFlushes();
    for (auto& [key, socket] : sockets) {
        (void)key;
        socket->changed.cancel();
        if (socket->socket) socket->socket->close(ignored);
    }
    for (auto& [owner, connection] : sessions) {
        (void)owner;
        connection->Close();
    }
    task_group_.Cancel();
}

net::awaitable<void> HysteriaIngress::AsyncJoin() {
    co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
    RequestStop();
    co_await task_group_.AsyncJoin();
}

std::unique_ptr<QuicListener> CreateHysteriaListener(
    uint32_t worker_id,
    uint32_t worker_count,
    net::io_context& io,
    std::shared_ptr<const QuicCarrierHost> host) {
    return std::make_unique<HysteriaIngress>(
        worker_id, worker_count, io, std::move(host));
}

}  // namespace transport
