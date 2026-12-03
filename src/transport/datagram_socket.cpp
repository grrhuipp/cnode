#include "transport/datagram_socket.hpp"

#include "transport/connection_timeouts.hpp"
#include "transport/link.hpp"

#include <asio/as_tuple.hpp>
#include <asio/bind_cancellation_slot.hpp>
#include <asio/ip/v6_only.hpp>
#include <asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <new>
#include <optional>
#include <utility>

#include <cerrno>
#include <sys/socket.h>
#include <vector>

namespace transport {
namespace {
constexpr std::size_t kMaxActiveSockets = 4096;
constexpr int kDatagramReceiveBuffer = 1024 * 1024;
constexpr std::size_t kMaxDatagramBytes = 65536;
constexpr std::size_t kMaxUdpPayloadV4 = 65507;
constexpr std::size_t kMaxUdpPayloadV6 = 65527;
constexpr std::size_t kMaxNativeBuffers = 64;

std::size_t MaxUdpPayload(bool ipv6) noexcept {
    return ipv6 ? kMaxUdpPayloadV6 : kMaxUdpPayloadV4;
}

[[noreturn]] void ThrowCancelled(common::ErrorCode reason) {
    throw LinkError(reason == common::ErrorCode::OK ? common::ErrorCode::CANCELLED : reason);
}

void ValidateDestination(const udp::endpoint& destination, bool ipv6) {
    if (destination.port() == 0 || destination.address().is_v6() != ipv6)
        throw LinkError(common::ErrorCode::INVALID_ARGUMENT);
}

// The single contiguous buffer of an owned datagram payload; an empty payload
// stays an actual zero-length datagram. Returns the datagram size.
std::size_t OwnedDatagramBuffer(
    const common::MultiBuffer& payload, std::size_t maximum, net::const_buffer& buffer) {
    const std::size_t total = payload.byte_size();
    if (total > maximum) throw LinkError(common::ErrorCode::INVALID_ARGUMENT);
    if (const auto bytes = payload.FrontSpan(); !bytes.empty())
        buffer = net::buffer(bytes.data(), bytes.size());
    return total;
}

void ValidateBuffers(
    std::span<const net::const_buffer> buffers, std::size_t maximum, std::size_t& total) {
    total = 0;
    for (const auto& buffer : buffers) {
        if (buffer.size() != 0 && buffer.data() == nullptr)
            throw LinkError(common::ErrorCode::INVALID_ARGUMENT);
        if (buffer.size() > maximum - total)
            throw LinkError(common::ErrorCode::INVALID_ARGUMENT);
        total += buffer.size();
    }
}
}  // namespace

std::size_t PeekDatagramSize(udp::socket& socket, IoErrorCode& error) noexcept {
    for (;;) {
        const ssize_t size = ::recv(
            socket.native_handle(), nullptr, 0, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT);
        if (size >= 0) {
            error.clear();
            return static_cast<std::size_t>(size);
        }
        if (errno == EINTR) continue;
        error = IoErrorCode(errno, io_error::get_system_category());
        return 0;
    }
}

void UdpReceiveBuffer::Release() noexcept {
    small_ = common::BufferGuard{};
    if (large_.capacity() != 0) {
        std::vector<uint8_t> empty;
        large_.swap(empty);
    }
}

net::mutable_buffer UdpReceiveBuffer::Prepare(std::size_t available_bytes) {
    const std::size_t capacity = std::clamp<std::size_t>(available_bytes, 1, kMaxWireBytes);
    if (capacity <= common::Buffer::kSize) {
        if (large_.capacity() != 0) {
            std::vector<uint8_t> empty;
            large_.swap(empty);
        }
        if (!small_) {
            small_ = common::BufferGuard{common::Buffer::New()};
            if (!small_) return {};
        }
        return net::buffer(small_->data, common::Buffer::kSize);
    }

    small_ = common::BufferGuard{};
    try {
        large_.resize(capacity);
    } catch (const std::bad_alloc&) {
        Release();
        return {};
    }
    return net::buffer(large_.data(), large_.size());
}

std::span<const uint8_t> UdpReceiveBuffer::Bytes(std::size_t bytes) const noexcept {
    if (!large_.empty()) {
        return std::span<const uint8_t>(large_.data(), std::min(bytes, large_.size()));
    }
    if (small_) {
        return std::span<const uint8_t>(
            small_->data, std::min(bytes, static_cast<std::size_t>(common::Buffer::kSize)));
    }
    return {};
}

bool IsTransientUdpReceiveError(const IoErrorCode& error) noexcept {
    return error == io_error::would_block || error == io_error::try_again ||
        error == io_error::interrupted || error == io_error::connection_refused ||
        error == io_error::connection_reset;
}

namespace {
bool AssignEndpointFromSockaddr(
    const sockaddr_storage& addr, socklen_t len, udp::endpoint& out) noexcept {
    const size_t expected = addr.ss_family == AF_INET ? sizeof(sockaddr_in)
        : addr.ss_family == AF_INET6 ? sizeof(sockaddr_in6) : 0;
    if (expected == 0 || len != expected || expected > out.capacity()) return false;
    std::memcpy(out.data(), &addr, expected);
    out.resize(expected);
    return true;
}
}  // namespace

bool DiscardHeadDatagram(udp::socket& socket, IoErrorCode& error) noexcept {
    std::array<uint8_t, 1> discard_byte{};
    udp::endpoint discarded_peer;
    socket.receive_from(net::buffer(discard_byte), discarded_peer, 0, error);
    if (error == io_error::would_block || error == io_error::try_again ||
        IsTransientUdpReceiveError(error)) {
        error.clear();
        return false;
    }
    if (error == io_error::message_size) {
        error.clear();
        return true;
    }
    return !error;
}

bool ReceiveSingleDatagram(
    int fd, net::mutable_buffer storage, udp::endpoint& peer,
    std::size_t& received_bytes, IoErrorCode& error) noexcept {
    sockaddr_storage addr{};
    socklen_t addrlen = sizeof(addr);
    const ssize_t received = ::recvfrom(
        fd, storage.data(), storage.size(), MSG_DONTWAIT | MSG_TRUNC,
        reinterpret_cast<sockaddr*>(&addr), &addrlen);
    if (received < 0) {
        error = IoErrorCode(errno, io_error::get_system_category());
        received_bytes = 0;
        return false;
    }
    error.clear();
    received_bytes = static_cast<std::size_t>(received);
    if (received_bytes <= storage.size() &&
        !AssignEndpointFromSockaddr(addr, addrlen, peer)) {
        received_bytes = 0;
    }
    return true;
}

namespace {
template <std::size_t N>
struct UdpBatchStorage final {
    uint8_t payloads[N][UdpBatchReceiveBuffer::kMaxSlotBytes];
    std::array<iovec, N> iovecs;
    std::array<sockaddr_storage, N> addrs;
    std::array<mmsghdr, N> msgs;
    std::size_t reset_count = N;
    std::size_t prepared_slot_len = 0;

    void EnsureInit(std::size_t slot_len) noexcept {
        if (prepared_slot_len == 0) {
            for (std::size_t i = 0; i < N; ++i) {
                iovecs[i].iov_base = payloads[i];
                iovecs[i].iov_len = slot_len;
            }
            prepared_slot_len = slot_len;
            reset_count = N;
        } else if (prepared_slot_len != slot_len) {
            for (std::size_t i = 0; i < N; ++i) {
                iovecs[i].iov_len = slot_len;
            }
            prepared_slot_len = slot_len;
        }
    }

    int Receive(int fd, std::size_t slot_len, IoErrorCode& error) noexcept {
        EnsureInit(slot_len);
        for (std::size_t i = 0; i < reset_count; ++i) {
            auto& hdr = msgs[i].msg_hdr;
            hdr.msg_name = &addrs[i];
            hdr.msg_namelen = sizeof(sockaddr_storage);
            hdr.msg_iov = &iovecs[i];
            hdr.msg_iovlen = 1;
            hdr.msg_control = nullptr;
            hdr.msg_controllen = 0;
            hdr.msg_flags = 0;
            msgs[i].msg_len = 0;
        }
        int count = 0;
        for (;;) {
            count = ::recvmmsg(
                fd, msgs.data(), static_cast<unsigned int>(N),
                MSG_DONTWAIT | MSG_TRUNC, nullptr);
            if (count >= 0) break;
            if (errno == EINTR) continue;
            error = IoErrorCode(errno, io_error::get_system_category());
            reset_count = N;
            return -1;
        }
        error.clear();
        reset_count = std::min<std::size_t>(N, static_cast<std::size_t>(count) + 1);
        return count;
    }

    void PacketAt(std::size_t index, udp::endpoint& peer,
                  std::span<const uint8_t>& payload, bool& truncated) const noexcept {
        const auto& hdr = msgs[index].msg_hdr;
        const std::size_t len = msgs[index].msg_len;
        truncated = (hdr.msg_flags & MSG_TRUNC) != 0;
        if (truncated || len > prepared_slot_len) {
            truncated = true;
            payload = {};
            return;
        }
        if (len == 0 || !AssignEndpointFromSockaddr(addrs[index], hdr.msg_namelen, peer)) {
            payload = {};
            return;
        }
        payload = {payloads[index], len};
    }
};
}  // namespace

struct UdpBatchReceiveBuffer::ProbeImpl final {
    UdpBatchStorage<kProbeBatchSize> storage;
};

struct UdpBatchReceiveBuffer::BurstImpl final {
    alignas(64) UdpBatchStorage<kBatchSize> storage;
};

void UdpBatchReceiveBuffer::ProbeDeleter::operator()(ProbeImpl* ptr) const noexcept {
    if (!ptr) return;
    ptr->~ProbeImpl();
    mi_free(ptr);
}

void UdpBatchReceiveBuffer::BurstDeleter::operator()(BurstImpl* ptr) const noexcept {
    if (!ptr) return;
    ptr->~BurstImpl();
    mi_free(ptr);
}

void UdpBatchReceiveBuffer::Release() noexcept {
    probe_.reset();
    burst_.reset();
    active_burst_ = false;
}

bool UdpBatchReceiveBuffer::EnsurePrepared(std::size_t max_wire_bytes, bool burst) noexcept {
    const std::size_t slot_len = std::clamp<std::size_t>(max_wire_bytes, 1, kMaxSlotBytes);
    if (burst) {
        // Release the probe buffer first so both buffers are never held simultaneously.
        probe_.reset();
        if (!burst_) {
            void* raw = common::TryAllocateProcessRaw(sizeof(BurstImpl), alignof(BurstImpl));
            if (!raw) return false;
            burst_.reset(::new (raw) BurstImpl);
        }
        burst_->storage.EnsureInit(slot_len);
        return true;
    }
    if (!probe_) {
        void* raw = common::TryAllocateProcessRaw(sizeof(ProbeImpl), alignof(ProbeImpl));
        if (!raw) return false;
        probe_.reset(::new (raw) ProbeImpl);
    }
    probe_->storage.EnsureInit(slot_len);
    return true;
}

int UdpBatchReceiveBuffer::ReceiveBatch(
    int fd, std::size_t max_wire_bytes, bool burst, IoErrorCode& error) noexcept {
    if (!EnsurePrepared(max_wire_bytes, burst)) {
        error = IoErrorCode(ENOMEM, io_error::get_system_category());
        return -1;
    }
    const std::size_t slot_len = std::clamp<std::size_t>(max_wire_bytes, 1, kMaxSlotBytes);
    active_burst_ = burst;
    return burst ? burst_->storage.Receive(fd, slot_len, error)
                 : probe_->storage.Receive(fd, slot_len, error);
}

void UdpBatchReceiveBuffer::PacketAt(
    std::size_t index, udp::endpoint& peer,
    std::span<const uint8_t>& payload, bool& truncated) const noexcept {
    if (active_burst_) {
        burst_->storage.PacketAt(index, peer, payload, truncated);
    } else {
        probe_->storage.PacketAt(index, peer, payload, truncated);
    }
}

struct DatagramSocket::Impl final {
    using Timeouts = ConnectionTimeouts<Impl>;

    Impl(net::io_context& io_context, const net::ip::address& bind_address)
        : socket(io_context)
        , timeouts(io_context, *this)
        , ipv6(bind_address.is_v6()) {
        if (active_sockets >= kMaxActiveSockets)
            throw LinkError(common::ErrorCode::RESOURCE_EXHAUSTED);
        IoErrorCode ec;
        socket.open(ipv6 ? udp::v6() : udp::v4(), ec);
        if (ec) throw IoSystemError(ec);
        if (ipv6) {
            socket.set_option(net::ip::v6_only(true), ec);
            if (ec) throw IoSystemError(ec);
        }
        socket.bind(udp::endpoint(bind_address, 0), ec);
        if (ec) throw IoSystemError(ec);
        // A reply burst lands in the kernel while the Worker serves other
        // work; the default buffer holds under a hundred full-size packets.
        // Best effort: the kernel caps it at net.core.rmem_max.
        socket.set_option(net::socket_base::receive_buffer_size(kDatagramReceiveBuffer), ec);
        ec.clear();
        // Receive() takes a datagram synchronously after readiness; a stale
        // readiness must report would_block instead of blocking the Worker.
        socket.non_blocking(true, ec);
        if (ec) throw IoSystemError(ec);
        ++active_sockets;
        PublishActiveSockets();
        counted = true;
    }

    ~Impl() noexcept { Close(common::ErrorCode::CANCELLED); }

    static void PublishActiveSockets() noexcept {
        if (active_sockets_mirror) {
            active_sockets_mirror->store(active_sockets, std::memory_order_relaxed);
        }
    }

    void OnTimeout(common::ErrorCode reason) noexcept { Close(reason); }

    static constexpr uint8_t kReadDrainBudget = 16;

    void MarkCancelled() noexcept {
        ++cancellation_epoch_;
        read_drain_budget = 0;
    }

    net::awaitable<IoErrorCode> Wait(
        udp::socket::wait_type type, net::cancellation_slot cancellation) {
        return WaitSocket(socket, type, cancellation, cancellation_epoch_);
    }
    void Close(common::ErrorCode reason) noexcept {
        if (closed) return;
        closed = true;
        cancellation_reason = reason == common::ErrorCode::OK ? common::ErrorCode::CANCELLED : reason;
        MarkCancelled();
        ++generation;
        cancellation.Stop(cancellation_reason);
        timeouts.Stop();
        IoErrorCode ignored;
        socket.cancel(ignored);
        socket.close(ignored);
        if (counted) {
            --active_sockets;
            PublishActiveSockets();
            counted = false;
        }
    }

    void Cancel() noexcept {
        if (closed) return;
        MarkCancelled();
        cancellation_reason = common::ErrorCode::CANCELLED;
        ++generation;
        cancellation.CancelPending(cancellation_reason);
        IoErrorCode ignored;
        socket.cancel(ignored);
    }

    [[nodiscard]] bool OperationCancelled(uint64_t captured) const noexcept {
        return closed || generation != captured;
    }
    [[nodiscard]] common::ErrorCode OperationReason(uint64_t captured) const noexcept {
        if (!OperationCancelled(captured)) return common::ErrorCode::OK;
        return cancellation_reason == common::ErrorCode::OK ? common::ErrorCode::CANCELLED : cancellation_reason;
    }

    // Takes the datagram at the head of the receive queue without waiting.
    // Empty when the queue has run dry or the head was oversized and dropped;
    // the caller decides from read_drain_budget whether to retry or wait.
    std::optional<ReceivedDatagram> ReceiveOneDatagram(
        bool fresh_wait, bool throw_on_error, bool& stop_draining);
    std::optional<ReceivedDatagram> TakeQueuedDatagram(bool fresh_wait);
    std::optional<ReceivedDatagram> TryReceive(
        ReadOperation& operation, const net::cancellation_state& cancellation_state);
    net::awaitable<ReceivedDatagram> Receive(ReadOperation& operation);
    // One non-blocking send; false when the socket buffer is full.
    bool SendQueued(
        std::span<const net::const_buffer> buffers, const udp::endpoint& destination,
        std::size_t total);
    bool TrySendFrom(const udp::endpoint& destination, const common::MultiBuffer& payload);
    bool TrySendDirect(const udp::endpoint& destination, const common::MultiBuffer& payload) noexcept;
    std::optional<ReceivedDatagram> TryReceiveDirect() noexcept;
    template <typename Payload>
    net::awaitable<void> SendFrom(
        WriteOperation& operation, udp::endpoint destination, Payload payload);
    udp::socket socket;
    Timeouts timeouts;
    common::CancellationSource cancellation;
    uint64_t generation = 0;
    uint64_t cancellation_epoch_ = 0;
    common::ErrorCode cancellation_reason = common::ErrorCode::OK;
    IoErrorCode pending_read_error;
    bool pending_internal_read_error = false;
    bool pending_resource_exhausted = false;
    uint8_t read_drain_budget = 0;
    bool ipv6 = false;
    bool closed = false;
    bool counted = false;
    bool read_active = false;
    bool write_active = false;
    inline static thread_local std::size_t active_sockets = 0;
    inline static thread_local std::atomic<uint64_t>* active_sockets_mirror = nullptr;
};

std::optional<ReceivedDatagram> DatagramSocket::Impl::ReceiveOneDatagram(
    bool fresh_wait, bool throw_on_error, bool& stop_draining) {
    stop_draining = false;
    common::BufferGuard guard(common::Buffer::New());
    if (!guard) {
        stop_draining = true;
        if (throw_on_error) {
            read_drain_budget = 0;
            throw LinkError(common::ErrorCode::RESOURCE_EXHAUSTED);
        }
        return std::nullopt;
    }

    // Single-syscall receive: iov[0] lands <=8 KiB traffic directly into `guard`
    // with zero extra copy; iov[1] captures jumbo UDP tails up to 64 KiB in
    // thread-local .tbss scratch (unfaulted until a jumbo datagram arrives, and
    // keeping 56 KiB off musl's 128 KiB worker stack).
    static constexpr std::size_t kOverflowBytes = kMaxDatagramBytes - common::Buffer::kSize;
    static thread_local uint8_t tl_jumbo_overflow[kOverflowBytes];

    const std::size_t first_cap = guard->Available();
    std::array<iovec, 2> iov{{
        {guard->Tail().data(), first_cap},
        {tl_jumbo_overflow, kOverflowBytes},
    }};
    sockaddr_storage addr{};
    msghdr msg{};
    msg.msg_name = &addr;
    msg.msg_namelen = sizeof(addr);
    msg.msg_iov = iov.data();
    msg.msg_iovlen = iov.size();

    ssize_t rc = 0;
    do {
        rc = ::recvmsg(socket.native_handle(), &msg, MSG_DONTWAIT | MSG_TRUNC);
    } while (rc < 0 && errno == EINTR);

    if (rc < 0) {
        const IoErrorCode receive_ec(errno, io_error::get_system_category());
        read_drain_budget = 0;
        stop_draining = true;
        if (receive_ec == io_error::would_block || receive_ec == io_error::try_again) {
            return std::nullopt;
        }
        if (throw_on_error) {
            throw IoSystemError(receive_ec);
        }
        pending_read_error = receive_ec;
        return std::nullopt;
    }

    if (fresh_wait) {
        read_drain_budget = kReadDrainBudget - 1;
    }
    const std::size_t received = static_cast<std::size_t>(rc);
    // MSG_TRUNC makes Linux report the full wire datagram length, so any packet
    // exceeding kMaxDatagramBytes is detected and dropped, never forwarded cut.
    if ((msg.msg_flags & MSG_TRUNC) != 0 || received > first_cap + kOverflowBytes) {
        return std::nullopt;
    }

    udp::endpoint source;
    if (!AssignEndpointFromSockaddr(addr, msg.msg_namelen, source) ||
        source.address().is_v6() != ipv6) {
        read_drain_budget = 0;
        stop_draining = true;
        if (throw_on_error) {
            throw LinkError(common::ErrorCode::INTERNAL);
        }
        pending_internal_read_error = true;
        return std::nullopt;
    }

    if (received <= first_cap) {
        guard->Produce(received);
        return ReceivedDatagram{std::move(source), common::MultiBuffer{std::move(guard)}};
    }

    common::BufferGuard large(common::Buffer::New(received));
    if (!large) {
        read_drain_budget = 0;
        stop_draining = true;
        if (throw_on_error) {
            throw LinkError(common::ErrorCode::RESOURCE_EXHAUSTED);
        }
        pending_resource_exhausted = true;
        return std::nullopt;
    }
    std::memcpy(large->Tail().data(), guard->Tail().data(), first_cap);
    std::memcpy(large->Tail().data() + first_cap, tl_jumbo_overflow, received - first_cap);
    large->Produce(received);
    return ReceivedDatagram{std::move(source), common::MultiBuffer{std::move(large)}};
}

std::optional<ReceivedDatagram> DatagramSocket::Impl::TakeQueuedDatagram(bool fresh_wait) {
    bool stop_draining = false;
    return ReceiveOneDatagram(fresh_wait, true, stop_draining);
}

std::optional<ReceivedDatagram> DatagramSocket::Impl::TryReceive(
    ReadOperation& operation, const net::cancellation_state& cancellation_state) {
    // Same order a cancelled caller observes at `co_await Receive()`: its own
    // cancellation first, then the operation and the socket.
    if (cancellation_state.cancelled() != net::cancellation_type::none)
        throw IoSystemError(io_error::operation_aborted);
    if (operation.Cancelled()) ThrowCancelled(operation.CancellationReason());
    if (closed) ThrowCancelled(cancellation_reason);
    if (pending_resource_exhausted) {
        pending_resource_exhausted = false;
        throw LinkError(common::ErrorCode::RESOURCE_EXHAUSTED);
    }
    if (pending_internal_read_error) {
        pending_internal_read_error = false;
        throw LinkError(common::ErrorCode::INTERNAL);
    }
    if (pending_read_error) {
        const auto ec = std::exchange(pending_read_error, IoErrorCode{});
        throw IoSystemError(ec);
    }
    while (read_drain_budget != 0) {
        --read_drain_budget;
        if (auto datagram = TakeQueuedDatagram(false)) return datagram;
    }
    return std::nullopt;
}

net::awaitable<ReceivedDatagram> DatagramSocket::Impl::Receive(ReadOperation& operation) {
    if (operation.Cancelled()) ThrowCancelled(operation.CancellationReason());
    if (closed) ThrowCancelled(cancellation_reason);
    const auto cancellation_state = co_await net::this_coro::cancellation_state;
    if (pending_resource_exhausted) {
        pending_resource_exhausted = false;
        throw LinkError(common::ErrorCode::RESOURCE_EXHAUSTED);
    }
    if (pending_internal_read_error) {
        pending_internal_read_error = false;
        throw LinkError(common::ErrorCode::INTERNAL);
    }
    if (pending_read_error) {
        const auto ec = std::exchange(pending_read_error, IoErrorCode{});
        throw IoSystemError(ec);
    }

    for (;;) {
        if (operation.Cancelled()) ThrowCancelled(operation.CancellationReason());
        if (cancellation_state.cancelled() != net::cancellation_type::none)
            throw IoSystemError(io_error::operation_aborted);
        bool fresh_wait = false;
        if (read_drain_budget != 0) {
            --read_drain_budget;
        } else {
            // An idle wait holds no payload buffer; buffers exist only between
            // readiness and the synchronous receive below.
            const auto wait_ec = co_await Wait(udp::socket::wait_read, cancellation_state.slot());
            if (wait_ec) {
                read_drain_budget = 0;
                if (operation.Cancelled()) ThrowCancelled(operation.CancellationReason());
                throw IoSystemError(wait_ec);
            }
            if (operation.Cancelled()) ThrowCancelled(operation.CancellationReason());
            fresh_wait = true;
        }
        if (auto datagram = TakeQueuedDatagram(fresh_wait)) co_return std::move(*datagram);
    }
}

bool DatagramSocket::Impl::SendQueued(
    std::span<const net::const_buffer> buffers, const udp::endpoint& destination,
    std::size_t total) {
    IoErrorCode send_ec;
    // Send synchronously on the owning Worker. Native readiness is needed
    // only for backpressure and never retains payload pointers.
    const auto sent = socket.send_to(buffers, destination, 0, send_ec);
    if (!send_ec) {
        if (sent != total) throw LinkError(common::ErrorCode::INTERNAL);
        timeouts.TouchActivity();
        return true;
    }
    if (send_ec != io_error::would_block && send_ec != io_error::try_again)
        throw IoSystemError(send_ec);
    return false;
}

bool DatagramSocket::Impl::TrySendFrom(
    const udp::endpoint& destination, const common::MultiBuffer& payload) {
    if (closed) ThrowCancelled(cancellation_reason);
    ValidateDestination(destination, ipv6);
    std::array<net::const_buffer, 1> single{};
    const std::size_t total = OwnedDatagramBuffer(payload, MaxUdpPayload(ipv6), single[0]);
    return SendQueued(single, destination, total);
}

bool DatagramSocket::Impl::TrySendDirect(
    const udp::endpoint& destination, const common::MultiBuffer& payload) noexcept {
    if (closed || write_active || cancellation.Stopped() ||
        timeouts.Stopped() || timeouts.IsPending(false)) {
        return false;
    }
    if (destination.port() == 0 || destination.address().is_v6() != ipv6) {
        return false;
    }
    const std::size_t total = payload.byte_size();
    if (total > MaxUdpPayload(ipv6)) {
        return false;
    }
    std::array<net::const_buffer, 1> single{};
    if (const auto bytes = payload.FrontSpan(); !bytes.empty()) {
        single[0] = net::buffer(bytes.data(), bytes.size());
    }
    IoErrorCode send_ec;
    const auto sent = socket.send_to(single, destination, 0, send_ec);
    if (!send_ec && sent == total) {
        timeouts.TouchActivity();
        return true;
    }
    return false;
}

std::optional<ReceivedDatagram> DatagramSocket::Impl::TryReceiveDirect() noexcept {
    if (closed || read_active || cancellation.Stopped() ||
        timeouts.Stopped() || timeouts.IsPending(true) ||
        pending_resource_exhausted || pending_internal_read_error || pending_read_error) {
        return std::nullopt;
    }
    while (read_drain_budget != 0) {
        --read_drain_budget;
        bool stop_draining = false;
        if (auto datagram = ReceiveOneDatagram(false, false, stop_draining)) {
            return datagram;
        }
        if (stop_draining) {
            return std::nullopt;
        }
    }
    return std::nullopt;
}

template <typename Payload>
net::awaitable<void> DatagramSocket::Impl::SendFrom(
    WriteOperation& operation, udp::endpoint destination, Payload payload) {
    constexpr bool is_multi_buffer = std::is_same_v<Payload, common::MultiBuffer>;
    if (operation.Cancelled()) ThrowCancelled(operation.CancellationReason());
    if (closed) ThrowCancelled(cancellation_reason);
    ValidateDestination(destination, ipv6);

    std::size_t total = 0;
    std::vector<uint8_t> merged;
    std::array<net::const_buffer, 1> single{};
    std::span<const net::const_buffer> buffers;
    if constexpr (is_multi_buffer) {
        total = OwnedDatagramBuffer(payload, MaxUdpPayload(ipv6), single[0]);
        buffers = single;
    } else {
        buffers = payload;
        ValidateBuffers(buffers, MaxUdpPayload(ipv6), total);
        if (buffers.size() > kMaxNativeBuffers) {
            try {
                merged.reserve(total);
                for (const auto& buffer : buffers) {
                    if (buffer.size() == 0) continue;
                    const auto* first = static_cast<const uint8_t*>(buffer.data());
                    merged.insert(merged.end(), first, first + buffer.size());
                }
            } catch (const std::bad_alloc&) {
                throw LinkError(common::ErrorCode::RESOURCE_EXHAUSTED);
            }
            single[0] = net::buffer(merged.data(), merged.size());
            buffers = single;
        }
        if (buffers.empty()) buffers = single; // Preserve an actual zero-length datagram.
    }

    const auto cancellation_state = co_await net::this_coro::cancellation_state;
    for (;;) {
        if (operation.Cancelled()) ThrowCancelled(operation.CancellationReason());
        if (cancellation_state.cancelled() != net::cancellation_type::none)
            throw IoSystemError(io_error::operation_aborted);
        if (SendQueued(buffers, destination, total)) co_return;
        const auto wait_ec = co_await Wait(udp::socket::wait_write, cancellation_state.slot());
        if (operation.Cancelled()) ThrowCancelled(operation.CancellationReason());
        if (wait_ec) throw IoSystemError(wait_ec);
    }
}
DatagramSocket::ReadOperation::ReadOperation(Impl& impl)
    : impl_(&impl)
    , generation_(impl.generation) {
    if (impl.closed) ThrowCancelled(impl.cancellation_reason);
    if (impl.read_active) throw LinkError(common::ErrorCode::INVALID_ARGUMENT);
    try {
        impl.timeouts.BeginRead();
    } catch (const std::bad_alloc&) {
        throw LinkError(common::ErrorCode::RESOURCE_EXHAUSTED);
    }
    impl.read_active = true;
}

DatagramSocket::ReadOperation::~ReadOperation() noexcept {
    if (!impl_) return;
    impl_->read_active = false;
    impl_->timeouts.EndRead();
}

bool DatagramSocket::ReadOperation::Cancelled() const noexcept {
    return impl_->OperationCancelled(generation_);
}

common::ErrorCode DatagramSocket::ReadOperation::CancellationReason() const noexcept {
    return impl_->OperationReason(generation_);
}

net::awaitable<ReceivedDatagram> DatagramSocket::ReadOperation::Receive() {
    return impl_->Receive(*this);
}

std::optional<ReceivedDatagram> DatagramSocket::ReadOperation::TryReceive(
    const net::cancellation_state& cancellation_state) {
    return impl_->TryReceive(*this, cancellation_state);
}

DatagramSocket::WriteOperation::WriteOperation(Impl& impl)
    : impl_(&impl)
    , generation_(impl.generation) {
    if (impl.closed) ThrowCancelled(impl.cancellation_reason);
    if (impl.write_active) throw LinkError(common::ErrorCode::INVALID_ARGUMENT);
    try {
        impl.timeouts.BeginWrite();
    } catch (const std::bad_alloc&) {
        throw LinkError(common::ErrorCode::RESOURCE_EXHAUSTED);
    }
    impl.write_active = true;
}

DatagramSocket::WriteOperation::~WriteOperation() noexcept {
    if (!impl_) return;
    impl_->write_active = false;
    impl_->timeouts.EndWrite();
}

void DatagramSocket::WriteOperation::CheckAvailable() {
    if (Cancelled()) ThrowCancelled(CancellationReason());
    if (send_started_) throw LinkError(common::ErrorCode::INVALID_ARGUMENT);
    send_started_ = true;
}

bool DatagramSocket::WriteOperation::Cancelled() const noexcept {
    return impl_->OperationCancelled(generation_);
}

common::ErrorCode DatagramSocket::WriteOperation::CancellationReason() const noexcept {
    return impl_->OperationReason(generation_);
}

net::awaitable<void> DatagramSocket::WriteOperation::SendTo(
    udp::endpoint destination, std::span<const net::const_buffer> buffers) {
    CheckAvailable();
    return impl_->SendFrom(*this, std::move(destination), buffers);
}

net::awaitable<void> DatagramSocket::WriteOperation::SendTo(
    udp::endpoint destination, common::MultiBuffer payload) {
    CheckAvailable();
    return impl_->SendFrom(*this, std::move(destination), std::move(payload));
}

bool DatagramSocket::WriteOperation::TrySendTo(
    const udp::endpoint& destination, const common::MultiBuffer& payload,
    const net::cancellation_state& cancellation_state) {
    CheckAvailable();
    if (cancellation_state.cancelled() != net::cancellation_type::none)
        throw IoSystemError(io_error::operation_aborted);
    if (impl_->TrySendFrom(destination, payload)) return true;
    // Nothing was sent: the operation stays available for SendTo.
    send_started_ = false;
    return false;
}

DatagramSocket::DatagramSocket(
    net::io_context& io_context, const net::ip::address& bind_address)
    : impl_(std::make_unique<Impl>(io_context, bind_address)) {}

DatagramSocket::~DatagramSocket() noexcept { Close(); }

DatagramSocket::ReadOperation DatagramSocket::StartRead() { return ReadOperation(*impl_); }
DatagramSocket::WriteOperation DatagramSocket::StartWrite() { return WriteOperation(*impl_); }

void DatagramSocket::SetIdleTimeout(std::chrono::seconds timeout) {
    try { impl_->timeouts.SetIdleTimeout(timeout); }
    catch (const std::bad_alloc&) { throw LinkError(common::ErrorCode::RESOURCE_EXHAUSTED); }
}
void DatagramSocket::SetWriteTimeout(std::chrono::seconds timeout) {
    try { impl_->timeouts.SetWriteTimeout(timeout); }
    catch (const std::bad_alloc&) { throw LinkError(common::ErrorCode::RESOURCE_EXHAUSTED); }
}
PhaseDeadlineToken DatagramSocket::StartPhaseDeadline(std::chrono::seconds timeout) {
    try { return impl_->timeouts.StartPhaseDeadline(timeout); }
    catch (const std::bad_alloc&) { throw LinkError(common::ErrorCode::RESOURCE_EXHAUSTED); }
}
void DatagramSocket::ClearPhaseDeadline() noexcept { impl_->timeouts.ClearPhaseDeadline(); }
bool DatagramSocket::ConsumeIdleTimeout() noexcept { return impl_->timeouts.ConsumeIdleTimeout(); }
bool DatagramSocket::ConsumeWriteTimeout() noexcept { return impl_->timeouts.ConsumeWriteTimeout(); }
bool DatagramSocket::ConsumePhaseDeadline() noexcept { return impl_->timeouts.ConsumePhaseDeadline(); }
bool DatagramSocket::ConsumeTimeout() noexcept {
    bool expired = ConsumeWriteTimeout();
    expired = ConsumeIdleTimeout() || expired;
    expired = ConsumePhaseDeadline() || expired;
    return expired;
}
void DatagramSocket::TouchActivity() noexcept { impl_->timeouts.TouchActivity(); }
bool DatagramSocket::TrySendDirect(
    const udp::endpoint& destination, const common::MultiBuffer& payload) noexcept {
    return impl_->TrySendDirect(destination, payload);
}
std::optional<ReceivedDatagram> DatagramSocket::TryReceiveDirect() noexcept {
    return impl_->TryReceiveDirect();
}
common::CancellationSource& DatagramSocket::Cancellation() noexcept { return impl_->cancellation; }
void DatagramSocket::Cancel() noexcept { impl_->Cancel(); }
void DatagramSocket::Close() noexcept { impl_->Close(common::ErrorCode::CANCELLED); }
bool DatagramSocket::IsIPv6() const noexcept { return impl_->ipv6; }

udp::endpoint DatagramSocket::LocalUdpEndpoint() const {
    IoErrorCode ec;
    auto endpoint = impl_->socket.local_endpoint(ec);
    if (ec) throw IoSystemError(ec);
    return endpoint;
}

std::size_t DatagramSocket::ActiveCount() noexcept {
    return Impl::active_sockets;
}

void DatagramSocket::BindActiveCountMirror(std::atomic<uint64_t>* mirror) noexcept {
    Impl::active_sockets_mirror = mirror;
    Impl::PublishActiveSockets();
}

void DatagramSocket::UnbindActiveCountMirror(const std::atomic<uint64_t>* mirror) noexcept {
    if (Impl::active_sockets_mirror == mirror) {
        Impl::active_sockets_mirror = nullptr;
    }
}

}  // namespace transport
