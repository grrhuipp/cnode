#pragma once

#include "common/asio_types.hpp"
#include "common/multi_buffer.hpp"
#include "common/error.hpp"
#include "transport/async_stream.hpp"

#include <asio/as_tuple.hpp>
#include <asio/buffer.hpp>
#include <asio/use_awaitable.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <type_traits>
#include <vector>

namespace transport {

struct ReceivedDatagram {
    udp::endpoint source;
    // A successful receive owns at least one buffer, including a zero-byte
    // datagram. Cancellation/close is reported as an error, never as EOF.
    common::MultiBuffer payload;
};

class DatagramSocket final : public LinkControl {
    struct Impl;

public:
    class ReadOperation final {
    public:
        ReadOperation(const ReadOperation&) = delete;
        ReadOperation& operator=(const ReadOperation&) = delete;
        ReadOperation(ReadOperation&&) = delete;
        ReadOperation& operator=(ReadOperation&&) = delete;
        ~ReadOperation() noexcept;

        [[nodiscard]] net::awaitable<ReceivedDatagram> Receive();
        // The synchronous part of Receive(): a datagram already queued within
        // the current drain budget, with the same errors as Receive(). Empty
        // when readiness must be awaited; then `co_await Receive()`.
        // |cancellation_state| is the caller's own
        // net::this_coro::cancellation_state, which Receive() would observe.
        [[nodiscard]] std::optional<ReceivedDatagram> TryReceive(
            const net::cancellation_state& cancellation_state);
        [[nodiscard]] bool Cancelled() const noexcept;
        [[nodiscard]] common::ErrorCode CancellationReason() const noexcept;

    private:
        friend class DatagramSocket;
        friend struct DatagramSocket::Impl;
        explicit ReadOperation(Impl& impl);
        Impl* impl_;
        uint64_t generation_;
    };

    class WriteOperation final {
    public:
        WriteOperation(const WriteOperation&) = delete;
        WriteOperation& operator=(const WriteOperation&) = delete;
        WriteOperation(WriteOperation&&) = delete;
        WriteOperation& operator=(WriteOperation&&) = delete;
        ~WriteOperation() noexcept;

        [[nodiscard]] net::awaitable<void> SendTo(
            udp::endpoint destination, std::span<const net::const_buffer> buffers);
        [[nodiscard]] net::awaitable<void> SendTo(
            udp::endpoint destination, common::MultiBuffer payload);
        // The synchronous part of SendTo(): one non-blocking send with the same
        // validation and errors. False when the socket buffer is full; nothing
        // was sent and the operation remains available for `co_await SendTo()`.
        [[nodiscard]] bool TrySendTo(
            const udp::endpoint& destination, const common::MultiBuffer& payload,
            const net::cancellation_state& cancellation_state);
        [[nodiscard]] bool Cancelled() const noexcept;
        [[nodiscard]] common::ErrorCode CancellationReason() const noexcept;

    private:
        friend class DatagramSocket;
        friend struct DatagramSocket::Impl;
        explicit WriteOperation(Impl& impl);
        void CheckAvailable();

        Impl* impl_;
        uint64_t generation_;
        bool send_started_ = false;
    };

    DatagramSocket(net::io_context& io_context,
                   const net::ip::address& bind_address);
    ~DatagramSocket() noexcept;
    DatagramSocket(const DatagramSocket&) = delete;
    DatagramSocket& operator=(const DatagramSocket&) = delete;
    DatagramSocket(DatagramSocket&&) = delete;
    DatagramSocket& operator=(DatagramSocket&&) = delete;

    [[nodiscard]] ReadOperation StartRead();
    [[nodiscard]] WriteOperation StartWrite();

    void SetIdleTimeout(std::chrono::seconds timeout) override;
    void SetWriteTimeout(std::chrono::seconds timeout) override;
    [[nodiscard]] PhaseDeadlineToken StartPhaseDeadline(std::chrono::seconds timeout) override;
    void ClearPhaseDeadline() noexcept override;
    [[nodiscard]] bool ConsumeIdleTimeout() noexcept;
    [[nodiscard]] bool ConsumeWriteTimeout() noexcept;
    [[nodiscard]] bool ConsumePhaseDeadline() noexcept;
    [[nodiscard]] bool ConsumeTimeout() noexcept override;
    void TouchActivity() noexcept;

    // 同步快速收发入口：不分配协程帧也不启动 WriteOperation/ReadOperation 定时器。
    [[nodiscard]] bool TrySendDirect(
        const udp::endpoint& destination, const common::MultiBuffer& payload) noexcept;
    [[nodiscard]] std::optional<ReceivedDatagram> TryReceiveDirect() noexcept;

    [[nodiscard]] common::CancellationSource& Cancellation() noexcept;
    void Cancel() noexcept override;
    void Close() noexcept override;
    [[nodiscard]] bool IsIPv6() const noexcept;
    [[nodiscard]] udp::endpoint LocalUdpEndpoint() const;
    [[nodiscard]] static std::size_t ActiveCount() noexcept;
    static void BindActiveCountMirror(std::atomic<uint64_t>* mirror) noexcept;
    static void UnbindActiveCountMirror(const std::atomic<uint64_t>* mirror) noexcept;

private:
    std::unique_ptr<Impl> impl_;
};

// Length of the datagram at the head of `socket`'s receive queue, probed with a
// non-consuming recv(MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT); `error` is
// would_block when the queue is empty, and a pending socket error (e.g. an ICMP
// port unreachable) is reported and cleared like a receive would. Unlike
// FIONREAD (socket.available()), it tells an empty queue from a zero-length
// datagram, so a receive sized by it cannot truncate a datagram that arrived
// after the probe. The owning Worker is the socket's only reader, so the
// probed datagram is still the head at the following receive.
[[nodiscard]] std::size_t PeekDatagramSize(udp::socket& socket, IoErrorCode& error) noexcept;

// 共享 UDP 监听的收包暂存：等待可读时不持有缓冲；就绪后按探测长度借用一个
// Buffer，超过 Buffer 容量才改用连续存储。每轮等待前 Release() 归还。
class UdpReceiveBuffer final {
public:
    static constexpr std::size_t kMaxWireBytes = 65535;

    void Release() noexcept;
    // 返回空缓冲表示分配失败，调用方应丢弃队首数据报。
    [[nodiscard]] net::mutable_buffer Prepare(std::size_t available_bytes);
    [[nodiscard]] std::span<const uint8_t> Bytes(std::size_t bytes) const noexcept;

private:
    common::BufferGuard small_;
    std::vector<uint8_t> large_;
};

// 不终止监听的收包错误：队列暂空、被信号打断，以及 ICMP 回报的对端不可达/重置
// （无连接监听上它只属于某个对端，不代表本地 socket 故障）。
[[nodiscard]] bool IsTransientUdpReceiveError(const IoErrorCode& error) noexcept;

// Discard the head datagram cleanly without retaining a buffer when OOM prevents
// receiving or batch-buffering it. Returns false only if the queue is empty or
// a fatal socket error occurred (reported via |error|).
[[nodiscard]] bool DiscardHeadDatagram(
    udp::socket& socket, IoErrorCode& error) noexcept;

// Single non-blocking recvfrom(MSG_TRUNC) into caller storage, avoiding a
// separate MSG_PEEK probe syscall.
[[nodiscard]] bool ReceiveSingleDatagram(
    int fd, net::mutable_buffer storage, udp::endpoint& peer,
    std::size_t& received_bytes, IoErrorCode& error) noexcept;

// On-demand recvmmsg(2) scratch buffer for bounded-MTU UDP protocols (e.g. QUIC).
// Uses a 3-slot probe buffer first to avoid medium/large allocations on single-packet
// traffic, escalating to a 32-slot burst buffer only when the queue is full.
// Allocated only after readiness arrives and released before awaiting wait_read.
class UdpBatchReceiveBuffer final {
public:
    static constexpr std::size_t kProbeBatchSize = 3;
    static constexpr std::size_t kBatchSize = 32;
    static constexpr std::size_t kMaxSlotBytes = 2048;

    struct ProbeImpl;
    struct BurstImpl;
    struct ProbeDeleter {
        void operator()(ProbeImpl* ptr) const noexcept;
    };
    struct BurstDeleter {
        void operator()(BurstImpl* ptr) const noexcept;
    };

    void Release() noexcept;
    [[nodiscard]] bool EnsurePrepared(std::size_t max_wire_bytes, bool burst) noexcept;
    [[nodiscard]] bool Empty() const noexcept { return !probe_ && !burst_; }
    [[nodiscard]] int ReceiveBatch(
        int fd, std::size_t max_wire_bytes, bool burst, IoErrorCode& error) noexcept;
    void PacketAt(std::size_t index, udp::endpoint& peer,
                  std::span<const uint8_t>& payload, bool& truncated) const noexcept;

private:
    std::unique_ptr<ProbeImpl, ProbeDeleter> probe_;
    std::unique_ptr<BurstImpl, BurstDeleter> burst_;
    bool active_burst_ = false;
};

struct NoopUdpBatchEnd {
    void operator()() const noexcept {}
};

// 共享 UDP 监听 socket 的唯一收包循环（原生 UDP 入口与 QUIC 入口共用）。
// 等待可读时不持有载荷缓冲；就绪后按 `max_wire_bytes` 选择 recvmmsg 批量收包（短包）
// 或单次 recvfrom(MSG_TRUNC)（全长 UDP），消除逐包 MSG_PEEK 双系统调用。
// |is_owned| 在每次挂起前后与每个数据报前重新检查，返回 false 即结束循环；
// |process_datagram| 同步消费借用视图，返回后视图失效，其抛出的 bad_alloc 计为
// 资源丢弃；|on_batch_end| 在每批收包排空结束时调用，其他异常与非瞬时 socket 错误
// 一并结束循环并向上传播。
template <class IsOwned, class ProcessDatagram, class OnResourceDrop,
          class OnBatchEnd = NoopUdpBatchEnd>
net::awaitable<void> RunUdpReceiveLoop(
    std::shared_ptr<udp::socket> socket,
    IsOwned is_owned,
    ProcessDatagram process_datagram,
    OnResourceDrop on_resource_drop,
    std::size_t max_wire_bytes = UdpReceiveBuffer::kMaxWireBytes,
    OnBatchEnd on_batch_end = {}) {
    static_assert(std::is_nothrow_invocable_r_v<
        bool, IsOwned&, const std::shared_ptr<udp::socket>&>);
    static_assert(std::is_same_v<std::invoke_result_t<
        ProcessDatagram&, const udp::endpoint&, std::span<const uint8_t>>, void>);
    static_assert(std::is_nothrow_invocable_v<OnResourceDrop&>);
    static_assert(std::is_nothrow_invocable_v<OnBatchEnd&>);
    static constexpr std::size_t kMaxBatch = 32;
    const bool use_batch = max_wire_bytes > 0 &&
        max_wire_bytes <= UdpBatchReceiveBuffer::kMaxSlotBytes;
    if (socket && socket->is_open() && !socket->non_blocking()) {
        IoErrorCode ignored;
        socket->non_blocking(true, ignored);
    }
    UdpBatchReceiveBuffer batch_buffer;
    UdpReceiveBuffer single_buffer;
    const auto release_buffers = [&]() noexcept {
        batch_buffer.Release();
        single_buffer.Release();
    };
    struct BatchEndGuard final {
        OnBatchEnd& callback;
        bool& pending;
        ~BatchEndGuard() noexcept {
            if (pending) {
                pending = false;
                callback();
            }
        }
    };
    while (true) {
        release_buffers();
        if (!is_owned(socket)) {
            co_return;
        }

        auto [wait_error] = co_await socket->async_wait(
            udp::socket::wait_read, net::as_tuple(net::use_awaitable));
        if (!is_owned(socket)) {
            co_return;
        }
        if (wait_error) {
            if (IsTransientUdpReceiveError(wait_error)) {
                continue;
            }
            throw IoSystemError(wait_error);
        }

        if (use_batch) {
            bool burst_mode = false;
            bool pending_batch_end = false;
            BatchEndGuard batch_end_guard{on_batch_end, pending_batch_end};
            for (std::size_t round = 0; round < 5; ++round) {
                if (!is_owned(socket)) {
                    release_buffers();
                    co_return;
                }
                if (!batch_buffer.EnsurePrepared(max_wire_bytes, burst_mode)) {
                    if (!burst_mode) {
                        IoErrorCode discard_error;
                        if (DiscardHeadDatagram(*socket, discard_error)) {
                            on_resource_drop();
                        } else if (discard_error) {
                            throw IoSystemError(discard_error);
                        }
                    }
                    break;
                }
                IoErrorCode receive_error;
                const int fd = static_cast<int>(socket->native_handle());
                const int received_count = batch_buffer.ReceiveBatch(
                    fd, max_wire_bytes, burst_mode, receive_error);
                if (received_count < 0) {
                    if (receive_error == io_error::would_block ||
                        receive_error == io_error::try_again) {
                        break;
                    }
                    if (IsTransientUdpReceiveError(receive_error)) {
                        continue;
                    }
                    throw IoSystemError(receive_error);
                }
                if (received_count == 0) break;

                pending_batch_end = true;
                for (int i = 0; i < received_count; ++i) {
                    if (!is_owned(socket)) {
                        release_buffers();
                        co_return;
                    }
                    udp::endpoint peer;
                    std::span<const uint8_t> payload;
                    bool truncated = false;
                    batch_buffer.PacketAt(static_cast<std::size_t>(i), peer, payload, truncated);
                    if (truncated) {
                        on_resource_drop();
                        continue;
                    }
                    if (payload.empty()) {
                        continue;
                    }
                    try {
                        process_datagram(peer, payload);
                    } catch (const std::bad_alloc&) {
                        on_resource_drop();
                    }
                }
                if (!is_owned(socket)) {
                    release_buffers();
                    co_return;
                }
                if (!burst_mode) {
                    if (static_cast<std::size_t>(received_count) <
                        UdpBatchReceiveBuffer::kProbeBatchSize) {
                        on_batch_end();
                        pending_batch_end = false;
                        break;
                    }
                    burst_mode = true;
                } else {
                    on_batch_end();
                    pending_batch_end = false;
                    if (static_cast<std::size_t>(received_count) <
                        UdpBatchReceiveBuffer::kBatchSize) {
                        break;
                    }
                }
            }
            continue;
        }

        bool processed_any = false;
        BatchEndGuard batch_end_guard{on_batch_end, processed_any};
        for (std::size_t drained = 0; drained < kMaxBatch; ++drained) {
            if (!is_owned(socket)) {
                release_buffers();
                co_return;
            }
            IoErrorCode receive_error;
            const std::size_t available_bytes = PeekDatagramSize(*socket, receive_error);
            if (!is_owned(socket)) {
                release_buffers();
                co_return;
            }
            if (receive_error) {
                if (receive_error == io_error::would_block ||
                    receive_error == io_error::try_again) {
                    break;
                }
                if (IsTransientUdpReceiveError(receive_error)) {
                    continue;
                }
                throw IoSystemError(receive_error);
            }
            if (available_bytes > max_wire_bytes) {
                IoErrorCode discard_error;
                if (DiscardHeadDatagram(*socket, discard_error)) {
                    on_resource_drop();
                } else if (discard_error) {
                    throw IoSystemError(discard_error);
                }
                continue;
            }
            const auto storage = single_buffer.Prepare(available_bytes);
            if (storage.size() == 0) {
                IoErrorCode discard_error;
                if (DiscardHeadDatagram(*socket, discard_error)) {
                    on_resource_drop();
                } else if (discard_error) {
                    throw IoSystemError(discard_error);
                }
                continue;
            }
            udp::endpoint peer;
            std::size_t received_bytes = 0;
            const int fd = static_cast<int>(socket->native_handle());
            const bool got = ReceiveSingleDatagram(
                fd, storage, peer, received_bytes, receive_error);
            if (!is_owned(socket)) {
                release_buffers();
                co_return;
            }
            if (!got) {
                if (receive_error == io_error::would_block ||
                    receive_error == io_error::try_again) {
                    break;
                }
                if (IsTransientUdpReceiveError(receive_error)) {
                    continue;
                }
                throw IoSystemError(receive_error);
            }
            if (received_bytes > storage.size()) {
                on_resource_drop();
                continue;
            }
            if (received_bytes == 0) {
                continue;
            }
            const auto payload = single_buffer.Bytes(received_bytes);
            try {
                process_datagram(peer, payload);
                processed_any = true;
            } catch (const std::bad_alloc&) {
                on_resource_drop();
            }
        }
    }
}

}  // namespace transport
