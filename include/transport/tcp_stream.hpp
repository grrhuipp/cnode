#pragma once

#include "common/multi_buffer.hpp"
#include "transport/async_stream.hpp"
#include "transport/connection_timeouts.hpp"
#include "transport/proxy_protocol.hpp"
#include <asio/cancellation_signal.hpp>

#include <chrono>
#include <memory>
#include <span>
#include <string_view>
#include <optional>
#include <utility>

namespace transport {

template<class Timeouts, bool IsRead> struct OperationTimeoutScope;

// ============================================================================
// TcpStream - TCP 流实现
// ============================================================================
class TcpStream final : public AsyncStream {
public:
    // 从已接受的 socket 构造，I/O 保持在所属 Worker。
    explicit TcpStream(tcp::socket socket);

    // 禁止拷贝
    TcpStream(const TcpStream&) = delete;
    TcpStream& operator=(const TcpStream&) = delete;

    ~TcpStream() override;

    // AsyncStream 接口实现
    net::awaitable<std::size_t> AsyncRead(net::mutable_buffer buf) override;

    // common::MultiBuffer 优化路径
    // ReadMultiBuffer : 可读后才借用单个 8 KiB Buffer，不为空闲连接预借 payload
    // WriteBuffers   : scatter-write (WSASend / writev)，多 Buffer 合并为单次系统调用
    net::awaitable<common::MultiBuffer> ReadMultiBuffer() override;
    [[nodiscard]] bool TryReadMultiBuffer(common::MultiBuffer& out) noexcept override;
    bool EnableRawRead() noexcept override { return true; }
    net::awaitable<void> WriteMultiBuffer(common::MultiBuffer mb) override;
    [[nodiscard]] bool TryWriteMultiBuffer(common::MultiBuffer& mb) noexcept override;
    net::awaitable<void> WriteBuffers(std::span<const net::const_buffer> buffers) override;
    void ShutdownRead() override;
    void ShutdownWrite() override;
    void Close() override;
    void Cancel() noexcept override;
    int NativeHandle() const;
    bool IsOpen() const override;
    [[nodiscard]] bool IsCleanForIdlePool() const noexcept override;

    // Return bytes read ahead by a completed handshake before unread socket data.
    // Only for this byte layer; a TLS owner must retain plaintext at its own layer.
    void PrependReadBytes(std::span<const uint8_t> data) override;
    void PrependReadMultiBuffer(common::MultiBuffer&& mb) override;

    // ── 超时控制 & 端点查询 ───────────────────────────────────────────────────
    tcp::socket::executor_type GetExecutor() noexcept;
    std::optional<tcp::endpoint> LocalEndpoint() const override;
    tcp::endpoint RemoteEndpoint() const;
    void SetIdleTimeout(std::chrono::seconds timeout) override;
    bool ConsumeIdleTimeout() noexcept;
    void SetWriteTimeout(std::chrono::seconds timeout) override;
    bool ConsumeWriteTimeout() noexcept override;
    PhaseDeadlineToken StartPhaseDeadline(std::chrono::seconds timeout) override;
    void ClearPhaseDeadline() noexcept override;
    bool ConsumePhaseDeadline() noexcept;
    void TouchActivity() noexcept;

    void SetAbortiveClose(bool enable = true) noexcept;
    void SetWriteCancellationDeferred() noexcept;
    [[nodiscard]] bool IsWriteCancellationDeferred() const noexcept;

    net::awaitable<ProxyProtocolReadResult> ReadProxyProtocolHeader(
        std::chrono::seconds timeout);

    // 静态工厂方法：连接到已解析的端点；bind_local 非空时先绑定本地地址。
    // Own/register the same nonblocking fd even while connect is pending.
    [[nodiscard]]
    static net::awaitable<DialResult> Connect(
        net::io_context& io_context,
        const tcp::endpoint& endpoint,
        const net::ip::address* bind_local,
        std::chrono::seconds timeout);

protected:
    TcpStream* BaseTcpStream() override { return this; }
    const TcpStream* BaseTcpStream() const override { return this; }

private:
    net::awaitable<void> WriteBuffersFrom(
        std::span<const net::const_buffer> buffers,
        std::size_t offset,
        bool blocked,
        common::MultiBuffer owned = {},
        bool is_multi_buffer = false);
    friend class TlsStream;
    template<class Timeouts, bool IsRead> friend struct OperationTimeoutScope;
    [[nodiscard]] bool CanRead() const noexcept;
    [[nodiscard]] bool CanWrite() const noexcept;
    [[nodiscard]] bool TryConsumeReadableBudget() noexcept;
    void GrantReadableBudget() noexcept;
    void ResetReadableBudget() noexcept;
    // Steps of the TLS layer's payload-free readable wait, which suspends in
    // TlsStream's own coroutine frame: early result, the read slot contract
    // of OperationTimeoutScope, the socket wait, then the drain budget.
    [[nodiscard]] std::optional<IoErrorCode> ReadableWithoutWait() noexcept;
    [[nodiscard]] bool IsPending(bool is_read) const noexcept;
    void BeginRead();
    void EndRead() noexcept;
    void BeginWrite();
    void EndWrite() noexcept;
    [[nodiscard]] net::awaitable<IoErrorCode> WaitSocketReadable(
        net::cancellation_slot cancellation);
    [[nodiscard]] net::awaitable<IoErrorCode> WaitSocketWritable(
        net::cancellation_slot cancellation);
    [[nodiscard]] IoErrorCode FinishReadableWait(IoErrorCode ec, bool cancelled) noexcept;
    [[nodiscard]] std::size_t ReadAvailable(
        net::mutable_buffer target, IoErrorCode& error) noexcept;
    // One nonblocking attempt; only WriteBuffersFrom waits and owns write deadlines.
    [[nodiscard]] std::size_t WriteAvailable(
        std::span<const net::const_buffer> buffers, std::size_t offset,
        IoErrorCode& error) noexcept;
    [[nodiscard]] bool DrainWriteAvailable(
        std::span<const net::const_buffer>& buffers,
        std::size_t& offset,
        bool cancelled_or_stopped,
        bool deferred,
        net::cancellation_type coro_cancelled);

    // Receive result as the PROXY-protocol reader consumes it; AsyncRead maps
    // it to its own contract. A read that needs no readiness wait completes in
    // TryReceiveSome without a coroutine frame.
    using ReceiveResult = std::pair<IoErrorCode, std::size_t>;
    [[nodiscard]] std::optional<ReceiveResult> TryReceiveSome(
        net::mutable_buffer buffer, bool peek, net::cancellation_type coro_cancelled);
    [[nodiscard]] std::optional<ReceiveResult> ReceiveAvailable(
        net::mutable_buffer buffer, bool peek, bool aborted) noexcept;
    net::awaitable<ReceiveResult> ReceiveSomeWhenReadable(
        net::mutable_buffer buffer, bool peek);

    [[nodiscard]] size_t ConsumePendingData(net::mutable_buffer target) noexcept;
    void ReleasePendingData() noexcept;

    struct Impl {
        static constexpr uint8_t kReadDrainBudget = 16;

        Impl(tcp::socket sock, TcpStream& owner);

        void OnTimeout(common::ErrorCode reason) noexcept;
        void MarkCancelled() noexcept;
        tcp::socket::executor_type GetExecutor() noexcept { return socket.get_executor(); }
        net::awaitable<IoErrorCode> Wait(
            tcp::socket::wait_type type, net::cancellation_slot cancellation);
        [[nodiscard]] bool HasFlag(uint8_t flag) const noexcept { return (flags & flag) != 0; }
        void SetFlag(uint8_t flag, bool enabled = true) noexcept {
            if (enabled) {
                flags |= flag;
            } else {
                flags &= static_cast<uint8_t>(~flag);
            }
        }

        tcp::socket socket;
        TcpStream& owner;
        ConnectionTimeouts<Impl> timeouts;
        common::MultiBuffer pending_data;
        IoErrorCode pending_read_error;
        IoErrorCode pending_write_error;
        std::uint64_t cancellation_epoch_ = 0;
        uint8_t read_drain_budget = 0;
        uint8_t flags = 0;
    };
    Impl impl_;
};

}  // namespace transport

