#pragma once

#include "transport/async_stream.hpp"
#include "transport/async_write_gate.hpp"
#include "transport/link.hpp"
#include <openssl/bio.h>
#include <openssl/ssl.h>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>


namespace transport {

struct RealityClientState;
struct RealityServerConnState;
struct RealityConfig;
struct TlsConfig;
struct KtlsState;
class AutoSignContextRenewal;
class TcpStream;
enum class TlsServerTransport;

// Main-control-loop host for auto-signed TLS certificate renewal.
// Runs CLOCK_REALTIME timerfd waits directly on the supplied io_context
// without spawning a private background thread.
class AutoSignRenewalHost {
public:
    explicit AutoSignRenewalHost(net::io_context& io_context);
    ~AutoSignRenewalHost() noexcept;
    AutoSignRenewalHost(const AutoSignRenewalHost&) = delete;
    AutoSignRenewalHost& operator=(const AutoSignRenewalHost&) = delete;

    void Start();
    void RequestStop() noexcept;
    net::awaitable<void> AsyncJoin();

    struct State;
private:
    std::shared_ptr<State> state_;
};
// ============================================================================
// OpenSSL 上下文管理（RAII）
// ============================================================================
class SslContext {
public:
    // Load the configured PEM pair, or generate and renew a self-signed
    // certificate when neither path is configured.
    static std::unique_ptr<SslContext> CreateServer(const TlsConfig& config);

    // QUIC uses the same certificate policy, with TLS 1.3 and mandatory ALPN.
    static std::unique_ptr<SslContext> CreateQuicServer(
        const TlsConfig& config, std::span<const std::string> alpn);

    // 创建 REALITY 服务端上下文
    static std::unique_ptr<SslContext> CreateServerReality(
        const RealityConfig& reality,
        const TlsConfig& tls_config);

    // 创建 REALITY 客户端上下文
    static std::unique_ptr<SslContext> CreateClientReality(
        const RealityConfig& reality,
        const TlsConfig& tls_config);

    // 创建客户端上下文
    static std::unique_ptr<SslContext> CreateClient(const TlsConfig& config);

    ~SslContext();

    SSL_CTX* Native() const noexcept { return native_owner_.get(); }
    // Borrow a published immutable context; SSL_new takes BoringSSL's own ref.
    [[nodiscard]] SSL_CTX* AcquireNative() const noexcept;

    // 禁止拷贝
    SslContext(const SslContext&) = delete;
    SslContext& operator=(const SslContext&) = delete;

private:
    static std::unique_ptr<SslContext> CreateServer(
        const TlsConfig& config, TlsServerTransport transport,
        std::span<const std::string> alpn);
    explicit SslContext(bssl::UniquePtr<SSL_CTX> context) : native_owner_(std::move(context)) {}
    // Auto-sign: Native() stays null; handshakes pin the renewal's current snapshot.
    explicit SslContext(std::shared_ptr<AutoSignContextRenewal> renewal) noexcept
        : renewal_(std::move(renewal)) {}

    bssl::UniquePtr<SSL_CTX> native_owner_;
    std::shared_ptr<AutoSignContextRenewal> renewal_;
};

// ============================================================================
// TlsStream - TLS 加密流
// ============================================================================
class TlsStream final : public AsyncStream {
public:
    // 从底层 TCP 流和 SSL 上下文构造（TcpStream 是 final，编译器可去虚化）
    TlsStream(std::unique_ptr<TcpStream> inner, const SslContext& ctx, bool is_server,
              bool allow_raw_read = false);

    ~TlsStream() override;

    // Process startup only, before creating Workers. No lazy shared initialization.
    static void InitializeIo();
    [[nodiscard]] static bool IsKtlsAvailable() noexcept;
    [[nodiscard]] bool IsKtlsEnabled() const noexcept;

    // Pinned: handshake coroutines and OpenSSL callbacks borrow this stream.
    TlsStream(const TlsStream&) = delete;
    TlsStream& operator=(const TlsStream&) = delete;

    // 设置客户端验证身份；DNS 名称同时作为 SNI，IP 地址只做 IP SAN 校验。
    [[nodiscard]] bool SetServerIdentity(std::string_view identity);

    // 设置 REALITY 客户端认证（客户端调用）
    bool SetRealityClient(const RealityConfig& reality);
    [[nodiscard]] bool SetRealityServerPreverified(
        std::unique_ptr<RealityServerConnState> state) noexcept;

    // 执行 TLS 握手
    net::awaitable<bool> Handshake();

    // 获取协商的 ALPN 协议
    std::string_view NegotiatedAlpn() const;

    // AsyncStream 接口实现
    net::awaitable<std::size_t> AsyncRead(net::mutable_buffer buf) override;
    net::awaitable<common::MultiBuffer> ReadMultiBuffer() override;
    [[nodiscard]] bool TryReadMultiBuffer(common::MultiBuffer& out) noexcept override;
    net::awaitable<void> WriteMultiBuffer(common::MultiBuffer mb) override;
    [[nodiscard]] bool TryWriteMultiBuffer(common::MultiBuffer& mb) noexcept override;
    net::awaitable<void> WriteBuffers(std::span<const net::const_buffer> buffers) override;
    void ShutdownRead() override;
    void ShutdownWrite() override;
    net::awaitable<void> AsyncShutdownWrite() override;
    void Close() override;
    void CloseAbortive() override;
    void Cancel() noexcept override;
    bool IsOpen() const override;
    [[nodiscard]] bool IsCleanForIdlePool() const noexcept override;

    // Return decrypted handshake read-ahead before OpenSSL's unread plaintext.
    // Never forwards these bytes to the TCP ciphertext layer.
    void PrependReadBytes(std::span<const uint8_t> data) override;
    void PrependReadMultiBuffer(common::MultiBuffer&& mb) override;
    // Vision cmd2 read-direction cutover; retain already-decrypted bytes,
    // then read the raw TCP stream without touching the independent writer.
    [[nodiscard]] bool EnableRawRead() noexcept override;
    void DisableRawRead() noexcept override;

protected:
    TcpStream* BaseTcpStream() override;
    const TcpStream* BaseTcpStream() const override;

private:
    struct Impl final : private common::CancellationSubscription {
        using Gate = AsyncWriteGate;
        enum class Kind { Handshake, Read, Write, Shutdown };

        struct Invocation {
            static constexpr std::size_t kOutputLimit = 64 * 1024;
            std::optional<std::vector<uint8_t>> output;
            IoErrorCode transport_error;
            std::exception_ptr failure;
            std::uint64_t generation = 0;
            std::uint32_t library_error = 0;
            int ssl_error = SSL_ERROR_NONE;
            int result = 0;
            bool write_blocked = false;
        };

        struct OutputTurn {
            explicit OutputTurn(Impl& owner);
            ~OutputTurn();
            Impl& owner;
            OutputTurn* previous;
            OutputTurn* next = nullptr;
            std::optional<common::SignalChannel> wake;
        };

        struct InputWait {
            InputWait(Impl& owner, net::cancellation_slot parent);
            ~InputWait();
            Impl& owner;
            transport::CancellationBridge bridge;
        };

        struct ActiveDirection {
            explicit ActiveDirection(bool& active) : active(active) {
                if (active) throw std::logic_error("concurrent TLS operations in one direction");
                active = true;
            }
            ~ActiveDirection() { active = false; }
            bool& active;
        };

        Impl(std::unique_ptr<TcpStream> inner, const SslContext& context, bool server);
        ~Impl();

        void OnCancellation(common::Cancellation event) noexcept override;
        void CheckCancellation(std::uint64_t epoch) const;
        void Abort() noexcept;
        static int BioRead(BIO* bio, char* data, int size) noexcept;
        static int BioWrite(BIO* bio, const char* data, int size) noexcept;
        static long BioControl(BIO*, int command, long, void*) noexcept;
        void Invoke(Invocation& call, Kind kind, net::mutable_buffer target,
                    net::const_buffer source) noexcept;
        [[noreturn]] void Fail(const Invocation& call);
        net::awaitable<void> WaitForInput(std::uint64_t epoch, std::uint64_t generation,
                                          bool deferred = false);
        net::awaitable<void> FlushPendingOutput(
            Invocation& call, Gate::Lease& lease, std::uint64_t epoch,
            bool deferred, bool release_lease);
        bool TryInvokeOnce(Kind kind, Gate::Lease& lease,
                           std::optional<Invocation>& pending_call,
                           std::uint64_t epoch, net::mutable_buffer target,
                           net::const_buffer source, common::BufferGuard* allocated,
                           int& sync_result);
        net::awaitable<int> FinishPerform(
            Kind kind, Gate::Lease lease, std::optional<Invocation> pending_call,
            std::uint64_t epoch, bool deferred,
            net::mutable_buffer target, net::const_buffer source,
            common::BufferGuard* allocated);
        net::awaitable<int> Perform(Kind kind);
        net::awaitable<std::size_t> AsyncRead(net::mutable_buffer target);
        net::awaitable<common::MultiBuffer> ReadMultiBuffer();
        net::awaitable<void> Write(
            std::span<const net::const_buffer> buffers,
            common::MultiBuffer owned = {});
        [[nodiscard]] bool TryEnableKtls(bool is_server) noexcept;
        net::awaitable<void> KtlsSendControl(
            uint8_t record_type, std::span<const uint8_t> payload,
            std::uint64_t epoch, bool deferred);
        net::awaitable<bool> KtlsProcessControlRecord(
            uint8_t record_type, std::span<const uint8_t> data, std::uint64_t epoch);
        net::awaitable<bool> KtlsProcessHandshakeBuffer(std::uint64_t epoch);
        net::awaitable<std::size_t> KtlsAsyncRead(net::mutable_buffer target);
        net::awaitable<common::MultiBuffer> KtlsReadMultiBuffer();
        [[nodiscard]] bool KtlsTryReadMultiBuffer(common::MultiBuffer& out) noexcept;
        net::awaitable<void> KtlsWrite(
            std::span<const net::const_buffer> buffers,
            common::MultiBuffer owned = {});
        [[nodiscard]] bool KtlsTryWriteMultiBuffer(common::MultiBuffer& mb) noexcept;
        net::awaitable<void> KtlsShutdownWrite();

        std::unique_ptr<TcpStream> tcp;
        std::unique_ptr<SSL, decltype(&SSL_free)> ssl;
        std::unique_ptr<KtlsState> ktls;
        std::string negotiated_alpn;
        Gate engine_gate;
        Gate input_gate;
        common::MultiBuffer prepended_plaintext;
        Invocation* invocation = nullptr;
        OutputTurn* output_tail = nullptr;
        transport::CancellationBridge* input_wait = nullptr;
        std::uint64_t input_generation = 0;
        std::uint64_t cancel_epoch = 0;
        bool read_active = false;
        bool write_active = false;
        bool handshaking = false;
        bool raw_read = false;
        bool ktls_pending_alert_error = false;
    };

    net::awaitable<std::size_t> AsyncReadSlow(net::mutable_buffer buf);
    net::awaitable<common::MultiBuffer> ReadMultiBufferSlow();
    net::awaitable<void> WriteBuffersSlow(std::span<const net::const_buffer> buffers);
    SSL* NativeSsl() noexcept;
    const SSL* NativeSsl() const noexcept;

    Impl impl_;
    bool is_server_ = false;
    bool allow_raw_read_ = false;
    bool handshake_done_ = false;
    bool shutdown_initiated_ = false;  // 防止多次 SSL_shutdown
    std::unique_ptr<RealityClientState> reality_client_state_;
};

// ============================================================================
// 工厂函数
// ============================================================================

// 包装现有 TCP 流为 TLS 服务端
[[nodiscard]]
net::awaitable<std::unique_ptr<TlsStream>> WrapTlsServer(
    std::unique_ptr<TcpStream> inner,
    SslContext& ctx,
    bool allow_raw_read = false);

// 包装现有 TCP 流为 TLS 客户端；ALPN 已在 SslContext 加载期配置
[[nodiscard]]
net::awaitable<std::unique_ptr<TlsStream>> WrapTlsClient(
    std::unique_ptr<TcpStream> inner,
    SslContext& ctx,
    std::string_view server_name = {},
    bool allow_raw_read = false);

// 包装现有 TCP 流为 REALITY 客户端
[[nodiscard]]
net::awaitable<std::unique_ptr<TlsStream>> WrapRealityClient(
    std::unique_ptr<TcpStream> inner,
    SslContext& ctx,
    const RealityConfig& reality,
    std::string_view server_name = {},
    bool allow_raw_read = false);

}  // namespace transport

