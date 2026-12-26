#include "tls_stream.hpp"
#include "transport/tcp_stream.hpp"
#include "ktls.hpp"
#include "reality_tls.hpp"
#include "tls_context.hpp"
#include "transport/async_write_gate.hpp"
#include "transport/stream_settings.hpp"
#include "transport/connection_timeouts.hpp"
#include "infra/log.hpp"
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>
#include <asio/ssl/error.hpp>
#include <asio/bind_cancellation_slot.hpp>
#include <algorithm>
#include <array>
#include <climits>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <string>
#include <vector>


// ============================================================================
// TlsStream 实现
// ============================================================================

namespace transport {

namespace {

// Populated explicitly before Worker startup; BIO_METHOD and SSL-owned memory
// use BoringSSL's allocator hooks (routed to mimalloc).
std::unique_ptr<BIO_METHOD, decltype(&BIO_meth_free)> tls_bio_method{nullptr, BIO_meth_free};

bool IsBenignServerHandshakeError(unsigned long err_code) {
    if (err_code == 0) return false;
    const auto reason = ERR_GET_REASON(err_code);
#ifdef SSL_R_WRONG_VERSION_NUMBER
    if (reason == SSL_R_WRONG_VERSION_NUMBER) return true;
#endif
#ifdef SSL_R_HTTP_REQUEST
    if (reason == SSL_R_HTTP_REQUEST) return true;
#endif
    return false;
}

}  // namespace

TlsStream::Impl::OutputTurn::OutputTurn(Impl& owner)
    : owner(owner), previous(owner.output_tail) {
    if (previous) wake.emplace(owner.tcp->GetExecutor(), 1);
    if (previous) previous->next = this;
    owner.output_tail = this;
}

TlsStream::Impl::OutputTurn::~OutputTurn() {
    if (previous) previous->next = next;
    if (next) next->previous = previous;
    else owner.output_tail = previous;
    if (!previous && next) (void)next->wake->try_send(IoErrorCode{});
}

TlsStream::Impl::InputWait::InputWait(Impl& owner, net::cancellation_slot parent)
    : owner(owner), bridge(parent) {
    owner.input_wait = &bridge;
}

TlsStream::Impl::InputWait::~InputWait() {
    owner.input_wait = nullptr;
}

TlsStream::Impl::Impl(std::unique_ptr<TcpStream> inner, const SslContext& context, bool server)
    : tcp(std::move(inner))
    , ssl(nullptr, SSL_free) {
    if (!tcp) throw std::invalid_argument("TlsStream requires TcpStream");
    if (!tls_bio_method)
        throw std::logic_error("TlsStream::InitializeIo must precede Worker startup");
    SSL_CTX* raw = context.AcquireNative();
    if (!raw) throw std::runtime_error("TLS certificate expired without a renewed snapshot");
    ssl.reset(SSL_new(raw));
    if (!ssl) throw std::bad_alloc();
    SSL_set_shed_handshake_config(ssl.get(), 1);
    SSL_set_max_send_fragment(ssl.get(), common::Buffer::kSize);
    BIO* bio = BIO_new(tls_bio_method.get());
    if (!bio) throw std::bad_alloc();
    BIO_set_data(bio, this);
    BIO_set_init(bio, 1);
    SSL_set_bio(ssl.get(), bio, bio);
    if (server) SSL_set_accept_state(ssl.get());
    else SSL_set_connect_state(ssl.get());
    Resubscribe(tcp->Cancellation());
}

TlsStream::Impl::~Impl() {
    Unsubscribe();
}

void TlsStream::Impl::OnCancellation(common::Cancellation event) noexcept {
    ++cancel_epoch;
    if (event.terminal) {
        engine_gate.Cancel();
        input_gate.Cancel();
        for (auto* turn = output_tail; turn; turn = turn->previous)
            if (turn->wake) turn->wake->close();
    } else {
        Resubscribe(tcp->Cancellation());
    }
}

void TlsStream::Impl::CheckCancellation(std::uint64_t epoch) const {
    if (epoch != cancel_epoch || !tcp->IsOpen())
        throw IoSystemError(io_error::operation_aborted);
}

void TlsStream::Impl::Abort() noexcept {
    engine_gate.Cancel();
    input_gate.Cancel();
    tcp->SetAbortiveClose(true);
    tcp->Close();
}

int TlsStream::Impl::BioRead(BIO* bio, char* data, int size) noexcept {
    BIO_clear_retry_flags(bio);
    auto& self = *static_cast<Impl*>(BIO_get_data(bio));
    if (size <= 0) return 0;
    if (!self.invocation) return -1;
    if (self.raw_read) {
        self.invocation->transport_error = io_error::operation_not_supported;
        return -1;
    }
    IoErrorCode ec;
    const auto n = self.tcp->ReadAvailable(net::buffer(data, size), ec);
    if (n != 0) {
        ++self.input_generation;
        // A different SSL operation may consume readiness before the
        // reactor delivers it. Wake that wait to retry retained SSL input.
        if (self.input_wait) self.input_wait->Interrupt();
        return static_cast<int>(n);
    }
    if (ec == io_error::would_block || ec == io_error::try_again) {
        BIO_set_retry_read(bio);
        return -1;
    }
    self.invocation->transport_error = ec;
    return ec == io_error::eof ? 0 : -1;
}

int TlsStream::Impl::BioWrite(BIO* bio, const char* data, int size) noexcept {
    BIO_clear_retry_flags(bio);
    auto& self = *static_cast<Impl*>(BIO_get_data(bio));
    if (size <= 0) return 0;
    if (!self.invocation) return -1;
    auto& call = *self.invocation;
    const auto queued = call.output ? call.output->size() : 0;
    const auto count = std::min<std::size_t>(
        size, Invocation::kOutputLimit - queued);
    if (count == 0) {
        BIO_set_retry_write(bio);
        return -1;
    }
    std::size_t sent = 0;
    if (!self.output_tail && !call.output) {
        // The engine lease excludes other SSL calls. Once output has been
        // queued, even a new control record must stay behind that turn.
        const auto buffer = net::buffer(data, count);
        IoErrorCode error;
        sent = self.tcp->WriteAvailable(
            std::span<const net::const_buffer>(&buffer, 1), 0, error);
        if (error && error != io_error::would_block &&
            error != io_error::try_again && error != io_error::interrupted) {
            call.transport_error = error;
            return -1;
        }
        call.write_blocked = error == io_error::would_block || error == io_error::try_again;
        if (sent == count) return static_cast<int>(count);
    }
    try {
        if (!call.output) call.output.emplace();
        auto& output = *call.output;
        const auto required = output.size() + count - sent;
        if (required > output.capacity())
            output.reserve(std::min(Invocation::kOutputLimit,
                std::max(required, output.capacity() * 2)));
        const auto* first = reinterpret_cast<const uint8_t*>(data);
        output.insert(output.end(), first + sent, first + count);
        return static_cast<int>(count);
    } catch (...) {
        // No C++ exception may cross a library callback.
        call.failure = std::current_exception();
        return -1;
    }
}

long TlsStream::Impl::BioControl(BIO*, int command, long, void*) noexcept {
    // Output is accepted synchronously and flushed by the owning operation.
    return command == BIO_CTRL_FLUSH ? 1 : 0;
}

void TlsStream::Impl::Invoke(Invocation& call, Kind kind, net::mutable_buffer target,
                             net::const_buffer source) noexcept {
    // BoringSSL ERR_clear_error frees and wipes every queue slot even when
    // empty; the queue is normally empty here, so only clear stale errors.
    if (ERR_peek_error() != 0) ERR_clear_error();
    invocation = &call;
    switch (kind) {
        case Kind::Handshake: call.result = SSL_do_handshake(ssl.get()); break;
        case Kind::Read:
            call.result = SSL_read(ssl.get(), target.data(),
                static_cast<int>(std::min<std::size_t>(target.size(), INT_MAX)));
            break;
        case Kind::Write:
            call.result = SSL_write(ssl.get(), source.data(),
                static_cast<int>(source.size()));
            break;
        case Kind::Shutdown: call.result = SSL_shutdown(ssl.get()); break;
    }
    // SSL_get_error depends on this thread's error queue. Capture everything
    // before any other SSL call, callback, or coroutine suspension.
    if (call.result <= 0) call.ssl_error = SSL_get_error(ssl.get(), call.result);
    call.library_error = ERR_get_error();
    if (call.library_error != 0) ERR_clear_error();
    invocation = nullptr;
    call.generation = input_generation;
}

void TlsStream::Impl::Fail(const Invocation& call) {
    Abort();
    if (call.failure) std::rethrow_exception(call.failure);
    if (call.transport_error == io_error::eof)
        throw IoSystemError(net::ssl::error::stream_truncated);
    if (call.transport_error) throw IoSystemError(call.transport_error);
    if (call.library_error)
        throw IoSystemError(IoErrorCode(
            static_cast<int>(call.library_error), net::error::get_ssl_category()));
    if (call.ssl_error == SSL_ERROR_ZERO_RETURN)
        throw IoSystemError(io_error::eof);
    throw IoSystemError(net::ssl::error::unexpected_result);
}

net::awaitable<void> TlsStream::Impl::WaitForInput(
    std::uint64_t epoch, std::uint64_t generation, bool deferred) {
    // The other direction may advance SSL while this operation waits for
    // the single TCP input gate. Retry SSL instead of waiting for a new
    // network edge when its state has already changed.
    auto lease = input_gate.TryAcquire();
    if (!lease) lease = co_await input_gate.Acquire(deferred);
    CheckCancellation(epoch);
    if (!lease) throw IoSystemError(io_error::operation_aborted);
    if (generation != input_generation) co_return;
    const auto cancellation = co_await net::this_coro::cancellation_state;
    InputWait waiting(*this, deferred ? net::cancellation_slot{} : cancellation.slot());
    // A coroutine that throws on cancellation never starts the wait, even
    // when `deferred` would let a changed generation retry SSL.
    if (cancellation.cancelled() != net::cancellation_type::none &&
        co_await net::this_coro::throw_if_cancelled())
        throw IoSystemError(io_error::operation_aborted);
    // Payload-free socket wait: ciphertext is received by the BIO, so only
    // the cancellation subscription and read deadline span the suspension.
    auto ready = tcp->ReadableWithoutWait();
    if (!ready) {
        WriteCompletion completion(tcp->Cancellation());
        OperationTimeoutScope<TcpStream, true> timeout_scope{*tcp, true};
        IoErrorCode wait_ec = io_error::operation_aborted;
        if (!completion.Cancelled() &&
            (deferred || cancellation.cancelled() == net::cancellation_type::none))
            wait_ec = co_await tcp->WaitSocketReadable(waiting.bridge.Slot());
        ready = tcp->FinishReadableWait(wait_ec, completion.Cancelled());
    }
    const IoErrorCode ec = *ready;
    CheckCancellation(epoch);
    if (!deferred && cancellation.cancelled() != net::cancellation_type::none)
        throw IoSystemError(io_error::operation_aborted);
    if (ec == io_error::operation_aborted && generation != input_generation) co_return;
    if (ec) throw IoSystemError(ec);
}

net::awaitable<void> TlsStream::Impl::FlushPendingOutput(
    Invocation& call, Gate::Lease& lease, std::uint64_t epoch,
    bool deferred, bool release_lease) {
    try {
        // Reserve the physical turn before the first suspension
        // or another SSL call can generate a subsequent record.
        OutputTurn turn(*this);
        if (release_lease) lease.Reset();
        if (turn.previous) {
            IoErrorCode ec;
            if (deferred) {
                std::tie(ec) = co_await turn.wake->async_receive(
                    net::bind_cancellation_slot(
                        net::cancellation_slot{},
                        net::as_tuple(net::use_awaitable)));
            } else {
                std::tie(ec) = co_await turn.wake->async_receive(
                    net::as_tuple(net::use_awaitable));
            }
            if (ec) throw IoSystemError(io_error::operation_aborted);
            CheckCancellation(epoch);
        }
        const net::const_buffer out_buf = net::buffer(*call.output);
        // Without a previous turn nothing suspended since the BIO send,
        // so its EAGAIN still holds: wait for writability before sending.
        co_await tcp->WriteBuffersFrom(std::span<const net::const_buffer>(&out_buf, 1), 0,
                                       !turn.previous && call.write_blocked);
        CheckCancellation(epoch);
    } catch (...) {
        Abort();
        throw;
    }
}

bool TlsStream::Impl::TryInvokeOnce(
    Kind kind, Gate::Lease& lease, std::optional<Invocation>& pending_call,
    std::uint64_t epoch, net::mutable_buffer target,
    net::const_buffer source, common::BufferGuard* allocated,
    int& sync_result) {
    lease = engine_gate.TryAcquire();
    if (!lease) return false;
    CheckCancellation(epoch);
    if (kind == Kind::Read && !tcp->CanRead()) {
        sync_result = 0;
        return true;
    }
    if (allocated && !*allocated) {
        *allocated = common::BufferGuard{common::Buffer::New()};
        if (!*allocated) throw std::bad_alloc();
        target = net::buffer((*allocated)->Tail().data(), (*allocated)->Available());
    }
    auto& call = pending_call.emplace();
    Invoke(call, kind, target, source);
    if (call.failure || call.transport_error) Fail(call);
    CheckCancellation(epoch);
    if (allocated && call.result <= 0 && call.ssl_error == SSL_ERROR_WANT_READ)
        *allocated = {};
    if (!call.output) {
        if (call.result > 0) {
            sync_result = call.result;
            return true;
        }
        if (kind == Kind::Read && call.ssl_error == SSL_ERROR_ZERO_RETURN) {
            sync_result = 0;
            return true;
        }
        if (call.ssl_error != SSL_ERROR_WANT_READ) Fail(call);
    }
    return false;
}

net::awaitable<int> TlsStream::Impl::FinishPerform(
    Kind kind, Gate::Lease lease, std::optional<Invocation> pending_call,
    std::uint64_t epoch, bool deferred,
    net::mutable_buffer target, net::const_buffer source,
    common::BufferGuard* allocated) {
    if (!lease) {
        lease = engine_gate.TryAcquire();
        if (!lease) lease = co_await engine_gate.Acquire(deferred);
        CheckCancellation(epoch);
        if (!lease) throw IoSystemError(io_error::operation_aborted);
    }
    for (;;) {
        int result = 0;
        int error = SSL_ERROR_NONE;
        std::uint64_t generation = 0;
        {
            std::optional<Invocation> current;
            if (pending_call) {
                current = std::move(pending_call);
                pending_call.reset();
            } else {
                if (kind == Kind::Read && !tcp->CanRead()) co_return 0;
                if (allocated && !*allocated) {
                    *allocated = common::BufferGuard{common::Buffer::New()};
                    if (!*allocated) throw std::bad_alloc();
                    target = net::buffer((*allocated)->Tail().data(), (*allocated)->Available());
                }
                auto& call = current.emplace();
                Invoke(call, kind, target, source);
                if (call.failure || call.transport_error) Fail(call);
                CheckCancellation(epoch);
                if (allocated && call.result <= 0 && call.ssl_error == SSL_ERROR_WANT_READ)
                    *allocated = {};
            }
            auto& call = *current;
            generation = call.generation;
            result = call.result;
            error = call.ssl_error;
            const bool shutdown_sent = kind == Kind::Shutdown &&
                (SSL_get_shutdown(ssl.get()) & SSL_SENT_SHUTDOWN) != 0;
            if (call.output) {
                co_await FlushPendingOutput(
                    call, lease, epoch, deferred,
                    result > 0 || shutdown_sent || error == SSL_ERROR_WANT_READ);
            }
            if (result > 0) co_return result;
            // TLS close_notify sends our half-close without waiting for the
            // peer's half. Its later data must remain available to SSL_read.
            if (shutdown_sent) co_return 0;
            if (kind == Kind::Read && error == SSL_ERROR_ZERO_RETURN) co_return 0;
            if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
                Fail(call);
            if (error == SSL_ERROR_WANT_WRITE && !call.output) Fail(call);
        } // Ciphertext is released before a readable wait.
        if (error == SSL_ERROR_WANT_READ) {
            // WANT_READ has no partially accepted BIO output. Another
            // direction may consume/advance the handshake while this
            // operation retains its original SSL_write retry arguments.
            lease.Reset();
            co_await WaitForInput(epoch, generation, deferred);
        }
        if (!lease) {
            lease = engine_gate.TryAcquire();
            if (!lease) lease = co_await engine_gate.Acquire(deferred);
            CheckCancellation(epoch);
            if (!lease) throw IoSystemError(io_error::operation_aborted);
        }
    }
}

net::awaitable<int> TlsStream::Impl::Perform(Kind kind) {
    return FinishPerform(
        kind, {}, std::nullopt, cancel_epoch,
        (kind == Kind::Write && tcp->IsWriteCancellationDeferred()), {}, {}, nullptr);
}

net::awaitable<std::size_t> TlsStream::Impl::AsyncRead(net::mutable_buffer target) {
    if (!tcp->CanRead() || target.size() == 0) co_return 0;
    ActiveDirection active(read_active);
    try {
        if ((SSL_get_shutdown(ssl.get()) & SSL_RECEIVED_SHUTDOWN) != 0) co_return 0;
        const auto epoch = cancel_epoch;
        Gate::Lease lease;
        std::optional<Invocation> call;
        int sync_result = 0;
        if (TryInvokeOnce(Kind::Read, lease, call, epoch, target, {}, nullptr, sync_result))
            co_return static_cast<std::size_t>(sync_result);
        co_return static_cast<std::size_t>(co_await FinishPerform(
            Kind::Read, std::move(lease), std::move(call), epoch, false,
            target, {}, nullptr));
    } catch (const IoSystemError& error) {
        if (error.code() == io_error::eof && !tcp->CanRead()) co_return 0;
        throw;
    }
}

net::awaitable<common::MultiBuffer> TlsStream::Impl::ReadMultiBuffer() {
    if (!tcp->CanRead()) co_return common::MultiBuffer{};
    ActiveDirection active(read_active);
    try {
        if ((SSL_get_shutdown(ssl.get()) & SSL_RECEIVED_SHUTDOWN) != 0)
            co_return common::MultiBuffer{};
        if (SSL_pending(ssl.get()) == 0 && SSL_has_pending(ssl.get()) == 0 &&
            !tcp->TryConsumeReadableBudget()) {
            co_await WaitForInput(cancel_epoch, input_generation);
        }
        const auto epoch = cancel_epoch;
        common::BufferGuard out;
        Gate::Lease lease;
        std::optional<Invocation> call;
        int n = 0;
        if (!TryInvokeOnce(Kind::Read, lease, call, epoch, {}, {}, &out, n)) {
            n = co_await FinishPerform(
                Kind::Read, std::move(lease), std::move(call), epoch, false,
                {}, {}, &out);
        }
        if (n == 0) co_return common::MultiBuffer{};
        out->Produce(static_cast<uint32_t>(n));
        co_return common::MultiBuffer{std::move(out)};
    } catch (const IoSystemError& error) {
        if (error.code() == io_error::eof && !tcp->CanRead())
            co_return common::MultiBuffer{};
        throw;
    }
}

net::awaitable<void> TlsStream::Impl::Write(
    std::span<const net::const_buffer> buffers,
    common::MultiBuffer owned) {
    struct ClearOwned {
        common::MultiBuffer& mb;
        ~ClearOwned() noexcept { mb.clear(); }
    } clear_owned{owned};
    net::const_buffer owned_buffer;
    if (!owned.empty()) {
        const auto bytes = owned.FrontSpan();
        if (bytes.empty()) co_return;
        owned_buffer = net::buffer(bytes.data(), bytes.size());
        buffers = {&owned_buffer, 1};
    } else {
        while (!buffers.empty() && buffers.front().size() == 0) {
            buffers = buffers.subspan(1);
        }
        while (!buffers.empty() && buffers.back().size() == 0) {
            buffers = buffers.first(buffers.size() - 1);
        }
        if (buffers.empty()) co_return;
    }
    ActiveDirection active(write_active);
    const bool deferred = tcp->IsWriteCancellationDeferred();
    bool shielded = false;
    bool previous_throw = true;
    std::exception_ptr failure;
    try {
        common::BufferGuard staging;
        std::size_t index = 0;
        std::size_t offset = 0;
        const auto skip_empty = [&] {
            while (index != buffers.size() && offset == buffers[index].size()) {
                ++index;
                offset = 0;
            }
        };
        skip_empty();
        while (index != buffers.size()) {
            const auto current = buffers[index] + offset;
            net::const_buffer fragment;
            if (current.size() >= common::Buffer::kSize || index + 1 == buffers.size()) {
                fragment = net::buffer(
                    current, std::min<std::size_t>(current.size(), common::Buffer::kSize));
            } else {
                if (!staging) {
                    staging = common::BufferGuard{common::Buffer::New()};
                    if (!staging) throw std::bad_alloc();
                }
                const auto target = staging->Tail();
                std::size_t packed = 0;
                for (auto i = index, at = offset;
                     i != buffers.size() && packed != target.size(); ++i, at = 0) {
                    const auto piece = buffers[i] + at;
                    packed += net::buffer_copy(
                        net::buffer(target.data() + packed, target.size() - packed), piece);
                }
                fragment = net::buffer(target.data(), packed);
            }
            const auto epoch = cancel_epoch;
            Gate::Lease lease;
            std::optional<Invocation> call;
            int sync_result = 0;
            if (!TryInvokeOnce(
                    Kind::Write, lease, call, epoch, {}, fragment, nullptr, sync_result)) {
                if (deferred && !shielded) {
                    previous_throw = co_await net::this_coro::throw_if_cancelled();
                    co_await net::this_coro::throw_if_cancelled(false);
                    shielded = true;
                }
                sync_result = co_await FinishPerform(
                    Kind::Write, std::move(lease), std::move(call), epoch,
                    deferred, {}, fragment, nullptr);
            }
            auto n = static_cast<std::size_t>(sync_result);
            while (n != 0) {
                const auto step = std::min(n, buffers[index].size() - offset);
                offset += step;
                n -= step;
                skip_empty();
            }
        }
    } catch (...) {
        Abort();
        failure = std::current_exception();
    }
    if (shielded) {
        co_await net::this_coro::throw_if_cancelled(previous_throw);
    }
    if (failure) {
        std::rethrow_exception(failure);
    }
}

void InitializeTlsIo() {
    TlsStream::InitializeIo();
}

std::shared_ptr<SslContext> AcquireHttpsClientContext() {
    static std::weak_ptr<SslContext> shared;
    if (auto context = shared.lock()) return context;
    TlsStream::InitializeIo();
    auto created = SslContext::CreateClient(TlsConfig{});
    if (!created) {
        throw std::runtime_error("failed to initialize HTTPS client TLS context");
    }
    std::shared_ptr<SslContext> context(std::move(created));
    shared = context;
    return context;
}

net::awaitable<ClientTlsHandshakeResult> HandshakeClientTlsStream(
    std::unique_ptr<TcpStream> inner,
    const SslContext& context,
    std::string_view server_identity,
    std::chrono::seconds timeout) {
    auto tls = std::make_unique<TlsStream>(std::move(inner), context, false);
    if (!tls->SetServerIdentity(server_identity)) {
        tls->Close();
        co_return ClientTlsHandshakeResult{
            .status = ClientTlsHandshakeStatus::InvalidServerIdentity,
            .stream = nullptr,
        };
    }
    (void)tls->StartPhaseDeadline(timeout);
    bool shook = false;
    try {
        shook = co_await tls->Handshake();
    } catch (...) {
        tls->ClearPhaseDeadline();
        throw;
    }
    tls->ClearPhaseDeadline();
    if (!shook) {
        tls->Close();
        co_return ClientTlsHandshakeResult{
            .status = ClientTlsHandshakeStatus::HandshakeFailed,
            .stream = nullptr,
        };
    }
    co_return ClientTlsHandshakeResult{
        .status = ClientTlsHandshakeStatus::Ok,
        .stream = std::move(tls),
    };
}

void TlsStream::InitializeIo() {
    if (!tls_bio_method) {
        std::unique_ptr<BIO_METHOD, decltype(&BIO_meth_free)> method(
            BIO_meth_new(BIO_TYPE_SOURCE_SINK, "cnode nonblocking TLS"), BIO_meth_free);
        if (!method ||
            BIO_meth_set_read(method.get(), Impl::BioRead) != 1 ||
            BIO_meth_set_write(method.get(), Impl::BioWrite) != 1 ||
            BIO_meth_set_ctrl(method.get(), Impl::BioControl) != 1)
            throw std::bad_alloc();
        tls_bio_method = std::move(method);
    }
    static bool ktls_initialized = false;
    if (!ktls_initialized) {
        ktls_initialized = true;
        InitializeKtls();
    }
}

bool TlsStream::IsKtlsAvailable() noexcept {
    return transport::IsKtlsAvailable();
}

bool TlsStream::IsKtlsEnabled() const noexcept {
    return impl_.ktls != nullptr;
}

bool TlsStream::Impl::TryEnableKtls(bool is_server) noexcept {
    if (ktls) return true;
    if (!transport::IsKtlsAvailable() || !ssl || !tcp || !tcp->IsOpen() || raw_read) {
        return false;
    }
    if (SSL_has_pending(ssl.get()) != 0) {
        const int pending = SSL_pending(ssl.get());
        if (pending <= 0) {
            return false;
        }
        common::MultiBuffer drained;
        int remaining = pending;
        while (remaining > 0) {
            common::BufferGuard buf{common::Buffer::New()};
            if (!buf) {
                if (!drained.empty()) {
                    if (!prepended_plaintext.empty()) {
                        prepended_plaintext.MoveTo(drained);
                    }
                    prepended_plaintext = std::move(drained);
                }
                return false;
            }
            const int want = static_cast<int>(
                std::min<std::size_t>(buf->Available(), static_cast<std::size_t>(remaining)));
            if (ERR_peek_error() != 0) ERR_clear_error();
            const int n = SSL_read(ssl.get(), buf->Tail().data(), want);
            if (ERR_peek_error() != 0) ERR_clear_error();
            if (n <= 0) {
                break;
            }
            buf->Produce(static_cast<uint32_t>(n));
            try {
                drained.push_back(std::move(buf));
            } catch (...) {
                break;
            }
            remaining -= n;
        }
        if (!drained.empty()) {
            if (!prepended_plaintext.empty()) {
                prepended_plaintext.MoveTo(drained);
            }
            prepended_plaintext = std::move(drained);
        }
        if (SSL_has_pending(ssl.get()) != 0) {
            return false;
        }
    }

    auto outcome = transport::TryEnableKtls(tcp->NativeHandle(), ssl.get(), is_server);
    if (outcome.status == KtlsEnableStatus::Enabled) {
        ktls = std::move(outcome.state);
        ssl.reset();
        return true;
    }
    if (outcome.status == KtlsEnableStatus::Fatal) {
        Abort();
    }
    return false;
}

net::awaitable<void> TlsStream::Impl::KtlsSendControl(
    uint8_t record_type, std::span<const uint8_t> payload,
    std::uint64_t epoch, bool deferred) {
    while (!payload.empty()) {
        CheckCancellation(epoch);
        IoErrorCode ec;
        const auto sent = KtlsSendControlRecord(
            tcp->NativeHandle(), record_type, payload, ec);
        if (sent > 0) {
            tcp->TouchActivity();
            payload = payload.subspan(static_cast<std::size_t>(sent));
            continue;
        }
        if (ec == io_error::would_block || ec == io_error::try_again) {
            const auto cancellation = co_await net::this_coro::cancellation_state;
            if (!deferred && cancellation.cancelled() != net::cancellation_type::none) {
                throw IoSystemError(io_error::operation_aborted);
            }
            WriteCompletion completion(tcp->Cancellation());
            OperationTimeoutScope<TcpStream, false> timeout_scope{*tcp};
            IoErrorCode wait_ec = io_error::operation_aborted;
            if (!completion.Cancelled() &&
                (deferred || cancellation.cancelled() == net::cancellation_type::none)) {
                wait_ec = co_await tcp->WaitSocketWritable(
                    deferred ? net::cancellation_slot{} : cancellation.slot());
            }
            CheckCancellation(epoch);
            if (!deferred && cancellation.cancelled() != net::cancellation_type::none) {
                throw IoSystemError(io_error::operation_aborted);
            }
            if (wait_ec) {
                Abort();
                throw IoSystemError(wait_ec);
            }
            continue;
        }
        Abort();
        throw IoSystemError(ec ? ec : io_error::broken_pipe);
    }
}

net::awaitable<bool> TlsStream::Impl::KtlsProcessHandshakeBuffer(std::uint64_t epoch) {
    static constexpr std::size_t kMaxHandshakeBuffer = 64 * 1024;
    static constexpr uint8_t kHandshakeNewSessionTicket = 4;
    static constexpr uint8_t kHandshakeKeyUpdate = 24;
    auto& buf = ktls->handshake_buf;
    std::size_t offset = 0;
    while (buf.size() - offset >= 4) {
        const uint8_t msg_type = buf[offset];
        const std::size_t msg_len =
            (static_cast<std::size_t>(buf[offset + 1]) << 16) |
            (static_cast<std::size_t>(buf[offset + 2]) << 8) |
            static_cast<std::size_t>(buf[offset + 3]);
        if (msg_len > kMaxHandshakeBuffer) {
            Abort();
            throw IoSystemError(net::ssl::error::unexpected_result);
        }
        if (buf.size() - offset < 4 + msg_len) {
            break;
        }
        const std::size_t body_offset = offset + 4;
        offset += 4 + msg_len;
        if (msg_type == kHandshakeNewSessionTicket) {
            continue;
        }
        if (msg_type == kHandshakeKeyUpdate) {
            if (msg_len != 1 || buf[body_offset] > 1) {
                Abort();
                throw IoSystemError(net::ssl::error::unexpected_result);
            }
            const bool update_requested = (buf[body_offset] == 1);
            if (!KtlsRekeyRx(tcp->NativeHandle(), *ktls)) {
                Abort();
                throw IoSystemError(net::ssl::error::unexpected_result);
            }
            if (update_requested) {
                auto lease = engine_gate.TryAcquire();
                if (!lease) lease = co_await engine_gate.Acquire(true);
                CheckCancellation(epoch);
                if (!lease) throw IoSystemError(io_error::operation_aborted);
                if (!ktls->sent_shutdown && tcp->CanWrite()) {
                    static constexpr std::array<uint8_t, 5> kKeyUpdateResponse = {
                        kHandshakeKeyUpdate, 0, 0, 1, 0,
                    };
                    co_await KtlsSendControl(
                        SSL3_RT_HANDSHAKE, kKeyUpdateResponse, epoch, true);
                    if (!KtlsRekeyTx(tcp->NativeHandle(), *ktls)) {
                        Abort();
                        throw IoSystemError(net::ssl::error::unexpected_result);
                    }
                }
            }
            continue;
        }
        Abort();
        throw IoSystemError(net::ssl::error::unexpected_result);
    }
    if (offset > 0) {
        if (offset == buf.size()) {
            std::vector<uint8_t>{}.swap(buf);
        } else {
            buf.erase(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(offset));
        }
    }
    co_return true;
}

net::awaitable<bool> TlsStream::Impl::KtlsProcessControlRecord(
    uint8_t record_type, std::span<const uint8_t> data, std::uint64_t epoch) {
    if (record_type == SSL3_RT_CHANGE_CIPHER_SPEC) {
        if (ktls->version == TLS1_3_VERSION) {
            co_return true;
        }
        Abort();
        throw IoSystemError(net::ssl::error::unexpected_result);
    }
    if (record_type == SSL3_RT_ALERT) {
        uint8_t desc = 0xff;
        if (data.size() >= 2) {
            desc = data[1];
        } else if (data.size() == 1) {
            // A 1-byte AsyncRead split the 2-byte alert; read the second byte.
            for (;;) {
                CheckCancellation(epoch);
                uint8_t next_type = SSL3_RT_ALERT;
                IoErrorCode ec;
                const auto n = KtlsRecvRecord(
                    tcp->NativeHandle(), &desc, 1, next_type, ec);
                if (n == 1) break;
                if (n == 0) {
                    Abort();
                    throw IoSystemError(net::ssl::error::stream_truncated);
                }
                if (ec == io_error::would_block || ec == io_error::try_again) {
                    co_await WaitForInput(epoch, input_generation);
                    continue;
                }
                Abort();
                throw IoSystemError(ec);
            }
        }
        if (desc == SSL_AD_CLOSE_NOTIFY) {
            ktls->received_shutdown = true;
            co_return false;
        }
        Abort();
        throw IoSystemError(net::ssl::error::unexpected_result);
    }
    if (record_type == SSL3_RT_HANDSHAKE) {
        static constexpr std::size_t kMaxHandshakeBuffer = 64 * 1024;
        if (ktls->version != TLS1_3_VERSION ||
            ktls->handshake_buf.size() + data.size() > kMaxHandshakeBuffer) {
            Abort();
            throw IoSystemError(net::ssl::error::unexpected_result);
        }
        ktls->handshake_buf.insert(ktls->handshake_buf.end(), data.begin(), data.end());
        co_return co_await KtlsProcessHandshakeBuffer(epoch);
    }
    Abort();
    throw IoSystemError(net::ssl::error::unexpected_result);
}

net::awaitable<std::size_t> TlsStream::Impl::KtlsAsyncRead(net::mutable_buffer target) {
    if (!tcp->CanRead() || target.size() == 0) co_return 0;
    ActiveDirection active(read_active);
    const auto epoch = cancel_epoch;
    for (;;) {
        if (ktls_pending_alert_error) {
            Abort();
            throw IoSystemError(net::ssl::error::unexpected_result);
        }
        if (ktls->received_shutdown || !tcp->CanRead()) co_return 0;
        if (!ktls->handshake_buf.empty()) {
            (void)co_await KtlsProcessHandshakeBuffer(epoch);
        }
        if (!tcp->TryConsumeReadableBudget()) {
            co_await WaitForInput(epoch, input_generation);
            if (!tcp->CanRead()) co_return 0;
        }
        uint8_t record_type = SSL3_RT_APPLICATION_DATA;
        IoErrorCode ec;
        const auto n = KtlsRecvRecord(
            tcp->NativeHandle(), target.data(), target.size(), record_type, ec);
        if (n > 0) {
            tcp->TouchActivity();
            const auto count = static_cast<std::size_t>(n);
            if (record_type == SSL3_RT_APPLICATION_DATA) {
                if (count == target.size()) {
                    tcp->GrantReadableBudget();
                } else {
                    tcp->ResetReadableBudget();
                }
                co_return count;
            }
            std::vector<uint8_t> ctrl(
                static_cast<const uint8_t*>(target.data()),
                static_cast<const uint8_t*>(target.data()) + count);
            if (!co_await KtlsProcessControlRecord(record_type, ctrl, epoch)) {
                co_return 0;
            }
            continue;
        }
        if (n == 0) {
            tcp->ResetReadableBudget();
            if (!tcp->CanRead()) co_return 0;
            Abort();
            throw IoSystemError(net::ssl::error::stream_truncated);
        }
        if (ec == io_error::would_block || ec == io_error::try_again) {
            tcp->ResetReadableBudget();
            continue;
        }
        Abort();
        throw IoSystemError(ec);
    }
}

net::awaitable<common::MultiBuffer> TlsStream::Impl::KtlsReadMultiBuffer() {
    if (!tcp->CanRead()) co_return common::MultiBuffer{};
    ActiveDirection active(read_active);
    const auto epoch = cancel_epoch;
    for (;;) {
        if (ktls_pending_alert_error) {
            Abort();
            throw IoSystemError(net::ssl::error::unexpected_result);
        }
        if (ktls->received_shutdown || !tcp->CanRead()) {
            co_return common::MultiBuffer{};
        }
        if (!ktls->handshake_buf.empty()) {
            (void)co_await KtlsProcessHandshakeBuffer(epoch);
        }
        if (!tcp->TryConsumeReadableBudget()) {
            co_await WaitForInput(epoch, input_generation);
            if (!tcp->CanRead()) co_return common::MultiBuffer{};
        }
        common::BufferGuard out{common::Buffer::New()};
        if (!out) throw std::bad_alloc();
        const auto avail = out->Available();
        uint8_t record_type = SSL3_RT_APPLICATION_DATA;
        IoErrorCode ec;
        const auto n = KtlsRecvRecord(
            tcp->NativeHandle(), out->Tail().data(), avail, record_type, ec);
        if (n > 0) {
            tcp->TouchActivity();
            const auto count = static_cast<std::size_t>(n);
            if (record_type == SSL3_RT_APPLICATION_DATA) {
                if (count == avail) {
                    tcp->GrantReadableBudget();
                } else {
                    tcp->ResetReadableBudget();
                }
                out->Produce(static_cast<uint32_t>(count));
                co_return common::MultiBuffer{std::move(out)};
            }
            std::vector<uint8_t> ctrl(
                out->Tail().data(), out->Tail().data() + count);
            out = {};  // Release relay Buffer before awaiting control processing.
            if (!co_await KtlsProcessControlRecord(record_type, ctrl, epoch)) {
                co_return common::MultiBuffer{};
            }
            continue;
        }
        out = {};
        if (n == 0) {
            tcp->ResetReadableBudget();
            if (!tcp->CanRead()) co_return common::MultiBuffer{};
            Abort();
            throw IoSystemError(net::ssl::error::stream_truncated);
        }
        if (ec == io_error::would_block || ec == io_error::try_again) {
            tcp->ResetReadableBudget();
            continue;
        }
        Abort();
        throw IoSystemError(ec);
    }
}

bool TlsStream::Impl::KtlsTryReadMultiBuffer(common::MultiBuffer& out) noexcept {
    if (!ktls || ktls->received_shutdown || ktls_pending_alert_error ||
        !ktls->handshake_buf.empty() || !tcp->TryConsumeReadableBudget()) {
        return false;
    }
    common::BufferGuard buf{common::Buffer::New()};
    if (!buf) {
        return false;
    }
    const auto avail = buf->Available();
    uint8_t record_type = SSL3_RT_APPLICATION_DATA;
    IoErrorCode ec;
    const auto n = KtlsRecvRecord(
        tcp->NativeHandle(), buf->Tail().data(), avail, record_type, ec);
    if (n > 0) {
        tcp->TouchActivity();
        const auto count = static_cast<std::size_t>(n);
        if (record_type == SSL3_RT_APPLICATION_DATA) {
            if (count == avail) {
                tcp->GrantReadableBudget();
            } else {
                tcp->ResetReadableBudget();
            }
            buf->Produce(static_cast<uint32_t>(count));
            out = common::MultiBuffer{std::move(buf)};
            return true;
        }
        tcp->ResetReadableBudget();
        if (record_type == SSL3_RT_ALERT && count >= 2 &&
            buf->Tail()[1] == SSL_AD_CLOSE_NOTIFY) {
            ktls->received_shutdown = true;
            return false;
        }
        if (record_type == SSL3_RT_HANDSHAKE && ktls->version == TLS1_3_VERSION) {
            try {
                ktls->handshake_buf.insert(
                    ktls->handshake_buf.end(),
                    buf->Tail().data(), buf->Tail().data() + count);
            } catch (...) {
                ktls_pending_alert_error = true;
            }
            return false;
        }
        if (record_type == SSL3_RT_CHANGE_CIPHER_SPEC &&
            ktls->version == TLS1_3_VERSION) {
            return false;
        }
        ktls_pending_alert_error = true;
        return false;
    }
    tcp->ResetReadableBudget();
    return false;
}

net::awaitable<void> TlsStream::Impl::KtlsWrite(
    std::span<const net::const_buffer> buffers,
    common::MultiBuffer owned) {
    ActiveDirection active(write_active);
    const bool deferred = tcp->IsWriteCancellationDeferred();
    const auto epoch = cancel_epoch;
    auto lease = engine_gate.TryAcquire();
    if (!lease) lease = co_await engine_gate.Acquire(deferred);
    CheckCancellation(epoch);
    if (!lease) throw IoSystemError(io_error::operation_aborted);
    try {
        if (!owned.empty()) {
            co_await tcp->WriteMultiBuffer(std::move(owned));
        } else {
            co_await tcp->WriteBuffers(buffers);
        }
    } catch (...) {
        Abort();
        throw;
    }
}

bool TlsStream::Impl::KtlsTryWriteMultiBuffer(common::MultiBuffer& mb) noexcept {
    if (!ktls || ktls->sent_shutdown || write_active || !tcp->CanWrite()) {
        return false;
    }
    auto lease = engine_gate.TryAcquire();
    if (!lease) {
        return false;
    }
    return tcp->TryWriteMultiBuffer(mb);
}

net::awaitable<void> TlsStream::Impl::KtlsShutdownWrite() {
    ActiveDirection active(write_active);
    const auto epoch = cancel_epoch;
    auto lease = engine_gate.TryAcquire();
    if (!lease) lease = co_await engine_gate.Acquire(false);
    CheckCancellation(epoch);
    if (!lease) throw IoSystemError(io_error::operation_aborted);
    static constexpr std::array<uint8_t, 2> kCloseNotify = {
        SSL3_AL_WARNING, SSL_AD_CLOSE_NOTIFY,
    };
    co_await KtlsSendControl(SSL3_RT_ALERT, kCloseNotify, epoch, false);
    ktls->sent_shutdown = true;
}

TlsStream::TlsStream(std::unique_ptr<TcpStream> inner, const SslContext& ctx, bool is_server,
                     bool allow_raw_read)
    : impl_(std::move(inner), ctx, is_server)
    , is_server_(is_server)
    , allow_raw_read_(allow_raw_read) {}

TlsStream::~TlsStream() = default;

// impl_, its TcpStream and its SSL exist from construction until destruction.
SSL* TlsStream::NativeSsl() noexcept {
    return impl_.ssl.get();
}

const SSL* TlsStream::NativeSsl() const noexcept {
    return impl_.ssl.get();
}

TcpStream* TlsStream::BaseTcpStream() {
    return impl_.tcp.get();
}

const TcpStream* TlsStream::BaseTcpStream() const {
    return impl_.tcp.get();
}

bool TlsStream::SetServerIdentity(std::string_view identity) {
    return !is_server_ && ConfigureTlsServerIdentity(NativeSsl(), identity);
}

namespace {

template <typename Impl>
net::awaitable<void> SendRealityCamouflageRequest(
    Impl& impl, const SSL* ssl, std::string spider_x) {
    const char* sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    const std::string_view host = (sni && *sni != '\0')
        ? std::string_view(sni)
        : std::string_view("localhost");
    static constexpr std::string_view kReqPrefix = "GET ";
    static constexpr std::string_view kReqMid = " HTTP/1.1\r\nHost: ";
    static constexpr std::string_view kReqSuffix =
        "\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n"
        "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n"
        "Connection: close\r\n\r\n";
    const std::array<net::const_buffer, 5> request_buffers{
        net::buffer(kReqPrefix.data(), kReqPrefix.size()),
        net::buffer(spider_x.data(), spider_x.size()),
        net::buffer(kReqMid.data(), kReqMid.size()),
        net::buffer(host.data(), host.size()),
        net::buffer(kReqSuffix.data(), kReqSuffix.size()),
    };
    try {
        co_await impl.Write(request_buffers);
        std::string{}.swap(spider_x);
        (void)co_await impl.ReadMultiBuffer();
    } catch (const std::exception&) {
        // The camouflage exchange is best-effort; authentication still
        // fails regardless of the origin's response or close behavior.
    }
}

}  // namespace

net::awaitable<bool> TlsStream::Handshake() {
    if (handshake_done_) {
        co_return true;
    }
    if (!impl_.tcp->IsOpen()) co_return false;
    Impl::ActiveDirection active(impl_.handshaking);

    struct RealityHandshakeCleanup {
        TlsStream& self;
        ~RealityHandshakeCleanup() noexcept {
            SSL* ssl = self.NativeSsl();
            ClearRealityClientState(ssl, self.reality_client_state_);
            if (self.is_server_) {
                ClearRealityServerConnState(ssl);
            }
        }
    } reality_cleanup{*this};

    try {
        (void)co_await impl_.Perform(Impl::Kind::Handshake);
    } catch (const IoSystemError& error) {
        const auto& ec = error.code();
        if (ec == io_error::operation_aborted || ec == io_error::eof ||
            ec == net::ssl::error::stream_truncated) {
            LOG_NET_DEBUG("TLS handshake ended > {}", ec.message());
        } else if (is_server_ && ec.category() == net::error::get_ssl_category() &&
                   IsBenignServerHandshakeError(static_cast<unsigned long>(ec.value()))) {
            LOG_NET_DEBUG("TLS handshake ignored (non-TLS traffic on TLS port) > {}", ec.message());
        } else {
            LOG_NET_WARN("TLS handshake failed > {}", ec.message());
        }
        impl_.Abort();
        co_return false;
    }

    if (reality_client_state_ &&
        !VerifyRealityClientHandshake(NativeSsl(), *reality_client_state_)) {
        std::string spider_x(reality_client_state_->spider_x);
        ClearRealityClientState(NativeSsl(), reality_client_state_);
        if (!spider_x.empty()) {
            co_await SendRealityCamouflageRequest(impl_, NativeSsl(), std::move(spider_x));
        }
        impl_.Abort();
        co_return false;
    }

    const unsigned char* alpn_data = nullptr;
    unsigned int alpn_len = 0;
    SSL_get0_alpn_selected(NativeSsl(), &alpn_data, &alpn_len);
    if (alpn_data && alpn_len > 0) {
        impl_.negotiated_alpn.assign(
            reinterpret_cast<const char*>(alpn_data), alpn_len);
    }

    impl_.tcp->ResetReadableBudget();
    handshake_done_ = true;
    if (!allow_raw_read_) {
        (void)impl_.TryEnableKtls(is_server_);
        if (!impl_.tcp->IsOpen()) {
            co_return false;
        }
    }
    co_return true;
}

std::string_view TlsStream::NegotiatedAlpn() const {
    if (!impl_.negotiated_alpn.empty()) {
        return impl_.negotiated_alpn;
    }
    const SSL* ssl = NativeSsl();
    if (!ssl) return {};

    const unsigned char* data = nullptr;
    unsigned int len = 0;
    SSL_get0_alpn_selected(ssl, &data, &len);

    if (data && len > 0) {
        return std::string_view(reinterpret_cast<const char*>(data), len);
    }
    return {};
}

bool TlsStream::EnableRawRead() noexcept {
    if (impl_.ktls || !handshake_done_ || impl_.handshaking || impl_.read_active ||
        impl_.invocation || !impl_.tcp->CanRead()) return false;
    // BoringSSL reads only the bytes the current TLS record still needs, so a
    // completed SSL_read never fetches the next record. Refuse an outstanding
    // partial encrypted record rather than losing it or mistaking it for raw
    // Vision bytes.
    if (SSL_has_pending(NativeSsl()) && SSL_pending(NativeSsl()) == 0) return false;
    impl_.raw_read = true;
    return true;
}

void TlsStream::DisableRawRead() noexcept {
    allow_raw_read_ = false;
    if (handshake_done_ && !shutdown_initiated_ && !impl_.raw_read &&
        !impl_.ktls && !impl_.read_active && !impl_.write_active &&
        !impl_.handshaking && !impl_.invocation) {
        (void)impl_.TryEnableKtls(is_server_);
    }
}

void TlsStream::PrependReadBytes(std::span<const uint8_t> data) {
    if (data.empty()) return;
    if (!impl_.tcp->CanRead()) {
        throw IoSystemError(io_error::operation_aborted, "TLS read closed");
    }
    common::MultiBuffer prefix;
    if (!prefix.AppendSpan(data)) {
        throw std::bad_alloc();
    }
    PrependReadMultiBuffer(std::move(prefix));
}

void TlsStream::PrependReadMultiBuffer(common::MultiBuffer&& mb) {
    if (mb.byte_size() == 0) {
        mb.clear();
        return;
    }
    if (!impl_.tcp->CanRead()) {
        mb.clear();
        throw IoSystemError(io_error::operation_aborted, "TLS read closed");
    }
    if (!impl_.prepended_plaintext.empty()) {
        impl_.prepended_plaintext.MoveTo(mb);
    }
    impl_.prepended_plaintext = std::move(mb);
}

net::awaitable<std::size_t> TlsStream::AsyncRead(net::mutable_buffer buffer) {
    if (handshake_done_ && impl_.prepended_plaintext.empty()) {
        if (impl_.ktls) {
            return impl_.KtlsAsyncRead(buffer);
        }
        if (!impl_.raw_read || SSL_pending(NativeSsl()) != 0) {
            return impl_.AsyncRead(buffer);
        }
    }
    return AsyncReadSlow(buffer);
}

net::awaitable<std::size_t> TlsStream::AsyncReadSlow(net::mutable_buffer buffer) {
    if (!impl_.tcp->CanRead() || buffer.size() == 0) co_return 0;
    if (!impl_.prepended_plaintext.empty()) {
        co_return impl_.prepended_plaintext.ConsumePrefixTo(
            std::span<uint8_t>(static_cast<uint8_t*>(buffer.data()), buffer.size()));
    }
    if (!handshake_done_ && !co_await Handshake())
        throw IoSystemError(io_error::connection_reset, "TLS handshake failed during read");
    if (impl_.ktls) {
        co_return co_await impl_.KtlsAsyncRead(buffer);
    }
    if (impl_.raw_read && SSL_pending(NativeSsl()) == 0) {
        Impl::ActiveDirection active(impl_.read_active);
        co_return co_await impl_.tcp->AsyncRead(buffer);
    }
    co_return co_await impl_.AsyncRead(buffer);
}

net::awaitable<common::MultiBuffer> TlsStream::ReadMultiBuffer() {
    if (handshake_done_ && impl_.prepended_plaintext.empty()) {
        if (impl_.ktls) {
            return impl_.KtlsReadMultiBuffer();
        }
        if (!impl_.raw_read || SSL_pending(NativeSsl()) != 0) {
            return impl_.ReadMultiBuffer();
        }
    }
    return ReadMultiBufferSlow();
}

bool TlsStream::TryReadMultiBuffer(common::MultiBuffer& out) noexcept {
    if (!impl_.tcp->CanRead() || Cancellation().Stopped() || impl_.read_active) {
        return false;
    }
    if (!impl_.prepended_plaintext.empty()) {
        out = std::move(impl_.prepended_plaintext);
        return true;
    }
    if (!handshake_done_) {
        return false;
    }
    if (impl_.ktls) {
        return impl_.KtlsTryReadMultiBuffer(out);
    }
    if (impl_.raw_read && SSL_pending(NativeSsl()) == 0) {
        return impl_.tcp->TryReadMultiBuffer(out);
    }
    if ((SSL_get_shutdown(NativeSsl()) & SSL_RECEIVED_SHUTDOWN) != 0) {
        return false;
    }
    const int pending = SSL_pending(NativeSsl());
    if (pending <= 0) {
        return false;
    }
    auto lease = impl_.engine_gate.TryAcquire();
    if (!lease) {
        return false;
    }
    common::BufferGuard buf{common::Buffer::New()};
    if (!buf) {
        return false;
    }
    const int wanted = static_cast<int>(
        std::min<std::size_t>(buf->Available(), static_cast<std::size_t>(pending)));
    if (ERR_peek_error() != 0) ERR_clear_error();
    const int n = SSL_read(NativeSsl(), buf->Tail().data(), wanted);
    if (ERR_peek_error() != 0) ERR_clear_error();
    if (n <= 0) {
        return false;
    }
    buf->Produce(static_cast<uint32_t>(n));
    out = common::MultiBuffer{std::move(buf)};
    return true;
}

net::awaitable<common::MultiBuffer> TlsStream::ReadMultiBufferSlow() {
    if (!impl_.tcp->CanRead()) co_return common::MultiBuffer{};
    if (!impl_.prepended_plaintext.empty()) {
        co_return std::move(impl_.prepended_plaintext);
    }
    if (!handshake_done_ && !co_await Handshake())
        throw IoSystemError(io_error::connection_reset, "TLS handshake failed during read");
    if (impl_.ktls) {
        co_return co_await impl_.KtlsReadMultiBuffer();
    }
    if (impl_.raw_read && SSL_pending(NativeSsl()) == 0) {
        Impl::ActiveDirection active(impl_.read_active);
        co_return co_await impl_.tcp->ReadMultiBuffer();
    }
    co_return co_await impl_.ReadMultiBuffer();
}

net::awaitable<void> TlsStream::WriteMultiBuffer(common::MultiBuffer mb) {
    if (handshake_done_ && !shutdown_initiated_ && impl_.tcp->CanWrite()) {
        if (impl_.ktls) {
            return impl_.KtlsWrite({}, std::move(mb));
        }
        return impl_.Write({}, std::move(mb));
    }
    return AsyncStream::WriteMultiBuffer(std::move(mb));
}

bool TlsStream::TryWriteMultiBuffer(common::MultiBuffer& mb) noexcept {
    if (!handshake_done_ || shutdown_initiated_ || !impl_.ktls) {
        return false;
    }
    return impl_.KtlsTryWriteMultiBuffer(mb);
}

net::awaitable<void> TlsStream::WriteBuffers(
    std::span<const net::const_buffer> buffers) {
    if (handshake_done_ && !shutdown_initiated_ && impl_.tcp->CanWrite()) {
        if (impl_.ktls) {
            return impl_.KtlsWrite(buffers);
        }
        return impl_.Write(buffers);
    }
    return WriteBuffersSlow(buffers);
}

net::awaitable<void> TlsStream::WriteBuffersSlow(
    std::span<const net::const_buffer> buffers) {
    if (!impl_.tcp->CanWrite() || shutdown_initiated_)
        throw IoSystemError(io_error::broken_pipe);
    if (!handshake_done_ && !co_await Handshake())
        throw IoSystemError(io_error::connection_reset, "TLS handshake failed during write");
    if (impl_.ktls) {
        co_await impl_.KtlsWrite(buffers);
        co_return;
    }
    co_await impl_.Write(buffers);
}

void TlsStream::ShutdownRead() {
    impl_.prepended_plaintext.clear();
    impl_.tcp->ShutdownRead();
}

void TlsStream::ShutdownWrite() {
    if (handshake_done_ && !shutdown_initiated_) {
        shutdown_initiated_ = true;
    }
    impl_.tcp->ShutdownWrite();
}

net::awaitable<void> TlsStream::AsyncShutdownWrite() {
    if (shutdown_initiated_) co_return;
    if (impl_.handshaking) throw std::logic_error("TLS shutdown during handshake");
    shutdown_initiated_ = true;
    // Vision cmd2 removes the outer TLS framing in the peer's raw direction.
    // An outer close_notify would then corrupt its inner TLS stream. Ordinary
    // opposite-direction SSL_write remains enabled until this half-close.
    if (handshake_done_ && impl_.tcp->CanWrite() && !impl_.raw_read) {
        if (impl_.ktls) {
            try {
                co_await impl_.KtlsShutdownWrite();
            } catch (...) {
                impl_.Abort();
                throw;
            }
        } else {
            Impl::ActiveDirection active(impl_.write_active);
            try {
                (void)co_await impl_.Perform(Impl::Kind::Shutdown);
            } catch (...) {
                impl_.Abort();
                throw;
            }
        }
    }
    impl_.tcp->ShutdownWrite();
}

void TlsStream::Close() {
    NotifyClosed();
    shutdown_initiated_ = true;
    impl_.prepended_plaintext.clear();
    impl_.tcp->Close();
}

void TlsStream::CloseAbortive() {
    NotifyClosed();
    shutdown_initiated_ = true;
    impl_.prepended_plaintext.clear();
    impl_.Abort();
}

void TlsStream::Cancel() noexcept {
    NotifyCancellation();
    impl_.tcp->Cancel();
}

bool TlsStream::IsOpen() const {
    return impl_.tcp->IsOpen();
}

bool TlsStream::IsCleanForIdlePool() const noexcept {
    if (!handshake_done_ || shutdown_initiated_ || impl_.raw_read ||
        !impl_.prepended_plaintext.empty()) {
        return false;
    }
    if (impl_.ktls) {
        if (impl_.ktls->received_shutdown || impl_.ktls->sent_shutdown ||
            impl_.ktls_pending_alert_error || !impl_.ktls->handshake_buf.empty()) {
            return false;
        }
        return impl_.tcp && impl_.tcp->IsCleanForIdlePool();
    }
    const SSL* ssl = NativeSsl();
    if (!ssl ||
        (SSL_get_shutdown(ssl) & (SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN)) != 0 ||
        SSL_pending(ssl) != 0 ||
        SSL_has_pending(ssl) != 0) {
        return false;
    }
    return impl_.tcp && impl_.tcp->IsCleanForIdlePool();
}


// ============================================================================
// 工厂函数实现
// ============================================================================

net::awaitable<std::unique_ptr<TlsStream>> WrapTlsServer(
    std::unique_ptr<TcpStream> inner,
    SslContext& ctx,
    bool allow_raw_read) {

    auto stream = std::make_unique<TlsStream>(std::move(inner), ctx, true, allow_raw_read);

    if (!co_await stream->Handshake()) {
        co_return nullptr;
    }

    co_return stream;
}

net::awaitable<std::unique_ptr<TlsStream>> WrapTlsClient(
    std::unique_ptr<TcpStream> inner,
    SslContext& ctx,
    std::string_view server_name,
    bool allow_raw_read) {

    auto stream = std::make_unique<TlsStream>(std::move(inner), ctx, false, allow_raw_read);

    if (!server_name.empty() && !stream->SetServerIdentity(server_name)) {
        co_return nullptr;
    }

    if (!co_await stream->Handshake()) {
        co_return nullptr;
    }

    co_return stream;
}

net::awaitable<std::unique_ptr<TlsStream>> WrapRealityClient(
    std::unique_ptr<TcpStream> inner,
    SslContext& ctx,
    const RealityConfig& reality,
    std::string_view server_name,
    bool allow_raw_read) {

    auto stream = std::make_unique<TlsStream>(std::move(inner), ctx, false, allow_raw_read);

    const std::string_view effective_sni =
        server_name.empty() ? std::string_view(reality.server_name) : server_name;
    if (!effective_sni.empty() && !stream->SetServerIdentity(effective_sni)) {
        co_return nullptr;
    }
    if (!stream->SetRealityClient(reality)) {
        co_return nullptr;
    }

    if (!co_await stream->Handshake()) {
        co_return nullptr;
    }

    co_return stream;
}

}  // namespace transport
