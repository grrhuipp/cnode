#include "xhttp_client.hpp"

#include "http2_session.hpp"
#include "xhttp_session.hpp"
#include "common/multi_buffer.hpp"
#include "common/binary_text_codec.hpp"
#include "common/ip_address.hpp"
#include "infra/log.hpp"
#include "transport/async_write_gate.hpp"
#include "transport/tcp_stream.hpp"
#include "transport/transport_stack.hpp"

#include <openssl/rand.h>

#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <string>
#include <vector>

namespace transport {

namespace {

[[nodiscard]] std::string BuildXHttpSplitPath(
    const XHttpConfig& cfg,
    std::string_view session_id) {
    std::string path(cfg.normalized_path);
    path.append(session_id);
    return path;
}

[[nodiscard]] bool HasNonEmptyBuffer(std::span<const net::const_buffer> buffers) noexcept {
    for (const auto& buffer : buffers) {
        if (buffer.size() > 0) {
            return true;
        }
    }
    return false;
}

class XHttpSplitOutboundStreamBase : public AsyncStream {
protected:
    struct DownlinkCancellation final : common::CancellationSubscription {
        explicit DownlinkCancellation(XHttpSplitOutboundStreamBase& owner) noexcept
            : owner(owner) {}
        XHttpSplitOutboundStreamBase& owner;

    private:
        void OnCancellation(common::Cancellation event) noexcept override {
            owner.OnDownlinkCancellation(event);
        }
    };

    struct InFlightUploadScope final : common::CancellationSubscription {
        XHttpSplitOutboundStreamBase& owner;
        TcpStream* tcp;

        InFlightUploadScope(XHttpSplitOutboundStreamBase& owner, TcpStream* tcp) noexcept
            : owner(owner), tcp(tcp) {
            owner.in_flight_upload_tcp_ = tcp;
            if (tcp) {
                Resubscribe(tcp->Cancellation());
            }
        }

        ~InFlightUploadScope() noexcept {
            Unsubscribe();
            if (tcp) {
                const bool write_expired = tcp->ConsumeWriteTimeout();
                const bool idle_expired = tcp->ConsumeIdleTimeout();
                const bool deadline_expired = tcp->ConsumePhaseDeadline();
                if (write_expired || idle_expired || deadline_expired) {
                    owner.upload_write_expired_ = true;
                }
            }
            if (owner.in_flight_upload_tcp_ == tcp) {
                owner.in_flight_upload_tcp_ = nullptr;
            }
        }

    private:
        void OnCancellation(common::Cancellation event) noexcept override {
            if (!tcp) return;
            const bool write_expired = tcp->ConsumeWriteTimeout();
            const bool idle_expired = tcp->ConsumeIdleTimeout();
            const bool deadline_expired = tcp->ConsumePhaseDeadline();
            if (write_expired || idle_expired || deadline_expired) {
                owner.upload_write_expired_ = true;
            }
            if (event.terminal) {
                if (owner.in_flight_upload_tcp_ == tcp) {
                    owner.in_flight_upload_tcp_ = nullptr;
                }
                tcp = nullptr;
            } else {
                Resubscribe(tcp->Cancellation());
            }
        }
    };

    XHttpSplitOutboundStreamBase(net::io_context& io_context,
                                 std::unique_ptr<AsyncStream> downlink,
                                 const OutboundTransportTarget& target,
                                 std::span<const OutboundDialCandidate> upload_candidates,
                                 std::string upload_path,
                                 uint64_t conn_id,
                                 const char* missing_settings_error)
        : io_context_(io_context)
        , downlink_(std::move(downlink))
        , request_spec_(target.stream_settings
                            ? XHttpOutboundRequestSpec::FromStreamSettings(*target.stream_settings)
                            : XHttpOutboundRequestSpec{})
        , security_context_(target.security_context)
        , tls_server_name_(target.tls_server_name)
        , ws_host_(target.HttpHost())
        , candidate_(upload_candidates.front())
        , upload_path_(std::move(upload_path))
        , base_upload_path_size_(upload_path_.size())
        , timeout_(target.timeout)
        , conn_id_(conn_id) {
        if (!target.stream_settings || !request_spec_.valid) {
            throw IoSystemError(io_error::broken_pipe, missing_settings_error);
        }
        upload_path_.reserve(base_upload_path_size_ + 21);
        if (upload_candidates.size() > 1) {
            upload_race_candidates_.assign(upload_candidates.begin(), upload_candidates.end());
        }
    }

public:
    void ShutdownRead() override {
        if (downlink_) {
            downlink_->ShutdownRead();
        }
    }

    void SetWriteTimeout(std::chrono::seconds timeout) override {
        write_timeout_ = timeout;
        upload_write_expired_ = false;
        if (downlink_) {
            downlink_->SetWriteTimeout(timeout);
        }
        if (in_flight_upload_tcp_) {
            in_flight_upload_tcp_->SetWriteTimeout(timeout);
        }
    }

    bool ConsumeWriteTimeout() noexcept override {
        const bool downlink_expired = downlink_ && downlink_->ConsumeWriteTimeout();
        const bool in_flight_expired =
            in_flight_upload_tcp_ && in_flight_upload_tcp_->ConsumeWriteTimeout();
        const bool prior_upload_expired = std::exchange(upload_write_expired_, false);
        return downlink_expired || in_flight_expired || prior_upload_expired;
    }

    void Cancel() noexcept override {
        NotifyCancellation();
        if (downlink_) {
            downlink_->Cancel();
        }
        if (in_flight_upload_tcp_) {
            in_flight_upload_tcp_->Cancel();
        }
    }

    void Close() override {
        CloseImpl(false);
    }

    void CloseAbortive() override {
        CloseImpl(true);
    }

    bool IsOpen() const override {
        return !closed_ && downlink_ && downlink_->IsOpen();
    }

protected:
    TcpStream* BaseTcpStream() override {
        return downlink_ ? BaseTcpStreamOf(*downlink_) : nullptr;
    }

    const TcpStream* BaseTcpStream() const override {
        return downlink_ ? BaseTcpStreamOf(*downlink_) : nullptr;
    }

    void SubscribeDownlink() noexcept {
        if (downlink_) {
            downlink_cancel_.Resubscribe(downlink_->Cancellation());
        }
    }

    void TouchDownlinkActivity() noexcept {
        if (downlink_) {
            downlink_->TouchActivity();
        }
    }

    virtual void CloseUpload(bool /*abortive*/) {}
    virtual void CancelUpload() noexcept {}

    void OnDownlinkCancellation(common::Cancellation event) noexcept {
        if (event.terminal) {
            if (downlink_ && (downlink_->ConsumeWriteTimeout() ||
                              downlink_->ConsumeIdleTimeout() ||
                              downlink_->ConsumePhaseDeadline())) {
                upload_write_expired_ = true;
            }
            write_closed_ = true;
            upload_gate_.Cancel();
            if (in_flight_upload_tcp_) {
                in_flight_upload_tcp_->CloseAbortive();
            }
            CloseUpload(true);
            this->NotifyClosed(event.reason);
        } else {
            if (downlink_ && (downlink_->ConsumeWriteTimeout() ||
                              downlink_->ConsumeIdleTimeout() ||
                              downlink_->ConsumePhaseDeadline())) {
                upload_write_expired_ = true;
            }
            if (in_flight_upload_tcp_) {
                in_flight_upload_tcp_->Cancel();
            }
            CancelUpload();
            // Without a logical source this stream's Cancellation() is the
            // downlink's physical source, whose detached batch already reaches
            // every waiter; re-notifying it would re-enter this callback.
            if (!downlink_ || &downlink_->Cancellation() != &this->Cancellation()) {
                this->NotifyCancellation(event.reason);
            }
            if (downlink_) {
                downlink_cancel_.Resubscribe(downlink_->Cancellation());
            }
        }
    }

    void CloseImpl(bool abortive) {
        downlink_cancel_.Unsubscribe();
        NotifyClosed();
        if (closed_) {
            return;
        }
        closed_ = true;
        write_closed_ = true;
        upload_gate_.Cancel();
        if (in_flight_upload_tcp_) {
            in_flight_upload_tcp_->CloseAbortive();
        }
        CloseUpload(abortive);
        if (downlink_) {
            if (abortive) {
                downlink_->CloseAbortive();
            } else {
                downlink_->Close();
            }
        }
    }
    net::awaitable<std::unique_ptr<AsyncStream>> DialUploadTcp(bool stream_up) {
        auto tcp_result = upload_race_candidates_.empty()
            ? co_await ConnectOutboundCandidate(io_context_, candidate_, timeout_)
            : co_await RaceUploadCandidates();
        if (!tcp_result.Ok()) {
            if (tcp_result.error == common::ErrorCode::DIAL_TIMEOUT) {
                upload_write_expired_ = true;
                throw IoSystemError(io_error::timed_out,
                    stream_up ? "xhttp stream-up dial timed out"
                              : "xhttp packet-up dial timed out");
            }
            throw IoSystemError(io_error::broken_pipe,
                stream_up ? "xhttp stream-up dial failed"
                          : "xhttp packet-up dial failed");
        }
        if (closed_ || write_closed_) {
            tcp_result.stream->CloseAbortive();
            throw IoSystemError(io_error::broken_pipe,
                stream_up ? "xhttp stream-up closed while dialing"
                          : "xhttp packet-up closed while dialing");
        }
        co_return std::move(tcp_result.stream);
    }

    net::awaitable<std::unique_ptr<AsyncStream>> DialAndBuildUploadRequest(
        std::string_view path,
        XHttpClientRequestKind kind,
        std::span<const net::const_buffer> payloads) {
        const bool stream_up = kind == XHttpClientRequestKind::StreamUp;
        auto tcp_stream = co_await DialUploadTcp(stream_up);
        tcp_stream->SetIdleTimeout(timeout_);
        tcp_stream->SetWriteTimeout(write_timeout_);
        (void)tcp_stream->StartPhaseDeadline(timeout_);

        TransportBuildResult build_result;
        {
            InFlightUploadScope in_flight_scope(*this, BaseTcpStreamOf(*tcp_stream));
            build_result = co_await BuildOutboundXHttpClientRequest(
                std::move(tcp_stream),
                request_spec_,
                security_context_,
                tls_server_name_,
                ws_host_,
                path,
                kind,
                payloads,
                conn_id_);
        }
        if (!build_result || !*build_result) {
            if ((!build_result && build_result.error() == common::ErrorCode::TIMEOUT) ||
                upload_write_expired_) {
                upload_write_expired_ = true;
                throw IoSystemError(io_error::timed_out,
                    stream_up ? "xhttp stream-up request timed out"
                              : "xhttp packet-up request timed out");
            }
            throw IoSystemError(io_error::broken_pipe,
                stream_up ? "xhttp stream-up request failed"
                          : "xhttp packet-up request failed");
        }
        if (stream_up && (closed_ || write_closed_)) {
            (*build_result)->CloseAbortive();
            throw IoSystemError(io_error::broken_pipe, "xhttp stream-up closed while opening");
        }
        co_return std::move(*build_result);
    }

    // 独立上行目标的首个上行请求按 RFC 8305 竞速全部候选，胜者此后固定复用并
    // 释放候选副本；失败时保留副本，下一请求重新竞速。上行请求由 upload_gate_
    // 串行，竞速期间副本不变。
    net::awaitable<DialResult> RaceUploadCandidates() {
        auto raced = co_await ConnectOrRaceOutboundCandidates(
            io_context_, conn_id_, upload_race_candidates_, timeout_);
        if (raced.candidate) {
            candidate_ = *raced.candidate;
            std::vector<OutboundDialCandidate>{}.swap(upload_race_candidates_);
        }
        co_return std::move(raced.tcp);
    }

    net::io_context& io_context_;
    std::unique_ptr<AsyncStream> downlink_;
    TcpStream* in_flight_upload_tcp_ = nullptr;
    XHttpOutboundRequestSpec request_spec_;
    SslContext* security_context_ = nullptr;
    std::string tls_server_name_;
    std::string ws_host_;
    OutboundDialCandidate candidate_;
    // 尚未选定的上行候选（会话级，元素数即已解析地址数）；空表示 candidate_ 已定。
    std::vector<OutboundDialCandidate> upload_race_candidates_;
    std::string upload_path_;
    size_t base_upload_path_size_ = 0;
    AsyncWriteGate upload_gate_;
    DownlinkCancellation downlink_cancel_{*this};
    std::chrono::seconds timeout_{0};
    std::chrono::seconds write_timeout_{0};
    uint64_t conn_id_ = 0;
    bool upload_write_expired_ = false;
    bool write_closed_ = false;
    bool closed_ = false;
};

class XHttpSplitClientStream final : public XHttpSplitOutboundStreamBase {
    struct UploadCancellation final : common::CancellationSubscription {
        explicit UploadCancellation(XHttpSplitClientStream& owner) noexcept : owner(owner) {}
        XHttpSplitClientStream& owner;

    private:
        void OnCancellation(common::Cancellation event) noexcept override {
            owner.OnUploadCancellation(event);
        }
    };

public:
    XHttpSplitClientStream(net::io_context& io_context,
                           std::unique_ptr<AsyncStream> downlink,
                           const OutboundTransportTarget& target,
                           std::span<const OutboundDialCandidate> upload_candidates,
                           std::string upload_path,
                           uint64_t conn_id)
        : XHttpSplitOutboundStreamBase(
              io_context,
              std::move(downlink),
              target,
              upload_candidates,
              std::move(upload_path),
              conn_id,
              "xhttp stream-up missing stream settings") {
        SubscribeDownlink();
    }

    ~XHttpSplitClientStream() noexcept override {
        upload_cancel_.Unsubscribe();
        downlink_cancel_.Unsubscribe();
        Close();
    }

    net::awaitable<size_t> AsyncRead(net::mutable_buffer buffer) override {
        if (downlink_) {
            return downlink_->AsyncRead(buffer);
        }
        return []() -> net::awaitable<size_t> { co_return 0; }();
    }

    net::awaitable<common::MultiBuffer> ReadMultiBuffer() override {
        if (downlink_) {
            return downlink_->ReadMultiBuffer();
        }
        return []() -> net::awaitable<common::MultiBuffer> { co_return common::MultiBuffer{}; }();
    }

    net::awaitable<void> WriteMultiBuffer(common::MultiBuffer mb) override {
        struct ClearGuard {
            common::MultiBuffer& mb;
            ~ClearGuard() noexcept { mb.clear(); }
        } clear_guard{mb};
        CheckUploadWritableBeforeAcquire();
        if (mb.byte_size() == 0) {
            co_return;
        }
        auto lease = upload_gate_.TryAcquire();
        if (!lease) lease = co_await upload_gate_.Acquire();
        CheckUploadLease(lease);
        if (upload_) {
            co_await upload_->WriteMultiBuffer(std::move(mb));
            TouchDownlinkActivity();
            co_return;
        }
        if (const auto bytes = mb.FrontSpan(); !bytes.empty()) {
            const net::const_buffer payload(bytes.data(), bytes.size());
            co_await OpenUploadLocked({&payload, 1});
            TouchDownlinkActivity();
        }
    }

    net::awaitable<void> WriteBuffers(std::span<const net::const_buffer> buffers) override {
        CheckUploadWritableBeforeAcquire();
        if (!HasNonEmptyBuffer(buffers)) {
            co_return;
        }
        auto lease = upload_gate_.TryAcquire();
        if (!lease) lease = co_await upload_gate_.Acquire();
        CheckUploadLease(lease);
        if (upload_) {
            co_await upload_->WriteBuffers(buffers);
            TouchDownlinkActivity();
            co_return;
        }
        co_await OpenUploadLocked(buffers);
        TouchDownlinkActivity();
    }

    void ShutdownWrite() override {
        if (write_closed_) {
            return;
        }
        write_closed_ = true;
        upload_cancel_.Unsubscribe();
        if (upload_) {
            upload_->ShutdownWrite();
        }
    }

    net::awaitable<void> AsyncShutdownWrite() override {
        if (closed_ || write_closed_) {
            co_return;
        }
        auto lease = upload_gate_.TryAcquire();
        if (!lease) lease = co_await upload_gate_.Acquire();
        if (!lease || closed_ || write_closed_) {
            co_return;
        }
        write_closed_ = true;
        if (upload_) {
            try {
                co_await upload_->AsyncShutdownWrite();
            } catch (...) {
                upload_cancel_.Unsubscribe();
                throw;
            }
        }
        upload_cancel_.Unsubscribe();
    }

    void SetWriteTimeout(std::chrono::seconds timeout) override {
        XHttpSplitOutboundStreamBase::SetWriteTimeout(timeout);
        if (upload_) {
            upload_->SetWriteTimeout(timeout);
        }
    }

    bool ConsumeWriteTimeout() noexcept override {
        const bool base_expired = XHttpSplitOutboundStreamBase::ConsumeWriteTimeout();
        const bool upload_expired = upload_ && upload_->ConsumeWriteTimeout();
        return base_expired || upload_expired;
    }

    void Cancel() noexcept override {
        XHttpSplitOutboundStreamBase::Cancel();
        if (upload_) {
            upload_->Cancel();
        }
    }

    void Close() override {
        upload_cancel_.Unsubscribe();
        XHttpSplitOutboundStreamBase::Close();
    }

    void CloseAbortive() override {
        upload_cancel_.Unsubscribe();
        XHttpSplitOutboundStreamBase::CloseAbortive();
    }

protected:
    void CloseUpload(bool abortive) override {
        upload_cancel_.Unsubscribe();
        if (!upload_) {
            return;
        }
        if (abortive) {
            upload_->CloseAbortive();
        } else {
            upload_->Close();
        }
    }

    void CancelUpload() noexcept override {
        if (upload_) {
            upload_->Cancel();
        }
    }

private:
    void CheckUploadWritableBeforeAcquire() const {
        // upload_failed_ is provisionally set while an open is in flight;
        // only a finished failed open poisons the stream.
        if (closed_ || write_closed_ || (upload_failed_ && !upload_opening_)) {
            throw IoSystemError(io_error::broken_pipe, "xhttp stream-up upload unavailable");
        }
    }

    void CheckUploadLease(const AsyncWriteGate::Lease& lease) const {
        if (!lease || closed_ || write_closed_ || upload_failed_) {
            throw IoSystemError(io_error::broken_pipe, "xhttp stream-up upload unavailable");
        }
    }

    void OnUploadCancellation(common::Cancellation event) noexcept {
        if (!upload_) {
            return;
        }
        if (upload_->ConsumeWriteTimeout()) {
            upload_write_expired_ = true;
        }
        if (write_closed_) {
            upload_cancel_.Unsubscribe();
            return;
        }
        if (event.terminal) {
            write_closed_ = true;
            upload_gate_.Cancel();
            downlink_cancel_.Unsubscribe();
            if (downlink_) {
                downlink_->CloseAbortive();
            }
            NotifyClosed(event.reason);
        } else {
            if (&upload_->Cancellation() != &this->Cancellation()) {
                this->NotifyCancellation(event.reason);
            }
            upload_cancel_.Resubscribe(upload_->Cancellation());
        }
    }

    // Single-flight under upload_gate_: the first writer opens the upload
    // request carrying |payload|, which holds at least one byte. A failed open
    // poisons the stream.
    net::awaitable<void> OpenUploadLocked(std::span<const net::const_buffer> payload) {
        upload_failed_ = true;
        upload_opening_ = true;
        struct OpeningScope {
            bool& opening;
            ~OpeningScope() { opening = false; }
        } opening_scope{upload_opening_};

        upload_ = co_await DialAndBuildUploadRequest(
            upload_path_, XHttpClientRequestKind::StreamUp, payload);
        upload_->ClearPhaseDeadline();
        upload_->SetIdleTimeout(std::chrono::seconds(0));
        upload_->SetWriteTimeout(write_timeout_);
        upload_failed_ = false;
        upload_cancel_.Resubscribe(upload_->Cancellation());
    }

    std::unique_ptr<AsyncStream> upload_;
    UploadCancellation upload_cancel_{*this};
    bool upload_opening_ = false;
    bool upload_failed_ = false;
};

class XHttpPacketUpClientStream final : public XHttpSplitOutboundStreamBase {
public:
    XHttpPacketUpClientStream(net::io_context& io_context,
                              std::unique_ptr<AsyncStream> downlink,
                              const OutboundTransportTarget& target,
                              std::span<const OutboundDialCandidate> upload_candidates,
                              std::string upload_path,
                              uint64_t conn_id)
        : XHttpSplitOutboundStreamBase(
              io_context,
              std::move(downlink),
              target,
              upload_candidates,
              std::move(upload_path),
              conn_id,
              "xhttp packet-up missing stream settings") {
        SubscribeDownlink();
    }

    ~XHttpPacketUpClientStream() noexcept override {
        downlink_cancel_.Unsubscribe();
        Close();
    }

    net::awaitable<size_t> AsyncRead(net::mutable_buffer buffer) override {
        return downlink_->AsyncRead(buffer);
    }

    net::awaitable<common::MultiBuffer> ReadMultiBuffer() override {
        return downlink_->ReadMultiBuffer();
    }

    net::awaitable<void> WriteMultiBuffer(common::MultiBuffer mb) override {
        if (closed_ || write_closed_) {
            mb.clear();
            CheckWritable();
        }
        return SendPacket({}, std::move(mb));
    }

    net::awaitable<void> WriteBuffers(std::span<const net::const_buffer> buffers) override {
        CheckWritable();
        return SendPacket(buffers);
    }

    void SetWriteTimeout(std::chrono::seconds timeout) override {
        XHttpSplitOutboundStreamBase::SetWriteTimeout(timeout);
        if (h1_upload_) {
            h1_upload_->SetWriteTimeout(timeout);
        }
        if (h2_upload_) {
            h2_upload_->SetWriteTimeout(timeout);
        }
    }

    bool ConsumeWriteTimeout() noexcept override {
        const bool base_expired = XHttpSplitOutboundStreamBase::ConsumeWriteTimeout();
        const bool h1_expired = h1_upload_ && h1_upload_->ConsumeWriteTimeout();
        const bool h2_expired = h2_upload_ && h2_upload_->ConsumeWriteTimeout();
        return base_expired || h1_expired || h2_expired;
    }

    void ShutdownWrite() override {
        write_closed_ = true;
        CloseUpload(false);
    }

    net::awaitable<void> AsyncShutdownWrite() override {
        write_closed_ = true;
        CloseUpload(false);
        co_return;
    }

protected:
    void CloseUpload(bool abortive) override {
        if (h1_upload_) {
            if (abortive) h1_upload_->CloseAbortive();
            else h1_upload_->Close();
            h1_upload_.reset();
        }
        if (h2_upload_) {
            if (abortive) h2_upload_->CloseAbortive();
            else h2_upload_->Close();
            h2_upload_.reset();
        }
    }

    void CancelUpload() noexcept override {
        if (h1_upload_) {
            h1_upload_->Cancel();
        }
        if (h2_upload_) {
            h2_upload_->Cancel();
        }
    }

private:
    void CheckWritable() const {
        if (closed_ || write_closed_) {
            throw IoSystemError(io_error::broken_pipe, "xhttp packet-up write after shutdown");
        }
    }

    [[noreturn]] void ThrowPacketRequestError(common::ErrorCode error) {
        if (error == common::ErrorCode::TIMEOUT || upload_write_expired_) {
            upload_write_expired_ = true;
            throw IoSystemError(io_error::timed_out, "xhttp packet-up request timed out");
        }
        throw IoSystemError(io_error::broken_pipe, "xhttp packet-up request failed");
    }

    net::awaitable<std::unique_ptr<AsyncStream>> DialSecuredPacketStream() {
        auto tcp_stream = co_await DialUploadTcp(false);
        tcp_stream->SetIdleTimeout(timeout_);
        tcp_stream->SetWriteTimeout(write_timeout_);
        (void)tcp_stream->StartPhaseDeadline(timeout_);
        TransportBuildResult secured;
        {
            InFlightUploadScope in_flight_scope(*this, BaseTcpStreamOf(*tcp_stream));
            secured = co_await ConnectOutboundXHttpSecurity(
                std::move(tcp_stream),
                request_spec_,
                security_context_,
                tls_server_name_,
                conn_id_);
        }
        if (!secured || !*secured) {
            ThrowPacketRequestError(secured ? common::ErrorCode::SOCKET_EOF : secured.error());
        }
        if (closed_ || write_closed_) {
            (*secured)->CloseAbortive();
            throw IoSystemError(io_error::broken_pipe, "xhttp packet-up closed while opening");
        }
        co_return std::move(*secured);
    }

    net::awaitable<void> SendPacketHttp1(
        HttpClientRequestView req,
        std::string_view authority,
        std::span<const net::const_buffer> payloads) {
        for (int attempt = 0; attempt < 2; ++attempt) {
            if (h1_upload_ && !h1_upload_->IsCleanForIdlePool()) {
                h1_upload_->CloseAbortive();
                h1_upload_.reset();
            }
            const bool reused = h1_upload_ != nullptr;
            if (!reused) {
                h1_upload_ = co_await DialSecuredPacketStream();
            }
            h1_upload_->SetIdleTimeout(timeout_);
            h1_upload_->SetWriteTimeout(write_timeout_);
            (void)h1_upload_->StartPhaseDeadline(timeout_);

            tl::expected<Http1PacketSendStatus, common::ErrorCode> status;
            {
                InFlightUploadScope in_flight_scope(*this, BaseTcpStreamOf(*h1_upload_));
                status = co_await ExecuteXHttp1PacketUpOnStream(
                    *h1_upload_, req, authority, payloads, reused);
            }
            if (status && *status == Http1PacketSendStatus::StaleIdleConnection &&
                reused && attempt == 0 && !upload_write_expired_ && !closed_ && !write_closed_) {
                h1_upload_->CloseAbortive();
                h1_upload_.reset();
                continue;
            }
            if (!status) {
                if (h1_upload_) {
                    h1_upload_->CloseAbortive();
                    h1_upload_.reset();
                }
                ThrowPacketRequestError(status.error());
            }
            if (*status == Http1PacketSendStatus::SentKeepAlive &&
                h1_upload_ && !closed_ && !write_closed_) {
                h1_upload_->ClearPhaseDeadline();
                h1_upload_->SetIdleTimeout(std::chrono::seconds(0));
            } else if (h1_upload_) {
                h1_upload_->Close();
                h1_upload_.reset();
            }
            co_return;
        }
    }

    net::awaitable<void> SendPacketHttp2(
        HttpClientRequestView req,
        std::string_view authority,
        std::span<const net::const_buffer> payloads) {
        if (h2_upload_ && h2_upload_->CanStartNextStream()) {
            auto* tcp = h2_upload_->UnderlyingTcpStream();
            if (tcp) {
                tcp->SetIdleTimeout(timeout_);
                tcp->SetWriteTimeout(write_timeout_);
                (void)tcp->StartPhaseDeadline(timeout_);
            }
            Http2PacketSendOutcome outcome = Http2PacketSendOutcome::Failed;
            {
                InFlightUploadScope in_flight_scope(*this, tcp);
                outcome = co_await h2_upload_->SendNextPacket(
                    req, authority, request_spec_.IsTlsLike(), payloads);
            }
            if (outcome == Http2PacketSendOutcome::Sent) {
                if (tcp && !closed_ && !write_closed_) {
                    tcp->ClearPhaseDeadline();
                    tcp->SetIdleTimeout(std::chrono::seconds(0));
                }
                co_return;
            }
            h2_upload_->CloseAbortive();
            h2_upload_.reset();
            if (outcome != Http2PacketSendOutcome::StaleIdleConnection ||
                upload_write_expired_ || closed_ || write_closed_) {
                ThrowPacketRequestError(common::ErrorCode::SOCKET_WRITE_FAILED);
            }
        } else if (h2_upload_) {
            h2_upload_->CloseAbortive();
            h2_upload_.reset();
        }

        auto secured = co_await DialSecuredPacketStream();
        secured->SetIdleTimeout(timeout_);
        secured->SetWriteTimeout(write_timeout_);
        (void)secured->StartPhaseDeadline(timeout_);
        tl::expected<std::unique_ptr<Http2PacketClient>, common::ErrorCode> opened;
        {
            InFlightUploadScope in_flight_scope(*this, BaseTcpStreamOf(*secured));
            opened = co_await OpenHttp2PacketClient(
                std::move(secured), req, authority, request_spec_.IsTlsLike(), payloads, conn_id_);
        }
        if (!opened || !*opened) {
            ThrowPacketRequestError(opened ? common::ErrorCode::SOCKET_WRITE_FAILED : opened.error());
        }
        h2_upload_ = std::move(*opened);
        if (auto* tcp = h2_upload_->UnderlyingTcpStream(); tcp && !closed_ && !write_closed_) {
            tcp->ClearPhaseDeadline();
            tcp->SetIdleTimeout(std::chrono::seconds(0));
        }
    }

    net::awaitable<void> SendPacket(
        std::span<const net::const_buffer> payloads,
        common::MultiBuffer owned = {}) {
        struct ClearOwned {
            common::MultiBuffer& mb;
            ~ClearOwned() noexcept { mb.clear(); }
        } clear_owned{owned};
        net::const_buffer single_owned;
        if (!owned.empty()) {
            const auto bytes = owned.FrontSpan();
            if (bytes.empty()) co_return;
            single_owned = net::buffer(bytes.data(), bytes.size());
            payloads = {&single_owned, 1};
        } else if (!HasNonEmptyBuffer(payloads)) {
            co_return;
        }
        auto lease = upload_gate_.TryAcquire();
        if (!lease) lease = co_await upload_gate_.Acquire();
        if (!lease) {
            throw IoSystemError(io_error::broken_pipe, "xhttp packet-up write after shutdown");
        }
        CheckWritable();

        const uint64_t seq = next_seq_++;
        // Packet-up request target: "<upload path>/<seq>".
        upload_path_.resize(base_upload_path_size_);
        upload_path_.push_back('/');
        std::array<char, 20> seq_text{};
        const auto [seq_end, ec] = std::to_chars(
            seq_text.data(), seq_text.data() + seq_text.size(), seq);
        (void)ec;  // 20 digits always fit a uint64_t.
        upload_path_.append(seq_text.data(), static_cast<size_t>(seq_end - seq_text.data()));

        XHttpRefererScratch referer_scratch;
        const HttpClientRequestView req = MakeXHttpClientRequestView(
            request_spec_.xhttp,
            upload_path_,
            "POST",
            request_spec_.IsTlsLike(),
            XHttpClientRequestKind::PacketUp,
            referer_scratch);
        const std::string_view authority = request_spec_.EffectiveAuthority(
            tls_server_name_, ws_host_, req.host, req.headers);

        if (request_spec_.use_http2) {
            co_await SendPacketHttp2(req, authority, payloads);
        } else {
            co_await SendPacketHttp1(req, authority, payloads);
        }
        TouchDownlinkActivity();
    }

    std::unique_ptr<AsyncStream> h1_upload_;
    std::unique_ptr<Http2PacketClient> h2_upload_;
    uint64_t next_seq_ = 0;
};

// 下行 GET 只在建连胜出的候选上发起；构建失败即本次拨号结果，不换候选重建。
net::awaitable<OutboundCandidateConnection> DialAndBuildXHttpDownlink(
    net::io_context& io_context,
    common::Context& ctx,
    const OutboundTransportTarget& target,
    std::string_view path) {

    const auto candidates = target.Candidates();
    auto connection = co_await ConnectOrRaceOutboundCandidates(
        io_context, ctx.conn_id, candidates, target.timeout);
    if (!connection.tcp.Ok()) {
        co_return OutboundCandidateConnection{.tcp = std::move(connection.tcp), .candidate = nullptr};
    }

    auto& tcp = connection.tcp.stream;
    tcp->SetIdleTimeout(target.timeout);
    (void)tcp->StartPhaseDeadline(target.timeout);

    const auto downlink_spec = XHttpOutboundRequestSpec::FromStreamSettings(*target.stream_settings);
    auto build_result = co_await BuildOutboundXHttpClientRequest(
        std::move(tcp),
        downlink_spec,
        target.security_context,
        target.tls_server_name,
        target.HttpHost(),
        path,
        XHttpClientRequestKind::Downlink,
        {},
        ctx.conn_id);
    if (!build_result) {
        co_return OutboundCandidateConnection{
            .tcp = DialResult::Fail(build_result.error()), .candidate = nullptr};
    }

    auto stream = std::move(*build_result);
    if (!stream) {
        co_return OutboundCandidateConnection{
            .tcp = DialResult::Fail(
                common::ErrorCode::SOCKET_EOF,
                "xhttp client request returned no stream"),
            .candidate = nullptr};
    }
    stream->ClearPhaseDeadline();
    stream->SetIdleTimeout(std::chrono::seconds(0));
    connection.tcp = DialResult::Success(std::move(stream));
    co_return connection;
}

}  // namespace

XHttpSessionId GenerateXHttpSessionId() noexcept {
    std::array<uint8_t, kXHttpSessionIdLength / 2> random{};
    if (RAND_bytes(random.data(), random.size()) != 1) {
        // 随机源不可用时任何会话 ID 都可预测，不降级继续拨号。
        std::abort();
    }
    XHttpSessionId id{};
    common::EncodeHexLowerTo(random, id);
    return id;
}

net::awaitable<DialResult> DialXHttpSplitOutboundTransport(
    net::io_context& io_context,
    common::Context& ctx,
    const OutboundTransportTarget& target) {

    if (!target.stream_settings) {
        co_return DialResult::Fail(common::ErrorCode::INVALID_ARGUMENT, "missing stream settings");
    }

    const auto mode = ResolveXHttpOutboundMode(*target.stream_settings);
    if (mode != XHttpMode::PacketUp && mode != XHttpMode::StreamUp) {
        co_return DialResult::Fail(common::ErrorCode::PROTOCOL_UNSUPPORTED, "unsupported xhttp mode");
    }

    const OutboundTransportTarget& downlink_target =
        target.xhttp_download_target ? *target.xhttp_download_target : target;
    if (!downlink_target.stream_settings || !downlink_target.stream_settings->IsXHttp()) {
        co_return DialResult::Fail(
            common::ErrorCode::INVALID_ARGUMENT,
            "invalid xhttp downlink target");
    }

    const XHttpSessionId session_id = GenerateXHttpSessionId();
    const std::string_view session_id_text(session_id.data(), session_id.size());
    const std::string downlink_path = BuildXHttpSplitPath(
        downlink_target.stream_settings->XHttp(), session_id_text);
    std::string upload_path = BuildXHttpSplitPath(
        target.stream_settings->XHttp(), session_id_text);

    auto downlink = co_await DialAndBuildXHttpDownlink(
        io_context, ctx, downlink_target, downlink_path);
    if (!downlink.tcp.Ok()) {
        co_return std::move(downlink.tcp);
    }

    // 上行与下行同一目标时沿用下行胜出的候选；独立上行目标交给会话在首个
    // 上行请求时竞速。
    const auto upload_candidates = target.xhttp_download_target
        ? target.Candidates()
        : std::span<const OutboundDialCandidate>(downlink.candidate, 1);
    if (upload_candidates.empty()) {
        co_return DialResult::Fail(
            common::ErrorCode::INVALID_ARGUMENT,
            "missing xhttp upload candidate");
    }

    if (mode == XHttpMode::PacketUp) {
        co_return DialResult::Success(
            std::make_unique<XHttpPacketUpClientStream>(
                io_context,
                std::move(downlink.tcp.stream),
                target,
                upload_candidates,
                std::move(upload_path),
                ctx.conn_id));
    }

    co_return DialResult::Success(
        std::make_unique<XHttpSplitClientStream>(
            io_context,
            std::move(downlink.tcp.stream),
            target,
            upload_candidates,
            std::move(upload_path),
            ctx.conn_id));
}

}  // namespace transport

