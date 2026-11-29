#include "transport/ws_stream.hpp"
#include "common/scoped_cleanse.hpp"
#include "transport/http1_handshake.hpp"
#include "common/const_buffer_span.hpp"
#include "infra/log.hpp"

#include <openssl/base64.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <algorithm>
#include <string_view>


namespace transport {

std::array<char, 28> EncodeWsAccept(std::string_view ws_key) noexcept {
    constexpr std::string_view kWsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    uint8_t sha1[SHA_DIGEST_LENGTH];
    SHA_CTX context;
    SHA1_Init(&context);
    SHA1_Update(&context, ws_key.data(), ws_key.size());
    SHA1_Update(&context, kWsGuid.data(), kWsGuid.size());
    SHA1_Final(sha1, &context);
    OPENSSL_cleanse(&context, sizeof(context));
    std::array<uint8_t, 29> encoded{};
    EVP_EncodeBlock(encoded.data(), sha1, sizeof(sha1));
    OPENSSL_cleanse(sha1, sizeof(sha1));
    std::array<char, 28> out{};
    std::memcpy(out.data(), encoded.data(), out.size());
    OPENSSL_cleanse(encoded.data(), encoded.size());
    return out;
}

namespace {
void AddPayloadSize(size_t& total, size_t size) {
    if (size > BaseWsStream::kMaxFrameSize - total)
        throw IoSystemError(io_error::message_size, "WebSocket frame exceeds payload budget");
    total += size;
}

// An inner EOF is not an error of its own: the read stays empty and
// AcceptInnerRead judges it. Call only from the catch handler.
void RethrowUnlessEof(const IoSystemError& error) {
    if (error.code() != io_error::eof) throw;
}

}  // namespace

BaseWsStream::BaseWsStream(
    std::unique_ptr<AsyncStream> inner, bool is_client)
    : inner_(std::move(inner)), is_client_(is_client) {}

BaseWsStream::~BaseWsStream() noexcept {
    Close();
}

void BaseWsStream::SetPendingMultiBuffer(common::MultiBuffer&& mb) {
    if (mb.byte_size() == 0) {
        mb.clear();
        return;
    }
    pending_data_.MoveTo(mb);
    pending_data_ = std::move(mb);
}

bool BaseWsStream::Utf8State::Consume(std::span<const uint8_t> bytes) noexcept {
    for (const uint8_t byte : bytes) {
        if (remaining != 0) {
            if (byte < minimum || byte > maximum) return false;
            --remaining;
            minimum = 0x80;
            maximum = 0xbf;
        } else if (byte <= 0x7f) {
            continue;
        } else if (byte >= 0xc2 && byte <= 0xdf) {
            remaining = 1;
        } else if (byte >= 0xe0 && byte <= 0xef) {
            remaining = 2;
            if (byte == 0xe0) minimum = 0xa0;
            if (byte == 0xed) maximum = 0x9f;
        } else if (byte >= 0xf0 && byte <= 0xf4) {
            remaining = 3;
            if (byte == 0xf0) minimum = 0x90;
            if (byte == 0xf4) maximum = 0x8f;
        } else {
            return false;
        }
    }
    return true;
}

[[noreturn]] void BaseWsStream::ProtocolFailure(const char* reason) {
    CloseAbortive();
    throw IoSystemError(io_error::connection_reset, reason);
}

bool BaseWsStream::HasPendingBytes() noexcept {
    if (closed_ || read_closed_) return false;
    pending_data_.ReleaseIfIdle();
    return pending_data_.byte_size() > 0;
}

bool BaseWsStream::TryFillHeaderFromPending() noexcept {
    if (header_used_ < header_required_ && HasPendingBytes()) {
        header_used_ += pending_data_.ConsumePrefixTo(
            std::span<uint8_t>(header_.data() + header_used_,
                               header_required_ - header_used_));
        pending_data_.ReleaseIfIdle();
    }
    return header_used_ == header_required_;
}

// Commits one completed inner read. RFC 6455 §7.1.5: the lower layer ending
// before a Close frame is a truncation unless this side already stopped.
bool BaseWsStream::AcceptInnerRead(common::MultiBuffer&& next) {
    if (next.empty()) {
        if (!closed_ && !read_closed_)
            ProtocolFailure("WebSocket truncated without Close");
        return false;
    }
    next.MoveTo(pending_data_);
    return HasPendingBytes();
}

net::awaitable<bool> BaseWsStream::EnsurePendingData() {
    if (HasPendingBytes()) co_return true;
    if (closed_ || read_closed_) co_return false;
    common::MultiBuffer next;
    try {
        next = co_await inner_->ReadMultiBuffer();
    } catch (const IoSystemError& error) {
        RethrowUnlessEof(error);
    }
    co_return AcceptInnerRead(std::move(next));
}

void BaseWsStream::ConsumePayloadBytes(std::span<uint8_t> bytes) {
    if (frame_masked_)
        MaskData(bytes.data(), bytes.size(), frame_mask_key_.data(), frame_mask_offset_);
    frame_mask_offset_ += bytes.size();
    frame_payload_remaining_ -= bytes.size();
    if (text_message_ && !text_utf8_.Consume(bytes))
        ProtocolFailure("WebSocket invalid UTF-8 text message");
    if (frame_payload_remaining_ == 0) FinishDataFrame();
}

void BaseWsStream::FinishDataFrame() {
    if (frame_fin_ && text_message_ && text_utf8_.remaining != 0)
        ProtocolFailure("WebSocket incomplete UTF-8 text message");
    read_stage_ = ReadStage::Header;
}

void BaseWsStream::ValidateClose() {
    // RFC 6455 §§5.5.1, 7.4, 8.1: a Close is empty or status + UTF-8 reason.
    if (control_used_ == 1) ProtocolFailure("WebSocket invalid Close payload length");
    if (control_used_ < 2) return;
    const unsigned status = common::LoadU16BE(control_payload_.data());
    const bool standard = status >= 1000 && status <= 1014 &&
                          status != 1004 && status != 1005 && status != 1006;
    if (!standard && !(status >= 3000 && status <= 4999))
        ProtocolFailure("WebSocket invalid Close status");
    Utf8State reason;
    if (!reason.Consume(std::span<const uint8_t>(control_payload_.data() + 2,
                                               control_used_ - 2)) ||
        reason.remaining != 0)
        ProtocolFailure("WebSocket invalid Close reason");
}

bool BaseWsStream::TryAdvanceDataFrameFromPending() {
    while (!closed_ && !read_closed_ && !peer_closed_cleanly_) {
        switch (read_stage_) {
            case ReadStage::Header: {
                if (!TryFillHeaderFromPending()) return false;
                // No extensions are negotiated. RFC 6455 §§5.2–5.5 require
                // rejecting reserved bits/opcodes, wrong mask direction and
                // fragmented or oversized control frames before their body.
                if ((header_[0] & 0x70) != 0)
                    ProtocolFailure("WebSocket unexpected RSV bits");
                frame_opcode_ = static_cast<Opcode>(header_[0] & 0x0f);
                switch (frame_opcode_) {
                    case Opcode::CONTINUATION:
                    case Opcode::TEXT:
                    case Opcode::BINARY:
                    case Opcode::CLOSE:
                    case Opcode::PING:
                    case Opcode::PONG:
                        break;
                    default:
                        ProtocolFailure("WebSocket reserved opcode");
                }
                frame_fin_ = (header_[0] & 0x80) != 0;
                frame_masked_ = (header_[1] & 0x80) != 0;
                if (frame_masked_ == is_client_)
                    ProtocolFailure("WebSocket invalid mask direction");
                const uint8_t length = header_[1] & 0x7f;
                const bool control = (header_[0] & 0x08) != 0;
                if (control && (!frame_fin_ || length > 125))
                    ProtocolFailure("WebSocket invalid control frame");
                if (length >= 126) {
                    header_required_ = length == 126 ? 4 : 10;
                    read_stage_ = ReadStage::Length;
                } else {
                    frame_payload_remaining_ = length;
                    header_required_ = 2 + (frame_masked_ ? 4 : 0);
                    read_stage_ = ReadStage::Mask;
                }
                break;
            }
            case ReadStage::Length: {
                if (!TryFillHeaderFromPending()) return false;
                const uint64_t length = header_required_ == 4
                    ? common::LoadU16BE(header_.data() + 2)
                    : common::LoadU64BE(header_.data() + 2);
                if ((header_required_ == 4 && length < 126) ||
                    (header_required_ == 10 && (length < 65536 || (header_[2] & 0x80))))
                    ProtocolFailure("WebSocket noncanonical payload length");
                if (length > kMaxFrameSize)
                    ProtocolFailure("WebSocket frame exceeds payload budget");
                frame_payload_remaining_ = length;
                header_required_ += frame_masked_ ? 4 : 0;
                read_stage_ = ReadStage::Mask;
                break;
            }
            case ReadStage::Mask: {
                if (!TryFillHeaderFromPending()) return false;
                if (frame_masked_)
                    std::memcpy(frame_mask_key_.data(),
                                header_.data() + header_required_ - 4, 4);
                frame_mask_offset_ = 0;
                header_used_ = 0;
                header_required_ = 2;
                if ((static_cast<uint8_t>(frame_opcode_) & 0x08) != 0) {
                    control_used_ = 0;
                    read_stage_ = ReadStage::Control;
                    return false;
                }
                if (frame_opcode_ == Opcode::CONTINUATION) {
                    if (!fragmented_)
                        ProtocolFailure("WebSocket unexpected continuation");
                } else {
                    if (fragmented_)
                        ProtocolFailure("WebSocket interrupted fragmented message");
                    text_message_ = frame_opcode_ == Opcode::TEXT;
                    text_utf8_ = {};
                }
                fragmented_ = !frame_fin_;
                read_stage_ = ReadStage::Payload;
                break;
            }
            case ReadStage::Payload:
                if (frame_payload_remaining_ != 0) return true;
                FinishDataFrame();
                break;
            case ReadStage::Control:
                return false;
        }
    }
    return false;
}

net::awaitable<bool> BaseWsStream::PrepareNextDataFrame() {
    while (!closed_ && !read_closed_ && !peer_closed_cleanly_) {
        if (TryAdvanceDataFrameFromPending()) co_return true;
        if (read_stage_ != ReadStage::Control) {
            if (!co_await EnsurePendingData()) co_return false;
            continue;
        }
        while (frame_payload_remaining_ != 0) {
            if (!HasPendingBytes() && !co_await EnsurePendingData()) co_return false;
            const size_t n = pending_data_.ConsumePrefixTo(
                std::span<uint8_t>(control_payload_.data() + control_used_,
                                   static_cast<size_t>(frame_payload_remaining_)));
            pending_data_.ReleaseIfIdle();
            if (n == 0) co_return false;
            if (frame_masked_)
                MaskData(control_payload_.data() + control_used_, n,
                             frame_mask_key_.data(), control_used_);
            control_used_ += n;
            frame_payload_remaining_ -= n;
        }
        const auto payload = std::span<const uint8_t>(
            control_payload_.data(), control_used_);
        if (frame_opcode_ == Opcode::CLOSE) {
            ValidateClose();
            if (fragmented_)
                ProtocolFailure("WebSocket Close during fragmented message");
            peer_closed_cleanly_ = true;
            try {
                co_await WriteControlFrame(Opcode::CLOSE, payload);
            } catch (const IoSystemError& e) {
                if (e.code() == io_error::operation_aborted) throw;
                Close();
            }
            co_return false;
        }
        if (frame_opcode_ == Opcode::PING)
            co_await WriteControlFrame(Opcode::PONG, payload);
        read_stage_ = ReadStage::Header;
    }
    co_return false;
}

net::awaitable<size_t> BaseWsStream::AsyncRead(net::mutable_buffer buffer) {
    if (buffer.size() == 0) co_return 0;
    while (!(TryAdvanceDataFrameFromPending() && HasPendingBytes())) {
        if (closed_ || read_closed_ || peer_closed_cleanly_) co_return 0;
        if (read_stage_ == ReadStage::Control) {
            if (!co_await PrepareNextDataFrame()) co_return 0;
            continue;
        }
        common::MultiBuffer next;
        try {
            next = co_await inner_->ReadMultiBuffer();
        } catch (const IoSystemError& error) {
            RethrowUnlessEof(error);
        }
        if (!AcceptInnerRead(std::move(next))) co_return 0;
    }
    const size_t size = static_cast<size_t>(std::min<uint64_t>(
        buffer.size(), frame_payload_remaining_));
    auto* data = static_cast<uint8_t*>(buffer.data());
    // A single read-some commits its bytes immediately. Filling the requested
    // buffer would both delay small messages and lose an unreported prefix if
    // a later lower-layer read were cancelled.
    const size_t n = pending_data_.ConsumePrefixTo(std::span<uint8_t>(data, size));
    pending_data_.ReleaseIfIdle();
    if (n == 0) co_return 0;
    ConsumePayloadBytes({data, n});
    co_return n;
}

net::awaitable<common::MultiBuffer> BaseWsStream::ReadMultiBuffer() {
    while (!(TryAdvanceDataFrameFromPending() && HasPendingBytes())) {
        if (closed_ || read_closed_ || peer_closed_cleanly_) co_return common::MultiBuffer{};
        if (read_stage_ == ReadStage::Control) {
            if (!co_await PrepareNextDataFrame()) co_return common::MultiBuffer{};
            continue;
        }
        common::MultiBuffer next;
        try {
            next = co_await inner_->ReadMultiBuffer();
        } catch (const IoSystemError& error) {
            RethrowUnlessEof(error);
        }
        if (!AcceptInnerRead(std::move(next))) co_return common::MultiBuffer{};
    }
    if (const auto* front = pending_data_.FrontBuffer();
        front && front->Len() <= frame_payload_remaining_) {
        common::BufferGuard output = pending_data_.pop_front();
        pending_data_.ReleaseIfIdle();
        ConsumePayloadBytes(output->Bytes());
        co_return common::MultiBuffer{std::move(output)};
    }
    common::BufferGuard output{common::Buffer::New()};
    if (!output) throw std::bad_alloc();
    const size_t size = static_cast<size_t>(std::min<uint64_t>(
        output->Available(), frame_payload_remaining_));
    auto* data = output->Tail().data();
    const size_t n = pending_data_.ConsumePrefixTo(std::span<uint8_t>(data, size));
    pending_data_.ReleaseIfIdle();
    if (n == 0) co_return common::MultiBuffer{};
    ConsumePayloadBytes({data, n});
    output->Produce(static_cast<uint32_t>(n));
    co_return common::MultiBuffer{std::move(output)};
}

void BaseWsStream::CheckWritable() const {
    if (closed_ || close_requested_ || write_closed_)
        throw IoSystemError(io_error::broken_pipe, "WebSocket write after Close");
}

// Contended path only; callers take the uncontended gate inline.
net::awaitable<BaseWsStream::WriteGate::Lease> BaseWsStream::AcquireWrite(
    net::cancellation_slot cancellation) {
    // Cancel() is reusable, so only this acquisition is cancelled. Closing the
    // shared gate is reserved for terminal shutdown, not a sniff deadline.
    transport::CancellationBridge wait(cancellation, Cancellation());
    if (wait.Cancelled()) throw IoSystemError(io_error::operation_aborted);
    auto lease = co_await write_gate_.Acquire(false, wait.Slot());
    if (!lease || wait.Cancelled()) throw IoSystemError(io_error::operation_aborted);
    co_return lease;
}

namespace {

constexpr size_t kInlineWsClientFrameCapacity = 512;

size_t EncodeInlineMaskedWsFrame(
    uint8_t* dst,
    std::span<const uint8_t> header_bytes,
    std::span<const net::const_buffer> buffers,
    std::span<const uint8_t, 4> mask) noexcept {
    std::memcpy(dst, header_bytes.data(), header_bytes.size());
    size_t write_pos = header_bytes.size();
    size_t offset = 0;
    for (const auto& buffer : buffers) {
        if (buffer.size() == 0) continue;
        std::memcpy(dst + write_pos, buffer.data(), buffer.size());
        MaskData(dst + write_pos, buffer.size(), mask.data(), offset);
        write_pos += buffer.size();
        offset += buffer.size();
    }
    return write_pos;
}

}  // namespace

[[gnu::noinline]] net::awaitable<void> BaseWsStream::WriteInlineMaskedFrame(
    std::span<const uint8_t> header,
    std::span<const net::const_buffer> buffers,
    std::span<const uint8_t, 4> mask) {
    std::array<uint8_t, kInlineWsClientFrameCapacity> inline_frame;
    const size_t frame_len = EncodeInlineMaskedWsFrame(
        inline_frame.data(), header, buffers, mask);
    const net::const_buffer output(inline_frame.data(), frame_len);
    co_await inner_->WriteBuffers({&output, 1});
}

net::awaitable<void> BaseWsStream::WriteDataFrame(
    std::span<const net::const_buffer> buffers, size_t size) {
    if (size == 0) co_return;
    const auto state = co_await net::this_coro::cancellation_state;
    if (closed_ || state.cancelled() != net::cancellation_type::none)
        throw IoSystemError(io_error::operation_aborted);
    auto lease = write_gate_.TryAcquire();
    if (!lease) lease = co_await AcquireWrite(state.slot());
    CheckWritable();
    uint8_t mask[4]{};
    if (is_client_ && RAND_bytes(mask, sizeof(mask)) != 1)
        throw IoSystemError(io_error::fault, "WebSocket mask generation failed");
    const auto header = EncodeFrameHeader(size, Opcode::BINARY, is_client_, mask);
    try {
        if (!is_client_) {
            common::ConstBufferSpanBuilder<16> output;
            output.Append(net::buffer(header.bytes.data(), header.size));
            output.AppendBuffers(buffers);
            co_await inner_->WriteBuffers(output.Span());
        } else {
            if (header.size + size <= kInlineWsClientFrameCapacity) {
                co_await WriteInlineMaskedFrame(
                    std::span<const uint8_t>(header.bytes.data(), header.size),
                    buffers,
                    mask);
            } else {
                common::BufferGuard scratch{common::Buffer::New()};
                if (!scratch) throw std::bad_alloc();
                std::memcpy(scratch->Tail().data(), header.bytes.data(), header.size);
                scratch->Produce(header.size);
                size_t offset = 0;
                for (const auto& buffer : buffers) {
                    const auto* data = static_cast<const uint8_t*>(buffer.data());
                    size_t remaining = buffer.size();
                    while (remaining != 0) {
                        if (scratch->Available() == 0) {
                            const auto bytes = scratch->Bytes();
                            const net::const_buffer output(bytes.data(), bytes.size());
                            co_await inner_->WriteBuffers({&output, 1});
                            scratch->Reset();
                        }
                        const size_t chunk = std::min(remaining, scratch->Available());
                        uint8_t* dst = scratch->Tail().data();
                        std::memcpy(dst, data, chunk);
                        MaskData(dst, chunk, mask, offset);
                        scratch->Produce(chunk);
                        data += chunk;
                        remaining -= chunk;
                        offset += chunk;
                    }
                }
                if (!scratch->IsEmpty()) {
                    const auto bytes = scratch->Bytes();
                    const net::const_buffer output(bytes.data(), bytes.size());
                    co_await inner_->WriteBuffers({&output, 1});
                }
            }
        }
    } catch (...) {
        // A cancelled or failed physical write may already have sent a prefix.
        // It cannot be retried or followed by another frame on this connection.
        CloseAbortive();
        throw;
    }
}

net::awaitable<void> BaseWsStream::WriteBuffers(
    std::span<const net::const_buffer> buffers) {
    CheckWritable();
    size_t size = 0;
    for (const auto& buffer : buffers) AddPayloadSize(size, buffer.size());
    return WriteDataFrame(buffers, size);
}

net::awaitable<void> BaseWsStream::WriteMultiBuffer(common::MultiBuffer buffers) {
    struct ClearOnExit {
        common::MultiBuffer& mb;
        ~ClearOnExit() { mb.clear(); }
    } clear_guard{buffers};
    CheckWritable();
    const size_t size = buffers.byte_size();
    if (size > kMaxFrameSize)
        throw IoSystemError(io_error::message_size, "WebSocket frame exceeds payload budget");
    if (size == 0) co_return;
    const auto state = co_await net::this_coro::cancellation_state;
    if (closed_ || state.cancelled() != net::cancellation_type::none)
        throw IoSystemError(io_error::operation_aborted);
    auto lease = write_gate_.TryAcquire();
    if (!lease) lease = co_await AcquireWrite(state.slot());
    CheckWritable();
    uint8_t mask[4]{};
    if (is_client_ && RAND_bytes(mask, sizeof(mask)) != 1)
        throw IoSystemError(io_error::fault, "WebSocket mask generation failed");
    const auto header = EncodeFrameHeader(size, Opcode::BINARY, is_client_, mask);
    try {
        std::array<net::const_buffer, 2> output;
        size_t count = 0;
        output[count++] = net::buffer(header.bytes.data(), header.size);
        if (const auto bytes = buffers.MutableFrontSpan(); !bytes.empty()) {
            if (is_client_) {
                MaskData(bytes.data(), bytes.size(), mask, 0);
            }
            output[count++] = net::buffer(bytes.data(), bytes.size());
        }
        co_await inner_->WriteBuffers({output.data(), count});
    } catch (...) {
        CloseAbortive();
        throw;
    }
}
net::awaitable<void> BaseWsStream::WriteControlFrame(
    Opcode opcode, std::span<const uint8_t> payload) {
    const bool closing = opcode == Opcode::CLOSE;
    const auto state = co_await net::this_coro::cancellation_state;
    if (closed_ || state.cancelled() != net::cancellation_type::none)
        throw IoSystemError(io_error::operation_aborted);
    auto lease = write_gate_.TryAcquire();
    if (!lease) lease = co_await AcquireWrite(state.slot());
    if (write_closed_ || (!closing && close_requested_)) co_return;
    if (closing) close_requested_ = true;
    uint8_t mask[4]{};
    if (is_client_ && RAND_bytes(mask, sizeof(mask)) != 1)
        throw IoSystemError(io_error::fault, "WebSocket mask generation failed");
    const auto header = EncodeFrameHeader(payload.size(), opcode, is_client_, mask);
    std::array<uint8_t, 14 + 125> frame;
    std::memcpy(frame.data(), header.bytes.data(), header.size);
    if (!payload.empty()) std::memcpy(frame.data() + header.size, payload.data(), payload.size());
    if (is_client_) MaskData(frame.data() + header.size, payload.size(), mask);
    const net::const_buffer output(frame.data(), header.size + payload.size());
    try {
        co_await inner_->WriteBuffers({&output, 1});
        if (closing) {
            write_closed_ = true;
            co_await inner_->AsyncShutdownWrite();
        }
    } catch (...) {
        CloseAbortive();
        throw;
    }
}

net::awaitable<void> BaseWsStream::AsyncShutdownWrite() {
    if (closed_ || write_closed_) co_return;
    constexpr std::array<uint8_t, 2> normal_close{0x03, 0xe8};
    co_await WriteControlFrame(Opcode::CLOSE, normal_close);
}

void BaseWsStream::ShutdownWrite() {
    if (closed_ || write_closed_) return;
    // Synchronous shutdown cannot wait behind an in-flight frame or complete
    // the closing handshake; it must not splice a TCP FIN into that frame.
    CloseAbortive();
}

void BaseWsStream::ShutdownRead() {
    if (read_closed_) return;
    read_closed_ = true;
    pending_data_.clear();
    inner_->ShutdownRead();
}

void BaseWsStream::Close() {
    if (closed_) return;
    closed_ = true;
    close_requested_ = true;
    NotifyClosed();
    write_gate_.Cancel();
    pending_data_.clear();
    inner_->Close();
}

void BaseWsStream::CloseAbortive() {
    if (closed_) return;
    closed_ = true;
    close_requested_ = true;
    NotifyClosed();
    write_gate_.Cancel();
    pending_data_.clear();
    inner_->CloseAbortive();
}

void BaseWsStream::Cancel() noexcept {
    NotifyCancellation();
    inner_->Cancel();
}

bool BaseWsStream::IsOpen() const { return !closed_ && inner_->IsOpen(); }
int BaseWsStream::NativeHandle() const { return inner_->NativeHandle(); }
TcpStream* BaseWsStream::BaseTcpStream() { return BaseTcpStreamOf(*inner_); }
const TcpStream* BaseWsStream::BaseTcpStream() const {
    return BaseTcpStreamOf(std::as_const(*inner_));
}

net::awaitable<WsHandshakeResult> BaseWsStream::Handshake(
    std::string_view host,
    std::string_view path,
    const HttpHeaders* headers,
    uint64_t conn_id) {
    // RFC 6455 §4.1: 密钥必须是随机生成的 16 字节 base64 编码
    uint8_t raw_key[16];
    if (RAND_bytes(raw_key, sizeof(raw_key)) != 1) [[unlikely]] {
        LOG_CONN_DEBUG(conn_id, "WebSocket client failed to generate handshake nonce");
        co_return tl::unexpected(common::ErrorCode::INTERNAL);
    }
    std::array<uint8_t, 25> ws_key_buf{};
    EVP_EncodeBlock(ws_key_buf.data(), raw_key, sizeof(raw_key));
    OPENSSL_cleanse(raw_key, sizeof(raw_key));
    common::ScopedCleanse cleanse_ws_key{ws_key_buf};
    const std::string_view ws_key(reinterpret_cast<const char*>(ws_key_buf.data()), 24);
    const std::string_view req_path = EffectiveHttpPath(path);
    host = ResolveConfiguredHttpHost({}, headers, host);
    auto head = co_await ExecuteHttp1UpgradeClientHandshake(
        *inner_, "WebSocket", conn_id, host, req_path, headers, ws_key);
    if (!head) {
        co_return tl::unexpected(head.error());
    }

    const std::string_view accept = common::TrimAscii(
        ExtractHeaderValueCI(head->Text(), "Sec-WebSocket-Accept"));
    if (accept.empty()) {
        LOG_CONN_DEBUG(conn_id, "WebSocket client missing Sec-WebSocket-Accept");
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }

    const auto expected_accept = EncodeWsAccept(ws_key);
    if (accept != std::string_view(expected_accept.data(), expected_accept.size())) {
        LOG_CONN_DEBUG(conn_id, "WebSocket client received invalid Sec-WebSocket-Accept");
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }

    if (auto read_ahead = head->TakeReadAheadMultiBuffer(); !read_ahead.empty()) {
        SetPendingMultiBuffer(std::move(read_ahead));
    }

    LOG_CONN_DEBUG(conn_id, "WebSocket client handshake completed (host={} path={})",
                   PublicHttpTargetForLog(host),
                   PublicHttpTargetForLog(req_path));
    co_return WsHandshakeResult{};
}

}  // namespace transport

