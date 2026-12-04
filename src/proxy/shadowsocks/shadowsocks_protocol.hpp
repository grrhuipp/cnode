#pragma once
#include "../handshake_errors.hpp"
#include "proxy/ss_cipher.hpp"
#include "app/user_store.hpp"
#include "common/length_prefixed_packet_buffer.hpp"
#include "common/multi_buffer.hpp"
#include "common/asio_types.hpp"
#include "common/byte_reader.hpp"
#include "common/aead.hpp"
#include "transport/async_stream.hpp"
#include "transport/link.hpp"

#include <openssl/aes.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <tl/expected.hpp>
namespace proxy {

// ============================================================================
// 密码类型
// ============================================================================

[[nodiscard]] bool Is2022Cipher(SsCipherType type) noexcept;
[[nodiscard]] bool Is2022AesCipher(SsCipherType type) noexcept;
[[nodiscard]] SsCipherType BaseCipherType(SsCipherType type) noexcept;
// TCP 流与 UDP 包共用的 2022/legacy → BoringSSL AEAD 映射；未知类型返回 nullptr。
[[nodiscard]] const EVP_AEAD* AeadAlgorithm(SsCipherType type) noexcept;

// ============================================================================
// 密钥派生
// ============================================================================

using KeyBytes = ::app::PreparedKeyBytes;

// 从密码派生主密钥（EVP_BytesToKey + MD5，Shadowsocks 标准）
[[nodiscard]] KeyBytes DeriveKey(std::string_view password, size_t key_size);
[[nodiscard]] KeyBytes Decode2022Psk(std::string_view password, size_t key_size);
[[nodiscard]] KeyBytes Build2022UserKeyFromUuid(
    std::string_view uuid,
    const SsCipherInfo& info);
[[nodiscard]] KeyBytes BuildMasterKey(std::string_view password, const SsCipherInfo& info);

[[nodiscard]] bool Derive2022Subkey(const uint8_t* key, size_t key_size,
                                    const uint8_t* salt, size_t salt_size,
                                    uint8_t* out_subkey);
[[nodiscard]] bool Derive2022IdentitySubkey(const uint8_t* key, size_t key_size,
                                            const uint8_t* salt, size_t salt_size,
                                            uint8_t* out_key);
[[nodiscard]] bool Hash2022Psk(std::span<const uint8_t> key,
                               std::span<uint8_t, 16> out_hash);

// 从主密钥 + 随机 salt 派生子密钥（HKDF-SHA1，ss-subkey）
[[nodiscard]] bool DeriveSsSubkey(const uint8_t* key, size_t key_size,
                                const uint8_t* salt, size_t salt_size,
                                uint8_t* out_subkey);

// 每次 Encrypt/Decrypt 后由调用方自增 nonce 计数器。
class SsAeadCipher {
public:
    // 认证试探通过 ResetKey 绑定候选密钥，记录层方向由 Seal/Open 表达。
    explicit SsAeadCipher(SsCipherType type);
    SsAeadCipher(SsCipherType type, const uint8_t* key, size_t key_size);
    ~SsAeadCipher() = default;

    SsAeadCipher(const SsAeadCipher&) = delete;
    SsAeadCipher& operator=(const SsAeadCipher&) = delete;
    SsAeadCipher(SsAeadCipher&& other) noexcept = default;
    SsAeadCipher& operator=(SsAeadCipher&& other) noexcept = default;

    [[nodiscard]] bool Encrypt(const uint8_t* nonce,
                               const uint8_t* plaintext,
                               size_t plaintext_len,
                               uint8_t* output) noexcept;

    [[nodiscard]] bool Decrypt(const uint8_t* nonce,
                               const uint8_t* ciphertext,
                               size_t ciphertext_len,
                               uint8_t* output) noexcept;

    [[nodiscard]] bool ResetKey(const uint8_t* key, size_t key_size);

    static constexpr size_t kTagSize = 16;

private:
    SsCipherType type_;
    common::AeadContext context_;
};

static constexpr size_t kMaxChunkPayload = 0x3FFF;

// ============================================================================
// SS2022 (AEAD-2022) 共享原语
//
// Unix 时间戳、AES-ECB 头块等握手辅助逻辑，
// 客户端（client.cpp）与服务端（server.cpp）完全一致，集中在协议私有头里避免
// 两份逐字复制。仅服务握手语义，不对外暴露为请求链路对象。
// ============================================================================
static constexpr size_t kSs2022MaxChunkPayload = 0xFFFF;
static constexpr size_t kSs2022RequestFixedHeaderSize = 1 + 8 + 2;
inline constexpr uint64_t kSs2022MaxTimestampSkew = 30;

inline uint64_t UnixSecondsNow() noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
}

inline bool TimestampFresh(uint64_t remote, uint64_t now) noexcept {
    return remote <= now + kSs2022MaxTimestampSkew &&
           remote + kSs2022MaxTimestampSkew >= now;
}

template<size_t Size>
    requires (Size == 16 || Size == 32)
inline bool AesBlocksCrypt(std::span<const uint8_t> key,
                           std::span<const uint8_t, Size> input,
                           std::span<uint8_t, Size> output,
                           bool encrypt) {
    if (key.size() != 16 && key.size() != 32) return false;
    // BoringSSL 保证单块可重叠；双块只能原地或不重叠，防止覆盖尚未读取的块。
    if constexpr (Size == 32) {
        const auto source = reinterpret_cast<uintptr_t>(input.data());
        const auto destination = reinterpret_cast<uintptr_t>(output.data());
        if (source != destination &&
            (source < destination ? destination - source : source - destination) < Size)
            return false;
    }

    // 同一同步操作内的同密钥头块只展开一次；密钥表用毕擦除，不进入连接或用户快照。
    // BoringSSL 保留软硬件分派。
    AES_KEY schedule;
    const auto bits = static_cast<unsigned>(key.size() * 8);
    const int status = encrypt
        ? AES_set_encrypt_key(key.data(), bits, &schedule)
        : AES_set_decrypt_key(key.data(), bits, &schedule);
    if (status == 0) {
        for (size_t offset = 0; offset < Size; offset += AES_BLOCK_SIZE) {
            if (encrypt) AES_encrypt(input.data() + offset, output.data() + offset, &schedule);
            else AES_decrypt(input.data() + offset, output.data() + offset, &schedule);
        }
    }
    OPENSSL_cleanse(&schedule, sizeof(schedule));
    return status == 0;
}

inline constexpr size_t kStreamChunkPayloadSize =
    common::Buffer::kSize - (2 + SsAeadCipher::kTagSize) - SsAeadCipher::kTagSize;

[[noreturn]] inline void ThrowSsWriteError(const char* what) {
    throw IoSystemError(io_error::connection_reset, what);
}

inline std::array<uint8_t, 12> MakeNonce(uint64_t counter) noexcept {
    std::array<uint8_t, 12> nonce{};
    for (size_t i = 0; i < 8; ++i)
        nonce[i] = static_cast<uint8_t>(counter >> (8 * i));
    return nonce;
}

inline void EncryptToMultiBuffer(SsAeadCipher& cipher,
                                 uint64_t& nonce,
                                 std::span<const uint8_t> bytes,
                                 common::MultiBuffer& out_mb,
                                 size_t* skip_first_bytes) {
    static constexpr size_t kLenHeaderSize = 2 + SsAeadCipher::kTagSize;

    const uint8_t* data = bytes.data();
    size_t remaining = bytes.size();
    if (skip_first_bytes && *skip_first_bytes > 0) {
        const size_t skip = std::min(*skip_first_bytes, remaining);
        data += skip;
        remaining -= skip;
        *skip_first_bytes -= skip;
        if (remaining == 0) {
            return;
        }
    }
    if (remaining == 0) {
        return;
    }

    constexpr size_t kChunkWireOverhead = kLenHeaderSize + SsAeadCipher::kTagSize;
    const size_t chunks = 1 + (remaining - 1) / kStreamChunkPayloadSize;
    if (chunks > (std::numeric_limits<size_t>::max() - remaining) / kChunkWireOverhead) {
        throw std::length_error("Shadowsocks encrypted stream overflow");
    }
    const size_t total_wire = remaining + chunks * kChunkWireOverhead;
    uint8_t* dst = out_mb.PrepareAppend(total_wire);
    size_t written = 0;
    while (remaining > 0) {
        const size_t chunk_size = std::min(remaining, kStreamChunkPayloadSize);
        uint8_t len_plain[2];
        common::StoreU16BE(len_plain, static_cast<uint16_t>(chunk_size));
        const auto nonce_l = MakeNonce(nonce);
        if (!cipher.Encrypt(nonce_l.data(), len_plain, 2, dst + written)) {
            throw IoSystemError(
                io_error::connection_reset,
                "Shadowsocks stream encrypt length failed");
        }
        ++nonce;

        const auto nonce_p = MakeNonce(nonce);
        if (!cipher.Encrypt(
                nonce_p.data(), data, chunk_size,
                dst + written + kLenHeaderSize)) {
            throw IoSystemError(
                io_error::connection_reset,
                "Shadowsocks stream encrypt payload failed");
        }
        ++nonce;

        written += kChunkWireOverhead + chunk_size;
        data += chunk_size;
        remaining -= chunk_size;
    }
    out_mb.CommitAppend(written);
}

// BoringSSL authenticates one complete record. Reuse a single input block in
// place; fragmented records borrow contiguous storage only for this operation.
[[nodiscard]] inline bool DecryptStreamPayload(
    SsAeadCipher& cipher, std::span<const uint8_t, 12> nonce,
    common::MultiBuffer ciphertext, common::MultiBuffer& output) {
    const size_t wire_size = ciphertext.byte_size();
    if (wire_size < SsAeadCipher::kTagSize) return false;
    const size_t payload_len = wire_size - SsAeadCipher::kTagSize;
    auto block = ciphertext.TakeFrontIfLen(wire_size);
    if (!block) return false;
    auto bytes = block->Bytes();
    if (!cipher.Decrypt(nonce.data(), bytes.data(), bytes.size(), bytes.data())) return false;
    block->end -= SsAeadCipher::kTagSize;
    if (payload_len != 0) output.push_back(std::move(block));
    return true;
}

[[nodiscard]] inline net::awaitable<tl::expected<void, common::ErrorCode>>
ReadAndDecryptStreamPayload(
    transport::AsyncStream& stream,
    SsAeadCipher& cipher,
    std::span<const uint8_t, 12> nonce,
    size_t payload_len,
    common::MultiBuffer& output) {
    if (payload_len > std::numeric_limits<size_t>::max() - SsAeadCipher::kTagSize) {
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }
    const size_t wire_size = payload_len + SsAeadCipher::kTagSize;
    common::BufferGuard block{common::Buffer::New()};
    if (!block) co_return tl::unexpected(common::ErrorCode::RESOURCE_EXHAUSTED);
    size_t filled = 0;
    while (filled < wire_size) {
        if (filled == block->capacity) {
            const size_t next_cap = std::min(wire_size, block->capacity * 2);
            common::BufferGuard grown{common::Buffer::New(next_cap)};
            if (!grown) co_return tl::unexpected(common::ErrorCode::RESOURCE_EXHAUSTED);
            std::memcpy(grown->data, block->data, filled);
            grown->Produce(filled);
            block = std::move(grown);
        }
        const size_t count = std::min(wire_size - filled, block->Available());
        if (auto read = co_await proxy::ReadHandshakeExact(
                stream, {block->Tail().data(), count}, proxy::HandshakeProgress::Started);
            !read) {
            co_return tl::unexpected(read.error());
        }
        block->Produce(count);
        filled += count;
    }
    if (!cipher.Decrypt(nonce.data(), block->data, wire_size, block->data)) {
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
    }
    block->end = payload_len;
    if (payload_len != 0) {
        try {
            output.push_back(std::move(block));
        } catch (const std::bad_alloc&) {
            co_return tl::unexpected(common::ErrorCode::RESOURCE_EXHAUSTED);
        }
    }
    co_return tl::expected<void, common::ErrorCode>{};
}

// Both TCP directions use this state machine. A length is authenticated and
// consumed once; partial ciphertext remains owned across cancellation. Return
// one record at a time, leaving a subsequent corrupt record for the next read
// rather than discarding its error after producing earlier plaintext.
class BodyReader final : public transport::MultiBufferReader {
public:
    BodyReader(SsAeadCipher cipher, uint64_t nonce, transport::MultiBufferReader& stream,
               size_t max_payload = kMaxChunkPayload)
        : cipher_(std::move(cipher)), nonce_(nonce), stream_(&stream),
          max_payload_(max_payload) {}

    BodyReader(const BodyReader&) = delete;
    BodyReader& operator=(const BodyReader&) = delete;
    BodyReader(BodyReader&&) noexcept = default;
    BodyReader& operator=(BodyReader&&) noexcept = default;

    common::CancellationSource& Cancellation() noexcept override { return stream_->Cancellation(); }
    transport::EofAction ReadEofAction() const noexcept override { return stream_->ReadEofAction(); }
    [[nodiscard]] bool TryReadMultiBuffer(common::MultiBuffer& out) noexcept override {
        if (failure_) return false;
        for (;;) {
            try {
                auto record = DecodePending();
                if (record.byte_size() != 0) {
                    ciphertext_.ReleaseIfIdle();
                    out = std::move(record);
                    return true;
                }
            } catch (...) {
                ciphertext_.clear();
                failure_ = std::current_exception();
                return false;
            }
            ciphertext_.ReleaseIfIdle();
            common::MultiBuffer raw;
            if (!stream_->TryReadMultiBuffer(raw) || raw.byte_size() == 0) {
                return false;
            }
            try {
                raw.MoveTo(ciphertext_, true);
            } catch (...) {
                ciphertext_.clear();
                failure_ = std::current_exception();
                return false;
            }
        }
    }
    net::awaitable<common::MultiBuffer> ReadMultiBuffer() override {
        if (failure_) std::rethrow_exception(failure_);
        for (;;) {
            try {
                auto record = DecodePending();
                if (record.byte_size() != 0) co_return record;
            } catch (...) {
                Fail();
            }
            ciphertext_.ReleaseIfIdle();
            auto raw = co_await stream_->ReadMultiBuffer();
            if (raw.byte_size() == 0) {
                common::ThrowIfCancelledOnEof(co_await net::this_coro::cancellation_state);
                if (length_ || ciphertext_.byte_size() != 0) {
                    try { throw transport::LinkError(common::ErrorCode::PROTOCOL_DECODE_FAILED); }
                    catch (...) { Fail(); }
                }
                co_return common::MultiBuffer{};
            }
            try { raw.MoveTo(ciphertext_, true); }
            catch (...) { Fail(); }
        }
    }

private:
    // Call only from a catch handler: latches and rethrows the active exception.
    [[noreturn]] void Fail() {
        ciphertext_.clear();
        failure_ = std::current_exception();
        throw;
    }

    common::MultiBuffer DecodePending() {
        for (;;) {
            if (!length_) {
                constexpr size_t kHeaderSize = 2 + SsAeadCipher::kTagSize;
                const auto header = ciphertext_.PrefixSpan(kHeaderSize);
                if (header.empty()) return {};
                std::array<uint8_t, 2> plain{};
                const auto nonce = MakeNonce(nonce_);
                if (!cipher_.Decrypt(nonce.data(), header.data(), header.size(), plain.data()))
                    throw transport::LinkError(common::ErrorCode::PROTOCOL_AUTH_FAILED);
                const size_t length = common::LoadU16BE(&plain[0]);
                if (length > max_payload_)
                    throw transport::LinkError(common::ErrorCode::PROTOCOL_DECODE_FAILED);
                length_ = length;
                ciphertext_.DropPrefixBytes(kHeaderSize);
                ++nonce_;
            }
            const size_t payload_len = *length_;
            const size_t wire_size = payload_len + SsAeadCipher::kTagSize;
            if (ciphertext_.byte_size() < wire_size) return {};
            const auto nonce = MakeNonce(nonce_);
            if (payload_len == 0) {
                // An authenticated zero-length record carries no application
                // data; verify it in place without allocating an 8 KiB Buffer.
                uint8_t empty_out = 0;
                const auto tag_span = ciphertext_.PrefixSpan(SsAeadCipher::kTagSize);
                if (!cipher_.Decrypt(nonce.data(), tag_span.data(), tag_span.size(), &empty_out))
                    throw transport::LinkError(common::ErrorCode::PROTOCOL_AUTH_FAILED);
                ciphertext_.DropPrefixBytes(SsAeadCipher::kTagSize);
                length_.reset();
                ++nonce_;
                continue;
            }
            if (ciphertext_.byte_size() == wire_size) {
                common::MultiBuffer decoded;
                if (!DecryptStreamPayload(cipher_, nonce, std::move(ciphertext_), decoded))
                    throw transport::LinkError(common::ErrorCode::PROTOCOL_AUTH_FAILED);
                length_.reset();
                ++nonce_;
                return decoded;
            }
            common::BufferGuard out{common::Buffer::New(payload_len)};
            if (!out) throw std::bad_alloc();
            const auto slice = ciphertext_.PrefixSpan(wire_size);
            if (!cipher_.Decrypt(nonce.data(), slice.data(), slice.size(), out->Tail().data()))
                throw transport::LinkError(common::ErrorCode::PROTOCOL_AUTH_FAILED);
            out->Produce(payload_len);
            ciphertext_.DropPrefixBytes(wire_size);
            length_.reset();
            ++nonce_;
            return common::MultiBuffer{std::move(out)};
        }
    }

    SsAeadCipher cipher_;
    uint64_t nonce_;
    transport::MultiBufferReader* stream_ = nullptr;
    size_t max_payload_;
    common::MultiBuffer ciphertext_;
    std::optional<size_t> length_;
    std::exception_ptr failure_;
};

}  // namespace proxy
