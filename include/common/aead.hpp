#pragma once

#include <openssl/aead.h>
#include <openssl/mem.h>

#include <climits>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <optional>
#include <span>

namespace common {

// The key schedule is prepared once; records use BoringSSL's atomic AEAD API.
// One context serves either direction: Seal for outgoing records, Open for
// incoming ones. Callers retain ciphertext until the whole record is
// available and publish plaintext only after authentication succeeds.
class AeadContext {
public:
    static constexpr size_t kNonceSize = 12;
    static constexpr size_t kTagSize = 16;

    AeadContext() noexcept = default;
    AeadContext(const AeadContext&) = delete;
    AeadContext& operator=(const AeadContext&) = delete;
    AeadContext(AeadContext&&) noexcept = default;
    AeadContext& operator=(AeadContext&&) noexcept = default;

    bool Configure(const EVP_AEAD* cipher, std::span<const uint8_t> key) {
        ready_ = false;
        nonce_size_ = 0;
        if (!cipher || key.size() != EVP_AEAD_key_length(cipher)) return false;
        const size_t nonce_len = EVP_AEAD_nonce_length(cipher);
        if (nonce_len == 0) return false;
        if (!ctx_) {
            ctx_.reset(EVP_AEAD_CTX_new(cipher, key.data(), key.size(), kTagSize));
            if (!ctx_) throw std::bad_alloc();
        } else {
            // Authentication trials replace the key without reallocating the context.
            EVP_AEAD_CTX_cleanup(ctx_.get());
            EVP_AEAD_CTX_zero(ctx_.get());
            if (EVP_AEAD_CTX_init(ctx_.get(), cipher, key.data(), key.size(),
                                  kTagSize, nullptr) != 1) return false;
        }
        nonce_size_ = nonce_len;
        ready_ = true;
        return true;
    }

    std::optional<size_t> Seal(std::span<const uint8_t> nonce,
                               std::span<const uint8_t> plaintext,
                               std::span<const uint8_t> aad,
                               std::span<uint8_t> output) noexcept {
        if (!ready_ || !ctx_ || nonce.size() != nonce_size_ ||
            plaintext.size() > INT_MAX || aad.size() > INT_MAX ||
            output.size() < kTagSize || output.size() - kTagSize < plaintext.size())
            return std::nullopt;
        size_t written = 0;
        if (EVP_AEAD_CTX_seal(ctx_.get(), output.data(), &written, output.size(),
                              nonce.data(), nonce.size(), plaintext.data(),
                              plaintext.size(), aad.data(), aad.size()) != 1)
            return std::nullopt;
        return written;
    }

    std::optional<size_t> Open(std::span<const uint8_t> nonce,
                               std::span<const uint8_t> ciphertext,
                               std::span<const uint8_t> aad,
                               std::span<uint8_t> output) noexcept {
        if (!ready_ || !ctx_ || nonce.size() != nonce_size_ ||
            ciphertext.size() > INT_MAX || aad.size() > INT_MAX ||
            ciphertext.size() < kTagSize || output.size() < ciphertext.size() - kTagSize)
            return std::nullopt;
        size_t written = 0;
        if (EVP_AEAD_CTX_open(ctx_.get(), output.data(), &written, output.size(),
                              nonce.data(), nonce.size(), ciphertext.data(),
                              ciphertext.size(), aad.data(), aad.size()) != 1)
            return std::nullopt;
        return written;
    }

private:
    bssl::UniquePtr<EVP_AEAD_CTX> ctx_;
    size_t nonce_size_ = 0;
    bool ready_ = false;
};

// Stack-owned AEAD context: zero-initialized on construction so early exit
// before Init() is always safe to clean up, and cleansed on destruction.
struct ScopedAeadCtx {
    EVP_AEAD_CTX ctx;
    ScopedAeadCtx() noexcept { EVP_AEAD_CTX_zero(&ctx); }
    ScopedAeadCtx(const ScopedAeadCtx&) = delete;
    ScopedAeadCtx& operator=(const ScopedAeadCtx&) = delete;
    ~ScopedAeadCtx() noexcept {
        EVP_AEAD_CTX_cleanup(&ctx);
        OPENSSL_cleanse(&ctx, sizeof(ctx));
    }

    [[nodiscard]] bool Init(const EVP_AEAD* cipher,
                            std::span<const uint8_t> key,
                            size_t tag_size = AeadContext::kTagSize) noexcept {
        EVP_AEAD_CTX_cleanup(&ctx);
        EVP_AEAD_CTX_zero(&ctx);
        return cipher != nullptr &&
               EVP_AEAD_CTX_init(&ctx, cipher, key.data(), key.size(),
                                 tag_size, nullptr) == 1;
    }

    void Reset() noexcept {
        EVP_AEAD_CTX_cleanup(&ctx);
        EVP_AEAD_CTX_zero(&ctx);
    }

    [[nodiscard]] bool Open(std::span<const uint8_t> nonce,
                            std::span<const uint8_t> ciphertext,
                            std::span<const uint8_t> aad,
                            std::span<uint8_t> output,
                            size_t& out_len) noexcept {
        out_len = 0;
        return EVP_AEAD_CTX_open(&ctx, output.data(), &out_len, output.size(),
                                 nonce.data(), nonce.size(),
                                 ciphertext.data(), ciphertext.size(),
                                 aad.data(), aad.size()) == 1;
    }
};

[[nodiscard]] inline bool SealOneShotAead(
    const EVP_AEAD* cipher,
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> aad,
    std::span<uint8_t> output) noexcept {
    constexpr size_t tag_size = AeadContext::kTagSize;
    if (!cipher || output.size() < tag_size || output.size() - tag_size < plaintext.size()) {
        return false;
    }
    ScopedAeadCtx aead;
    size_t written = 0;
    const size_t expected = plaintext.size() + tag_size;
    return aead.Init(cipher, key, tag_size) &&
           EVP_AEAD_CTX_seal(&aead.ctx, output.data(), &written, output.size(),
                             nonce.data(), nonce.size(),
                             plaintext.data(), plaintext.size(),
                             aad.data(), aad.size()) == 1 &&
           written == expected;
}

[[nodiscard]] inline bool SealScatterOneShotAead(
    const EVP_AEAD* cipher,
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> aad,
    uint8_t* ciphertext,
    std::span<uint8_t> tag) noexcept {
    if (!cipher || tag.empty()) {
        return false;
    }
    ScopedAeadCtx aead;
    size_t tag_len = 0;
    return aead.Init(cipher, key, tag.size()) &&
           EVP_AEAD_CTX_seal_scatter(&aead.ctx, ciphertext,
                                     tag.data(), &tag_len, tag.size(),
                                     nonce.data(), nonce.size(),
                                     plaintext.data(), plaintext.size(),
                                     nullptr, 0,
                                     aad.data(), aad.size()) == 1 &&
           tag_len == tag.size();
}

[[nodiscard]] inline bool OpenOneShotAead(
    const EVP_AEAD* cipher,
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce,
    std::span<const uint8_t> ciphertext,
    std::span<const uint8_t> aad,
    std::span<uint8_t> output,
    size_t& out_len) noexcept {
    constexpr size_t tag_size = AeadContext::kTagSize;
    out_len = 0;
    if (!cipher || ciphertext.size() < tag_size ||
        output.size() < ciphertext.size() - tag_size) {
        return false;
    }
    ScopedAeadCtx aead;
    return aead.Init(cipher, key, tag_size) &&
           aead.Open(nonce, ciphertext, aad, output, out_len);
}

}  // namespace common
