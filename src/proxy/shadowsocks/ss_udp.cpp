#include "ss_udp.hpp"
#include "common/scoped_cleanse.hpp"
#include "common/byte_reader.hpp"
#include "shadowsocks_protocol.hpp"
#include "common/address_codec.hpp"
#include "common/allocator.hpp"

#include <openssl/evp.h>
#include <openssl/aead.h>
#include <openssl/rand.h>
#include <openssl/siphash.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <span>

namespace proxy {

namespace {

constexpr size_t kSs2022UdpSeparateHeaderSize = 16;
constexpr size_t kSs2022UdpNonceSize = 24;
constexpr size_t kSs2022UdpSessionIdSize = 8;
constexpr size_t kSs2022UdpPacketIdSize = 8;
constexpr uint8_t kSs2022ClientPacket = 0;
constexpr uint8_t kSs2022ServerPacket = 1;
// SOCKS5 最短非空域名地址：ATYP、长度、一字节域名及两字节端口。
constexpr size_t kMinSocks5AddressSize = 1 + 1 + 1 + 2;

constexpr std::array<uint8_t, 12> kZeroNonce{};

struct Parsed2022Body {
    common::TargetAddress target;
    std::span<const uint8_t> payload;
    std::optional<common::ForwardedMetadata> forwarded;
};


[[nodiscard]] bool RandomBytes(std::span<uint8_t> out) {
    return out.empty() ||
           RAND_bytes(out.data(), static_cast<int>(out.size())) == 1;
}


[[nodiscard]] bool WriteClassicUdpPlaintext(const common::TargetAddress& target,
                                            size_t addr_size,
                                            const uint8_t* payload,
                                            size_t payload_len,
                                            std::span<uint8_t> plaintext,
                                            common::ForwardedMetadataView forwarded = {}) noexcept {
    if (addr_size == 0 || plaintext.size() != addr_size + payload_len) {
        return false;
    }
    if (payload_len > 0) {
        std::memmove(plaintext.data() + addr_size, payload, payload_len);
    }
    return common::EncodeAddressTo(
               target, plaintext.data(), addr_size, common::AddressWireFormat::Socks5, forwarded) == addr_size;
}

[[nodiscard]] constexpr size_t Ss2022BodyHeaderSize(bool response) noexcept {
    return response ? (1 + 8 + 8 + 2) : (1 + 8 + 2);
}

[[nodiscard]] bool Write2022BodyPlaintext(
    bool response,
    const common::TargetAddress& target,
    size_t addr_size,
    const uint8_t* payload,
    size_t payload_len,
    std::span<const uint8_t, 8> client_session_id,
    std::span<uint8_t> plaintext,
    common::ForwardedMetadataView forwarded = {}) noexcept {
    const size_t header_size = Ss2022BodyHeaderSize(response);
    if (addr_size == 0 || plaintext.size() != header_size + addr_size + payload_len) {
        return false;
    }
    if (payload_len > 0) {
        std::memmove(plaintext.data() + header_size + addr_size, payload, payload_len);
    }
    size_t pos = 0;
    plaintext[pos++] = response ? kSs2022ServerPacket : kSs2022ClientPacket;
    common::StoreU64BE(plaintext.data() + pos, UnixSecondsNow());
    pos += 8;
    if (response) {
        std::memcpy(plaintext.data() + pos, client_session_id.data(), client_session_id.size());
        pos += client_session_id.size();
    }
    common::StoreU16BE(plaintext.data() + pos, 0);
    pos += 2;
    return common::EncodeAddressTo(
               target, plaintext.data() + pos, addr_size, common::AddressWireFormat::Socks5,
               response ? common::ForwardedMetadataView{} : forwarded) == addr_size;
}

[[nodiscard]] std::optional<Parsed2022Body> Parse2022BodyPlaintext(
    std::span<const uint8_t> plaintext,
    const std::array<uint8_t, 8>* expected_client_session_id) {
    const bool response = expected_client_session_id != nullptr;
    const size_t min_header = Ss2022BodyHeaderSize(response);
    if (plaintext.size() < min_header ||
        plaintext[0] != (response ? kSs2022ServerPacket : kSs2022ClientPacket)) {
        return std::nullopt;
    }
    if (!TimestampFresh(common::LoadU64BE(plaintext.data() + 1), UnixSecondsNow())) {
        return std::nullopt;
    }
    if (response &&
        !std::equal(expected_client_session_id->begin(),
                    expected_client_session_id->end(),
                    plaintext.begin() + 1 + 8)) {
        return std::nullopt;
    }
    const size_t padding_len = common::LoadU16BE(
        plaintext.data() + (response ? (1 + 8 + 8) : (1 + 8)));
    size_t pos = min_header;
    if (pos + padding_len > plaintext.size()) {
        return std::nullopt;
    }
    pos += padding_len;

    auto addr = common::DecodeAddress(
        std::span<const uint8_t>(plaintext.data() + pos, plaintext.size() - pos),
        common::AddressWireFormat::Socks5,
        {.require_non_empty_domain = true, .allow_metadata = !response});
    if (addr.status != common::AddressDecodeStatus::Complete || !addr.target.IsValid()) {
        return std::nullopt;
    }
    pos += addr.consumed;

    Parsed2022Body parsed;
    parsed.target = std::move(addr.target);
    parsed.forwarded = std::move(addr.forwarded);
    parsed.payload = plaintext.subspan(pos);
    return parsed;
}

// 整包 AEAD：经典方法与 2022 AES 用 12 字节 nonce，2022 chacha 用 BoringSSL 的
// XChaCha20-Poly1305（24 字节 nonce）。输出可与输入原地重叠。
[[nodiscard]] bool AeadEncrypt(const EVP_AEAD* algorithm,
                               std::span<const uint8_t> key,
                               std::span<const uint8_t> nonce,
                               std::span<const uint8_t> plaintext,
                               uint8_t* output) {
    if (!algorithm || plaintext.size() >
            std::numeric_limits<size_t>::max() - SsAeadCipher::kTagSize) return false;
    return common::SealOneShotAead(
        algorithm, key, nonce, plaintext, {},
        {output, plaintext.size() + SsAeadCipher::kTagSize});
}

[[nodiscard]] bool AeadDecrypt(const EVP_AEAD* algorithm,
                               std::span<const uint8_t> key,
                               std::span<const uint8_t> nonce,
                               std::span<const uint8_t> ciphertext,
                               uint8_t* output) {
    if (!algorithm || ciphertext.size() < SsAeadCipher::kTagSize) return false;
    const size_t capacity = ciphertext.size() - SsAeadCipher::kTagSize;
    size_t written = 0;
    return common::OpenOneShotAead(
               algorithm, key, nonce, ciphertext, {},
               {output, capacity}, written) &&
           written == capacity;
}

struct PlaintextScratch {
    common::BufferGuard pooled;
    size_t len = 0;

    ~PlaintextScratch() noexcept {
        if (pooled) {
            OPENSSL_cleanse(pooled->data, std::min(len, pooled->capacity));
        }
    }

    [[nodiscard]] uint8_t* Prepare(size_t size) noexcept {
        len = size;
        if (!pooled || pooled->capacity < size) {
            pooled = common::BufferGuard{common::Buffer::New(size)};
            if (!pooled) {
                len = 0;
                return nullptr;
            }
        } else {
            pooled->Reset();
        }
        return pooled->Tail().data();
    }

    [[nodiscard]] uint8_t* Data() noexcept {
        return pooled ? pooled->Tail().data() : nullptr;
    }

    [[nodiscard]] std::span<const uint8_t> Span() const noexcept {
        return pooled
            ? std::span<const uint8_t>(pooled->Tail().data(), len)
            : std::span<const uint8_t>{};
    }

    [[nodiscard]] bool MoveSuffixTo(size_t offset,
                                    const common::TargetAddress& target,
                                    common::MultiBuffer& out) {
        if (!pooled || offset > len) {
            return false;
        }
        pooled->SetUDP(target);
        if (offset != 0) {
            OPENSSL_cleanse(pooled->Tail().data(), offset);
        }
        pooled->Produce(len);
        pooled->Advance(offset);
        out = common::MultiBuffer{std::move(pooled)};
        len = 0;
        return true;
    }
};

// Shared AEAD body decryptors into caller-owned PlaintextScratch: zero extra
// allocation across multi-user trial decryption, moving the trailing UDP
// payload slice into MultiBuffer in O(1) on authentication match.
[[nodiscard]] bool Decrypt2022AesBody(
    PlaintextScratch& scratch,
    SsCipherType cipher_type,
    size_t key_size,
    std::span<const uint8_t> body_key,
    std::span<const uint8_t, 16> separate,
    std::span<const uint8_t> ciphertext) {
    uint8_t* plain_dst = scratch.Data();
    if (!plain_dst || ciphertext.size() < SsAeadCipher::kTagSize) {
        return false;
    }
    std::array<uint8_t, 32> subkey{};
    if (!Derive2022Subkey(body_key.data(), body_key.size(),
                          separate.data(), kSs2022UdpSessionIdSize,
                          subkey.data())) {
        OPENSSL_cleanse(subkey.data(), subkey.size());
        return false;
    }
    std::array<uint8_t, 12> nonce{};
    std::memcpy(nonce.data(), separate.data() + 4, nonce.size());
    const bool decrypted = AeadDecrypt(
        AeadAlgorithm(cipher_type),
        std::span<const uint8_t>(subkey.data(), key_size),
        nonce, ciphertext, plain_dst);
    OPENSSL_cleanse(subkey.data(), subkey.size());
    return decrypted;
}

[[nodiscard]] bool DecryptClassicUdpToScratch(
    PlaintextScratch& scratch,
    SsCipherType cipher_type,
    size_t key_size,
    std::span<const uint8_t> master_key,
    std::span<const uint8_t> salt,
    std::span<const uint8_t> ciphertext) {
    uint8_t* plain_dst = scratch.Data();
    if (!plain_dst || master_key.size() < key_size) {
        return false;
    }
    std::array<uint8_t, 64> subkey{};
    if (!DeriveSsSubkey(master_key.data(), key_size,
                        salt.data(), salt.size(),
                        subkey.data())) {
        OPENSSL_cleanse(subkey.data(), subkey.size());
        return false;
    }
    const bool decrypted = AeadDecrypt(
        AeadAlgorithm(cipher_type),
        std::span<const uint8_t>(subkey.data(), key_size),
        kZeroNonce, ciphertext, plain_dst);
    OPENSSL_cleanse(subkey.data(), subkey.size());
    return decrypted;
}

[[nodiscard]] std::optional<SsUdpDecodeResult> FinishClassicUdpDecode(
    PlaintextScratch& scratch,
    bool allow_metadata,
    size_t user_index = 0) {
    const auto plaintext = scratch.Span();
    auto addr = common::DecodeAddress(
        plaintext,
        common::AddressWireFormat::Socks5,
        {.require_non_empty_domain = true, .allow_metadata = allow_metadata});
    if (addr.status != common::AddressDecodeStatus::Complete || !addr.target.IsValid()) {
        return std::nullopt;
    }
    SsUdpDecodeResult result;
    result.target = std::move(addr.target);
    result.forwarded = std::move(addr.forwarded);
    result.user_index = user_index;
    const size_t payload_offset = std::min(addr.consumed, plaintext.size());
    if (!scratch.MoveSuffixTo(payload_offset, result.target, result.payload)) {
        return std::nullopt;
    }
    return result;
}

[[nodiscard]] std::optional<SsUdpDecodeResult> Make2022DecodeResult(
    size_t user_index,
    std::span<const uint8_t, 8> client_session_id,
    std::span<const uint8_t> authenticated_key,
    uint64_t packet_id,
    Parsed2022Body parsed,
    PlaintextScratch& scratch) {

    SsUdpDecodeResult result;
    result.target = std::move(parsed.target);
    result.forwarded = std::move(parsed.forwarded);
    uint64_t session_id = 0;
    for (uint8_t byte : client_session_id) session_id = (session_id << 8) | byte;
    result.session_id = session_id;
    result.packet_id = packet_id;
    if (!result.session_owner.assign(authenticated_key)) {
        return std::nullopt;
    }
    result.user_index = user_index;
    const auto full = scratch.Span();
    const size_t payload_offset = static_cast<size_t>(parsed.payload.data() - full.data());
    if (!scratch.MoveSuffixTo(payload_offset, result.target, result.payload)) {
        return std::nullopt;
    }
    return result;
}

[[nodiscard]] std::optional<SsUdpDecodeResult> Decode2022UdpAesRequest(
    const uint8_t* datagram,
    size_t datagram_len,
    const app::UserStore::ShadowsocksUsersView& users,
    const SsCipherInfo& cipher_info,
    SsMatchedUserHint* matched_user) {

    constexpr size_t kMinBodyPlain = 1 + 8 + 2 + kMinSocks5AddressSize;
    if (datagram_len < kSs2022UdpSeparateHeaderSize +
            kMinBodyPlain + SsAeadCipher::kTagSize) {
        return std::nullopt;
    }

    std::array<std::array<uint8_t, 16>, 2> headers{};
    // 按整个数组对象的字节表示写入，避免跨子数组构造 span 或复制 PSK 哈希。
    static_assert(sizeof(headers) == kSs2022UdpSeparateHeaderSize * 2);
    auto& separate = headers[0];
    auto& identity_hash = headers[1];
    common::ScopedCleanse cleanse_headers{headers};
    PlaintextScratch scratch;
    const size_t hint = matched_user ? matched_user->IndexFor(users) : users.size();
    bool skip_hinted_nonidentity = false;
    if (hint < users.size()) {
        const auto& hinted = users[hint];
        const bool has_identity = !hinted.identity_key.empty();
        const auto& header_key = has_identity ? hinted.identity_key : hinted.derived_key;
        const size_t body_offset = has_identity
            ? kSs2022UdpSeparateHeaderSize * 2 : kSs2022UdpSeparateHeaderSize;
        if (datagram_len >= body_offset + kMinBodyPlain + SsAeadCipher::kTagSize &&
            !header_key.empty()) {
            const auto encrypted = std::span<const uint8_t>(datagram, body_offset);
            auto decrypted = std::span<uint8_t, 32>(
                reinterpret_cast<uint8_t*>(&headers), sizeof(headers));
            const bool decoded = has_identity
                ? AesBlocksCrypt<32>(header_key.span(), encrypted.first<32>(), decrypted, false)
                : AesBlocksCrypt<16>(header_key.span(), encrypted.first<16>(), separate, false);
            if (decoded) {
                bool header_matches = true;
                if (has_identity) {
                    for (size_t j = 0; j < identity_hash.size(); ++j) {
                        identity_hash[j] ^= separate[j];
                    }
                    header_matches = CRYPTO_memcmp(
                        identity_hash.data(), hinted.psk_hash.data(),
                        identity_hash.size()) == 0;
                } else {
                    skip_hinted_nonidentity = true;
                }
                if (header_matches) {
                    const size_t ciphertext_len = datagram_len - body_offset;
                    if (!scratch.Prepare(ciphertext_len - SsAeadCipher::kTagSize)) {
                        return std::nullopt;
                    }
                    const auto ciphertext = std::span<const uint8_t>(
                        datagram + body_offset, ciphertext_len);
                    if (Decrypt2022AesBody(
                            scratch, cipher_info.type, cipher_info.key_size,
                            hinted.derived_key.span(), separate, ciphertext)) {
                        std::array<uint8_t, 8> client_session_id{};
                        std::memcpy(
                            client_session_id.data(), separate.data(), client_session_id.size());
                        auto parsed = Parse2022BodyPlaintext(scratch.Span(), nullptr);
                        if (!parsed) {
                            return std::nullopt;
                        }
                        const uint64_t packet_id = common::LoadU64BE(
                            separate.data() + kSs2022UdpSessionIdSize);
                        return Make2022DecodeResult(
                            hint, client_session_id, hinted.derived_key.span(), packet_id,
                            std::move(*parsed), scratch);
                    }
                }
            }
        }
    }

    for (size_t group = 0; group < users.size();) {
        const auto& first = users[group];
        const bool has_identity = !first.identity_key.empty();
        // Pure/nonidentity credentials are not hash-indexed: authenticate each
        // in snapshot order. Identity groups share both AES header operations.
        const size_t end = has_identity ? users.IdentityGroupEnd(group) : group + 1;
        size_t candidate = group;
        group = end;
        if (!has_identity && skip_hinted_nonidentity && candidate == hint) {
            continue;
        }
        const auto& header_key = has_identity ? first.identity_key : first.derived_key;
        const size_t body_offset = has_identity
            ? kSs2022UdpSeparateHeaderSize * 2 : kSs2022UdpSeparateHeaderSize;
        if (datagram_len < body_offset + kMinBodyPlain + SsAeadCipher::kTagSize ||
            header_key.empty()) {
            continue;
        }
        const auto encrypted = std::span<const uint8_t>(datagram, body_offset);
        auto decrypted = std::span<uint8_t, 32>(reinterpret_cast<uint8_t*>(&headers), sizeof(headers));
        const bool decoded = has_identity
            ? AesBlocksCrypt<32>(header_key.span(), encrypted.first<32>(), decrypted, false)
            : AesBlocksCrypt<16>(header_key.span(), encrypted.first<16>(), separate, false);
        if (!decoded) continue;

        if (has_identity) {
            for (size_t j = 0; j < identity_hash.size(); ++j) {
                identity_hash[j] ^= separate[j];
            }
            candidate = users.IdentityHashLowerBound(candidate, end, identity_hash);
        }

        const size_t ciphertext_len = datagram_len - body_offset;
        if (ciphertext_len < SsAeadCipher::kTagSize) {
            continue;
        }
        if (candidate < end && !scratch.Prepare(ciphertext_len - SsAeadCipher::kTagSize)) {
            return std::nullopt;
        }
        const auto ciphertext = std::span<const uint8_t>(datagram + body_offset, ciphertext_len);
        for (; candidate < end; ++candidate) {
            const auto& user = users[candidate];
            if (has_identity &&
                CRYPTO_memcmp(identity_hash.data(), user.psk_hash.data(),
                              identity_hash.size()) != 0) {
                break;
            }
            if (has_identity && candidate == hint) {
                continue;
            }
            // The hash only narrows candidates; every collision must pass AEAD.
            if (!Decrypt2022AesBody(
                    scratch, cipher_info.type, cipher_info.key_size,
                    user.derived_key.span(), separate, ciphertext)) {
                continue;
            }
            if (matched_user) {
                matched_user->Record(users, candidate);
            }
            std::array<uint8_t, 8> client_session_id{};
            std::memcpy(client_session_id.data(), separate.data(), client_session_id.size());
            auto parsed = Parse2022BodyPlaintext(scratch.Span(), nullptr);
            if (!parsed) {
                return std::nullopt;
            }
            const uint64_t packet_id = common::LoadU64BE(
                separate.data() + kSs2022UdpSessionIdSize);
            return Make2022DecodeResult(
                candidate, client_session_id, user.derived_key.span(), packet_id,
                std::move(*parsed), scratch);
        }
    }

    return std::nullopt;
}

[[nodiscard]] std::optional<SsUdpDecodeResult> Decode2022UdpChachaRequest(
    const uint8_t* datagram,
    size_t datagram_len,
    const app::UserStore::ShadowsocksUsersView& users,
    SsMatchedUserHint* matched_user) {

    constexpr size_t kMinPlain =
        kSs2022UdpSessionIdSize + kSs2022UdpPacketIdSize + 1 + 8 + 2 + kMinSocks5AddressSize;
    if (datagram_len < kSs2022UdpNonceSize + kMinPlain + SsAeadCipher::kTagSize) {
        return std::nullopt;
    }

    std::array<uint8_t, 24> nonce{};
    std::memcpy(nonce.data(), datagram, nonce.size());
    const uint8_t* ciphertext = datagram + nonce.size();
    const size_t ciphertext_len = datagram_len - nonce.size();

    PlaintextScratch scratch;
    uint8_t* plain_dst = scratch.Prepare(ciphertext_len - SsAeadCipher::kTagSize);
    if (!plain_dst) {
        return std::nullopt;
    }
    auto try_user = [&](size_t index) -> std::optional<std::optional<SsUdpDecodeResult>> {
        const auto& user = users[index];
        if (user.derived_key.size != 32) {
            return std::nullopt;
        }
        if (!AeadDecrypt(
                EVP_aead_xchacha20_poly1305(),
                user.derived_key.span(), nonce,
                std::span<const uint8_t>(ciphertext, ciphertext_len),
                plain_dst)) {
            return std::nullopt;
        }
        if (matched_user) {
            matched_user->Record(users, index);
        }
        const auto plaintext = scratch.Span();
        std::array<uint8_t, 8> client_session_id{};
        std::memcpy(client_session_id.data(), plaintext.data(), client_session_id.size());
        const uint64_t packet_id = common::LoadU64BE(
            plaintext.data() + kSs2022UdpSessionIdSize);
        const auto body = plaintext.subspan(
            kSs2022UdpSessionIdSize + kSs2022UdpPacketIdSize);
        auto parsed = Parse2022BodyPlaintext(body, nullptr);
        if (!parsed) {
            return std::optional<SsUdpDecodeResult>{};
        }
        return Make2022DecodeResult(
            index, client_session_id, user.derived_key.span(), packet_id, std::move(*parsed), scratch);
    };

    const size_t hint = matched_user ? matched_user->IndexFor(users) : users.size();
    if (hint < users.size()) {
        if (auto matched = try_user(hint)) {
            return std::move(*matched);
        }
    }
    for (size_t i = 0; i < users.size(); ++i) {
        if (i == hint) continue;
        if (auto matched = try_user(i)) {
            return std::move(*matched);
        }
    }

    return std::nullopt;
}

[[nodiscard]] size_t EncodeClassicUdpPacketWithAddrSize(
    const common::TargetAddress& target,
    size_t addr_size,
    const uint8_t* payload,
    size_t payload_len,
    std::span<const uint8_t> master_key,
    SsCipherType cipher_type,
    size_t key_size,
    size_t salt_size,
    uint8_t* output,
    size_t output_size,
    common::ForwardedMetadataView forwarded) {

    if (addr_size == 0 || key_size > 64 || salt_size > 64 ||
        master_key.size() < key_size || (payload_len > 0 && !payload)) {
        return 0;
    }
    const size_t plain_size = addr_size + payload_len;
    const size_t total_size = salt_size + plain_size + SsAeadCipher::kTagSize;
    if (output == nullptr || total_size > output_size) {
        return total_size;
    }

    uint8_t* salt = output;
    uint8_t* ciphertext = output + salt_size;
    if (!WriteClassicUdpPlaintext(target, addr_size, payload, payload_len,
                                  std::span<uint8_t>(ciphertext, plain_size), forwarded)) {
        return 0;
    }
    if (!RandomBytes(std::span<uint8_t>(salt, salt_size))) {
        return 0;
    }

    std::array<uint8_t, 64> subkey{};
    if (!DeriveSsSubkey(master_key.data(), key_size,
                      salt, salt_size,
                      subkey.data())) {
        OPENSSL_cleanse(subkey.data(), subkey.size());
        return 0;
    }

    const bool encrypted = AeadEncrypt(
        AeadAlgorithm(cipher_type),
        std::span<const uint8_t>(subkey.data(), key_size),
        kZeroNonce,
        std::span<const uint8_t>(ciphertext, plain_size),
        ciphertext);
    OPENSSL_cleanse(subkey.data(), subkey.size());
    if (!encrypted) {
        return 0;
    }

    return total_size;
}

[[nodiscard]] bool Ensure2022AesTxCryptoCache(
    Ss2022UdpTxState& state,
    std::span<const KeyBytes> psk_chain,
    bool response) {
    const auto& active_session_id = response ? state.server_session_id : state.client_session_id;
    auto& cache = state.tx_cache;
    const KeyBytes* chain_ptr = response ? nullptr : psk_chain.data();
    const size_t chain_len = response ? 0 : psk_chain.size();
    if (cache.initialized &&
        cache.is_response == response &&
        cache.cipher_type == state.cipher_info.type &&
        cache.key_size == state.cipher_info.key_size &&
        cache.chain_ptr == chain_ptr &&
        cache.chain_len == chain_len &&
        cache.session_id == active_session_id) {
        return true;
    }

    cache.Clear();
    const KeyBytes* body_key = &state.key;
    if (!response && !psk_chain.empty()) {
        body_key = &psk_chain.back();
    }
    const KeyBytes* header_key = response ? &state.key : body_key;
    if (!response && !psk_chain.empty()) {
        header_key = &psk_chain.front();
    }
    if (body_key->empty() || header_key->empty() ||
        (header_key->size != 16 && header_key->size != 32) ||
        state.cipher_info.key_size > 32) {
        return false;
    }
    if (AES_set_encrypt_key(
            header_key->data(),
            static_cast<unsigned>(header_key->size * 8),
            &cache.header_aes_key) != 0) {
        cache.Clear();
        return false;
    }

    const size_t identity_count =
        response || psk_chain.size() < 2 ? 0 : psk_chain.size() - 1;
    if (identity_count > 0) {
        cache.eih_hops.resize(identity_count);
        for (size_t i = 0; i < identity_count; ++i) {
            const auto& hop_key = psk_chain[i];
            if ((hop_key.size != 16 && hop_key.size != 32) ||
                !Hash2022Psk(psk_chain[i + 1].span(), cache.eih_hops[i].next_psk_hash) ||
                AES_set_encrypt_key(
                    hop_key.data(),
                    static_cast<unsigned>(hop_key.size * 8),
                    &cache.eih_hops[i].encrypt_key) != 0) {
                cache.Clear();
                return false;
            }
        }
    }

    std::array<uint8_t, 32> subkey{};
    const bool subkey_ok = Derive2022Subkey(
        body_key->data(), body_key->size,
        active_session_id.data(), kSs2022UdpSessionIdSize,
        subkey.data());
    const bool aead_ok = subkey_ok &&
        cache.body_aead.Configure(
            AeadAlgorithm(state.cipher_info.type),
            std::span<const uint8_t>(subkey.data(), state.cipher_info.key_size));
    OPENSSL_cleanse(subkey.data(), subkey.size());
    if (!aead_ok) {
        cache.Clear();
        return false;
    }

    cache.initialized = true;
    cache.is_response = response;
    cache.cipher_type = state.cipher_info.type;
    cache.key_size = state.cipher_info.key_size;
    cache.chain_ptr = chain_ptr;
    cache.chain_len = chain_len;
    cache.session_id = active_session_id;
    return true;
}

[[nodiscard]] bool Ensure2022ChachaTxCryptoCache(
    Ss2022UdpTxState& state,
    bool response) {
    auto& cache = state.tx_cache;
    if (cache.initialized &&
        cache.cipher_type == SsCipherType::CHACHA20_POLY1305_2022 &&
        cache.key_size == 32) {
        return true;
    }
    cache.Clear();
    if (state.key.size != 32 ||
        !cache.body_aead.Configure(EVP_aead_xchacha20_poly1305(), state.key.span())) {
        cache.Clear();
        return false;
    }
    cache.initialized = true;
    cache.is_response = response;
    cache.cipher_type = SsCipherType::CHACHA20_POLY1305_2022;
    cache.key_size = 32;
    return true;
}

[[nodiscard]] size_t Encode2022UdpAesPacketWithAddrSize(
    const common::TargetAddress& target,
    size_t addr_size,
    const uint8_t* payload,
    size_t payload_len,
    Ss2022UdpTxState& state,
    std::span<const KeyBytes> psk_chain,
    bool response,
    uint8_t* output,
    size_t output_size,
    common::ForwardedMetadataView forwarded = {}) {

    const KeyBytes* body_key = &state.key;
    if (!response && !psk_chain.empty()) {
        body_key = &psk_chain.back();
    }
    if (addr_size == 0 || body_key->empty() || (payload_len > 0 && !payload)) {
        return 0;
    }
    const size_t body_header_size = Ss2022BodyHeaderSize(response);
    const size_t body_plain_size = body_header_size + addr_size + payload_len;
    const size_t identity_count = response || psk_chain.size() < 2
        ? 0
        : psk_chain.size() - 1;
    const size_t header_bytes =
        kSs2022UdpSeparateHeaderSize +
        identity_count * kSs2022UdpSeparateHeaderSize;
    const size_t total_size =
        header_bytes + body_plain_size + SsAeadCipher::kTagSize;
    if (output == nullptr || total_size > output_size) {
        return total_size;
    }
    if (!Ensure2022AesTxCryptoCache(state, psk_chain, response)) {
        return 0;
    }

    uint8_t* body_out = output + header_bytes;
    if (!Write2022BodyPlaintext(
            response, target, addr_size, payload, payload_len,
            state.client_session_id, std::span<uint8_t>(body_out, body_plain_size),
            forwarded)) {
        return 0;
    }

    std::array<uint8_t, 16> separate{};
    std::memcpy(separate.data(),
                response ? state.server_session_id.data() : state.client_session_id.data(),
                kSs2022UdpSessionIdSize);
    common::StoreU64BE(separate.data() + kSs2022UdpSessionIdSize, state.next_packet_id);

    AES_encrypt(separate.data(), output, &state.tx_cache.header_aes_key);

    size_t pos = kSs2022UdpSeparateHeaderSize;
    for (size_t i = 0; i < state.tx_cache.eih_hops.size(); ++i) {
        const auto& hop = state.tx_cache.eih_hops[i];
        std::array<uint8_t, 16> identity_plain{};
        for (size_t j = 0; j < identity_plain.size(); ++j) {
            identity_plain[j] = hop.next_psk_hash[j] ^ separate[j];
        }
        AES_encrypt(identity_plain.data(), output + pos, &hop.encrypt_key);
        OPENSSL_cleanse(identity_plain.data(), identity_plain.size());
        pos += kSs2022UdpSeparateHeaderSize;
    }

    std::array<uint8_t, 12> nonce{};
    std::memcpy(nonce.data(), separate.data() + 4, nonce.size());
    const auto sealed = state.tx_cache.body_aead.Seal(
        nonce,
        std::span<const uint8_t>(body_out, body_plain_size),
        {},
        std::span<uint8_t>(body_out, body_plain_size + SsAeadCipher::kTagSize));
    if (!sealed || *sealed != body_plain_size + SsAeadCipher::kTagSize) {
        return 0;
    }

    ++state.next_packet_id;
    return total_size;
}

[[nodiscard]] size_t Encode2022UdpChachaPacketWithAddrSize(
    const common::TargetAddress& target,
    size_t addr_size,
    const uint8_t* payload,
    size_t payload_len,
    Ss2022UdpTxState& state,
    bool response,
    uint8_t* output,
    size_t output_size,
    common::ForwardedMetadataView forwarded = {}) {

    if (addr_size == 0 || state.key.size != 32 || (payload_len > 0 && !payload)) {
        return 0;
    }
    const size_t body_header_size = Ss2022BodyHeaderSize(response);
    const size_t body_plain_size = body_header_size + addr_size + payload_len;
    const size_t plain_size =
        kSs2022UdpSessionIdSize + kSs2022UdpPacketIdSize + body_plain_size;
    const size_t total_size =
        kSs2022UdpNonceSize + plain_size + SsAeadCipher::kTagSize;
    if (output == nullptr || total_size > output_size) {
        return total_size;
    }
    if (!Ensure2022ChachaTxCryptoCache(state, response)) {
        return 0;
    }

    uint8_t* cipher_out = output + kSs2022UdpNonceSize;
    uint8_t* body_out =
        cipher_out + kSs2022UdpSessionIdSize + kSs2022UdpPacketIdSize;
    if (!Write2022BodyPlaintext(
            response, target, addr_size, payload, payload_len,
            state.client_session_id, std::span<uint8_t>(body_out, body_plain_size),
            forwarded)) {
        return 0;
    }
    std::memcpy(cipher_out,
                response ? state.server_session_id.data() : state.client_session_id.data(),
                kSs2022UdpSessionIdSize);
    common::StoreU64BE(cipher_out + kSs2022UdpSessionIdSize, state.next_packet_id);

    std::array<uint8_t, 24> nonce{};
    if (!RandomBytes(nonce)) {
        return 0;
    }
    std::memcpy(output, nonce.data(), nonce.size());
    const auto sealed = state.tx_cache.body_aead.Seal(
        nonce,
        std::span<const uint8_t>(cipher_out, plain_size),
        {},
        std::span<uint8_t>(cipher_out, plain_size + SsAeadCipher::kTagSize));
    if (!sealed || *sealed != plain_size + SsAeadCipher::kTagSize) {
        return 0;
    }

    ++state.next_packet_id;
    return total_size;
}

}  // namespace

bool Ss2022UdpReplayWindow::Accept(uint64_t packet_id) noexcept {
    if (!initialized_) {
        initialized_ = true;
        highest_ = packet_id;
        seen_[0] = 1;
        return true;
    }

    if (packet_id > highest_) {
        const uint64_t distance = packet_id - highest_;
        Advance(distance >= kWindowBits
                    ? kWindowBits
                    : static_cast<size_t>(distance));
        highest_ = packet_id;
        seen_[0] |= 1;
        return true;
    }

    const uint64_t distance = highest_ - packet_id;
    if (distance >= kWindowBits) {
        return false;
    }
    const size_t word = static_cast<size_t>(distance / kWordBits);
    const uint64_t mask = uint64_t{1} << (distance % kWordBits);
    if ((seen_[word] & mask) != 0) {
        return false;
    }
    seen_[word] |= mask;
    return true;
}

void Ss2022UdpReplayWindow::Advance(size_t distance) noexcept {
    if (distance >= kWindowBits) {
        seen_.fill(0);
        return;
    }

    const size_t word_shift = distance / kWordBits;
    const size_t bit_shift = distance % kWordBits;
    for (size_t dst = kWordCount; dst-- > 0;) {
        uint64_t value = 0;
        if (dst >= word_shift) {
            value = seen_[dst - word_shift] << bit_shift;
            if (bit_shift != 0 && dst > word_shift) {
                value |= seen_[dst - word_shift - 1] >>
                    (kWordBits - bit_shift);
            }
        }
        seen_[dst] = value;
    }
}

bool Ss2022UdpReplayCache::Accept(
    std::span<const uint8_t> authenticated_key,
    std::span<const uint8_t, 8> session_id,
    uint64_t packet_id,
    std::chrono::steady_clock::time_point now) {
    if (authenticated_key.empty() || authenticated_key.size() > KeyBytes::kMaxSize) {
        return false;
    }
    Map::Key key{};
    key[0] = static_cast<uint8_t>(authenticated_key.size());
    std::memcpy(key.data() + 1, authenticated_key.data(), authenticated_key.size());
    std::memcpy(key.data() + 1 + KeyBytes::kMaxSize, session_id.data(), session_id.size());
    struct KeyCleaner {
        Map::Key& k;
        ~KeyCleaner() noexcept { OPENSSL_cleanse(k.data(), k.size()); }
    } cleaner{key};

    if (!sessions_) {
        sessions_ = std::make_unique<Map>(kMaxSessions);
    }
    if (auto* entry = sessions_->Find(key)) {
        if (now < entry->expires_at) {
            if (!entry->value.Accept(packet_id)) {
                return false;
            }
            sessions_->Rearm(*entry, now + kRetention);
            return true;
        }
        sessions_->Erase(key);
    }

    if (sessions_->size() >= kMaxSessions) {
        sessions_->Prune(now);
        if (sessions_->size() >= kMaxSessions) {
            return false;
        }
    }

    Ss2022UdpReplayWindow window;
    if (!window.Accept(packet_id)) {
        return false;
    }
    return sessions_->Insert(key, now + kRetention, std::move(window)) != nullptr;
}

const InboundDatagramAssociationPolicy& Ss2022UdpAssociation::Policy() noexcept {
    static const InboundDatagramAssociationPolicy policy{
        Ss2022UdpReplayCache::kMaxSessions, Ss2022UdpReplayCache::kRetention,
        []() -> std::unique_ptr<InboundDatagramAssociation> {
            return std::make_unique<Ss2022UdpAssociation>();
        }};
    return policy;
}

bool Ss2022UdpAssociation::Check(
    uint64_t packet_id, uint32_t worker, const udp::endpoint& endpoint,
    InboundDatagramCheck check, Clock::time_point now) noexcept {
    // SIP022 permits unseen in-window reordering. A path change additionally
    // requires a newer authenticated packet, preventing an old source from
    // reclaiming either execution ownership or the reply endpoint.
    if (path_packet_id_ && packet_id <= *path_packet_id_ &&
        (worker != path_worker_ || endpoint != path_endpoint_)) return false;
    if (check == InboundDatagramCheck::Inspect) {
        auto candidate = replay_;
        return candidate.Accept(packet_id);
    }
    if (!replay_.Accept(packet_id)) return false;
    if (!path_packet_id_ || packet_id > *path_packet_id_) path_packet_id_ = packet_id;
    path_worker_ = worker;
    path_endpoint_ = endpoint;
    ProtectUntil(now + Policy().retention);
    return true;
}

std::optional<SsUdpDecodeResult> DecodeUdpPacket(
    const uint8_t* datagram,
    size_t datagram_len,
    const app::UserStore::ShadowsocksUsersView& users,
    SsCipherType cipher_type,
    size_t key_size,
    size_t salt_size,
    SsMatchedUserHint* matched_user) {

    if (users.empty()) {
        return std::nullopt;
    }

    const SsCipherInfo cipher_info{cipher_type, key_size, salt_size};
    if (Is2022AesCipher(cipher_type)) {
        return Decode2022UdpAesRequest(datagram, datagram_len, users, cipher_info, matched_user);
    }
    if (cipher_type == SsCipherType::CHACHA20_POLY1305_2022) {
        return Decode2022UdpChachaRequest(datagram, datagram_len, users, matched_user);
    }

    if (key_size > 64 || salt_size > 64) {
        return std::nullopt;
    }

    if (datagram_len < salt_size + SsAeadCipher::kTagSize + kMinSocks5AddressSize) {
        return std::nullopt;
    }

    const auto salt = std::span<const uint8_t>(datagram, salt_size);
    const auto ciphertext = std::span<const uint8_t>(datagram + salt_size, datagram_len - salt_size);
    PlaintextScratch scratch;
    if (!scratch.Prepare(ciphertext.size() - SsAeadCipher::kTagSize)) {
        return std::nullopt;
    }

    const size_t hint = matched_user ? matched_user->IndexFor(users) : users.size();
    if (hint < users.size() &&
        DecryptClassicUdpToScratch(
            scratch, cipher_type, key_size, users[hint].derived_key.span(), salt, ciphertext)) {
        return FinishClassicUdpDecode(scratch, true, hint);
    }

    for (size_t i = 0; i < users.size(); ++i) {
        if (i == hint) continue;
        if (!DecryptClassicUdpToScratch(
                scratch, cipher_type, key_size, users[i].derived_key.span(), salt, ciphertext)) {
            continue;
        }
        if (matched_user) {
            matched_user->Record(users, i);
        }
        return FinishClassicUdpDecode(scratch, true, i);
    }

    return std::nullopt;
}

size_t EncodeUdpPacketWithAddrSize(
    const common::TargetAddress& target,
    size_t addr_size,
    const uint8_t* payload,
    size_t payload_len,
    std::span<const uint8_t> master_key,
    SsCipherType cipher_type,
    size_t key_size,
    size_t salt_size,
    uint8_t* output,
    size_t output_size,
    common::ForwardedMetadataView forwarded) {

    if (Is2022Cipher(cipher_type)) {
        return 0;
    }
    return EncodeClassicUdpPacketWithAddrSize(
        target,
        addr_size,
        payload,
        payload_len,
        master_key,
        cipher_type,
        key_size,
        salt_size,
        output,
        output_size,
        forwarded);
}

size_t EncodeUdpPacketTo(
    const common::TargetAddress& target,
    const uint8_t* payload,
    size_t payload_len,
    std::span<const uint8_t> master_key,
    SsCipherType cipher_type,
    size_t key_size,
    size_t salt_size,
    uint8_t* output,
    size_t output_size,
    common::ForwardedMetadataView forwarded) {
    return EncodeUdpPacketWithAddrSize(
        target,
        common::AddressEncodedSize(target, forwarded),
        payload,
        payload_len,
        master_key,
        cipher_type,
        key_size,
        salt_size,
        output,
        output_size,
        forwarded);
}

std::optional<SsUdpDecodeResult> DecodeUdpPacketWithKey(
    const uint8_t* datagram,
    size_t datagram_len,
    std::span<const uint8_t> master_key,
    SsCipherType cipher_type,
    size_t key_size,
    size_t salt_size) {

    if (Is2022Cipher(cipher_type) ||
        key_size > 64 || salt_size > 64 ||
        master_key.size() < key_size) {
        return std::nullopt;
    }
    if (datagram_len < salt_size + SsAeadCipher::kTagSize + kMinSocks5AddressSize) {
        return std::nullopt;
    }

    const auto salt = std::span<const uint8_t>(datagram, salt_size);
    const auto ciphertext = std::span<const uint8_t>(datagram + salt_size, datagram_len - salt_size);
    PlaintextScratch scratch;
    if (!scratch.Prepare(ciphertext.size() - SsAeadCipher::kTagSize) ||
        !DecryptClassicUdpToScratch(scratch, cipher_type, key_size, master_key, salt, ciphertext)) {
        return std::nullopt;
    }
    return FinishClassicUdpDecode(scratch, false);
}

bool Init2022UdpSessionState(
    Ss2022UdpSessionState& state,
    const SsCipherInfo& cipher_info,
    const KeyBytes& key) {

    if (!Is2022Cipher(cipher_info.type) || key.empty()) {
        return false;
    }
    state = Ss2022UdpSessionState{};
    state.cipher_info = cipher_info;
    state.key = key;
    state.next_packet_id = 0;
    return RandomBytes(state.client_session_id) &&
           RandomBytes(state.server_session_id);
}

size_t Encode2022UdpRequestPacketWithAddrSize(
    const common::TargetAddress& target,
    size_t addr_size,
    const uint8_t* payload,
    size_t payload_len,
    Ss2022UdpTxState& state,
    std::span<const KeyBytes> psk_chain,
    uint8_t* output,
    size_t output_size,
    common::ForwardedMetadataView forwarded) {

    if (Is2022AesCipher(state.cipher_info.type)) {
        return Encode2022UdpAesPacketWithAddrSize(
            target, addr_size, payload, payload_len, state, psk_chain,
            false, output, output_size, forwarded);
    }
    if (state.cipher_info.type == SsCipherType::CHACHA20_POLY1305_2022) {
        return Encode2022UdpChachaPacketWithAddrSize(
            target, addr_size, payload, payload_len, state, false, output, output_size, forwarded);
    }
    return 0;
}

size_t Encode2022UdpRequestPacketTo(
    const common::TargetAddress& target,
    const uint8_t* payload,
    size_t payload_len,
    Ss2022UdpTxState& state,
    std::span<const KeyBytes> psk_chain,
    uint8_t* output,
    size_t output_size,
    common::ForwardedMetadataView forwarded) {
    return Encode2022UdpRequestPacketWithAddrSize(
        target,
        common::AddressEncodedSize(target, forwarded),
        payload,
        payload_len,
        state,
        psk_chain,
        output,
        output_size,
        forwarded);
}

std::optional<SsUdpDecodeResult> Decode2022UdpResponsePacket(
    const uint8_t* datagram,
    size_t datagram_len,
    Ss2022UdpSessionState& state) {

    if (!Is2022Cipher(state.cipher_info.type) || state.key.empty()) {
        return std::nullopt;
    }

    PlaintextScratch scratch;
    std::span<const uint8_t> body_span;
    std::array<uint8_t, kSs2022UdpSessionIdSize> server_session_id{};
    uint64_t packet_id = 0;
    auto& rx_cache = state.rx_cache;
    if (Is2022AesCipher(state.cipher_info.type)) {
        constexpr size_t kMinBodyPlain = 1 + 8 + 8 + 2 + kMinSocks5AddressSize;
        if (datagram_len < kSs2022UdpSeparateHeaderSize +
                kMinBodyPlain + SsAeadCipher::kTagSize ||
            (state.key.size != 16 && state.key.size != 32) ||
            state.cipher_info.key_size > 32) {
            return std::nullopt;
        }
        if (!rx_cache.header_ready ||
            rx_cache.cipher_type != state.cipher_info.type ||
            rx_cache.key_size != state.cipher_info.key_size) {
            rx_cache.Clear();
            if (AES_set_decrypt_key(
                    state.key.data(),
                    static_cast<unsigned>(state.key.size * 8),
                    &rx_cache.header_aes_key) != 0) {
                return std::nullopt;
            }
            rx_cache.cipher_type = state.cipher_info.type;
            rx_cache.key_size = state.cipher_info.key_size;
            rx_cache.header_ready = true;
        }
        std::array<uint8_t, 16> separate{};
        common::ScopedCleanse cleanse_separate{separate};
        AES_decrypt(datagram, separate.data(), &rx_cache.header_aes_key);
        std::memcpy(
            server_session_id.data(), separate.data(), server_session_id.size());
        packet_id = common::LoadU64BE(separate.data() + kSs2022UdpSessionIdSize);
        const size_t body_offset = kSs2022UdpSeparateHeaderSize;
        const size_t ciphertext_len = datagram_len - body_offset;
        const size_t plain_capacity = ciphertext_len - SsAeadCipher::kTagSize;
        uint8_t* plain_dst = scratch.Prepare(plain_capacity);
        if (!plain_dst) {
            return std::nullopt;
        }
        std::array<uint8_t, 12> nonce{};
        std::memcpy(nonce.data(), separate.data() + 4, nonce.size());
        const auto ciphertext = std::span<const uint8_t>(datagram + body_offset, ciphertext_len);
        if (rx_cache.body_ready && rx_cache.server_session_id == server_session_id) {
            const auto opened = rx_cache.body_aead.Open(
                nonce, ciphertext, {}, {plain_dst, plain_capacity});
            if (!opened || *opened != plain_capacity) {
                return std::nullopt;
            }
        } else {
            std::array<uint8_t, 32> subkey{};
            common::AeadContext candidate_aead;
            const bool derived = Derive2022Subkey(
                state.key.data(), state.key.size,
                server_session_id.data(), kSs2022UdpSessionIdSize,
                subkey.data()) &&
                candidate_aead.Configure(
                    AeadAlgorithm(state.cipher_info.type),
                    std::span<const uint8_t>(subkey.data(), state.cipher_info.key_size));
            OPENSSL_cleanse(subkey.data(), subkey.size());
            const auto opened = derived
                ? candidate_aead.Open(nonce, ciphertext, {}, {plain_dst, plain_capacity})
                : std::nullopt;
            if (!opened || *opened != plain_capacity) {
                return std::nullopt;
            }
            rx_cache.server_session_id = server_session_id;
            rx_cache.body_aead = std::move(candidate_aead);
            rx_cache.body_ready = true;
        }
        body_span = scratch.Span();
    } else if (state.cipher_info.type == SsCipherType::CHACHA20_POLY1305_2022) {
        constexpr size_t kMinPlain =
            kSs2022UdpSessionIdSize + kSs2022UdpPacketIdSize + 1 + 8 + 8 + 2 + kMinSocks5AddressSize;
        if (datagram_len < kSs2022UdpNonceSize + kMinPlain + SsAeadCipher::kTagSize ||
            state.key.size != 32) {
            return std::nullopt;
        }
        if (!rx_cache.body_ready ||
            rx_cache.cipher_type != SsCipherType::CHACHA20_POLY1305_2022) {
            rx_cache.Clear();
            if (!rx_cache.body_aead.Configure(EVP_aead_xchacha20_poly1305(), state.key.span())) {
                return std::nullopt;
            }
            rx_cache.cipher_type = SsCipherType::CHACHA20_POLY1305_2022;
            rx_cache.key_size = 32;
            rx_cache.body_ready = true;
        }
        std::array<uint8_t, 24> nonce{};
        std::memcpy(nonce.data(), datagram, nonce.size());
        const uint8_t* ciphertext = datagram + nonce.size();
        const size_t ciphertext_len = datagram_len - nonce.size();
        const size_t plain_capacity = ciphertext_len - SsAeadCipher::kTagSize;
        uint8_t* plain_dst = scratch.Prepare(plain_capacity);
        if (!plain_dst) {
            return std::nullopt;
        }
        const auto opened = rx_cache.body_aead.Open(
            nonce,
            std::span<const uint8_t>(ciphertext, ciphertext_len),
            {},
            {plain_dst, plain_capacity});
        if (!opened || *opened != plain_capacity) {
            return std::nullopt;
        }
        const auto plaintext = scratch.Span();
        std::memcpy(
            server_session_id.data(), plaintext.data(), server_session_id.size());
        packet_id = common::LoadU64BE(
            plaintext.data() + kSs2022UdpSessionIdSize);
        body_span = plaintext.subspan(
            kSs2022UdpSessionIdSize + kSs2022UdpPacketIdSize);
    } else {
        return std::nullopt;
    }

    auto parsed = Parse2022BodyPlaintext(body_span, &state.client_session_id);
    if (!parsed) {
        return std::nullopt;
    }
    if (!state.receive_replay_cache.Accept(state.key.span(), server_session_id, packet_id)) {
        return std::nullopt;
    }

    SsUdpDecodeResult result;
    result.target = std::move(parsed->target);
    const size_t payload_offset = static_cast<size_t>(
        parsed->payload.data() - scratch.Span().data());
    if (!scratch.MoveSuffixTo(payload_offset, result.target, result.payload)) {
        return std::nullopt;
    }
    return result;
}

size_t proxy::UdpResponse::EncodedPacketSize(
    size_t addr_size, size_t payload_len) const noexcept {
    if (addr_size == 0) {
        return 0;
    }
    if (const auto* ss2022 = std::get_if<proxy::Ss2022UdpTxState>(&state_)) {
        constexpr size_t kBodyHeaderSize = 1 + 8 + 8 + 2;
        if (Is2022AesCipher(ss2022->cipher_info.type)) {
            if (ss2022->key.empty()) return 0;
            return kSs2022UdpSeparateHeaderSize + kBodyHeaderSize +
                   addr_size + payload_len + SsAeadCipher::kTagSize;
        }
        if (ss2022->cipher_info.type == SsCipherType::CHACHA20_POLY1305_2022) {
            if (ss2022->key.size != 32) return 0;
            return kSs2022UdpNonceSize + kSs2022UdpSessionIdSize +
                   kSs2022UdpPacketIdSize + kBodyHeaderSize +
                   addr_size + payload_len + SsAeadCipher::kTagSize;
        }
        return 0;
    }
    const auto& classic = std::get<ClassicState>(state_);
    if (Is2022Cipher(classic.cipher_info.type) ||
        classic.cipher_info.key_size > 64 ||
        classic.cipher_info.salt_size > 64 ||
        classic.reply_key.size < classic.cipher_info.key_size) {
        return 0;
    }
    return classic.cipher_info.salt_size + addr_size + payload_len + SsAeadCipher::kTagSize;
}

size_t proxy::UdpResponse::EncodePacketWithAddrSize(
    const common::TargetAddress& target,
    size_t addr_size,
    std::span<const uint8_t> payload,
    uint8_t* out,
    size_t out_capacity) {
    if (auto* ss2022 = std::get_if<proxy::Ss2022UdpTxState>(&state_)) {
        if (Is2022AesCipher(ss2022->cipher_info.type)) {
            return Encode2022UdpAesPacketWithAddrSize(
                target, addr_size, payload.data(), payload.size(),
                *ss2022, {}, true, out, out_capacity);
        }
        if (ss2022->cipher_info.type == SsCipherType::CHACHA20_POLY1305_2022) {
            return Encode2022UdpChachaPacketWithAddrSize(
                target, addr_size, payload.data(), payload.size(),
                *ss2022, true, out, out_capacity);
        }
        return 0;
    }
    const auto& classic = std::get<ClassicState>(state_);
    if (Is2022Cipher(classic.cipher_info.type)) {
        return 0;
    }
    return EncodeClassicUdpPacketWithAddrSize(
        target,
        addr_size,
        payload.data(),
        payload.size(),
        classic.reply_key.span(),
        classic.cipher_info.type,
        classic.cipher_info.key_size,
        classic.cipher_info.salt_size,
        out,
        out_capacity,
        {});
}

common::MultiBuffer proxy::UdpResponse::Encode(UDPPacketView packet) {
    const size_t addr_size = common::AddressEncodedSize(packet.target);
    const size_t encoded_len = EncodedPacketSize(addr_size, packet.data.size());
    if (encoded_len == 0) {
        return {};
    }

    common::BufferGuard encoded{common::Buffer::New(encoded_len)};
    if (!encoded) {
        return {};
    }
    const size_t written = EncodePacketWithAddrSize(
        packet.target,
        addr_size,
        packet.data,
        encoded->Tail().data(),
        encoded_len);
    if (written != encoded_len) {
        return {};
    }
    encoded->Produce(written);
    return common::MultiBuffer{std::move(encoded)};
}
}  // namespace proxy
