#pragma once

#include "app/user_store.hpp"
#include "common/multi_buffer.hpp"
#include "common/target_address.hpp"
#include "common/expiring_keyed_map.hpp"
#include "proxy/packet_inbound.hpp"
#include "shadowsocks_protocol.hpp"
#include "transport/link.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tl/expected.hpp>
#include <utility>
#include <vector>
#include <variant>
#include <unordered_map>

namespace app {

struct StatsShard;

}  // namespace app
namespace proxy {

// Snapshot-bound user index hint: invalidated automatically whenever a hot
// reload publishes a new ShadowsocksUserList snapshot pointer.
struct SsMatchedUserHint {
    const app::UserStore::ShadowsocksUserList* snapshot = nullptr;
    size_t index = 0;

    [[nodiscard]] size_t IndexFor(
        const app::UserStore::ShadowsocksUsersView& users) const noexcept {
        return users.users.get() == snapshot && index < users.size()
            ? index
            : users.size();
    }

    void Record(const app::UserStore::ShadowsocksUsersView& users,
                size_t matched_index) noexcept {
        snapshot = users.users.get();
        index = matched_index;
    }
};

class Ss2022UdpReplayWindow {
public:
    static constexpr size_t kWindowBits = 2048;

    [[nodiscard]] bool Accept(uint64_t packet_id) noexcept;

private:
    static constexpr size_t kWordBits = 64;
    static constexpr size_t kWordCount = kWindowBits / kWordBits;

    void Advance(size_t distance) noexcept;

    std::array<uint64_t, kWordCount> seen_{};
    uint64_t highest_ = 0;
    bool initialized_ = false;
};

// Outbound receive-side replay state, scoped by credential and server session ID.
// Backed by ExpiringKeyedMap for O(1) FIFO expiration and fail-fast SipHash seeding.
// Rejects new sessions when full instead of reopening a protected replay window.
class Ss2022UdpReplayCache {
public:
    static constexpr size_t kMaxSessions = 16384;
    static constexpr auto kRetention = std::chrono::seconds(65);

    Ss2022UdpReplayCache() noexcept = default;
    Ss2022UdpReplayCache(const Ss2022UdpReplayCache&) = delete;
    Ss2022UdpReplayCache& operator=(const Ss2022UdpReplayCache&) = delete;
    Ss2022UdpReplayCache(Ss2022UdpReplayCache&&) noexcept = default;
    Ss2022UdpReplayCache& operator=(Ss2022UdpReplayCache&&) noexcept = default;

    [[nodiscard]] bool Accept(
        std::span<const uint8_t> authenticated_key,
        std::span<const uint8_t, 8> session_id,
        uint64_t packet_id,
        std::chrono::steady_clock::time_point now =
            std::chrono::steady_clock::now());

private:
    static constexpr size_t kKeyBytes = 1 + KeyBytes::kMaxSize + 8;
    using Map = common::ExpiringKeyedMap<kKeyBytes, Ss2022UdpReplayWindow,
                                 std::chrono::steady_clock::time_point>;

    std::unique_ptr<Map> sessions_;
};

// The sole SS2022 path/replay authority, retained by the ingress directory
// even after the live relay ends. The local index only borrows this object.
class Ss2022UdpAssociation final : public InboundDatagramAssociation {
public:
    Ss2022UdpAssociation() noexcept : InboundDatagramAssociation(Policy()) {}
    [[nodiscard]] static const InboundDatagramAssociationPolicy& Policy() noexcept;
    [[nodiscard]] bool Check(
        uint64_t packet_id, uint32_t worker, const udp::endpoint& endpoint,
        InboundDatagramCheck check, Clock::time_point now = Clock::now()) noexcept override;

private:
    Ss2022UdpReplayWindow replay_;
    std::optional<uint64_t> path_packet_id_;
    uint32_t path_worker_ = 0;
    udp::endpoint path_endpoint_;
};

// ============================================================================
// SS AEAD UDP 数据报格式（Xray/shadowsocks-go 兼容）
//
// 客户端 → 服务端:
//   [salt(salt_size)] + AEAD_encrypt(nonce=0, [SOCKS5_addr][payload]) + tag(16)
//
// 服务端 → 客户端:
//   [new_random_salt(salt_size)] + AEAD_encrypt(nonce=0, [SOCKS5_addr][payload]) + tag(16)
//
// 与 TCP 的区别:
//   - 每个数据报独立加密（不共享 nonce 计数器）
//   - nonce 固定为全零（salt 已提供唯一性）
//   - 无 chunk 分帧（整包一次性 AEAD）
// ============================================================================

struct Ss2022UdpTxCryptoCache {
    struct EihHop {
        AES_KEY encrypt_key{};
        std::array<uint8_t, 16> next_psk_hash{};
    };

    bool initialized = false;
    bool is_response = false;
    SsCipherType cipher_type = SsCipherType::AES_128_GCM;
    size_t key_size = 0;
    const KeyBytes* chain_ptr = nullptr;
    size_t chain_len = 0;
    std::array<uint8_t, 8> session_id{};
    AES_KEY header_aes_key{};
    std::vector<EihHop> eih_hops;
    common::AeadContext body_aead;

    Ss2022UdpTxCryptoCache() noexcept = default;
    // Copying a state starts with an unexpanded cache that initializes on first packet.
    Ss2022UdpTxCryptoCache(const Ss2022UdpTxCryptoCache&) noexcept {}
    Ss2022UdpTxCryptoCache& operator=(const Ss2022UdpTxCryptoCache&) noexcept {
        Clear();
        return *this;
    }
    Ss2022UdpTxCryptoCache(Ss2022UdpTxCryptoCache&& other) noexcept
        : initialized(std::exchange(other.initialized, false))
        , is_response(other.is_response)
        , cipher_type(other.cipher_type)
        , key_size(other.key_size)
        , chain_ptr(std::exchange(other.chain_ptr, nullptr))
        , chain_len(std::exchange(other.chain_len, 0))
        , session_id(other.session_id)
        , header_aes_key(other.header_aes_key)
        , eih_hops(std::move(other.eih_hops))
        , body_aead(std::move(other.body_aead)) {
        OPENSSL_cleanse(&other.header_aes_key, sizeof(other.header_aes_key));
        OPENSSL_cleanse(other.session_id.data(), other.session_id.size());
    }
    Ss2022UdpTxCryptoCache& operator=(Ss2022UdpTxCryptoCache&& other) noexcept {
        if (this != &other) {
            Clear();
            initialized = std::exchange(other.initialized, false);
            is_response = other.is_response;
            cipher_type = other.cipher_type;
            key_size = other.key_size;
            chain_ptr = std::exchange(other.chain_ptr, nullptr);
            chain_len = std::exchange(other.chain_len, 0);
            session_id = other.session_id;
            header_aes_key = other.header_aes_key;
            eih_hops = std::move(other.eih_hops);
            body_aead = std::move(other.body_aead);
            OPENSSL_cleanse(&other.header_aes_key, sizeof(other.header_aes_key));
            OPENSSL_cleanse(other.session_id.data(), other.session_id.size());
        }
        return *this;
    }

    void Clear() noexcept {
        initialized = false;
        chain_ptr = nullptr;
        chain_len = 0;
        OPENSSL_cleanse(&header_aes_key, sizeof(header_aes_key));
        OPENSSL_cleanse(session_id.data(), session_id.size());
        for (auto& hop : eih_hops) {
            OPENSSL_cleanse(&hop, sizeof(hop));
        }
        eih_hops.clear();
        body_aead = {};
    }

    ~Ss2022UdpTxCryptoCache() noexcept { Clear(); }
};

struct Ss2022UdpRxCryptoCache {
    bool header_ready = false;
    bool body_ready = false;
    SsCipherType cipher_type = SsCipherType::AES_128_GCM;
    size_t key_size = 0;
    AES_KEY header_aes_key{};
    std::array<uint8_t, 8> server_session_id{};
    common::AeadContext body_aead;

    Ss2022UdpRxCryptoCache() noexcept = default;
    Ss2022UdpRxCryptoCache(const Ss2022UdpRxCryptoCache&) noexcept {}
    Ss2022UdpRxCryptoCache& operator=(const Ss2022UdpRxCryptoCache&) noexcept {
        Clear();
        return *this;
    }
    Ss2022UdpRxCryptoCache(Ss2022UdpRxCryptoCache&& other) noexcept
        : header_ready(std::exchange(other.header_ready, false))
        , body_ready(std::exchange(other.body_ready, false))
        , cipher_type(other.cipher_type)
        , key_size(other.key_size)
        , header_aes_key(other.header_aes_key)
        , server_session_id(other.server_session_id)
        , body_aead(std::move(other.body_aead)) {
        OPENSSL_cleanse(&other.header_aes_key, sizeof(other.header_aes_key));
        OPENSSL_cleanse(other.server_session_id.data(), other.server_session_id.size());
    }
    Ss2022UdpRxCryptoCache& operator=(Ss2022UdpRxCryptoCache&& other) noexcept {
        if (this != &other) {
            Clear();
            header_ready = std::exchange(other.header_ready, false);
            body_ready = std::exchange(other.body_ready, false);
            cipher_type = other.cipher_type;
            key_size = other.key_size;
            header_aes_key = other.header_aes_key;
            server_session_id = other.server_session_id;
            body_aead = std::move(other.body_aead);
            OPENSSL_cleanse(&other.header_aes_key, sizeof(other.header_aes_key));
            OPENSSL_cleanse(other.server_session_id.data(), other.server_session_id.size());
        }
        return *this;
    }

    void Clear() noexcept {
        header_ready = false;
        body_ready = false;
        OPENSSL_cleanse(&header_aes_key, sizeof(header_aes_key));
        OPENSSL_cleanse(server_session_id.data(), server_session_id.size());
        body_aead = {};
    }

    ~Ss2022UdpRxCryptoCache() noexcept { Clear(); }
};

struct Ss2022UdpTxState {
    SsCipherInfo cipher_info{};
    KeyBytes key;
    std::array<uint8_t, 8> client_session_id{};
    std::array<uint8_t, 8> server_session_id{};
    uint64_t next_packet_id = 0;
    Ss2022UdpTxCryptoCache tx_cache;

    Ss2022UdpTxState() = default;
    Ss2022UdpTxState(const Ss2022UdpTxState&) = default;
    Ss2022UdpTxState& operator=(const Ss2022UdpTxState&) = default;
    Ss2022UdpTxState(Ss2022UdpTxState&&) noexcept = default;
    Ss2022UdpTxState& operator=(Ss2022UdpTxState&&) noexcept = default;

    void Clear() noexcept {
        tx_cache.Clear();
        OPENSSL_cleanse(key.bytes.data(), key.bytes.size());
        key.size = 0;
        OPENSSL_cleanse(client_session_id.data(), client_session_id.size());
        OPENSSL_cleanse(server_session_id.data(), server_session_id.size());
        next_packet_id = 0;
    }

    ~Ss2022UdpTxState() noexcept {
        Clear();
    }
};

class UdpResponse final : public InboundDatagramResponse {
public:
    UdpResponse(KeyBytes reply_key, SsCipherInfo cipher_info)
        : state_(ClassicState{std::move(reply_key), cipher_info}) {}
    explicit UdpResponse(Ss2022UdpTxState session) : state_(std::move(session)) {}
    [[nodiscard]] common::MultiBuffer Encode(UDPPacketView packet) override;
private:
    struct ClassicState {
        KeyBytes reply_key;
        SsCipherInfo cipher_info{};
    };
    [[nodiscard]] size_t EncodedPacketSize(
        size_t addr_size, size_t payload_len) const noexcept;
    [[nodiscard]] size_t EncodePacketWithAddrSize(
        const common::TargetAddress& target,
        size_t addr_size,
        std::span<const uint8_t> payload,
        uint8_t* out,
        size_t out_capacity);
    std::variant<ClassicState, Ss2022UdpTxState> state_;
};

struct Ss2022UdpSessionState : Ss2022UdpTxState {
    Ss2022UdpReplayCache receive_replay_cache;
    Ss2022UdpRxCryptoCache rx_cache;
};

// SS UDP 解码结果
struct SsUdpDecodeResult {
    common::TargetAddress        target;       // 解析出的 SOCKS5 目标地址
    common::MultiBuffer     payload;      // 解密后的 payload Buffer 所有权
    std::optional<common::ForwardedMetadata> forwarded;
    std::optional<uint64_t> session_id;
    // SS2022 authenticated metadata, available before replay acceptance.
    std::optional<uint64_t> packet_id;
    KeyBytes             session_owner;
    size_t               user_index = 0;   // 匹配用户在 users 列表中的下标
};

// ============================================================================
// DecodeUdpPacket — 解码 SS AEAD UDP 数据报
//
// users must be an immutable UserStore snapshot. SS2022 AES identity users
// share header decoding per identity-key group, then binary-search PSK hashes;
// every matching candidate still requires full AEAD authentication.
// Nonidentity users retain linear authentication in snapshot order.
//
// 最小包长: salt_size + 1(ATYP) + 1(域名长度或4字节IP) + 2(port) + kTagSize
// 返回 nullopt: 包过短 / 所有用户均不匹配
// SS2022 packets are only authenticated here: the caller must commit packet_id
// through Ss2022UdpAssociation::Check in the full session_owner/session_id namespace.
// ============================================================================
[[nodiscard]] std::optional<SsUdpDecodeResult> DecodeUdpPacket(
    const uint8_t*               datagram,
    size_t                       datagram_len,
    const app::UserStore::ShadowsocksUsersView& users,
    SsCipherType                 cipher_type,
    size_t                       key_size,
    size_t                       salt_size,
    SsMatchedUserHint*           matched_user = nullptr);

// ============================================================================
// EncodeUdpPacket — 编码 SS AEAD UDP 回包
//
// 生成随机 salt，HKDF 派生子密钥，整包 AEAD 加密。
// 返回:
//   - 缓冲足够：写入 [salt] + [AEAD(SOCKS5_addr + payload)] + [tag]，返回实际长度
//   - output 为空或缓冲不足：不写入，返回所需总长度
//   - 编码失败：返回 0
// ============================================================================
[[nodiscard]] size_t EncodeUdpPacketWithAddrSize(
    const common::TargetAddress&        target,
    size_t                      addr_size,
    const uint8_t*              payload,
    size_t                      payload_len,
    std::span<const uint8_t>    master_key,
    SsCipherType                cipher_type,
    size_t                      key_size,
    size_t                      salt_size,
    uint8_t*                    output,
    size_t                      output_size,
    common::ForwardedMetadataView       forwarded = {});

[[nodiscard]] size_t EncodeUdpPacketTo(
    const common::TargetAddress&        target,
    const uint8_t*              payload,
    size_t                      payload_len,
    std::span<const uint8_t>    master_key,
    SsCipherType                cipher_type,
    size_t                      key_size,
    size_t                      salt_size,
    uint8_t*                    output,
    size_t                      output_size,
    common::ForwardedMetadataView       forwarded = {});

[[nodiscard]] std::optional<SsUdpDecodeResult> DecodeUdpPacketWithKey(
    const uint8_t* datagram,
    size_t datagram_len,
    std::span<const uint8_t> master_key,
    SsCipherType cipher_type,
    size_t key_size,
    size_t salt_size);

[[nodiscard]] bool Init2022UdpSessionState(
    Ss2022UdpSessionState& state,
    const SsCipherInfo& cipher_info,
    const KeyBytes& key);

[[nodiscard]] size_t Encode2022UdpRequestPacketWithAddrSize(
    const common::TargetAddress& target,
    size_t addr_size,
    const uint8_t* payload,
    size_t payload_len,
    Ss2022UdpTxState& state,
    std::span<const KeyBytes> psk_chain,
    uint8_t* output,
    size_t output_size,
    common::ForwardedMetadataView forwarded = {});

[[nodiscard]] size_t Encode2022UdpRequestPacketTo(
    const common::TargetAddress& target,
    const uint8_t* payload,
    size_t payload_len,
    Ss2022UdpTxState& state,
    std::span<const KeyBytes> psk_chain,
    uint8_t* output,
    size_t output_size,
    common::ForwardedMetadataView forwarded = {});

[[nodiscard]] std::optional<SsUdpDecodeResult> Decode2022UdpResponsePacket(
    const uint8_t* datagram,
    size_t datagram_len,
    Ss2022UdpSessionState& state);


}  // namespace proxy

