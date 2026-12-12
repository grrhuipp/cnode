#pragma once

#include "common/aead.hpp"
#include "common/target_address.hpp"
#include <openssl/aes.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>


// ============================================================================
// 嗅探结果
// ============================================================================
namespace sniff {

struct SniffResult {
    bool success = false;           // 是否嗅探成功
    bool need_more = false;         // 已识别协议，但还要更多字节（对齐 xray ErrProtoNeedMoreData）
    std::string_view protocol;      // 协议类型："tls", "http", "quic"（常量视图）
    std::string domain;             // 嗅探到的域名
    uint16_t port = 0;              // 嗅探到的端口（HTTP 可能有）
};

struct QuicConnectionId {
    std::array<uint8_t, 20> bytes{};
    uint8_t size = 0;

    [[nodiscard]] bool operator==(const QuicConnectionId& other) const noexcept {
        if (size > bytes.size() || other.size > other.bytes.size() ||
            size != other.size) {
            return false;
        }
        return std::equal(bytes.begin(), bytes.begin() + size, other.bytes.begin());
    }
};

enum class QuicLongPacketType : uint8_t {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
    VersionNegotiation,
};

struct QuicLongHeader {
    uint32_t version = 0;
    QuicLongPacketType type = QuicLongPacketType::VersionNegotiation;
    QuicConnectionId destination;
    QuicConnectionId source;
};

// Parses only the invariant long-header fields needed to keep routed UDP flows
// separate. Payload authentication and ClientHello parsing remain QuicSniffer's
// responsibility.
[[nodiscard]] std::optional<QuicLongHeader> InspectQuicLongHeader(
    std::span<const uint8_t> data) noexcept;

// 按合包边界查找首个结构完整的 Initial；不解密、不要求最小数据报长度。
// 返回值自持连接 ID，不借用数据报。
[[nodiscard]] std::optional<QuicLongHeader> FindQuicInitial(
    std::span<const uint8_t> datagram) noexcept;

// TLS 嗅探（从 ClientHello SNI 扩展中提取域名）
[[nodiscard]] SniffResult SniffTls(std::span<const uint8_t> data);

// HTTP 嗅探（从 Host 头提取域名）
[[nodiscard]] SniffResult SniffHttp(std::span<const uint8_t> data);

// BitTorrent 嗅探（只识别协议，用于 routing.protocol）
[[nodiscard]] SniffResult SniffBittorrent(std::span<const uint8_t> data);

class QuicSniffer {
public:
    ~QuicSniffer() noexcept;
    SniffResult Sniff(std::span<const uint8_t> data);

private:
    void ClearState() noexcept;

    // Stage-local, demand-grown storage; holes are tracked independently of bytes.
    std::vector<uint8_t> crypto_;
    std::vector<uint8_t> coverage_;
    std::array<uint8_t, 20> dcid_{};
    AES_KEY hp_aes_key_{};
    common::ScopedAeadCtx aead_ctx_{};
    std::array<uint8_t, 16> key_{};
    std::array<uint8_t, 12> iv_{};
    size_t contiguous_ = 0;
    size_t input_bytes_ = 0;
    size_t input_count_ = 0;
    uint64_t largest_pn_ = 0;
    uint32_t version_ = 0;
    uint8_t dcid_size_ = 0;
    bool aead_ready_ = false;
    bool stopped_ = false;
};

// One instance per sniff stage. TCP consumes the cumulative prefix; UDP consumes
// individual datagrams and retains only bounded QUIC CRYPTO reassembly state.
class Sniffer {
public:
    [[nodiscard]] SniffResult Sniff(std::span<const uint8_t> data, common::Network network) {
        if (network == common::Network::UDP) {
            if (!quic_) {
                quic_ = std::make_unique<QuicSniffer>();
            }
            return quic_->Sniff(data);
        }
        if (auto result = SniffTls(data); result.success || result.need_more) {
            return result;
        }
        if (auto result = SniffHttp(data); result.success || result.need_more) {
            return result;
        }
        return SniffBittorrent(data);
    }

private:
    std::unique_ptr<QuicSniffer> quic_;
};

}  // namespace sniff

