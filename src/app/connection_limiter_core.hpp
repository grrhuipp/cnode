#pragma once

// 全局准入协调器私有的 Sans-I/O 配额与封禁表；只有 rate_limiter.cpp 与
// 直接验证表语义的测试包含本头。

#include "app/rate_limiter.hpp"
#include "common/hash.hpp"
#include "common/ip_address.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <type_traits>

#include <mimalloc.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

namespace app {
// OpenSSL 的低层 SHA256 上下文可在栈上复制；EVP 每次构造上下文会分配内存。
class Fingerprint {
public:
    explicit Fingerprint(bool credential) {
        SHA256_Init(&initial_);
        constexpr std::string_view credential_namespace = "cnode/auth-credential";
        constexpr std::string_view ip_namespace = "cnode/auth-ip";
        const auto domain = credential ? credential_namespace : ip_namespace;
        SHA256_Update(&initial_, domain.data(), domain.size());
        if (credential) {
            std::array<uint8_t, 32> salt;
            if (RAND_bytes(salt.data(), static_cast<int>(salt.size())) != 1) {
                throw std::runtime_error("authentication fingerprint randomness failed");
            }
            SHA256_Update(&initial_, salt.data(), salt.size());
            OPENSSL_cleanse(salt.data(), salt.size());
        }
    }
    ~Fingerprint() noexcept { OPENSSL_cleanse(&initial_, sizeof(initial_)); }

    [[nodiscard]] AuthCredentialKey Hash(
        std::string_view tag, std::span<const uint8_t> credential,
        uint64_t credential_revision) const noexcept {
        auto context = initial_;
        std::array<uint8_t, 8> revision{};
        for (auto& byte : revision) {
            byte = static_cast<uint8_t>(credential_revision);
            credential_revision >>= 8;
        }
        SHA256_Update(&context, revision.data(), revision.size());
        std::array<uint8_t, 8> length{};
        uint64_t remaining = tag.size();
        for (auto& byte : length) {
            byte = static_cast<uint8_t>(remaining);
            remaining >>= 8;
        }
        SHA256_Update(&context, length.data(), length.size());
        if (!tag.empty()) SHA256_Update(&context, tag.data(), tag.size());
        if (!credential.empty())
            SHA256_Update(&context, credential.data(), credential.size());
        AuthCredentialKey result;
        SHA256_Final(result.data(), &context);
        OPENSSL_cleanse(&context, sizeof(context));
        return result;
    }
private:
    SHA256_CTX initial_;
};

class ConnectionLimiterCore {
public:
    static constexpr size_t kSlotCount = 16384;
    static constexpr size_t kProbe = 32;
    static constexpr infra::AuthFailureLimitConfig kCredentialBan{
        .enabled = true, .failure_limit = 10, .window_seconds = 60, .ban_seconds = 180};

    using RejectReason = ConnectionLimiter::RejectReason;

    [[nodiscard]] static uint64_t NowSeconds() noexcept {
        using namespace std::chrono;
        return static_cast<uint64_t>(
            duration_cast<seconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
    }

    explicit ConnectionLimiterCore(const RateLimitConfig& cfg)
        : cfg_(cfg),
          connections_(cfg.max_conn_per_ip ? AllocateZeroedTable<ConnectionSlots>() : nullptr),
          ip_failures_(cfg.ip_ban.enabled ? AllocateZeroedTable<FailureTable>() : nullptr),
          ip_fingerprint_(cfg.ip_ban.enabled
              ? std::optional<Fingerprint>(std::in_place, false)
              : std::nullopt),
          credential_fingerprint_(true) {}

    [[nodiscard]] bool TracksGlobalConnections() const noexcept {
        return cfg_.max_connections > 0;
    }
    [[nodiscard]] bool TracksIpConnections() const noexcept {
        return cfg_.max_conn_per_ip > 0;
    }
    [[nodiscard]] bool TracksAuthBan() const noexcept { return cfg_.ip_ban.enabled; }

    // 原连接配额表仍为 16384 槽、最多 32 次探测，与两张失败表完全独立。
    // 使用进程随机种子的 SipHash-2-4 对规范化二进制 IP 散列，抵御哈希碰撞探测填满窗口。
    [[nodiscard]] static uint64_t IpHash(std::string_view ip) noexcept {
        uint64_t hash = 0;
        if (const auto parsed = common::ParseLiteral(ip)) {
            const auto normalized = common::NormalizeAddress(*parsed);
            if (normalized.is_v4()) {
                std::array<uint8_t, 5> buf{};
                buf[0] = 4;
                const auto v4 = normalized.to_v4().to_bytes();
                std::memcpy(buf.data() + 1, v4.data(), v4.size());
                hash = common::ProcessSipHash24(std::span<const uint8_t>(buf));
            } else {
                std::array<uint8_t, 17> buf{};
                buf[0] = 6;
                const auto v6 = normalized.to_v6().to_bytes();
                std::memcpy(buf.data() + 1, v6.data(), v6.size());
                hash = common::ProcessSipHash24(std::span<const uint8_t>(buf));
            }
        } else {
            hash = common::ProcessSipHash24(ip);
        }
        return hash == 0 ? 1 : hash;
    }

    // 未启用 IP 封禁或来源为空时没有封禁键：空来源不得占用槽位或形成空 IP 封禁。
    [[nodiscard]] std::optional<AuthCredentialKey> ComputeIpBanKey(
        std::string_view tag, std::string_view ip) const noexcept {
        if (!TracksAuthBan() || ip.empty()) return std::nullopt;
        return ip_fingerprint_->Hash(tag, std::span(
            reinterpret_cast<const uint8_t*>(ip.data()), ip.size()), 0);
    }
    [[nodiscard]] AuthCredentialKey FingerprintCredential(
        std::string_view tag, std::span<const uint8_t> credential,
        uint64_t credential_revision) const noexcept {
        return credential_fingerprint_.Hash(tag, credential, credential_revision);
    }

    [[nodiscard]] RejectReason TryAcceptGlobal() noexcept {
        if (!TracksGlobalConnections()) return RejectReason::NONE;
        if (total_ >= cfg_.max_connections) return RejectReason::MAX_CONNECTIONS;
        ++total_;
        return RejectReason::NONE;
    }

    [[nodiscard]] RejectReason CheckIPBan(
        const AuthCredentialKey& ban_key, uint64_t now = NowSeconds()) const noexcept {
        if (!TracksAuthBan()) return RejectReason::NONE;
        return ip_failures_->Check(ban_key, now, RejectReason::IP_BANNED);
    }

    // charged_hash 为实际计入的槽位；0 表示放行但未计入（未启用按 IP 限制，或
    // 探测窗口内全是活动地址）。未计入的连接归还时不得扣减任何槽位。
    struct IpAdmission {
        RejectReason reason = RejectReason::NONE;
        uint64_t charged_hash = 0;
    };
    [[nodiscard]] IpAdmission TryAcceptIP(
        uint64_t ip_hash, const std::optional<AuthCredentialKey>& ban_key,
        uint64_t now = NowSeconds()) noexcept {
        if (ban_key) {
            const auto reason = CheckIPBan(*ban_key, now);
            if (reason != RejectReason::NONE) return {reason};
        }
        if (!TracksIpConnections()) return {};
        // 按 IP 限制只约束同一地址的并发；不同地址的洪泛本就不受其约束，
        // 跟踪表满时拒绝只会把洪泛转嫁给合法用户，故未跟踪的地址照常放行。
        auto* slot = FindOrCreateConnection(ip_hash);
        if (!slot) return {};
        if (slot->conns >= cfg_.max_conn_per_ip)
            return {RejectReason::MAX_CONNECTIONS_PER_IP};
        ++slot->conns;
        return {RejectReason::NONE, ip_hash};
    }

    void ReleaseGlobal() noexcept {
        if (TracksGlobalConnections() && total_ > 0) --total_;
    }
    void ReleaseHash(uint64_t hash) noexcept {
        if (!TracksIpConnections() || hash == 0) return;
        const size_t index = hash & kMask;
        for (size_t i = 0; i < kProbe; ++i) {
            auto& slot = (*connections_)[(index + i) & kMask];
            if (slot.hash == hash) {
                if (slot.conns) --slot.conns;
                return;
            }
            if (slot.hash == 0) return;
        }
    }

    void OnAuthFailTracked(
        const std::optional<AuthCredentialKey>& ip_ban_key,
        std::optional<AuthCredentialKey> credential = std::nullopt,
        uint64_t now = NowSeconds()) {
        if (ip_ban_key && TracksAuthBan()) {
            PublishBanWatermark(
                max_ip_ban_until_,
                ip_failures_->Record(*ip_ban_key, cfg_.ip_ban, now));
        }
        if (credential) {
            if (!credential_failures_)
                credential_failures_ = AllocateZeroedTable<FailureTable>();
            PublishBanWatermark(
                max_credential_ban_until_,
                credential_failures_->Record(*credential, kCredentialBan, now));
        }
    }

    // Lock-free monotonic steady-clock watermark check (acquire pairs with
    // release in PublishBanWatermark on the coordinator thread). When false,
    // no entry in the corresponding failure table can have now < ban_until.
    [[nodiscard]] bool HasActiveIpBan(uint64_t now = NowSeconds()) const noexcept {
        if (!TracksAuthBan()) return false;
        const uint64_t until = max_ip_ban_until_.load(std::memory_order_acquire);
        return until != 0 && now < until;
    }

    [[nodiscard]] bool HasActiveCredentialBan(uint64_t now = NowSeconds()) const noexcept {
        const uint64_t until = max_credential_ban_until_.load(std::memory_order_acquire);
        return until != 0 && now < until;
    }

    [[nodiscard]] RejectReason CheckCredential(
        const AuthCredentialKey& credential, uint64_t now = NowSeconds()) const noexcept {
        if (!credential_failures_) return RejectReason::NONE;
        return credential_failures_->Check(credential, now, RejectReason::CREDENTIAL_BANNED);
    }

private:
    static constexpr size_t kMask = kSlotCount - 1;
    static_assert((kSlotCount & kMask) == 0);

    // 以下表项类型的全零字节即空状态。
    struct ConnectionSlot {
        uint64_t hash;
        uint32_t conns;
    };
    using ConnectionSlots = std::array<ConnectionSlot, kSlotCount>;

    struct FailureCounter {
        uint64_t window_start;
        uint64_t ban_until;
        uint32_t failures;

        [[nodiscard]] bool Banned(uint64_t now) const noexcept { return now < ban_until; }
        [[nodiscard]] bool Expired(
            const infra::AuthFailureLimitConfig& config, uint64_t now) const noexcept {
            return !Banned(now) &&
                (failures == 0 || now - window_start >= config.window_seconds);
        }
        [[nodiscard]] uint64_t Record(const infra::AuthFailureLimitConfig& config, uint64_t now) noexcept {
            if (Banned(now)) return ban_until; // 拒绝期内既不计数，也不续封。
            if (failures == 0 || now - window_start >= config.window_seconds) {
                failures = 0;
                window_start = now;
            }
            if (++failures >= config.failure_limit) {
                ban_until = now > std::numeric_limits<uint64_t>::max() - config.ban_seconds
                    ? std::numeric_limits<uint64_t>::max() : now + config.ban_seconds;
                failures = 0;
                return ban_until;
            }
            return 0;
        }
    };

    // 两个真实消费者共用固定窗口算法。每表上限 16384 个键，每次最多探测 32 槽；
    // 只在失败时插入，查询不插入。过期槽惰性复用，无扫描、锁或额外容器。
    // 探测范围没有可用槽时新键不被跟踪：不计数、不封禁，查询照常放行（键可由
    // 攻击者任意选择，满表拒绝只会把洪泛转嫁给合法用户）。
    class FailureTable {
        struct Slot {
            AuthCredentialKey key;
            FailureCounter counter;
            bool occupied;
        };
        [[nodiscard]] static size_t Index(const AuthCredentialKey& key) noexcept {
            uint64_t hash;
            std::memcpy(&hash, key.data(), sizeof(hash));
            return hash & kMask;
        }
    public:
        [[nodiscard]] RejectReason Check(
            const AuthCredentialKey& key, uint64_t now, RejectReason banned) const noexcept {
            const size_t index = Index(key);
            for (size_t i = 0; i < kProbe; ++i) {
                const auto& slot = slots_[(index + i) & kMask];
                if (!slot.occupied) return RejectReason::NONE;
                if (slot.key == key)
                    return slot.counter.Banned(now) ? banned : RejectReason::NONE;
            }
            return RejectReason::NONE;
        }
        [[nodiscard]] uint64_t Record(const AuthCredentialKey& key, const infra::AuthFailureLimitConfig& config,
                    uint64_t now) noexcept {
            const size_t index = Index(key);
            Slot* reusable = nullptr;
            for (size_t i = 0; i < kProbe; ++i) {
                auto& slot = slots_[(index + i) & kMask];
                if (slot.occupied && slot.key == key) {
                    return slot.counter.Record(config, now);
                }
                if (!slot.occupied) {
                    if (!reusable) reusable = &slot;
                    break;
                }
                if (!reusable && slot.counter.Expired(config, now)) reusable = &slot;
            }
            if (!reusable) return 0; // 探测窗口已满：该键不被跟踪。
            reusable->key = key;
            reusable->counter = {};
            reusable->occupied = true;
            return reusable->counter.Record(config, now);
        }
    private:
        std::array<Slot, kSlotCount> slots_;
    };

    template <class Table>
    struct FreeTable {
        void operator()(Table* table) const noexcept { mi_free(table); }
    };
    template <class Table>
    using ZeroedTable = std::unique_ptr<Table, FreeTable<Table>>;
    template <class Table>
    [[nodiscard]] static ZeroedTable<Table> AllocateZeroedTable() {
        static_assert(std::is_trivially_default_constructible_v<Table> &&
                      std::is_trivially_destructible_v<Table>);
        void* memory = mi_zalloc_aligned(sizeof(Table), alignof(Table));
        if (!memory) throw std::bad_alloc();
        // 平凡默认初始化只开始对象生命周期，不覆盖分配器保证的全零存储。
        return ZeroedTable<Table>(::new (memory) Table);
    }

    [[nodiscard]] ConnectionSlot* FindOrCreateConnection(uint64_t hash) noexcept {
        const size_t index = hash & kMask;
        ConnectionSlot* idle = nullptr;
        for (size_t i = 0; i < kProbe; ++i) {
            auto& slot = (*connections_)[(index + i) & kMask];
            if (slot.hash == hash) return &slot;
            if (slot.hash == 0) {
                auto* selected = idle ? idle : &slot;
                *selected = {hash, 0};
                return selected;
            }
            if (!idle && slot.conns == 0) idle = &slot;
        }
        if (idle) *idle = {hash, 0};
        return idle;
    }

    static void PublishBanWatermark(std::atomic<uint64_t>& watermark, uint64_t ban_until) noexcept {
        if (ban_until == 0) return;
        const uint64_t current = watermark.load(std::memory_order_relaxed);
        if (ban_until > current) {
            watermark.store(ban_until, std::memory_order_release);
        }
    }

    const RateLimitConfig cfg_;
    uint32_t total_ = 0;
    ZeroedTable<ConnectionSlots> connections_;
    ZeroedTable<FailureTable> ip_failures_;
    const std::optional<Fingerprint> ip_fingerprint_;
    const Fingerprint credential_fingerprint_;
    ZeroedTable<FailureTable> credential_failures_;
    std::atomic<uint64_t> max_ip_ban_until_{0};
    std::atomic<uint64_t> max_credential_ban_until_{0};
};

}  // namespace app
