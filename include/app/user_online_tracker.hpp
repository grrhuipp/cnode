#pragma once

// ============================================================================
// Session-domain online tracking with process-wide device admission.
// Protocol caches remain private to the domain; the bounded control coordinator
// owns device admission across all Workers and domains. Preallocated return
// notices release quotas without blocking. Reporting reads domain-local leases.
// ============================================================================

#include "common/asio_types.hpp"
#include "common/hash.hpp"

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <unordered_map>

namespace app {

class GroupCoordinator;

struct OnlineDevice {
    int64_t user_id = 0;
    std::string ip;

    OnlineDevice() = default;
    OnlineDevice(int64_t user_id_value, std::string ip_value)
        : user_id(user_id_value), ip(std::move(ip_value)) {}

    friend auto operator<=>(const OnlineDevice&, const OnlineDevice&) = default;
};

class UserOnlineSessionGuard;

// Fixed-size value key for client IP addresses: canonical 4B IPv4 or 16B IPv6
// with an inline text fallback (<=46B), avoiding heap string allocations in
// both per-Worker maps and UserOnlineSessionGuard.
struct OnlineClientIpKey {
    enum class Kind : uint8_t { Empty = 0, Ipv4 = 4, Ipv6 = 6, Text = 1 };

    Kind kind = Kind::Empty;
    uint8_t size = 0;
    std::array<uint8_t, 46> bytes{};

    [[nodiscard]] bool Empty() const noexcept { return kind == Kind::Empty; }
    [[nodiscard]] static OnlineClientIpKey From(std::string_view ip) noexcept;
    [[nodiscard]] std::string ToString() const;

    [[nodiscard]] bool operator==(const OnlineClientIpKey& other) const noexcept {
        return kind == other.kind && size == other.size &&
               std::memcmp(bytes.data(), other.bytes.data(), size) == 0;
    }
};

struct OnlineClientIpKeyHash {
    [[nodiscard]] size_t operator()(const OnlineClientIpKey& key) const noexcept {
        std::array<uint8_t, 48> buf{};
        buf[0] = static_cast<uint8_t>(key.kind);
        buf[1] = key.size;
        std::memcpy(buf.data() + 2, key.bytes.data(), key.size);
        return static_cast<size_t>(
            common::ProcessSipHash24(std::span<const uint8_t>(buf.data(), 2u + key.size)));
    }
};

// tag -> user id -> client IP -> live session count. The Worker-local view and
// the coordinator-owned quota use the same shape.
using OnlineDeviceCounts = std::unordered_map<
    std::string,
    std::unordered_map<uint64_t,
                       std::unordered_map<OnlineClientIpKey,
                                          uint32_t,
                                          OnlineClientIpKeyHash>>,
    common::TransparentStringHash,
    common::TransparentStringEq>;

class UserOnlineTracker {
public:
    explicit UserOnlineTracker(GroupCoordinator& coordinator) noexcept : coordinator_(coordinator) {}
    ~UserOnlineTracker() = default;
    // UserOnlineSessionGuard 借用本对象地址：禁止拷贝，且不声明移动。
    UserOnlineTracker(const UserOnlineTracker&) = delete;
    UserOnlineTracker& operator=(const UserOnlineTracker&) = delete;
    // Synchronous fast path when device_limit == 0 or user_id <= 0 / empty IP;
    // returns std::nullopt when coordinator quota reservation is required.
    [[nodiscard]] std::optional<std::optional<UserOnlineSessionGuard>> TryConnectSessionSync(
        std::string_view tag,
        int64_t user_id,
        std::string_view client_ip,
        uint32_t device_limit);
    // Process-wide device quota belongs to the explicitly supplied coordinator;
    // anonymous sessions (user_id <= 0) are admitted without a reservation.
    [[nodiscard]] net::awaitable<std::optional<UserOnlineSessionGuard>> TryConnectSession(
        std::string_view tag,
        int64_t user_id,
        std::string_view client_ip,
        uint32_t device_limit);

    // 只做查找与摘除，不分配。
    void OnUserDisconnected(std::string_view tag,
                            uint64_t user_id,
                            std::string_view client_ip) noexcept;

    [[nodiscard]] size_t OnlineDeviceCount(std::string_view tag,
                                           uint64_t user_id) const;

    std::vector<OnlineDevice> GetOnlineDevices(std::string_view tag) const;
private:
    friend class UserOnlineSessionGuard;
    struct DeviceReservation;
    struct DeviceReservationDeleter {
        void operator()(DeviceReservation* node) const noexcept;
    };
    using ReservationPtr = std::unique_ptr<DeviceReservation, DeviceReservationDeleter>;

    void OnUserDisconnectedKey(std::string_view tag,
                               uint64_t user_id,
                               const OnlineClientIpKey& ip_key) noexcept;

    GroupCoordinator& coordinator_;
    OnlineDeviceCounts devices_;
};

class UserOnlineSessionGuard {
public:
    UserOnlineSessionGuard() noexcept = default;

    ~UserOnlineSessionGuard() noexcept {
        Reset();
    }

    UserOnlineSessionGuard(const UserOnlineSessionGuard&) = delete;
    UserOnlineSessionGuard& operator=(const UserOnlineSessionGuard&) = delete;

    UserOnlineSessionGuard(UserOnlineSessionGuard&& other) noexcept
        : tracker_(std::exchange(other.tracker_, nullptr))
        , quota_reservation_(std::move(other.quota_reservation_))
        , local_tag_(std::move(other.local_tag_))
        , local_ip_(other.local_ip_)
        , local_user_id_(std::exchange(other.local_user_id_, 0)) {
        other.local_ip_ = {};
    }

    UserOnlineSessionGuard& operator=(UserOnlineSessionGuard&& other) noexcept {
        if (this == &other) {
            return *this;
        }
        Reset();
        tracker_ = std::exchange(other.tracker_, nullptr);
        quota_reservation_ = std::move(other.quota_reservation_);
        local_tag_ = std::move(other.local_tag_);
        local_ip_ = std::exchange(other.local_ip_, {});
        local_user_id_ = std::exchange(other.local_user_id_, 0);
        return *this;
    }

private:
    friend class UserOnlineTracker;
    void Arm(UserOnlineTracker& tracker) noexcept { tracker_ = &tracker; }
    void Reset() noexcept;

    UserOnlineTracker* tracker_ = nullptr;
    UserOnlineTracker::ReservationPtr quota_reservation_;
    std::string local_tag_;
    OnlineClientIpKey local_ip_;
    uint64_t local_user_id_ = 0;
};

}  // namespace app

