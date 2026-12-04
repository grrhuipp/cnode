#include "app/user_online_tracker.hpp"

#include "app/group_coordinator.hpp"
#include "common/allocator.hpp"
#include "common/hash.hpp"
#include "common/ip_address.hpp"

#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

namespace app {

OnlineClientIpKey OnlineClientIpKey::From(std::string_view ip) noexcept {
    OnlineClientIpKey out;
    if (ip.empty()) return out;
    if (const auto parsed = common::ParseLiteral(ip)) {
        const auto normalized = common::NormalizeAddress(*parsed);
        if (normalized.is_v4()) {
            const auto v4 = normalized.to_v4().to_bytes();
            out.kind = Kind::Ipv4;
            out.size = static_cast<uint8_t>(v4.size());
            std::memcpy(out.bytes.data(), v4.data(), v4.size());
            return out;
        }
        const auto v6 = normalized.to_v6().to_bytes();
        out.kind = Kind::Ipv6;
        out.size = static_cast<uint8_t>(v6.size());
        std::memcpy(out.bytes.data(), v6.data(), v6.size());
        return out;
    }
    if (ip.size() <= out.bytes.size()) {
        out.kind = Kind::Text;
        out.size = static_cast<uint8_t>(ip.size());
        std::memcpy(out.bytes.data(), ip.data(), ip.size());
    }
    return out;
}

std::string OnlineClientIpKey::ToString() const {
    if (kind == Kind::Ipv4 && size == 4) {
        net::ip::address_v4::bytes_type raw{};
        std::memcpy(raw.data(), bytes.data(), raw.size());
        const common::AddressText text{net::ip::address(net::ip::address_v4(raw))};
        return std::string(text.View());
    }
    if (kind == Kind::Ipv6 && size == 16) {
        net::ip::address_v6::bytes_type raw{};
        std::memcpy(raw.data(), bytes.data(), raw.size());
        const common::AddressText text{net::ip::address(net::ip::address_v6(raw))};
        return std::string(text.View());
    }
    if (kind == Kind::Text && size > 0) {
        return std::string(reinterpret_cast<const char*>(bytes.data()), size);
    }
    return {};
}

namespace {

// Upper bound on distinct client IPs tracked per unlimited user on one Worker
// so spoofed forwarded/PROXY headers cannot grow memory unboundedly.
constexpr size_t kMaxTrackedIpsPerUnlimitedUser = 4096;

enum class AcquireIpStatus : uint8_t {
    Tracked,
    UntrackedCapReached,
    LimitExceeded,
};

AcquireIpStatus AcquireDeviceCount(OnlineDeviceCounts& devices,
                                   std::string_view tag,
                                   uint64_t user_id,
                                   const OnlineClientIpKey& ip_key,
                                   uint32_t device_limit) {
    auto tag_it = devices.find(tag);
    bool tag_inserted = false;
    if (tag_it == devices.end()) {
        std::tie(tag_it, tag_inserted) =
            devices.try_emplace(std::string(tag));
    }
    try {
        auto [user_it, user_inserted] = tag_it->second.try_emplace(user_id);
        try {
            auto& all_ips = user_it->second;
            if (const auto ip_it = all_ips.find(ip_key); ip_it != all_ips.end()) {
                ++ip_it->second;
            } else {
                if (device_limit != 0 && all_ips.size() >= device_limit) {
                    if (user_inserted && all_ips.empty()) tag_it->second.erase(user_it);
                    if (tag_inserted && tag_it->second.empty()) devices.erase(tag_it);
                    return AcquireIpStatus::LimitExceeded;
                }
                if (device_limit == 0 && all_ips.size() >= kMaxTrackedIpsPerUnlimitedUser) {
                    if (user_inserted && all_ips.empty()) tag_it->second.erase(user_it);
                    if (tag_inserted && tag_it->second.empty()) devices.erase(tag_it);
                    return AcquireIpStatus::UntrackedCapReached;
                }
                all_ips.emplace(ip_key, 1u);
            }
        } catch (...) {
            if (user_inserted && user_it->second.empty()) tag_it->second.erase(user_it);
            throw;
        }
    } catch (...) {
        if (tag_inserted && tag_it->second.empty()) devices.erase(tag_it);
        throw;
    }
    return AcquireIpStatus::Tracked;
}

void ReleaseDeviceCount(OnlineDeviceCounts& devices,
                        std::string_view tag,
                        uint64_t user_id,
                        const OnlineClientIpKey& ip_key) noexcept {
    const auto tag_it = devices.find(tag);
    if (tag_it == devices.end()) return;
    const auto user_it = tag_it->second.find(user_id);
    if (user_it == tag_it->second.end()) return;
    const auto ip_it = user_it->second.find(ip_key);
    if (ip_it == user_it->second.end()) return;
    if (--ip_it->second == 0) {
        user_it->second.erase(ip_it);
        common::MaybeShrinkHashContainer(user_it->second, 8);
    }
    if (user_it->second.empty()) {
        tag_it->second.erase(user_it);
        common::MaybeShrinkHashContainer(tag_it->second, 8);
    }
    if (tag_it->second.empty()) {
        devices.erase(tag_it);
        common::MaybeShrinkHashContainer(devices, 8);
    }
}

struct DeviceQuota final : CoordinatorService {
    OnlineDeviceCounts devices;

    void Release(std::string_view tag, uint64_t user, const OnlineClientIpKey& ip_key) noexcept {
        ReleaseDeviceCount(devices, tag, user, ip_key);
    }
};

}  // namespace

struct UserOnlineTracker::DeviceReservation final : GroupCoordinator::ReservedOperation {
    GroupCoordinator* coordinator = nullptr;
    std::string tag;
    OnlineClientIpKey ip_key;
    uint64_t user = 0;
    bool admitted = false;
    bool local_tracked = false;
    void Invoke() noexcept {
        if (!coordinator || !coordinator->HasServices()) return;
        coordinator->ServiceOf<DeviceQuota>().Release(tag, user, ip_key);
    }
};

void UserOnlineTracker::DeviceReservationDeleter::operator()(
    DeviceReservation* node) const noexcept {
    if (!node) return;
    if (node->admitted) {
        auto* coordinator = node->coordinator;
        coordinator->PostReserved(std::unique_ptr<DeviceReservation>(node));
        return;
    }
    delete node;
}

void UserOnlineSessionGuard::Reset() noexcept {
    if (auto* tracker = std::exchange(tracker_, nullptr)) {
        if (quota_reservation_) {
            if (quota_reservation_->local_tracked) {
                tracker->OnUserDisconnectedKey(
                    quota_reservation_->tag,
                    quota_reservation_->user,
                    quota_reservation_->ip_key);
            }
        } else if (local_user_id_ != 0) {
            tracker->OnUserDisconnectedKey(local_tag_, local_user_id_, local_ip_);
        }
    }
    quota_reservation_.reset();
    local_tag_.clear();
    local_ip_ = {};
    local_user_id_ = 0;
}

std::optional<std::optional<UserOnlineSessionGuard>> UserOnlineTracker::TryConnectSessionSync(
    std::string_view tag,
    int64_t user_id,
    std::string_view client_ip,
    uint32_t device_limit) {
    if (user_id <= 0 || client_ip.empty()) {
        return std::optional<UserOnlineSessionGuard>(std::in_place);
    }
    const auto ip_key = OnlineClientIpKey::From(client_ip);
    if (ip_key.Empty()) {
        return std::optional<UserOnlineSessionGuard>(std::in_place);
    }
    if (device_limit != 0) {
        return std::nullopt;
    }
    if (coordinator_.AdmissionClosed()) {
        throw IoSystemError(net::error::operation_aborted);
    }
    const auto uid = static_cast<uint64_t>(user_id);
    const auto status = AcquireDeviceCount(devices_, tag, uid, ip_key, 0);
    std::optional<UserOnlineSessionGuard> guard(std::in_place);
    if (status == AcquireIpStatus::Tracked) {
        guard->local_tag_.assign(tag);
        guard->local_ip_ = ip_key;
        guard->local_user_id_ = uid;
        guard->Arm(*this);
    }
    return guard;
}

net::awaitable<std::optional<UserOnlineSessionGuard>> UserOnlineTracker::TryConnectSession(
    std::string_view tag,
    int64_t user_id,
    std::string_view client_ip,
    uint32_t device_limit) {
    if (auto sync = TryConnectSessionSync(tag, user_id, client_ip, device_limit)) {
        co_return std::move(*sync);
    }
    const auto ip_key = OnlineClientIpKey::From(client_ip);
    const auto uid = static_cast<uint64_t>(user_id);
    ReservationPtr reservation(new DeviceReservation());
    reservation->coordinator = &coordinator_;
    reservation->tag.assign(tag);
    reservation->ip_key = ip_key;
    reservation->user = uid;
    reservation = co_await coordinator_.PostCall(
        [reservation = std::move(reservation), device_limit]() mutable -> ReservationPtr {
            auto& quota = reservation->coordinator->ServiceOf<DeviceQuota>();
            if (AcquireDeviceCount(
                    quota.devices,
                    reservation->tag,
                    reservation->user,
                    reservation->ip_key,
                    device_limit) != AcquireIpStatus::Tracked) {
                return nullptr;
            }
            reservation->admitted = true;
            return std::move(reservation);
        });
    if (!reservation) co_return std::nullopt;
    reservation->local_tracked =
        AcquireDeviceCount(devices_, reservation->tag, uid, reservation->ip_key, 0) ==
        AcquireIpStatus::Tracked;
    std::optional<UserOnlineSessionGuard> guard(std::in_place);
    guard->quota_reservation_ = std::move(reservation);
    guard->Arm(*this);
    co_return std::move(guard);
}

void UserOnlineTracker::OnUserDisconnectedKey(std::string_view tag,
                                              uint64_t user_id,
                                              const OnlineClientIpKey& ip_key) noexcept {
    if (ip_key.Empty()) return;
    ReleaseDeviceCount(devices_, tag, user_id, ip_key);
}

void UserOnlineTracker::OnUserDisconnected(std::string_view tag,
                                           uint64_t user_id,
                                           std::string_view client_ip) noexcept {
    OnUserDisconnectedKey(tag, user_id, OnlineClientIpKey::From(client_ip));
}

size_t UserOnlineTracker::OnlineDeviceCount(std::string_view tag,
                                            uint64_t user_id) const {
    const auto tag_it = devices_.find(tag);
    if (tag_it == devices_.end()) return 0;
    const auto user_it = tag_it->second.find(user_id);
    return user_it == tag_it->second.end() ? 0 : user_it->second.size();
}

std::vector<OnlineDevice>
UserOnlineTracker::GetOnlineDevices(std::string_view tag) const {
    std::vector<OnlineDevice> result;
    auto tag_it = devices_.find(tag);
    if (tag_it == devices_.end()) {
        return result;
    }

    size_t count = 0;
    for (const auto& [uid, ips] : tag_it->second) {
        count += ips.size();
    }
    result.reserve(count);

    for (const auto& [uid, ips] : tag_it->second) {
        for (const auto& [ip_key, active_count] : ips) {
            if (active_count > 0) {
                result.emplace_back(static_cast<int64_t>(uid), ip_key.ToString());
            }
        }
    }
    return result;
}

}  // namespace app
