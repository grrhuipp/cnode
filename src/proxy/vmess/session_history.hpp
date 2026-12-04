#pragma once

#include "common/expiring_keyed_map.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <variant>

namespace proxy {

// Coordinator-owned, Sans-I/O AEAD request tuple history. A full table rejects
// new tuples rather than forgetting requests still inside the replay window.
class VmessSessionHistory {
public:
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;
    using SessionKey = std::array<uint8_t, 32>;
    static constexpr auto kTtl = std::chrono::seconds(180);
    static constexpr auto kCleanupInterval = std::chrono::seconds(30);
    static constexpr size_t kMaxEntries = 65536;

    explicit VmessSessionHistory(size_t capacity = kMaxEntries) : entries_(capacity) {}

    [[nodiscard]] bool AddIfNew(const SessionKey& key, TimePoint now) {
        if (!has_cleanup_ || now - last_cleanup_ >= kCleanupInterval ||
            entries_.size() >= entries_.capacity()) {
            last_cleanup_ = now;
            has_cleanup_ = true;
            entries_.Prune(now);
        }
        auto* entry = entries_.Find(key);
        if (entry && entry->expires_at > now) return false;
        const auto expires_at = now + kTtl;
        if (entry) {
            entries_.Rearm(*entry, expires_at);
            return true;
        }
        if (entries_.size() >= entries_.capacity()) return false;
        return entries_.Insert(key, expires_at, std::monostate{}) != nullptr;
    }

private:
    common::ExpiringKeyedMap<32, std::monostate, TimePoint> entries_;
    TimePoint last_cleanup_{};
    bool has_cleanup_ = false;
};

}  // namespace proxy
