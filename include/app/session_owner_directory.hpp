#pragma once

#include "common/asio_types.hpp"
#include "common/hash.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <unordered_map>
#include <variant>

namespace app {

class GroupCoordinator;

// A namespace and identity digest; the directory keeps no credential bytes.
using SessionOwnerKey = std::array<uint8_t, 32>;

// Mesh index and the token naming the session in that Worker's messages.
struct SessionOwner {
    uint32_t worker = 0;
    uint64_t token = 0;

    bool operator==(const SessionOwner&) const = default;
};

// Only a successful insertion can issue this lease. Its reserved return is
// independent of mailbox admission and also runs for undelivered results.
class SessionOwnership final {
    friend class SessionOwnerDirectory;
    struct ReleaseOperation;
    struct PostRelease {
        void operator()(ReleaseOperation* operation) const noexcept;
    };
    explicit SessionOwnership(ReleaseOperation* operation) noexcept : release_(operation) {}
    std::unique_ptr<ReleaseOperation, PostRelease> release_;
};

enum class SessionClaimRejection : uint8_t {
    Cancelled,
    DirectoryFull,
    QueueFull,
    NoLocalCapacity,
};

// A lease grants creation; an owner identifies an existing session, even
// when its Worker or token matches the candidate. Real failures retain their
// exception for the request boundary, separately from cancellation and load.
using SessionClaim = std::variant<SessionClaimRejection, SessionOwnership,
                                  SessionOwner, std::exception_ptr>;

// With no local capacity, omit the candidate: this still finds remote owners
// but never registers an unserviceable token. The coordinator outlives every
// claim and lease. The answer is delivered on the caller's executor.
[[nodiscard]] net::awaitable<SessionClaim> ClaimSessionOwner(
    GroupCoordinator& coordinator, SessionOwnerKey key, std::optional<SessionOwner> candidate);

class SessionOwnerDirectory final {
public:
    static constexpr size_t kDefaultCapacity = 256 * 1024;
    explicit SessionOwnerDirectory(size_t capacity = kDefaultCapacity) : capacity_(capacity) {}
    SessionOwnerDirectory(const SessionOwnerDirectory&) = delete;
    SessionOwnerDirectory& operator=(const SessionOwnerDirectory&) = delete;

private:
    friend struct SessionOwnership::ReleaseOperation;
    friend net::awaitable<SessionClaim> ClaimSessionOwner(
        GroupCoordinator&, SessionOwnerKey, std::optional<SessionOwner>);

    [[nodiscard]] SessionClaim Claim(GroupCoordinator& coordinator, const SessionOwnerKey& key,
                                     std::optional<SessionOwner> candidate);
    void Release(const SessionOwnerKey& key, SessionOwner owner) noexcept;

    const size_t capacity_;
    std::unordered_map<SessionOwnerKey, SessionOwner, common::ProcessSipHash> entries_;
};

}  // namespace app
