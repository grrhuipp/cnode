#include "app/session_owner_directory.hpp"

#include "app/group_coordinator.hpp"
#include "common/allocator.hpp"
#include "common/error.hpp"

#include <asio/this_coro.hpp>

namespace app {

struct SessionOwnership::ReleaseOperation final : GroupCoordinator::ReservedOperation {
    ReleaseOperation(GroupCoordinator& coordinator, const SessionOwnerKey& key, SessionOwner owner)
        : coordinator(coordinator), key(key), owner(owner) {}

    void Invoke() noexcept {
        if (coordinator.HasServices()) coordinator.SessionOwners().Release(key, owner);
    }

    GroupCoordinator& coordinator;
    SessionOwnerKey key;
    SessionOwner owner;
};

void SessionOwnership::PostRelease::operator()(ReleaseOperation* operation) const noexcept {
    operation->coordinator.PostReserved(std::unique_ptr<ReleaseOperation>(operation));
}

SessionClaim SessionOwnerDirectory::Claim(GroupCoordinator& coordinator, const SessionOwnerKey& key,
                                           std::optional<SessionOwner> candidate) {
    if (const auto found = entries_.find(key); found != entries_.end()) return found->second;
    if (!candidate) return SessionClaimRejection::NoLocalCapacity;
    if (entries_.size() >= capacity_) return SessionClaimRejection::DirectoryFull;

    // Prepare cleanup before publishing. Neither failure can leave a row or
    // post a return for a token that was never announced.
    auto release = std::make_unique<SessionOwnership::ReleaseOperation>(coordinator, key, *candidate);
    entries_.emplace(key, *candidate);
    return SessionOwnership(release.release());
}

void SessionOwnerDirectory::Release(const SessionOwnerKey& key, SessionOwner owner) noexcept {
    const auto found = entries_.find(key);
    if (found == entries_.end() || found->second != owner) return;
    entries_.erase(found);
    common::MaybeShrinkHashContainer(entries_);
}

net::awaitable<SessionClaim> ClaimSessionOwner(
    GroupCoordinator& coordinator, SessionOwnerKey key, std::optional<SessionOwner> candidate) {
    try {
        auto result = co_await coordinator.PostCall([&coordinator, key, candidate] {
            return coordinator.SessionOwners().Claim(coordinator, key, candidate);
        });
        // An accepted mailbox call runs to completion even if the caller was
        // cancelled. Drop its lease here rather than delivering a new session.
        if ((co_await net::this_coro::cancellation_state).cancelled() != net::cancellation_type::none)
            co_return SessionClaimRejection::Cancelled;
        co_return result;
    } catch (const WorkerMailboxFull&) {
        co_return SessionClaimRejection::QueueFull;
    } catch (...) {
        auto error = std::current_exception();
        if (common::IsOperationCancelled(error)) co_return SessionClaimRejection::Cancelled;
        co_return error;
    }
}

}  // namespace app
