#include <gtest/gtest.h>

#include "allocation_hook.hpp"
#include "app/prepared_inbound.hpp"
#include "app/user_store.hpp"
#include <array>
#include <new>
#include <string>
#include <vector>

namespace {
thread_local std::ptrdiff_t fail_after = -1;
using namespace ::app;

template <typename Users>
concept BorrowableUserUpdate = requires(Users&& users) {
    UserStore::UserUpdate{"borrowed", std::forward<Users>(users)};
};
static_assert(BorrowableUserUpdate<UserSet&>);
static_assert(BorrowableUserUpdate<const UserSet&>);
static_assert(!BorrowableUserUpdate<UserSet>);
static_assert(!BorrowableUserUpdate<const UserSet>);

void FailAfterCount(std::size_t) {
    if (fail_after == 0) throw std::bad_alloc();
    if (fail_after > 0) --fail_after;
}

class UserStoreBatch : public ::testing::Test {
protected:
    UserStore::WorkerViews views;
    void Commit(UserStore::PublishedSnapshot snapshot) {
        auto view = UserStore::PrepareWorkerView(snapshot);
        UserStore::CommitSnapshot(std::move(snapshot));
        views.Install(std::move(view));
    }
    void SetUp() override { previous_ = UserStore::CaptureSnapshot(); }
    void TearDown() override {
        fail_after = -1;
        UserStore::CommitSnapshot(std::move(previous_));
    }
private:
    UserStore::PublishedSnapshot previous_;
};
}  // namespace

constinit allocation_hook::Hooks allocation_hook::hooks{.before_new = FailAfterCount};

namespace {
TEST_F(UserStoreBatch, AllocationFailureLeavesWholeBatchAndWorkerViewUnchanged) {
    const UserSet first_old = PreparedVmessUsers{PreparedVmessUser{
        .profile = {.user_id = 101, .email = {}}}};
    const UserSet second_old = PreparedTrojanUsers{PreparedTrojanUser{
        .password_hash = "old-second",
        .profile = {.user_id = 102, .email = {}}}};
    const UserSet unrelated = PreparedVmessUsers{PreparedVmessUser{
        .profile = {.user_id = 103, .email = {}}}};
    const std::array initial{
        UserStore::UserUpdate{"first", first_old}, UserStore::UserUpdate{"second", second_old},
        UserStore::UserUpdate{"unrelated", unrelated}};
    Commit(UserStore::PrepareUsers(initial));
    const auto old_snapshot = UserStore::CaptureSnapshot();
    const auto first_view = views.VmessUsers("first").users;
    const auto second_view = views.FindTrojanUser("second", "old-second");
    ASSERT_TRUE(first_view);
    ASSERT_TRUE(second_view);
    const UserSet first_new = PreparedVmessUsers{
        PreparedVmessUser{.uuid_bytes = {1}, .profile = {.user_id = 201, .email = {}}},
        PreparedVmessUser{.uuid_bytes = {2}, .profile = {.user_id = 202, .email = {}}}};
    const UserSet second_new = PreparedTrojanUsers{PreparedTrojanUser{
        .password_hash = "new-second", .profile = {.user_id = 203, .email = {}}}};
    const UserSet third_new = PreparedVlessUsers{PreparedVlessUser{}};
    const std::array updates{
        UserStore::UserUpdate{"first", first_new}, UserStore::UserUpdate{"second", second_new},
        UserStore::UserUpdate{"third", third_new}};

    bool completed = false;
    std::ptrdiff_t failures = 0;
    for (std::ptrdiff_t limit = 0; limit < 512; ++limit) {
        fail_after = limit;
        try {
            Commit(UserStore::PrepareUsers(updates));
            completed = true;
        } catch (const std::bad_alloc&) {
            ++failures;
        }
        fail_after = -1;
        if (completed) break;
        SCOPED_TRACE(limit);
        EXPECT_EQ(UserStore::CaptureSnapshot(), old_snapshot);
        EXPECT_EQ(views.VmessUsers("first").users, first_view);
        EXPECT_EQ(views.FindTrojanUser("second", "old-second"), second_view);
        EXPECT_FALSE(views.FindTrojanUser("second", "new-second"));
        EXPECT_FALSE(views.FindVlessUser("third", {}));
    }
    ASSERT_TRUE(completed);
    EXPECT_GT(failures, 0);
    EXPECT_EQ(views.VmessUsers("first").size(), 2);
    EXPECT_TRUE(views.FindTrojanUser("second", "new-second"));
    EXPECT_FALSE(views.FindTrojanUser("second", "old-second"));
    EXPECT_TRUE(views.FindVlessUser("third", {}));
    const auto untouched = views.VmessUsers("unrelated");
    ASSERT_EQ(untouched.size(), 1);
    EXPECT_EQ(untouched[0].profile.user_id, 103);
    ASSERT_EQ(first_view->size(), 1);
    EXPECT_EQ((*first_view)[0].profile.user_id, 101);
    EXPECT_EQ(second_view->profile.user_id, 102);
}

TEST_F(UserStoreBatch, WorkerRetirementPreservesAuthenticatedUsersUntilLastReference) {
    const UserSet users = PreparedTrojanUsers{PreparedTrojanUser{
        .password_hash = "credential", .profile = {.user_id = 203, .email = {}}}};
    Commit(UserStore::PrepareUsers("leases", users));
    const auto snapshot = UserStore::CaptureSnapshot();
    UserStore::WorkerViews second_worker(UserStore::PrepareWorkerView(snapshot));
    const auto first_user = views.FindTrojanUser("leases", "credential");
    auto second_user = second_worker.FindTrojanUser("leases", "credential");
    ASSERT_TRUE(first_user);
    ASSERT_TRUE(second_user);
    const std::weak_ptr<const UserStore::TrojanCredential> retired = second_user;
    second_worker.Install({});
    EXPECT_FALSE(second_worker.FindTrojanUser("leases", "credential"));
    EXPECT_EQ(views.FindTrojanUser("leases", "credential"), first_user);
    EXPECT_EQ(first_user->profile.user_id, 203);
    EXPECT_EQ(second_user->profile.user_id, 203);
    second_user.reset();
    EXPECT_TRUE(retired.expired());
    EXPECT_EQ(first_user->profile.user_id, 203);
}

TEST_F(UserStoreBatch, SessionLeaseReleasesUnrelatedTagsAndProtocols) {
    const auto baseline = UserStore::CaptureSnapshot();
    std::weak_ptr<const UserStore::TrojanUserMap> other_tag;
    std::weak_ptr<const UserStore::VmessUserMap> other_protocol;
    const UserSet users = PreparedTrojanUsers{PreparedTrojanUser{
        .password_hash = "key", .profile = {.user_id = 41, .email = {}}}};
    {
        const auto other = UserStore::BuildTagUsers(users);
        other_tag = std::get<std::shared_ptr<const UserStore::TrojanUserMap>>(other.payload);
        Commit(UserStore::StageTagUsers("other", other));
        const auto vmess = UserStore::BuildTagUsers(PreparedVmessUsers{PreparedVmessUser{}});
        other_protocol = std::get<std::shared_ptr<const UserStore::VmessUserMap>>(vmess.payload);
        Commit(UserStore::StageTagUsers("kept", vmess));
    }
    Commit(UserStore::PrepareUsers("kept", users));
    const auto session = views.FindTrojanUser("kept", "key");
    ASSERT_TRUE(session);
    const UserStore::WorkerViews pinned(views.Pin(UserProtocol::Trojan, "kept"));
    EXPECT_EQ(pinned.FindTrojanUser("kept", "key"), session);
    EXPECT_FALSE(pinned.FindTrojanUser("other", "key"));
    EXPECT_TRUE(pinned.VmessUsers("kept").empty());
    ASSERT_FALSE(other_tag.expired());
    ASSERT_FALSE(other_protocol.expired());
    Commit(baseline);
    EXPECT_TRUE(other_tag.expired());
    EXPECT_TRUE(other_protocol.expired());
    EXPECT_EQ(session->profile.user_id, 41);
}

TEST_F(UserStoreBatch, CredentialLookupDoesNotAllocate) {
    const UserSet users = PreparedTrojanUsers{PreparedTrojanUser{
        .password_hash = "credential", .profile = {.user_id = 203, .email = {}}}};
    Commit(UserStore::PrepareUsers("lookup", users));
    fail_after = 0;
    const auto user = views.FindTrojanUser("lookup", "credential");
    fail_after = -1;
    ASSERT_TRUE(user);
    EXPECT_EQ(user->profile.user_id, 203);
}

TEST_F(UserStoreBatch, ShadowsocksReplacementAndClearPreserveRetiredCredentials) {
    PreparedShadowsocksUser user;
    user.profile.user_id = 7;
    user.psk_hash.fill(0x11);
    Commit(UserStore::PrepareUsers("ss-hash", UserSet{PreparedShadowsocksUsers{user}}));
    const UserStore::WorkerViews pinned(views.Pin(UserProtocol::Shadowsocks, "ss-hash"));
    const auto old = views.ShadowsocksUsers("ss-hash");
    ASSERT_EQ(old.size(), 1);
    user.psk_hash.fill(0x22);
    Commit(UserStore::PrepareUsers("ss-hash", UserSet{PreparedShadowsocksUsers{user}}));
    EXPECT_EQ(old[0].psk_hash[0], 0x11);
    const auto current = views.ShadowsocksUsers("ss-hash");
    ASSERT_EQ(current.size(), 1);
    EXPECT_EQ(current[0].psk_hash[0], 0x22);
    Commit(UserStore::PrepareClearUsers(UserProtocol::Shadowsocks, "ss-hash"));
    EXPECT_TRUE(views.ShadowsocksUsers("ss-hash").empty());
    const auto retired_lookup = pinned.ShadowsocksUsers("ss-hash");
    ASSERT_EQ(retired_lookup.size(), 1);
    EXPECT_EQ(retired_lookup[0].psk_hash[0], 0x11);
    EXPECT_EQ(old[0].psk_hash[0], 0x11);
}

TEST_F(UserStoreBatch, StagedReplacementAndRemovalBecomeVisibleTogether) {
    const UserSet old_users = PreparedTrojanUsers{PreparedTrojanUser{
        .password_hash = "old", .profile = {.user_id = 101, .email = {}}}};
    const UserSet next_users = PreparedVlessUsers{PreparedVlessUser{
        .flow = {}, .profile = {.user_id = 202, .email = {}}}};
    Commit(UserStore::PrepareUsers("previous", old_users));
    const auto old_credential = views.FindTrojanUser("previous", "old");
    ASSERT_TRUE(old_credential);
    const auto original_revision = views.CredentialRevision(UserProtocol::Trojan, "previous");
    const UserStore::UserUpdate addition{"candidate", next_users};
    const auto candidate = UserStore::PrepareUsers(
        std::span(&addition, 1), UserStore::UserRemoval{UserProtocol::Trojan, "previous"});

    Publication abandoned;
    views.Stage(UserStore::PrepareWorkerView(candidate), abandoned);
    EXPECT_TRUE(views.FindTrojanUser("previous", "old"));
    EXPECT_FALSE(views.FindVlessUser("candidate", {}));
    abandoned.Rollback();
    views.Finish();
    EXPECT_EQ(views.CredentialRevision(UserProtocol::Trojan, "previous"), original_revision);

    Publication update;
    views.Stage(UserStore::PrepareWorkerView(candidate), update);
    EXPECT_FALSE(views.FindVlessUser("candidate", {}));
    update.Commit();
    EXPECT_FALSE(views.FindTrojanUser("previous", "old"));
    EXPECT_EQ(views.CredentialRevision(UserProtocol::Trojan, "previous"), 0);
    const auto new_credential = views.FindVlessUser("candidate", {});
    ASSERT_TRUE(new_credential);
    EXPECT_EQ(new_credential->profile.user_id, 202);
    views.Finish();
    EXPECT_FALSE(views.FindTrojanUser("previous", "old"));
    EXPECT_EQ(views.FindVlessUser("candidate", {}), new_credential);
    EXPECT_EQ(old_credential->profile.user_id, 101);
}

TEST_F(UserStoreBatch, SingleTagUpdateFitsSmallAllocationBudgetWithManyOtherTags) {
    const UserSet old_users = PreparedVmessUsers{PreparedVmessUser{
        .profile = {.user_id = 101, .email = {}}}};
    const UserSet next_users = PreparedVmessUsers{PreparedVmessUser{
        .profile = {.user_id = 202, .email = {}}}};
    std::vector<std::string> tags;
    std::vector<UserStore::UserUpdate> updates;
    tags.reserve(1024);
    updates.reserve(1024);
    for (size_t i = 0; i < 1024; ++i) {
        tags.push_back("worker-account/" + std::to_string(i));
        updates.push_back({tags.back(), old_users});
    }
    Commit(UserStore::PrepareUsers(updates));
    const auto original_count = UserStore::TotalUsers();
    UserStore::PublishedSnapshot candidate;
    fail_after = 96;
    try {
        candidate = UserStore::PrepareUsers(tags[0], next_users);
    } catch (...) {
        fail_after = -1;
        throw;
    }
    fail_after = -1;
    Commit(std::move(candidate));
    const auto updated = views.VmessUsers(tags[0]);
    const auto untouched = views.VmessUsers(tags[1]);
    ASSERT_EQ(updated.size(), 1);
    ASSERT_EQ(untouched.size(), 1);
    EXPECT_EQ(updated[0].profile.user_id, 202);
    EXPECT_EQ(untouched[0].profile.user_id, 101);
    EXPECT_EQ(UserStore::TotalUsers(), original_count);
}
}  // namespace
