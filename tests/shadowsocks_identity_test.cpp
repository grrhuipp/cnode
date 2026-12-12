#include "shadowsocks_identity_fixture.hpp"
#include "common/allocator.hpp"
#include "proxy/shadowsocks/ss_udp.hpp"
#include <gtest/gtest.h>
#include <limits>

namespace {
using namespace ss_identity_test;
class ShadowsocksIdentity : public testing::Test {
protected:
    net::io_context io;
    UserStore::WorkerViews views;
};

TEST_F(ShadowsocksIdentity, EveryGroupAndHintAuthenticatesItsOwnUser) {
    for (auto method : {"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"}) {
        const auto cipher = *proxy::ParseCipherMethod(method);
        for (size_t groups : {0u, 1u, 4u}) {
            auto users = Users(19, cipher, groups);
            Install(views, users);
            proxy::SsMatchedUserHint hint;
            for (size_t index : {0u, 18u, 9u, 18u, 0u}) {
                Wire wire;
                Prepare(io, wire, users[index], cipher);
                auto result = Authenticate(views, io, wire, cipher, hint);
                ASSERT_TRUE(result);
                EXPECT_EQ(result->user->profile.user_id, users[index].profile.user_id);
                EXPECT_EQ(result->target.port, 443);
                const auto view = views.ShadowsocksUsers(kTag);
                EXPECT_EQ(hint.snapshot, view.users.get());
                ASSERT_LT(hint.index, view.size());
                EXPECT_EQ(view[hint.index].profile.user_id, users[index].profile.user_id);
                if (groups == 0) EXPECT_EQ(hint.index, index);
                auto hinted = Authenticate(views, io, wire, cipher, hint);
                ASSERT_TRUE(hinted);
                EXPECT_EQ(hinted->user->profile.user_id, users[index].profile.user_id);
            }
        }
    }
}

TEST_F(ShadowsocksIdentity, HashCollisionStillRequiresFixedHeaderAuthentication) {
    const auto cipher = *proxy::ParseCipherMethod("2022-blake3-aes-128-gcm");
    auto users = Users(7, cipher);
    // Exercise a candidate collision without relying on finding a BLAKE3 collision.
    // The prepared snapshot is the public authentication input contract.
    for (auto& user : users) user.psk_hash = users[4].psk_hash;
    Install(views, users);
    Wire wire;
    Prepare(io, wire, users[4], cipher);
    const auto view = views.ShadowsocksUsers(kTag);
    for (size_t hint = 0; hint < users.size(); ++hint) {
        proxy::SsMatchedUserHint current_hint{view.users.get(), hint};
        auto result = Authenticate(views, io, wire, cipher, current_hint);
        ASSERT_TRUE(result);
        EXPECT_EQ(result->user->profile.user_id, users[4].profile.user_id);
    }
    users.erase(users.begin() + 4);
    Install(views, users);
    proxy::SsMatchedUserHint hint;
    auto rejected = Authenticate(views, io, wire, cipher, hint);
    ASSERT_FALSE(rejected);
    EXPECT_EQ(rejected.error(), common::ErrorCode::PROTOCOL_AUTH_FAILED);
}

TEST_F(ShadowsocksIdentity, LastGroupHintMissAndCollisionPreserveAuthentication) {
    const auto cipher = *proxy::ParseCipherMethod("2022-blake3-aes-128-gcm");
    auto users = Users(12, cipher, 3);
    for (size_t i = 2; i < users.size(); i += 3) users[i].psk_hash = users[11].psk_hash;
    Install(views, users);
    Wire wire;
    Prepare(io, wire, users[11], cipher);
    const auto view = views.ShadowsocksUsers(kTag);
    // Include hints in other groups, colliding candidates in the final group,
    // the authenticated user itself, and the absent-hint path.
    for (size_t initial_hint = 0; initial_hint <= view.size(); ++initial_hint) {
        proxy::SsMatchedUserHint hint{view.users.get(), initial_hint};
        auto result = Authenticate(views, io, wire, cipher, hint);
        ASSERT_TRUE(result);
        EXPECT_EQ(result->user->profile.user_id, users[11].profile.user_id);
        EXPECT_EQ(view[hint.index].profile.user_id, users[11].profile.user_id);
        auto repeated = Authenticate(views, io, wire, cipher, hint);
        ASSERT_TRUE(repeated);
        EXPECT_EQ(repeated->user->profile.user_id, users[11].profile.user_id);
    }
}

TEST_F(ShadowsocksIdentity, SnapshotReplacementRetainsOldOwnershipNotOldHints) {
    const auto cipher = *proxy::ParseCipherMethod("2022-blake3-aes-256-gcm");
    auto users = Users(17, cipher, 3);
    Install(views, users);
    Wire wire;
    Prepare(io, wire, users[16], cipher);
    proxy::SsMatchedUserHint hint;
    auto old = Authenticate(views, io, wire, cipher, hint);
    ASSERT_TRUE(old);
    const auto old_view = views.ShadowsocksUsers(kTag);
    EXPECT_EQ(hint.snapshot, old_view.users.get());
    auto replacement = PreparedShadowsocksUsers{users[16], users[0]};
    replacement[0].profile.user_id = 701;
    Install(views, replacement);
    const auto new_view = views.ShadowsocksUsers(kTag);
    EXPECT_EQ(hint.IndexFor(new_view), new_view.size());
    auto current = Authenticate(views, io, wire, cipher, hint);
    ASSERT_TRUE(current);
    EXPECT_EQ(hint.snapshot, new_view.users.get());
    ASSERT_LT(hint.index, new_view.size());
    EXPECT_EQ(new_view[hint.index].profile.user_id, 701);
    EXPECT_EQ(current->user->profile.user_id, 701);
    EXPECT_EQ(old->user->profile.user_id, 17);
    EXPECT_EQ(old_view.size(), 17u);
    Install(views, PreparedShadowsocksUsers{users[0]});
    EXPECT_FALSE(Authenticate(views, io, wire, cipher, hint));
    EXPECT_EQ(old->user->profile.user_id, 17);
}

TEST_F(ShadowsocksIdentity, InvalidCredentialCannotBorrowAnotherUsersIdentity) {
    const auto cipher = *proxy::ParseCipherMethod("2022-blake3-aes-128-gcm");
    auto users = Users(5, cipher, 2);
    const auto client = users[2];
    Wire wire;
    Prepare(io, wire, client, cipher);
    users[2].derived_key.size = 0;
    Install(views, users);
    proxy::SsMatchedUserHint hint{views.ShadowsocksUsers(kTag).users.get(), 2};
    EXPECT_FALSE(Authenticate(views, io, wire, cipher, hint));
    users = Users(5, cipher, 2);
    users[2].identity_key.bytes[0] ^= 0x40;
    Install(views, users);
    hint = {views.ShadowsocksUsers(kTag).users.get(), 2};
    EXPECT_FALSE(Authenticate(views, io, wire, cipher, hint));
}

TEST_F(ShadowsocksIdentity, DuplicateCredentialsFailBeforePublication) {
    const auto cipher = *proxy::ParseCipherMethod("2022-blake3-aes-128-gcm");
    auto users = Users(4, cipher, 2);
    Install(views, users);
    const auto before = views.ShadowsocksUsers(kTag);
    users.push_back(users[0]);
    users.back().profile.user_id = 99;
    EXPECT_THROW(Install(views, users), std::invalid_argument);
    EXPECT_EQ(views.ShadowsocksUsers(kTag).users.get(), before.users.get());
}

TEST_F(ShadowsocksIdentity, InvalidPreparedIdentityLengthDoesNotReplaceSnapshot) {
    const auto cipher = *proxy::ParseCipherMethod("2022-blake3-aes-128-gcm");
    auto users = Users(4, cipher);
    Install(views, users);
    const auto before = views.ShadowsocksUsers(kTag);
    users.back().identity_key.size = PreparedKeyBytes::kMaxSize + 1;
    EXPECT_THROW(Install(views, users), std::invalid_argument);
    EXPECT_EQ(views.ShadowsocksUsers(kTag).users.get(), before.users.get());
}

TEST_F(ShadowsocksIdentity, SortedSnapshotPreservesUdpOwnerAndReplayIsolation) {
    const auto cipher = *proxy::ParseCipherMethod("2022-blake3-aes-128-gcm");
    const auto users = Users(17, cipher, 3);
    Install(views, users);
    const auto view = views.ShadowsocksUsers(kTag);
    UdpAssociations associations;
    for (size_t index : {0u, 8u, 16u}) {
        proxy::KeyBytes key;
        ASSERT_TRUE(key.assign(users[index].derived_key.span()));
        std::array<proxy::KeyBytes, 2> chain;
        ASSERT_TRUE(chain[0].assign(users[index].identity_key.span()));
        chain[1] = key;
        proxy::Ss2022UdpSessionState state;
        ASSERT_TRUE(proxy::Init2022UdpSessionState(state, cipher, key));
        state.client_session_id = {1, 2, 3, 4, 5, 6, 7, 8};
        const common::TargetAddress target("127.0.0.1", 443);
        const std::array<uint8_t, 3> payload{1, 2, 3};
        const auto size = proxy::Encode2022UdpRequestPacketTo(
            target, payload.data(), payload.size(), state, chain, nullptr, 0);
        std::vector<uint8_t> packet(size);
        ASSERT_EQ(proxy::Encode2022UdpRequestPacketTo(target, payload.data(), payload.size(),
            state, chain, packet.data(), packet.size()), size);
        auto result = proxy::DecodeUdpPacket(packet.data(), packet.size(), view,
            cipher.type, cipher.key_size, cipher.salt_size);
        ASSERT_TRUE(result);
        ASSERT_LT(result->user_index, view.size());
        EXPECT_EQ(view[result->user_index].profile.user_id, users[index].profile.user_id);
        EXPECT_TRUE(associations.Commit(*result));
        EXPECT_FALSE(associations.Commit(*result));
    }
}
} // namespace
