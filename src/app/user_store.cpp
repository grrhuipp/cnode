#include "app/user_store.hpp"
#include "app/prepared_inbound.hpp"
#include <openssl/crypto.h>
#include <exception>
#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <format>
#include <stdexcept>
#include <limits>
#include <string_view>
#include <unordered_set>
#include <utility>

namespace app {

namespace {

struct TaggedLookup {
    explicit TaggedLookup(std::string_view tag) noexcept
        : tag(tag), hash(common::TransparentStringHash{}(tag)) {}

    operator std::string_view() const noexcept { return tag; }

    std::string_view tag;
    size_t hash;
};

struct TagHash : common::TransparentStringHash {
    using common::TransparentStringHash::operator();
    size_t operator()(TaggedLookup lookup) const noexcept { return lookup.hash; }
};

// Only the edited protocol's directory and the buckets it touches are cloned.
// The draft never exposes mutable references, and has no reader until publication.
template <typename Users>
class TagIndex {
public:
    struct Entry {
        std::shared_ptr<const Users> users;
        uint64_t revision;
    };

private:
    static constexpr size_t kBucketBits = 6;
    static constexpr size_t kBuckets = size_t{1} << kBucketBits;
    using Bucket = std::unordered_map<std::string, Entry, TagHash, common::TransparentStringEq>;
    struct Directory {
        std::array<std::shared_ptr<const Bucket>, kBuckets> buckets;
        size_t user_count = 0;
    };

    // Use different hash bits from the bucket's unordered_map.
    static size_t BucketIndex(TaggedLookup lookup) noexcept {
        constexpr auto shift = std::numeric_limits<size_t>::digits - kBucketBits;
        return lookup.hash >> shift;
    }

public:
    class Editor {
    public:
        explicit Editor(TagIndex& index) noexcept : index_(index) {}

        void Set(std::string_view tag, std::shared_ptr<const Users> users, uint64_t revision = 0) {
            const TaggedLookup lookup(tag);
            const auto index = BucketIndex(lookup);
            if (!users && (!index_.directory_ || !index_.directory_->buckets[index] ||
                    !index_.directory_->buckets[index]->contains(lookup))) return;

            if (!directory_) {
                directory_ = index_.directory_
                    ? std::make_shared<Directory>(*index_.directory_)
                    : std::make_shared<Directory>();
                index_.directory_ = directory_;
            }
            auto& bucket = edited_[index];
            if (!bucket) {
                auto& old = directory_->buckets[index];
                auto copy = old ? std::make_shared<Bucket>(*old) : std::make_shared<Bucket>();
                bucket = copy.get();
                old = std::move(copy);
            }
            const auto entry = bucket->find(lookup);
            const auto previous_size = entry != bucket->end() ? entry->second.users->size() : 0;
            const auto next_size = users ? users->size() : 0;
            if (users) {
                if (entry != bucket->end()) {
                    entry->second = Entry{std::move(users), revision};
                } else {
                    bucket->emplace(std::string(tag), Entry{std::move(users), revision});
                }
            } else {
                bucket->erase(entry);
                if (bucket->empty()) {
                    bucket = nullptr;
                    directory_->buckets[index].reset();
                }
            }
            directory_->user_count = directory_->user_count - previous_size + next_size;
        }

    private:
        TagIndex& index_;
        std::shared_ptr<Directory> directory_;
        std::array<Bucket*, kBuckets> edited_{};
    };

    using WorkerIndex = std::unordered_map<std::string, Entry,
        common::TransparentStringHash, common::TransparentStringEq>;

    // Cold path only. A worker-local control block owns one immutable table
    // reference. Neither a lookup nor a session alias touches its global count.
    WorkerIndex PrepareWorkerIndex() const {
        WorkerIndex index;
        if (!directory_) return index;
        size_t count = 0;
        for (const auto& bucket : directory_->buckets) {
            if (bucket) count += bucket->size();
        }
        index.reserve(count);
        for (const auto& bucket : directory_->buckets) {
            if (!bucket) continue;
            for (const auto& [tag, entry] : *bucket) {
                auto owner = std::make_shared<const std::shared_ptr<const Users>>(entry.users);
                index.emplace(tag, Entry{
                    std::shared_ptr<const Users>(std::move(owner), entry.users.get()),
                    entry.revision});
            }
        }
        return index;
    }

    size_t Size() const noexcept { return directory_ ? directory_->user_count : 0; }

private:
    std::shared_ptr<const Directory> directory_;
};

template <typename Indexes, typename Visit, typename... Others>
decltype(auto) VisitProtocol(Indexes& indexes, UserProtocol protocol, Visit visit, Others&... others) {
    switch (protocol) {
        case UserProtocol::Vmess: return visit(indexes.vmess, others.vmess...);
        case UserProtocol::Vless: return visit(indexes.vless, others.vless...);
        case UserProtocol::Trojan: return visit(indexes.trojan, others.trojan...);
        case UserProtocol::Shadowsocks: return visit(indexes.shadowsocks, others.shadowsocks...);
        case UserProtocol::AnyTls: return visit(indexes.anytls, others.anytls...);
        case UserProtocol::Hysteria: return visit(indexes.hysteria, others.hysteria...);
    }
    std::terminate();
}

}  // namespace

struct UserStore::Snapshot {
    TagIndex<VmessUserMap> vmess;
    TagIndex<VlessUserMap> vless;
    TagIndex<TrojanUserMap> trojan;
    TagIndex<ShadowsocksUserList> shadowsocks;
    TagIndex<AnyTlsUserMap> anytls;
    TagIndex<HysteriaUserMap> hysteria;
};

struct UserStore::WorkerLease {
    WorkerLease() = default;
    explicit WorkerLease(const Snapshot& snapshot)
        : vmess(snapshot.vmess.PrepareWorkerIndex()),
          vless(snapshot.vless.PrepareWorkerIndex()),
          trojan(snapshot.trojan.PrepareWorkerIndex()),
          shadowsocks(snapshot.shadowsocks.PrepareWorkerIndex()),
          anytls(snapshot.anytls.PrepareWorkerIndex()),
          hysteria(snapshot.hysteria.PrepareWorkerIndex()) {}

    TagIndex<VmessUserMap>::WorkerIndex vmess;
    TagIndex<VlessUserMap>::WorkerIndex vless;
    TagIndex<TrojanUserMap>::WorkerIndex trojan;
    TagIndex<ShadowsocksUserList>::WorkerIndex shadowsocks;
    TagIndex<AnyTlsUserMap>::WorkerIndex anytls;
    TagIndex<HysteriaUserMap>::WorkerIndex hysteria;
};

namespace {

struct SnapshotEditor {
    explicit SnapshotEditor(UserStore::Snapshot& snapshot) noexcept
        : vmess(snapshot.vmess), vless(snapshot.vless), trojan(snapshot.trojan),
          shadowsocks(snapshot.shadowsocks), anytls(snapshot.anytls), hysteria(snapshot.hysteria) {}

    TagIndex<UserStore::VmessUserMap>::Editor vmess;
    TagIndex<UserStore::VlessUserMap>::Editor vless;
    TagIndex<UserStore::TrojanUserMap>::Editor trojan;
    TagIndex<UserStore::ShadowsocksUserList>::Editor shadowsocks;
    TagIndex<UserStore::AnyTlsUserMap>::Editor anytls;
    TagIndex<UserStore::HysteriaUserMap>::Editor hysteria;
};


std::atomic<UserStore::PublishedSnapshot>& GlobalSnapshot() {
    static std::atomic<UserStore::PublishedSnapshot> snapshot{
        std::make_shared<const UserStore::Snapshot>()};
    return snapshot;
}

// Two users deriving one credential would let authentication pick an
// arbitrary owner for traffic, limits and online devices; reject the update.
[[noreturn]] void ThrowAmbiguousCredential(std::string_view protocol) {
    throw std::invalid_argument(std::format("{} users share one credential", protocol));
}

UserStore::VmessCredential
BuildVmessCredential(const PreparedVmessUser& user) {
    UserStore::VmessCredential credential{
        .uuid_bytes = user.uuid_bytes,
        .cmd_key = user.cmd_key,
        .auth_id_key = {},
        .profile = user.profile,
    };
    if (AES_set_decrypt_key(user.auth_key.data(), 128, &credential.auth_id_key) != 0) {
        throw std::logic_error("VMess AuthID key schedule rejected a 128-bit key");
    }
    return credential;
}

std::shared_ptr<const UserStore::VmessUserMap>
BuildVmessUsers(const std::vector<PreparedVmessUser>& users) {
    auto list = std::make_shared<UserStore::VmessUserMap>();
    list->reserve(users.size());
    std::unordered_set<std::array<uint8_t, 16>, UserStore::Array16Hash> seen;
    seen.reserve(users.size());
    for (const auto& user : users) {
        if (!seen.insert(user.uuid_bytes).second) ThrowAmbiguousCredential("VMess");
        list->push_back(BuildVmessCredential(user));
    }
    return list;
}

template <typename UserMap, auto KeyMember, typename PreparedUser, typename Project>
std::shared_ptr<const UserMap>
BuildKeyedUsers(const std::vector<PreparedUser>& users, std::string_view protocol,
                Project project) {
    auto map = std::make_shared<UserMap>();
    map->reserve(users.size());
    for (const auto& user : users) {
        if (!map->try_emplace(user.*KeyMember, project(user)).second) {
            ThrowAmbiguousCredential(protocol);
        }
    }
    return map;
}

UserStore::ProfileCredential ProjectProfile(const auto& user) {
    return UserStore::ProfileCredential{user.profile};
}

UserStore::VlessCredential ProjectVless(const PreparedVlessUser& user) {
    return UserStore::VlessCredential{.flow = user.flow, .profile = user.profile};
}

std::shared_ptr<const UserStore::ShadowsocksUserList>
BuildShadowsocksUsers(const std::vector<PreparedShadowsocksUser>& users) {
    auto list = std::make_shared<UserStore::ShadowsocksUserList>();
    list->reserve(users.size());
    std::unordered_set<std::string_view> seen;
    seen.reserve(users.size());
    for (const auto& user : users) {
        if (user.identity_key.size > user.identity_key.bytes.size()) {
            throw std::invalid_argument("Shadowsocks identity key exceeds prepared storage");
        }
        const std::string_view key(
            reinterpret_cast<const char*>(user.derived_key.data()), user.derived_key.size);
        if (!seen.insert(key).second) ThrowAmbiguousCredential("Shadowsocks");
        list->push_back(user);
    }
    // Non-identity handshakes still scan candidates; keep their original hint
    // and first-candidate behavior rather than imposing an unused hash order.
    if (std::none_of(list->begin(), list->end(),
                     [](const auto& user) { return !user.identity_key.empty(); })) {
        return list;
    }
    // The immutable vector is also the identity index: no second per-user
    // table, and sessions retaining an old snapshot retain its ordering.
    std::sort(list->begin(), list->end(), [](const auto& a, const auto& b) {
        if (a.identity_key.size != b.identity_key.size) {
            return a.identity_key.size < b.identity_key.size;
        }
        const int key_order = std::memcmp(a.identity_key.data(), b.identity_key.data(),
                                          a.identity_key.size);
        return key_order != 0 ? key_order < 0 : a.psk_hash < b.psk_hash;
    });
    return list;
}

uint64_t NextCredentialRevision() {
    // All writers serialize preparation through the control-plane gate.
    static uint64_t next = 1;
    if (next == std::numeric_limits<uint64_t>::max()) {
        throw std::overflow_error("credential revision exhausted");
    }
    return next++;
}

template <typename Index>
const typename Index::mapped_type* FindTable(
    const UserStore::WorkerLease* view, Index UserStore::WorkerLease::* member,
    std::string_view tag) noexcept {
    if (!view) return nullptr;
    const auto& index = view->*member;
    const auto it = index.find(tag);
    return it == index.end() ? nullptr : &it->second;
}

template <typename Credential, typename Entry, typename Key>
const Credential* FindKeyedUserBorrowed(const Entry* entry, const Key& key) noexcept {
    if (!entry) return nullptr;
    const auto it = entry->users->find(key);
    return it == entry->users->end() ? nullptr : &it->second;
}

template <typename Credential, typename Entry, typename Key>
std::shared_ptr<const Credential> FindKeyedUser(const Entry* entry, const Key& key) noexcept {
    const auto* user = FindKeyedUserBorrowed<Credential>(entry, key);
    if (!user) return {};
    return std::shared_ptr<const Credential>(entry->users, user);
}
}  // namespace

size_t UserStore::Array16Hash::operator()(const std::array<uint8_t, 16>& value) const noexcept {
    uint64_t lo = 0;
    uint64_t hi = 0;
    std::memcpy(&lo, value.data(), sizeof(lo));
    std::memcpy(&hi, value.data() + sizeof(lo), sizeof(hi));
    uint64_t h = lo ^ (hi + 0x9e3779b97f4a7c15ull + (lo << 6) + (lo >> 2));
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdull;
    h ^= h >> 33;
    return static_cast<size_t>(h);
}

size_t UserStore::Array32Hash::operator()(const std::array<uint8_t, 32>& value) const noexcept {
    uint64_t w0 = 0, w1 = 0, w2 = 0, w3 = 0;
    std::memcpy(&w0, value.data(), 8);
    std::memcpy(&w1, value.data() + 8, 8);
    std::memcpy(&w2, value.data() + 16, 8);
    std::memcpy(&w3, value.data() + 24, 8);
    uint64_t h = w0 ^ (w1 * 0x9e3779b97f4a7c15ull) ^ (w2 * 0xbf58476d1ce4e5b9ull) ^ (w3 * 0x94d049bb133111ebull);
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdull;
    h ^= h >> 33;
    return static_cast<size_t>(h);
}

UserStore::PublishedSnapshot UserStore::CaptureSnapshot() {
    return GlobalSnapshot().load(std::memory_order_acquire);
}

UserStore::WorkerView UserStore::PrepareWorkerView(PublishedSnapshot snapshot) {
    return snapshot ? std::make_shared<const WorkerLease>(*snapshot)
                    : std::make_shared<const WorkerLease>();
}

void UserStore::WorkerViews::Stage(WorkerView candidate, const Publication& publication) noexcept {
    candidate_ = std::move(candidate);
    publication_ = &publication;
}

void UserStore::WorkerViews::Finish() noexcept {
    if (!publication_) return;
    if (publication_->Committed()) current_ = std::move(candidate_);
    else candidate_.reset();
    publication_ = nullptr;
}

const UserStore::WorkerLease* UserStore::WorkerViews::Visible() const noexcept {
    return publication_ && publication_->Committed() ? candidate_.get() : current_.get();
}

UserStore::WorkerView UserStore::WorkerViews::Pin(
    UserProtocol protocol, std::string_view tag) const {
    const auto* view = Visible();
    if (!view) return {};
    auto pinned = std::make_shared<WorkerLease>();
    VisitProtocol(*pinned, protocol, [tag](auto& target, const auto& source) {
        const auto it = source.find(tag);
        if (it != source.end()) target.insert(*it);
    }, *view);
    return pinned;
}

uint64_t UserStore::WorkerViews::CredentialRevision(
    UserProtocol protocol, std::string_view tag) const noexcept {
    const auto* view = Visible();
    if (!view) return 0;
    return VisitProtocol(*view, protocol, [tag](const auto& index) -> uint64_t {
        const auto it = index.find(tag);
        return it == index.end() ? 0 : it->second.revision;
    });
}

void UserStore::CommitSnapshot(PublishedSnapshot snapshot) noexcept {
    GlobalSnapshot().store(std::move(snapshot), std::memory_order_release);
}

UserStore::PreparedTagUsers UserStore::BuildTagUsers(const UserSet& users) {
    PreparedTagUsers out{
        .protocol = UserProtocolOf(users),
        .initialized = true,
        .payload = std::monostate{},
    };
    if (UserSetEmpty(users)) {
        return out;
    }
    if (const auto* vmess = std::get_if<PreparedVmessUsers>(&users)) {
        out.payload = BuildVmessUsers(*vmess);
    } else if (const auto* vless = std::get_if<PreparedVlessUsers>(&users)) {
        out.payload = BuildKeyedUsers<VlessUserMap, &PreparedVlessUser::uuid_bytes>(
            *vless, "VLESS", ProjectVless);
    } else if (const auto* trojan = std::get_if<PreparedTrojanUsers>(&users)) {
        out.payload = BuildKeyedUsers<TrojanUserMap, &PreparedTrojanUser::password_hash>(
            *trojan, "Trojan", ProjectProfile<PreparedTrojanUser>);
    } else if (const auto* shadowsocks = std::get_if<PreparedShadowsocksUsers>(&users)) {
        out.payload = BuildShadowsocksUsers(*shadowsocks);
    } else if (const auto* anytls = std::get_if<PreparedAnyTlsUsers>(&users)) {
        out.payload = BuildKeyedUsers<AnyTlsUserMap, &PreparedAnyTlsUser::password_hash>(
            *anytls, "AnyTLS", ProjectProfile<PreparedAnyTlsUser>);
    } else if (const auto* hysteria = std::get_if<PreparedHysteriaUsers>(&users)) {
        out.payload = BuildKeyedUsers<HysteriaUserMap, &PreparedHysteriaUser::credential_hash>(
            *hysteria, "Hysteria", ProjectProfile<PreparedHysteriaUser>);
    }
    return out;
}

namespace {

template <typename Editor>
void ApplyPreparedTagUsers(
    Editor& editor,
    std::string_view tag,
    const UserStore::PreparedTagUsers& prepared) {
    if (!prepared) return;
    if (std::holds_alternative<std::monostate>(prepared.payload)) {
        VisitProtocol(editor, prepared.protocol, [tag](auto& index) { index.Set(tag, {}); });
    } else if (const auto* vmess = std::get_if<std::shared_ptr<const UserStore::VmessUserMap>>(&prepared.payload)) {
        editor.vmess.Set(tag, *vmess, NextCredentialRevision());
    } else if (const auto* vless = std::get_if<std::shared_ptr<const UserStore::VlessUserMap>>(&prepared.payload)) {
        editor.vless.Set(tag, *vless, NextCredentialRevision());
    } else if (const auto* trojan = std::get_if<std::shared_ptr<const UserStore::TrojanUserMap>>(&prepared.payload)) {
        editor.trojan.Set(tag, *trojan, NextCredentialRevision());
    } else if (const auto* shadowsocks = std::get_if<std::shared_ptr<const UserStore::ShadowsocksUserList>>(&prepared.payload)) {
        editor.shadowsocks.Set(tag, *shadowsocks);
    } else if (const auto* keyed32 = std::get_if<std::shared_ptr<const UserStore::AnyTlsUserMap>>(&prepared.payload)) {
        if (prepared.protocol == UserProtocol::AnyTls) {
            editor.anytls.Set(tag, *keyed32, NextCredentialRevision());
        } else {
            editor.hysteria.Set(tag, *keyed32, NextCredentialRevision());
        }
    }
}

}  // namespace

UserStore::PublishedSnapshot UserStore::StageTagUsers(
    std::string_view tag,
    const PreparedTagUsers& prepared,
    std::optional<UserRemoval> removal) {
    auto current = CaptureSnapshot();
    if (!prepared && !removal) return current;
    auto next = std::make_shared<Snapshot>(*current);
    SnapshotEditor editor(*next);
    if (removal) {
        VisitProtocol(editor, removal->protocol,
                      [&removal](auto& index) { index.Set(removal->tag, {}); });
    }
    ApplyPreparedTagUsers(editor, tag, prepared);
    return next;
}

UserStore::PublishedSnapshot UserStore::PrepareUsers(
    std::string_view tag, const UserSet& users) {
    const UserUpdate update{tag, users};
    return PrepareUsers(std::span(&update, 1));
}

UserStore::PublishedSnapshot UserStore::PrepareUsers(
    std::span<const UserUpdate> updates, std::optional<UserRemoval> removal) {
    auto current = CaptureSnapshot();
    if (updates.empty() && !removal) return current;
    auto next = std::make_shared<Snapshot>(*current);
    SnapshotEditor editor(*next);
    if (removal) {
        VisitProtocol(editor, removal->protocol,
                      [&removal](auto& index) { index.Set(removal->tag, {}); });
    }
    for (const auto& [tag, borrowed_users] : updates) {
        ApplyPreparedTagUsers(editor, tag, BuildTagUsers(borrowed_users.get()));
    }
    return next;
}

UserStore::PublishedSnapshot UserStore::PrepareClearUsers(
    UserProtocol protocol, std::string_view tag) {
    return PrepareUsers({}, UserRemoval{protocol, tag});
}

UserStore::VmessUsersView UserStore::WorkerViews::VmessUsers(std::string_view tag) const noexcept {
    const auto* entry = FindTable(Visible(), &WorkerLease::vmess, tag);
    return entry ? VmessUsersView{entry->users, entry->revision} : VmessUsersView{};
}

std::shared_ptr<const UserStore::VlessCredential>
UserStore::WorkerViews::FindVlessUser(
    std::string_view tag, const std::array<uint8_t, 16>& uuid_bytes) const noexcept {
    return FindKeyedUser<VlessCredential>(FindTable(Visible(), &WorkerLease::vless, tag), uuid_bytes);
}

const UserStore::VlessCredential*
UserStore::WorkerViews::FindVlessUserBorrowed(
    std::string_view tag, const std::array<uint8_t, 16>& uuid_bytes) const noexcept {
    return FindKeyedUserBorrowed<VlessCredential>(
        FindTable(Visible(), &WorkerLease::vless, tag), uuid_bytes);
}

std::shared_ptr<const UserStore::TrojanCredential>
UserStore::WorkerViews::FindTrojanUser(
    std::string_view tag, std::string_view password_hash) const noexcept {
    return FindKeyedUser<TrojanCredential>(
        FindTable(Visible(), &WorkerLease::trojan, tag), password_hash);
}

const UserStore::TrojanCredential*
UserStore::WorkerViews::FindTrojanUserBorrowed(
    std::string_view tag, std::string_view password_hash) const noexcept {
    return FindKeyedUserBorrowed<TrojanCredential>(
        FindTable(Visible(), &WorkerLease::trojan, tag), password_hash);
}

UserStore::ShadowsocksUsersView UserStore::WorkerViews::ShadowsocksUsers(
    std::string_view tag) const noexcept {
    const auto* entry = FindTable(Visible(), &WorkerLease::shadowsocks, tag);
    return {entry ? entry->users : nullptr};
}

size_t UserStore::ShadowsocksUsersView::IdentityGroupEnd(size_t begin) const noexcept {
    const auto& list = *users;
    const auto& key = list[begin].identity_key;
    const auto same_group = [&key](const auto& user) {
        return user.identity_key.size == key.size &&
            CRYPTO_memcmp(user.identity_key.data(), key.data(), key.size) == 0;
    };
    // 有序快照首尾同组即可确认只有一组；多组遍历时不再重复探测末项。
    if (begin == 0 && same_group(list.back())) return list.size();
    const auto end = std::partition_point(list.begin() + begin, list.end(), same_group);
    return static_cast<size_t>(end - list.begin());
}

size_t UserStore::ShadowsocksUsersView::IdentityHashLowerBound(
    size_t begin, size_t end, const std::array<uint8_t, 16>& hash) const noexcept {
    const auto& list = *users;
    const auto candidate = std::lower_bound(list.begin() + begin, list.begin() + end, hash,
        [](const auto& user, const auto& value) { return user.psk_hash < value; });
    return static_cast<size_t>(candidate - list.begin());
}

std::shared_ptr<const UserStore::AnyTlsCredential>
UserStore::WorkerViews::FindAnyTlsUser(
    std::string_view tag, const std::array<uint8_t, 32>& password_hash) const noexcept {
    return FindKeyedUser<AnyTlsCredential>(
        FindTable(Visible(), &WorkerLease::anytls, tag), password_hash);
}

const UserStore::AnyTlsCredential*
UserStore::WorkerViews::FindAnyTlsUserBorrowed(
    std::string_view tag, const std::array<uint8_t, 32>& password_hash) const noexcept {
    return FindKeyedUserBorrowed<AnyTlsCredential>(
        FindTable(Visible(), &WorkerLease::anytls, tag), password_hash);
}

std::shared_ptr<const UserStore::HysteriaCredential>
UserStore::WorkerViews::FindHysteriaUser(
    std::string_view tag, const std::array<uint8_t, 32>& credential_hash) const noexcept {
    return FindKeyedUser<HysteriaCredential>(
        FindTable(Visible(), &WorkerLease::hysteria, tag), credential_hash);
}

const UserStore::HysteriaCredential*
UserStore::WorkerViews::FindHysteriaUserBorrowed(
    std::string_view tag, const std::array<uint8_t, 32>& credential_hash) const noexcept {
    return FindKeyedUserBorrowed<HysteriaCredential>(
        FindTable(Visible(), &WorkerLease::hysteria, tag), credential_hash);
}

size_t UserStore::TotalUsers() {
    auto snapshot = CaptureSnapshot();
    return snapshot->vmess.Size() + snapshot->vless.Size() + snapshot->trojan.Size() +
           snapshot->shadowsocks.Size() + snapshot->anytls.Size() + snapshot->hysteria.Size();
}

}  // namespace app
