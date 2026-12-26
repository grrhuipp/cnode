#pragma once

#include "common/hash.hpp"
#include "common/target_address.hpp"
#include "proxy/ss_cipher.hpp"
#include "transport/hysteria_wire.hpp"
#include <openssl/aes.h>
#include <openssl/mem.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

namespace proxy {
class AnyTlsPaddingScheme;
struct VlessEncryptionConfig;
}  // namespace proxy

namespace app {

class Publication;

// ============================================================================
// BuildRequest - prepared inbound handler construction input
// ============================================================================
struct PreparedKeyBytes {
    static constexpr size_t kMaxSize = 32;

    std::array<uint8_t, kMaxSize> bytes{};
    size_t size = 0;

    PreparedKeyBytes() = default;
    PreparedKeyBytes(const PreparedKeyBytes&) = default;
    PreparedKeyBytes& operator=(const PreparedKeyBytes&) = default;
    PreparedKeyBytes(PreparedKeyBytes&&) noexcept = default;
    PreparedKeyBytes& operator=(PreparedKeyBytes&&) noexcept = default;
    ~PreparedKeyBytes() noexcept {
        OPENSSL_cleanse(bytes.data(), bytes.size());
    }

    [[nodiscard]] const uint8_t* data() const noexcept { return bytes.data(); }
    [[nodiscard]] uint8_t* data() noexcept { return bytes.data(); }
    [[nodiscard]] bool empty() const noexcept { return size == 0; }
    [[nodiscard]] std::span<const uint8_t> span() const noexcept {
        return {bytes.data(), size};
    }

    bool assign(std::span<const uint8_t> src) noexcept {
        if (src.size() > bytes.size()) {
            size = 0;
            return false;
        }
        std::copy(src.begin(), src.end(), bytes.begin());
        size = src.size();
        return true;
    }
};

struct ShadowsocksInboundSettings {
    proxy::SsCipherInfo cipher{};
    PreparedKeyBytes identity_key;
    bool uuid_derived_user_key = false;
};

struct VlessInboundSettings {
    std::shared_ptr<const proxy::VlessEncryptionConfig> decryption;
};

// A datagram association retains the immutable prepared configuration as
// part of its identity, across publications and until replay state expires.
using PreparedInboundSettings = std::variant<
    std::shared_ptr<const proxy::AnyTlsPaddingScheme>, ShadowsocksInboundSettings, VlessInboundSettings,
    transport::HysteriaSettings>;

struct BuildRequest {
    std::string tag;
    std::string protocol;
    std::shared_ptr<const PreparedInboundSettings> settings;
};

struct PreparedVmessUser {
    std::array<uint8_t, 16> uuid_bytes{};
    std::array<uint8_t, 16> cmd_key{};
    std::array<uint8_t, 16> auth_key{};
    ::common::UserProfile profile;

    ~PreparedVmessUser() noexcept {
        OPENSSL_cleanse(uuid_bytes.data(), uuid_bytes.size());
        OPENSSL_cleanse(cmd_key.data(), cmd_key.size());
        OPENSSL_cleanse(auth_key.data(), auth_key.size());
    }
};

struct PreparedVlessUser {
    std::array<uint8_t, 16> uuid_bytes{};
    std::string flow;
    ::common::UserProfile profile;
};

struct PreparedTrojanUser {
    std::string password_hash;
    ::common::UserProfile profile;
};

struct PreparedShadowsocksUser {
    PreparedKeyBytes derived_key;
    PreparedKeyBytes identity_key;
    std::array<uint8_t, 16> psk_hash{};
    ::common::UserProfile profile;
};

struct PreparedAnyTlsUser {
    std::array<uint8_t, 32> password_hash{};
    ::common::UserProfile profile;
};

struct PreparedHysteriaUser {
    std::array<uint8_t, 32> credential_hash{};
    ::common::UserProfile profile;
};

using PreparedVmessUsers = std::vector<PreparedVmessUser>;
using PreparedVlessUsers = std::vector<PreparedVlessUser>;
using PreparedTrojanUsers = std::vector<PreparedTrojanUser>;
using PreparedShadowsocksUsers = std::vector<PreparedShadowsocksUser>;
using PreparedAnyTlsUsers = std::vector<PreparedAnyTlsUser>;
using PreparedHysteriaUsers = std::vector<PreparedHysteriaUser>;

// A prepared user payload belongs to exactly one protocol. Keeping the protocol
// implicit in the variant makes contradictory protocol + payload pairs
// unrepresentable at the UserStore boundary.
using UserSet = std::variant<
    PreparedVmessUsers,
    PreparedVlessUsers,
    PreparedTrojanUsers,
    PreparedShadowsocksUsers,
    PreparedAnyTlsUsers,
    PreparedHysteriaUsers>;

enum class UserProtocol : uint8_t {
    Vmess,
    Vless,
    Trojan,
    Shadowsocks,
    AnyTls,
    Hysteria,
};

template <typename Users>
inline constexpr bool kHasKeyedInboundCredential =
    std::is_same_v<Users, PreparedVlessUsers> ||
    std::is_same_v<Users, PreparedTrojanUsers> ||
    std::is_same_v<Users, PreparedAnyTlsUsers> ||
    std::is_same_v<Users, PreparedHysteriaUsers>;

[[nodiscard]] inline UserProtocol UserProtocolOf(const UserSet& users) noexcept {
    return std::visit([](const auto& value) noexcept {
        using Users = std::remove_cvref_t<decltype(value)>;
        if constexpr (std::is_same_v<Users, PreparedVmessUsers>) {
            return UserProtocol::Vmess;
        } else if constexpr (std::is_same_v<Users, PreparedVlessUsers>) {
            return UserProtocol::Vless;
        } else if constexpr (std::is_same_v<Users, PreparedTrojanUsers>) {
            return UserProtocol::Trojan;
        } else if constexpr (std::is_same_v<Users, PreparedShadowsocksUsers>) {
            return UserProtocol::Shadowsocks;
        } else if constexpr (std::is_same_v<Users, PreparedAnyTlsUsers>) {
            return UserProtocol::AnyTls;
        } else {
            static_assert(std::is_same_v<Users, PreparedHysteriaUsers>);
            return UserProtocol::Hysteria;
        }
    }, users);
}

[[nodiscard]] inline bool UserSetEmpty(const UserSet& users) noexcept {
    return std::visit([](const auto& value) { return value.empty(); }, users);
}

// One immutable process-wide user table, published only on the cold path.
// Each Worker gets an independent lease per protocol/tag. Session aliases
// retain only their credential table, never the whole published snapshot.
class UserStore final {
public:
    struct Array16Hash {
        [[nodiscard]] size_t operator()(const std::array<uint8_t, 16>& value) const noexcept;
    };

    struct Array32Hash {
        [[nodiscard]] size_t operator()(const std::array<uint8_t, 32>& value) const noexcept;
    };

    using Profile = ::common::UserProfile;

    struct VmessCredential {
        std::array<uint8_t, 16> uuid_bytes{};
        std::array<uint8_t, 16> cmd_key{};
        // AES-128 decrypt schedule of the AuthID key, expanded once when the
        // snapshot is built; handshakes never rebuild it per candidate user.
        AES_KEY auth_id_key{};
        Profile profile;

        ~VmessCredential() noexcept {
            OPENSSL_cleanse(uuid_bytes.data(), uuid_bytes.size());
            OPENSSL_cleanse(cmd_key.data(), cmd_key.size());
            OPENSSL_cleanse(&auth_id_key, sizeof(auth_id_key));
        }
    };

    // Keyed credentials keep only what authentication reads afterwards; the
    // credential key itself lives once, as the owning map's key.
    struct ProfileCredential {
        Profile profile;
    };

    struct VlessCredential {
        std::string flow;
        Profile profile;
    };

    using TrojanCredential = ProfileCredential;
    using ShadowsocksCredential = PreparedShadowsocksUser;
    using AnyTlsCredential = ProfileCredential;
    using HysteriaCredential = ProfileCredential;

    using VmessUserMap = std::vector<VmessCredential>;
    using TrojanUserMap =
        std::unordered_map<std::string,
                           TrojanCredential,
                           common::TransparentStringHash,
                           common::TransparentStringEq>;
    using VlessUserMap =
        std::unordered_map<std::array<uint8_t, 16>,
                           VlessCredential,
                           Array16Hash>;
    using ShadowsocksUserList = std::vector<ShadowsocksCredential>;
    using AnyTlsUserMap =
        std::unordered_map<std::array<uint8_t, 32>,
                           AnyTlsCredential,
                           Array32Hash>;
    using HysteriaUserMap =
        std::unordered_map<std::array<uint8_t, 32>,
                           HysteriaCredential,
                           Array32Hash>;

    struct VmessUsersView {
        std::shared_ptr<const VmessUserMap> users;
        uint64_t revision = 0;

        [[nodiscard]] bool empty() const noexcept { return !users || users->empty(); }
        [[nodiscard]] size_t size() const noexcept { return users ? users->size() : 0; }
        [[nodiscard]] const VmessCredential& operator[](size_t index) const noexcept {
            return (*users)[index];
        }
        [[nodiscard]] std::shared_ptr<const VmessCredential>
        Share(const VmessCredential& user) const noexcept {
            return users
                ? std::shared_ptr<const VmessCredential>(users, &user)
                : std::shared_ptr<const VmessCredential>{};
        }
    };

    struct ShadowsocksUsersView {
        // Identity-enabled vectors are ordered by key length, key bytes, then
        // PSK hash; others retain input order. Indices are snapshot-local hints.
        std::shared_ptr<const ShadowsocksUserList> users;

        [[nodiscard]] bool empty() const noexcept { return !users || users->empty(); }
        [[nodiscard]] size_t size() const noexcept { return users ? users->size() : 0; }
        [[nodiscard]] const ShadowsocksCredential& operator[](size_t index) const noexcept {
            return (*users)[index];
        }
        // Queries require a canonical snapshot and a valid index/range within
        // one identity-key group. Hash lookup is not authentication.
        [[nodiscard]] size_t IdentityGroupEnd(size_t begin) const noexcept;
        [[nodiscard]] size_t IdentityHashLowerBound(
            size_t begin, size_t end, const std::array<uint8_t, 16>& hash) const noexcept;
        [[nodiscard]] std::shared_ptr<const ShadowsocksCredential>
        Share(const ShadowsocksCredential& user) const noexcept {
            return users
                ? std::shared_ptr<const ShadowsocksCredential>(users, &user)
                : std::shared_ptr<const ShadowsocksCredential>{};
        }
    };

    struct Snapshot;
    using PublishedSnapshot = std::shared_ptr<const Snapshot>;
    struct WorkerLease;
    using WorkerView = std::shared_ptr<const WorkerLease>;
    struct UserUpdate;
    struct UserRemoval {
        UserProtocol protocol;
        std::string_view tag;
    };

    struct PreparedTagUsers {
        using Payload = std::variant<
            std::monostate,
            std::shared_ptr<const VmessUserMap>,
            std::shared_ptr<const VlessUserMap>,
            std::shared_ptr<const TrojanUserMap>,
            std::shared_ptr<const ShadowsocksUserList>,
            std::shared_ptr<const AnyTlsUserMap>>;

        UserProtocol protocol = UserProtocol::Vmess;
        bool initialized = false;
        Payload payload{};

        [[nodiscard]] explicit operator bool() const noexcept { return initialized; }
    };

    // Control-plane preparation is serialized and never changes a visible view.
    [[nodiscard]] static PublishedSnapshot CaptureSnapshot();
    // CPU-bound per-tag credential index construction; independent of GlobalSnapshot().
    [[nodiscard]] static PreparedTagUsers BuildTagUsers(const UserSet& users);
    // O(1) directory splice onto GlobalSnapshot() while holding the mutation gate.
    [[nodiscard]] static PublishedSnapshot StageTagUsers(
        std::string_view tag,
        const PreparedTagUsers& prepared,
        std::optional<UserRemoval> removal = {});
    [[nodiscard]] static PublishedSnapshot PrepareUsers(
        std::span<const UserUpdate> updates, std::optional<UserRemoval> removal = {});
    [[nodiscard]] static PublishedSnapshot PrepareUsers(
        std::string_view tag, const UserSet& users);
    [[nodiscard]] static PublishedSnapshot PrepareClearUsers(
        UserProtocol protocol, std::string_view tag);
    static void CommitSnapshot(PublishedSnapshot snapshot) noexcept;
    // Full install for a new Worker. Subsequent publications use WorkerViews::Stage.
    [[nodiscard]] static WorkerView PrepareWorkerView(const PublishedSnapshot& snapshot);
    [[nodiscard]] static size_t TotalUsers();

    struct UserUpdate {
        std::string_view tag;
        std::reference_wrapper<const UserSet> users;
    };

    // Owned by one Worker. Admission borrows this object, not the current
    // snapshot: every lookup observes the common publication gate.
    class WorkerViews final {
    public:
        WorkerViews() = default;
        explicit WorkerViews(WorkerView current) noexcept : current_(std::move(current)) {}
        WorkerViews(const WorkerViews&) = delete;
        WorkerViews& operator=(const WorkerViews&) = delete;

        void Install(WorkerView current) noexcept { current_ = std::move(current); }
        // On the owner executor, after finishing any previous publication.
        // Throws before staging on allocation failure. The gate outlives Finish.
        void Stage(const Snapshot& snapshot, const Publication& publication);
        void Finish() noexcept;
        // Retiring datagram decoders must not see new credentials, even when
        // the old protocol/tag had no users.
        [[nodiscard]] WorkerView Pin(UserProtocol protocol, std::string_view tag) const;

        // Shared across Workers for the same protocol/tag publication.
        [[nodiscard]] uint64_t CredentialRevision(
            UserProtocol protocol, std::string_view tag) const noexcept;
        [[nodiscard]] VmessUsersView VmessUsers(std::string_view tag) const noexcept;
        [[nodiscard]] ShadowsocksUsersView ShadowsocksUsers(std::string_view tag) const noexcept;

        // Borrowed pointers are for synchronous use only. Take an owning
        // alias before suspending or retaining a credential beyond this turn.
        [[nodiscard]] std::shared_ptr<const VlessCredential> FindVlessUser(
            std::string_view tag, const std::array<uint8_t, 16>& uuid_bytes) const noexcept;
        [[nodiscard]] const VlessCredential* FindVlessUserBorrowed(
            std::string_view tag, const std::array<uint8_t, 16>& uuid_bytes) const noexcept;
        [[nodiscard]] std::shared_ptr<const TrojanCredential> FindTrojanUser(
            std::string_view tag, std::string_view password_hash) const noexcept;
        [[nodiscard]] const TrojanCredential* FindTrojanUserBorrowed(
            std::string_view tag, std::string_view password_hash) const noexcept;
        [[nodiscard]] std::shared_ptr<const AnyTlsCredential> FindAnyTlsUser(
            std::string_view tag, const std::array<uint8_t, 32>& password_hash) const noexcept;
        [[nodiscard]] const AnyTlsCredential* FindAnyTlsUserBorrowed(
            std::string_view tag, const std::array<uint8_t, 32>& password_hash) const noexcept;
        [[nodiscard]] std::shared_ptr<const HysteriaCredential> FindHysteriaUser(
            std::string_view tag, const std::array<uint8_t, 32>& credential_hash) const noexcept;
        [[nodiscard]] const HysteriaCredential* FindHysteriaUserBorrowed(
            std::string_view tag, const std::array<uint8_t, 32>& credential_hash) const noexcept;

    private:
        [[nodiscard]] const WorkerLease* Visible() const noexcept;

        WorkerView current_;
        WorkerView candidate_;
        const Publication* publication_ = nullptr;
    };
};

}  // namespace app
