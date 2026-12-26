#pragma once

#include "app/worker_mailbox.hpp"
#include "common/defaults.hpp"
#include "common/hash.hpp"
#include "common/worker_mesh.hpp"
#include "shadowsocks/ss_salt_pool.hpp"
#include "vless/vless_encryption.hpp"
#include "vmess/session_history.hpp"

#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace proxy {

class VlessTicketDirectory {
public:
    VlessEncryptionServerTicketStore& GetOrCreate(
        std::shared_ptr<const VlessEncryptionConfig> config, std::string_view tag);
    VlessEncryptionServerTicketStore* Find(
        const std::shared_ptr<const VlessEncryptionConfig>& config, std::string_view tag);

private:
    struct StoreKey {
        const VlessEncryptionConfig* config;
        std::string tag;
        bool operator==(const StoreKey&) const = default;
    };
    struct StoreKeyView {
        const VlessEncryptionConfig* config;
        std::string_view tag;
    };
    struct StoreKeyHash {
        using is_transparent = void;
        size_t operator()(const StoreKey& key) const noexcept {
            return (*this)(StoreKeyView{key.config, key.tag});
        }
        size_t operator()(const StoreKeyView& key) const noexcept {
            return std::hash<const void*>{}(key.config) ^ std::hash<std::string_view>{}(key.tag);
        }
    };
    struct StoreKeyEqual {
        using is_transparent = void;
        bool operator()(const StoreKey& a, const StoreKey& b) const noexcept { return a == b; }
        bool operator()(const StoreKey& a, StoreKeyView b) const noexcept {
            return a.config == b.config && a.tag == b.tag;
        }
        bool operator()(StoreKeyView a, const StoreKey& b) const noexcept { return (*this)(b, a); }
    };
    struct StoreEntry {
        std::weak_ptr<const VlessEncryptionConfig> config;
        VlessEncryptionServerTicketStore tickets;
    };
    std::unordered_map<StoreKey, StoreEntry, StoreKeyHash, StoreKeyEqual> stores_;
};

// One allocation per coordinator. Only protocol code sees the concrete owner state.
struct CoordinatorServices {
    VlessTicketDirectory tickets;
};

// Each context owns its mailbox and histories. The immutable routing table
// borrows the endpoints until all Workers have joined, never their histories.
class ReplayWorkerShard final {
public:
    using Routes = std::vector<ReplayWorkerShard*>;

    struct Histories {
        Histories(size_t index, size_t count)
            : salts(Share(Ss2022SaltPool::kMaxSalts, index, count))
            , sessions(Share(VmessSessionHistory::kMaxEntries, index, count)) {}

        Ss2022SaltPool salts;
        VmessSessionHistory sessions;

    private:
        static constexpr size_t Share(size_t total, size_t index, size_t count) noexcept {
            return total / count + (index < total % count);
        }
    };

    ReplayWorkerShard(net::io_context& io, std::shared_ptr<const Routes> routes,
                      size_t index, size_t count)
        : routes_(std::move(routes))
        , mailbox_(io, common::kWorkerMailboxCapacity)
        , histories_(std::in_place, index, count) {}

    // Only the owning reactor touches histories, even after another Worker's
    // admission has closed. Accepted remote calls drain before Join frees them.
    template<class Key, class Check>
    [[nodiscard]] static net::awaitable<std::invoke_result_t<Check, Histories&, const Key&>>
    Admit(Key key, Check check) {
        auto& context = (co_await net::this_coro::executor).context();
        using Host = common::WorkerMeshHost<ReplayWorkerShard>;
        auto* host = common::ExecutionServiceCache<Host>::FindOptional(context);
        if (!host || !host->subsystem || host->subsystem->routes_->empty()) {
            throw std::logic_error("replay mesh not installed");
        }
        auto& local = *host->subsystem;
        if (local.mailbox_.IsClosed()) throw IoSystemError(io_error::operation_aborted);

        const auto& routes = *local.routes_;
        auto* owner = routes.size() == 1 ? &local : routes[OwnerIndex(key, routes.size())];
        if (owner == &local) co_return check(*local.histories_, key);
        co_return co_await owner->mailbox_.PostCall([owner, key = std::move(key), check] {
            return check(*owner->histories_, key);
        });
    }

    void Stop() noexcept { mailbox_.CloseAdmission(); }
    net::awaitable<void> Join() {
        co_await mailbox_.AsyncJoinAccepted();
        histories_.reset();
    }
    void Shutdown() noexcept {
        Stop();
        histories_.reset();
    }

private:
    static size_t OwnerIndex(const KeyBytes& salt, size_t count) noexcept {
        return common::ProcessSipHash24(salt.span()) % count;
    }
    static size_t OwnerIndex(const VmessSessionHistory::SessionKey& key, size_t count) noexcept {
        return common::ProcessSipHash24(key) % count;
    }

    std::shared_ptr<const Routes> routes_;
    app::WorkerMailbox mailbox_;
    std::optional<Histories> histories_;
};

}  // namespace proxy
