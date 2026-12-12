#pragma once

#include "shadowsocks/ss_salt_pool.hpp"
#include "vless/vless_encryption.hpp"
#include "vmess/session_history.hpp"

#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>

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
    Ss2022SaltPool salts;
    VmessSessionHistory sessions;
    VlessTicketDirectory tickets;
};

}  // namespace proxy
