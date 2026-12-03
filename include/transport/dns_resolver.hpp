#pragma once

#include "common/asio_types.hpp"
#include "common/defaults.hpp"
#include "common/error.hpp"

#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace transport {

struct DnsResult : common::ResultStatus {
    std::vector<net::ip::address> addresses;
    bool from_cache = false;
    uint32_t ttl = common::kDnsMinTTL;

    [[nodiscard]] bool Ok() const noexcept {
        return common::ResultStatus::Ok() && !addresses.empty();
    }
};

class DnsResolver {
public:
    virtual ~DnsResolver() = default;
    virtual net::awaitable<DnsResult> Resolve(std::string_view domain) = 0;
    [[nodiscard]] virtual std::optional<DnsResult> TryResolveSync(std::string_view) {
        return std::nullopt;
    }
};

}  // namespace transport
