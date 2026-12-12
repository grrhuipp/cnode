#pragma once

#include <memory>

namespace proxy {

// The boot owner transfers this complete, private set to a single coordinator.
// Its deleter stays in the proxy layer; app never needs the protocol definitions.
struct CoordinatorServices;
using CoordinatorServicesPtr =
    std::unique_ptr<CoordinatorServices, void (*)(CoordinatorServices*) noexcept>;
[[nodiscard]] CoordinatorServicesPtr PrepareCoordinatorServices();

// Idempotently registers all built-in inbound/outbound proxy protocols and
// proxy-layer cross-Worker extensions.
void EnsureBuiltinProtocolsRegistered();

}  // namespace proxy
