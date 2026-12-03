#pragma once

namespace proxy {

// Idempotently registers all built-in inbound/outbound proxy protocols and
// proxy-layer cross-Worker extensions.
void EnsureBuiltinProtocolsRegistered();

}  // namespace proxy
