#include "proxy/register_builtins.hpp"

namespace {
const bool kTestBuiltinsInitialized = (proxy::EnsureBuiltinProtocolsRegistered(), true);
}  // namespace
