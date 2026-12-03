#include "app/version.hpp"

#ifndef BUILD_CHANNEL
#define BUILD_CHANNEL "release"
#endif

#ifndef BUILD_ID
#define BUILD_ID "dev"
#endif

namespace app {

std::string_view BuildChannel() noexcept {
    return BUILD_CHANNEL;
}

std::string_view BuildId() noexcept {
    return BUILD_ID;
}

}  // namespace app
