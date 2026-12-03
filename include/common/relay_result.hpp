#pragma once

#include "common/error.hpp"

#include <cstdint>

namespace common {

// Bidirectional relay outcome shared across proxy, routing, and app layers.
struct RelayResult : ResultStatus {
    uint64_t bytes_up = 0;
    uint64_t bytes_down = 0;
    bool client_closed_first = false;
    bool close_side_known = false;
};

}  // namespace common
