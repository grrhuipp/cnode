#pragma once

#include "common/coordinator_channel.hpp"

#include <memory>

namespace transport {

class XHttpSessionDirectory;
using XHttpDirectoryPtr =
    std::unique_ptr<XHttpSessionDirectory, void (*)(XHttpSessionDirectory*) noexcept>;
[[nodiscard]] XHttpDirectoryPtr MakeXHttpSessionDirectory();

// Narrow coordinator contract for cross-Worker XHTTP session ownership lookup
// and cleanup, built on common::CoordinatorChannel without exposing app/*.
class XHttpSessionCoordinator : public common::CoordinatorChannel {
public:
    ~XHttpSessionCoordinator() noexcept override = default;
    // Coordinator executor only. Null after the final reserved cleanup has drained.
    [[nodiscard]] virtual XHttpSessionDirectory* XHttpDirectory() noexcept = 0;
};

}  // namespace transport
