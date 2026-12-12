#pragma once

#include "common/asio_types.hpp"

#include <memory>

namespace transport {

class XHttpSessionDirectory;
using XHttpDirectoryPtr =
    std::unique_ptr<XHttpSessionDirectory, void (*)(XHttpSessionDirectory*) noexcept>;
[[nodiscard]] XHttpDirectoryPtr MakeXHttpSessionDirectory();

// Narrow coordinator contract for cross-Worker XHTTP session ownership lookup
// and cleanup, implemented by app::GroupCoordinator without exposing app/* to
// the transport layer.
class XHttpSessionCoordinator {
public:
    struct Operation {
        virtual ~Operation() = default;
        virtual void Execute() = 0;
    };

    struct ReservedCleanup {
        ReservedCleanup* next = nullptr;
        void (*complete)(ReservedCleanup*) noexcept = nullptr;
    };

    virtual ~XHttpSessionCoordinator() noexcept = default;
    // Coordinator executor only. Null after the final reserved cleanup has drained.
    [[nodiscard]] virtual XHttpSessionDirectory* XHttpDirectory() noexcept = 0;
    virtual net::awaitable<void> RunOnCoordinator(Operation& op) = 0;
    virtual void PostReservedCleanup(ReservedCleanup* node) noexcept = 0;
};

}  // namespace transport
