#pragma once

#include "common/asio_types.hpp"

#include <memory>

namespace transport {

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

    struct DirectoryService {
        virtual ~DirectoryService() noexcept = default;
    };

    virtual ~XHttpSessionCoordinator() noexcept = default;
    [[nodiscard]] virtual bool HasServices() const noexcept = 0;
    [[nodiscard]] virtual DirectoryService* FindOrCreateXHttpDirectory(
        std::unique_ptr<DirectoryService> (*create)()) = 0;
    virtual net::awaitable<void> RunOnCoordinator(Operation& op) = 0;
    virtual void PostReservedCleanup(ReservedCleanup* node) noexcept = 0;
};

}  // namespace transport
