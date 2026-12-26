#pragma once

#include "common/asio_types.hpp"

namespace common {

// Generic narrow execution and lock-free reserved-return channel for a
// single-owner cross-Worker coordinator.
class CoordinatorChannel {
public:
    struct Operation {
        virtual ~Operation() = default;
        virtual void Execute() = 0;
    };

    struct ReservedCleanup {
        ReservedCleanup* next = nullptr;
        void (*complete)(ReservedCleanup*) noexcept = nullptr;
    };

    virtual ~CoordinatorChannel() noexcept = default;
    virtual net::awaitable<void> RunOnCoordinator(Operation& op) = 0;
    virtual void PostReservedCleanup(ReservedCleanup* node) noexcept = 0;
};

}  // namespace common
