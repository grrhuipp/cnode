#pragma once

#include <cstddef>
#include <cstdint>
#include <utility>

namespace common {

inline thread_local uint64_t test_buffers_live = 0;
inline thread_local uint64_t test_buffers_peak = 0;
inline thread_local bool reject_next_process_allocation = false;
inline thread_local std::size_t rejected_process_allocations = 0;
inline thread_local std::ptrdiff_t process_allocation_budget = -1;
inline thread_local bool reject_operator_new_from_process_fault = false;

struct ScopedOperatorNewProcessFault {
    bool previous = std::exchange(reject_operator_new_from_process_fault, true);
    ~ScopedOperatorNewProcessFault() noexcept {
        reject_operator_new_from_process_fault = previous;
    }
};

[[nodiscard]] inline bool ConsumeTestProcessAllocationFault() noexcept {
    if (reject_next_process_allocation) {
        reject_next_process_allocation = false;
        ++rejected_process_allocations;
        return true;
    }
    if (process_allocation_budget == 0) {
        ++rejected_process_allocations;
        return true;
    }
    if (process_allocation_budget > 0) {
        --process_allocation_budget;
    }
    return false;
}

}  // namespace common
