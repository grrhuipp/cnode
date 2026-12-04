#include "test_allocation_state.hpp"

#include <cstddef>

extern "C" {
void __real_cnode_buffer_free(void*) noexcept;
void* __real_mi_malloc_aligned(std::size_t, std::size_t) noexcept;

void* __wrap_cnode_buffer_alloc(std::size_t bytes, std::size_t alignment) noexcept {
    if (common::ConsumeTestProcessAllocationFault()) {
        return nullptr;
    }
    void* block = __real_mi_malloc_aligned(bytes, alignment);
    if (block) {
        ++common::test_buffers_live;
        if (common::test_buffers_live > common::test_buffers_peak) {
            common::test_buffers_peak = common::test_buffers_live;
        }
    }
    return block;
}

void __wrap_cnode_buffer_free(void* block) noexcept {
    if (block) {
        --common::test_buffers_live;
    }
    __real_cnode_buffer_free(block);
}

void* __wrap_mi_malloc_aligned(std::size_t bytes, std::size_t alignment) noexcept {
    if (common::ConsumeTestProcessAllocationFault()) {
        return nullptr;
    }
    return __real_mi_malloc_aligned(bytes, alignment);
}
}
