#include "common/allocator.hpp"

#include <mimalloc.h>

extern "C" void* cnode_buffer_alloc(std::size_t bytes, std::size_t alignment) noexcept {
    return mi_malloc_aligned(bytes, alignment);
}

extern "C" void cnode_buffer_free(void* block) noexcept {
    mi_free(block);
}
