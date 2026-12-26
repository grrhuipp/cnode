#pragma once

#include <unistd.h>

namespace common {

// Owns the result of open(), including a failed open. The descriptor cannot
// be replaced between identity checks and the final read.
struct FileDescriptor final {
    explicit FileDescriptor(int value) noexcept : fd(value) {}
    FileDescriptor(const FileDescriptor&) = delete;
    FileDescriptor& operator=(const FileDescriptor&) = delete;
    ~FileDescriptor() {
        if (fd >= 0) ::close(fd);
    }

    const int fd;
};

}  // namespace common
