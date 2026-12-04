#pragma once

#include "common/ascii.hpp"
#include "common/constants.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
namespace proxy {

enum class SsCipherType : uint8_t {
    AES_128_GCM = 0,
    AES_256_GCM = 1,
    CHACHA20_POLY1305 = 2,
    AES_128_GCM_2022 = 3,
    AES_256_GCM_2022 = 4,
    CHACHA20_POLY1305_2022 = 5,
};

struct SsCipherInfo {
    SsCipherType type;
    size_t key_size;
    size_t salt_size;
};

// 根据方法名获取密码参数（不区分大小写），含 AEAD 与 2022-blake3 方法。
[[nodiscard]] inline std::optional<SsCipherInfo> ParseCipherMethod(std::string_view method) noexcept {
    if (common::EqualsAsciiCI(method, common::kAes128Gcm)) {
        return SsCipherInfo{SsCipherType::AES_128_GCM, 16, 16};
    }
    if (common::EqualsAsciiCI(method, common::kAes256Gcm)) {
        return SsCipherInfo{SsCipherType::AES_256_GCM, 32, 32};
    }
    if (common::EqualsAsciiCI(method, common::kChacha20IetfPoly1305) ||
        common::EqualsAsciiCI(method, "chacha20-poly1305")) {
        return SsCipherInfo{SsCipherType::CHACHA20_POLY1305, 32, 32};
    }
    if (common::EqualsAsciiCI(method, common::kSs2022Blake3Aes128Gcm)) {
        return SsCipherInfo{SsCipherType::AES_128_GCM_2022, 16, 16};
    }
    if (common::EqualsAsciiCI(method, common::kSs2022Blake3Aes256Gcm)) {
        return SsCipherInfo{SsCipherType::AES_256_GCM_2022, 32, 32};
    }
    if (common::EqualsAsciiCI(method, common::kSs2022Blake3Chacha20Poly1305)) {
        return SsCipherInfo{SsCipherType::CHACHA20_POLY1305_2022, 32, 32};
    }
    return std::nullopt;
}

}  // namespace proxy
