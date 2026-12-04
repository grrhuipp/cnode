#pragma once

#include <openssl/rand.h>
#include <openssl/siphash.h>

#include <array>
#include <cstdint>
#include <exception>
#include <functional>
#include <span>
#include <string_view>

// 进程内散列原语：FNV-1a（32/64 位）、SplitMix64 终混函数与每进程随机密钥 SipHash-2-4 分桶散列。

namespace common {

inline constexpr uint64_t kFnv1aOffset64 = 0xcbf29ce484222325ULL;
inline constexpr uint64_t kFnv1aPrime64 = 0x100000001b3ULL;
inline constexpr uint32_t kFnv1aOffset32 = 0x811c9dc5U;
inline constexpr uint32_t kFnv1aPrime32 = 0x01000193U;

// 向 64 位 FNV-1a 状态追加单个字节。
[[nodiscard]] inline constexpr uint64_t Fnv1a64Step(uint64_t hash, uint8_t byte) noexcept {
    return (hash ^ byte) * kFnv1aPrime64;
}

// 以 hash 为初始状态继续累积；默认从标准偏移基开始。
[[nodiscard]] inline constexpr uint64_t Fnv1a64(
    std::span<const uint8_t> bytes, uint64_t hash = kFnv1aOffset64) noexcept {
    for (const uint8_t byte : bytes) hash = Fnv1a64Step(hash, byte);
    return hash;
}

[[nodiscard]] inline constexpr uint64_t Fnv1a64(
    std::string_view bytes, uint64_t hash = kFnv1aOffset64) noexcept {
    for (const char byte : bytes) hash = Fnv1a64Step(hash, static_cast<uint8_t>(byte));
    return hash;
}

[[nodiscard]] inline constexpr uint32_t Fnv1a32(
    std::span<const uint8_t> bytes, uint32_t hash = kFnv1aOffset32) noexcept {
    for (const uint8_t byte : bytes) hash = (hash ^ byte) * kFnv1aPrime32;
    return hash;
}

// SplitMix64 终混：把弱散列值扩散到全部 64 位。
[[nodiscard]] inline constexpr uint64_t Mix64(uint64_t value) noexcept {
    value += 0x9e3779b97f4a7c15ULL;
    value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ULL;
    value = (value ^ (value >> 27)) * 0x94d049bb133111ebULL;
    return value ^ (value >> 31);
}

// 进程启动后首次调用时由 CSPRNG 初始化一次 128-bit 秘密密钥，防外部可控键的哈希碰撞放大。
[[nodiscard]] inline const std::array<uint64_t, 2>& ProcessSipHashKey() noexcept {
    static const std::array<uint64_t, 2> kKey = [] {
        std::array<uint64_t, 2> key{};
        if (RAND_bytes(reinterpret_cast<uint8_t*>(key.data()), sizeof(key)) != 1) {
            std::terminate();
        }
        return key;
    }();
    return kKey;
}

[[nodiscard]] inline uint64_t ProcessSipHash24(std::span<const uint8_t> bytes) noexcept {
    const auto& key = ProcessSipHashKey();
    return SIPHASH_24(key.data(), bytes.data(), bytes.size());
}

[[nodiscard]] inline uint64_t ProcessSipHash24(std::string_view text) noexcept {
    return ProcessSipHash24(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(text.data()), text.size()));
}

struct ProcessSipHash {
    using is_transparent = void;

    [[nodiscard]] size_t operator()(std::span<const uint8_t> bytes) const noexcept {
        return static_cast<size_t>(ProcessSipHash24(bytes));
    }

    template <size_t N>
    [[nodiscard]] size_t operator()(const std::array<uint8_t, N>& value) const noexcept {
        return static_cast<size_t>(ProcessSipHash24(std::span<const uint8_t>(value)));
    }

    [[nodiscard]] size_t operator()(std::string_view text) const noexcept {
        return static_cast<size_t>(ProcessSipHash24(text));
    }
};


struct TransparentStringHash {
    using is_transparent = void;

    [[nodiscard]] size_t operator()(std::string_view value) const noexcept {
        return std::hash<std::string_view>{}(value);
    }
};

struct TransparentStringEq {
    using is_transparent = void;

    [[nodiscard]] bool operator()(std::string_view lhs,
                                  std::string_view rhs) const noexcept {
        return lhs == rhs;
    }
};
}  // namespace common
