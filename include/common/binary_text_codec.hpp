#pragma once

// RFC 4648 binary-to-text codecs: Base16 and Base64 / Base64url.
// Single authority for these alphabets.

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

// RFC 4648 §8 / RFC 5234 HEXDIG digit value, accepting both letter cases;
// -1 for any other character.
namespace common {

[[nodiscard]] constexpr int HexDigitValue(unsigned char ch) noexcept {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

[[nodiscard]] constexpr int Base64DigitValue(
    char ch, bool allow_standard, bool allow_url_safe) noexcept {
    if (ch >= 'A' && ch <= 'Z') return ch - 'A';
    if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
    if (ch >= '0' && ch <= '9') return ch - '0' + 52;
    if (allow_standard) {
        if (ch == '+') return 62;
        if (ch == '/') return 63;
    }
    if (allow_url_safe) {
        if (ch == '-') return 62;
        if (ch == '_') return 63;
    }
    return -1;
}

// RFC 4648 §5 base64url digit value; '=' padding and the standard '+' '/'
// alphabet are invalid digits (-1).
[[nodiscard]] constexpr int Base64UrlDigitValue(char ch) noexcept {
    return Base64DigitValue(ch, false, true);
}

[[nodiscard]] constexpr size_t Base64UrlDecodedSize(size_t encoded_size) noexcept {
    return encoded_size / 4 * 3 + (encoded_size % 4 * 3) / 4;
}

struct Base64DecodeOptions {
    bool allow_standard = true;
    bool allow_url_safe = true;
    bool allow_padding = true;
    bool allow_unpadded = true;
    bool skip_ascii_whitespace = false;
    bool reject_nonzero_pad_bits = true;
};

struct Base64UrlDecoded {
    size_t size = 0;
    // RFC 4648 §3.5 lets each decoder decide whether non-zero pad bits are
    // rejected, so the result reports them and the caller applies its policy.
    bool nonzero_pad_bits = false;
};

// Single-pass RFC 4648 §4/§5 Base64 decoder supporting optional '=' padding,
// URL-safe '-_' alphabet, optional ASCII whitespace skipping, and canonical
// zero pad-bit enforcement without intermediate string allocation.
[[nodiscard]] constexpr std::optional<Base64UrlDecoded> DecodeBase64(
    std::string_view text,
    std::span<uint8_t> out,
    Base64DecodeOptions options = {}) noexcept {
    Base64UrlDecoded decoded;
    uint32_t accumulator = 0;
    unsigned int bit_count = 0;
    size_t digits = 0;
    size_t pads = 0;
    for (const char ch : text) {
        if (options.skip_ascii_whitespace &&
            (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n')) {
            continue;
        }
        if (ch == '=') {
            if (!options.allow_padding || digits == 0 || ++pads > 2) {
                return std::nullopt;
            }
            continue;
        }
        if (pads != 0) {
            return std::nullopt;
        }
        const int digit = Base64DigitValue(
            ch, options.allow_standard, options.allow_url_safe);
        if (digit < 0) {
            return std::nullopt;
        }
        ++digits;
        accumulator = (accumulator << 6) | static_cast<uint32_t>(digit);
        bit_count += 6;
        if (bit_count >= 8) {
            bit_count -= 8;
            if (decoded.size >= out.size()) {
                return std::nullopt;
            }
            out[decoded.size++] = static_cast<uint8_t>(accumulator >> bit_count);
            accumulator &= (uint32_t{1} << bit_count) - 1;
        }
    }
    if (digits % 4 == 1) {
        return std::nullopt;
    }
    const size_t expected_pads = (4 - (digits % 4)) % 4;
    if (pads != 0) {
        if (pads != expected_pads) {
            return std::nullopt;
        }
    } else if (expected_pads != 0 && !options.allow_unpadded) {
        return std::nullopt;
    }
    decoded.nonzero_pad_bits = accumulator != 0;
    if (options.reject_nonzero_pad_bits && decoded.nonzero_pad_bits) {
        return std::nullopt;
    }
    return decoded;
}

// Decodes unpadded base64url into out. nullopt for a non-alphabet digit, a
// length no encoding produces (size % 4 == 1) or output larger than out.
[[nodiscard]] constexpr std::optional<Base64UrlDecoded> DecodeBase64Url(
    std::string_view text, std::span<uint8_t> out) noexcept {
    return DecodeBase64(text, out, {
        .allow_standard = false,
        .allow_url_safe = true,
        .allow_padding = false,
        .allow_unpadded = true,
        .skip_ascii_whitespace = false,
        .reject_nonzero_pad_bits = false,
    });
}


// Parses exactly 32 hexadecimal digits; '-' separators are ignored wherever
// they appear. Signs, whitespace and prefixes are rejected.
[[nodiscard]] constexpr std::optional<std::array<uint8_t, 16>>
ParseUuid(std::string_view text) noexcept {
    std::array<uint8_t, 16> out{};
    size_t nibble_index = 0;
    for (const char ch : text) {
        if (ch == '-') {
            continue;
        }
        const int value = HexDigitValue(static_cast<unsigned char>(ch));
        if (value < 0 || nibble_index >= 32) {
            return std::nullopt;
        }
        uint8_t& byte = out[nibble_index / 2];
        byte = (nibble_index & 1) == 0
            ? static_cast<uint8_t>(value << 4)
            : static_cast<uint8_t>(byte | value);
        ++nibble_index;
    }
    if (nibble_index != 32) {
        return std::nullopt;
    }
    return out;
}

// Encodes bytes into lowercase RFC 4648 §8 Base16; dst must hold at least
// src.size() * 2 chars.
constexpr void EncodeHexLowerTo(std::span<const uint8_t> src, std::span<char> dst) noexcept {
    constexpr char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < src.size(); ++i) {
        dst[2 * i] = kHex[src[i] >> 4];
        dst[2 * i + 1] = kHex[src[i] & 0x0f];
    }
}

[[nodiscard]] inline std::string EncodeHexLower(std::span<const uint8_t> src) {
    std::string out(src.size() * 2, '\0');
    EncodeHexLowerTo(src, out);
    return out;
}

}  // namespace common

