#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <tl/expected.hpp>
#include <vector>

namespace common {

// Guaranteed O(n * m) linear-time Thompson NFA regular expression matcher.
// Immune to catastrophic backtracking (ReDoS) and stack overflow on musl.
// Supports standard regular syntax (literals, ., ^, $, \b, \B, [...], [^...],
// \d/\D/\w/\W/\s/\S, grouping (...)/(?:...), inline (?i)/(?-i), alternation |,
// quantifiers *, +, ?, {m}, {m,}, {m,n} and lazy variants). Rejects non-regular
// constructs (backreferences, lookarounds) and oversized expansions at compile time.
struct LinearRegexOptions {
    bool ignore_case = false;
};

class LinearRegex final {
public:
    using Options = LinearRegexOptions;

    LinearRegex() noexcept = default;

    [[nodiscard]] static tl::expected<LinearRegex, std::string> Compile(
        std::string_view pattern, Options options = {});

    [[nodiscard]] static LinearRegex CompileOrThrow(
        std::string_view pattern, Options options = {});

    [[nodiscard]] bool Empty() const noexcept { return instructions_.empty(); }
    [[nodiscard]] bool Search(std::string_view text) const noexcept;

private:
    enum class Op : uint8_t {
        Literal,
        LiteralICase,
        Any,
        Class,
        Split,
        Jump,
        AnchorStart,
        AnchorEnd,
        WordBoundary,
        NonWordBoundary,
        Match,
    };

    struct Inst {
        Op op = Op::Match;
        uint8_t byte = 0;
        uint16_t class_index = 0;
        uint32_t out1 = 0;
        uint32_t out2 = 0;
    };

    struct CharClass {
        std::array<uint64_t, 4> bits{};

        void Set(uint8_t b) noexcept { bits[b >> 6] |= (uint64_t{1} << (b & 63)); }
        [[nodiscard]] bool Test(uint8_t b) const noexcept {
            return (bits[b >> 6] & (uint64_t{1} << (b & 63))) != 0;
        }
        void Invert() noexcept {
            for (auto& word : bits) word = ~word;
        }
    };

    std::vector<Inst> instructions_;
    std::vector<CharClass> classes_;
    uint32_t start_ = 0;

    friend class LinearRegexCompiler;
};

}  // namespace common
