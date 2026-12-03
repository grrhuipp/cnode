#include "common/linear_regex.hpp"

#include <algorithm>
#include <cctype>
#include <limits>
#include <optional>
#include <stdexcept>
#include <utility>

namespace common {

namespace {

constexpr size_t kMaxPatternBytes = 4096;
constexpr size_t kMaxNestingDepth = 64;
constexpr size_t kMaxInstructions = 4096;
constexpr uint32_t kMaxQuantifierBound = 1000;
constexpr size_t kStackStateLimit = 256;

[[nodiscard]] constexpr uint8_t FoldAsciiLower(uint8_t b) noexcept {
    return (b >= 'A' && b <= 'Z') ? static_cast<uint8_t>(b + ('a' - 'A')) : b;
}

[[nodiscard]] constexpr bool IsWordByte(int ch) noexcept {
    if (ch < 0 || ch > 255) return false;
    return (ch >= 'a' && ch <= 'z') ||
           (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') ||
           ch == '_';
}

[[nodiscard]] constexpr bool IsSpaceByte(uint8_t b) noexcept {
    return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v';
}

[[nodiscard]] int HexDigit(char ch) noexcept {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
    if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
    return -1;
}

}  // namespace

class LinearRegexCompiler final {
public:
    LinearRegexCompiler(std::string_view pattern, LinearRegex::Options options) noexcept
        : pattern_(pattern), icase_(options.ignore_case) {}

    [[nodiscard]] tl::expected<LinearRegex, std::string> Build() {
        if (pattern_.size() > kMaxPatternBytes) {
            return tl::unexpected("regex pattern exceeds maximum length");
        }
        auto frag = ParseAlternation(0);
        if (!frag) return tl::unexpected(std::move(frag.error()));
        if (pos_ != pattern_.size()) {
            return tl::unexpected("unexpected closing parenthesis in regex");
        }
        auto match_pc = Emit(LinearRegex::Inst{.op = LinearRegex::Op::Match});
        if (!match_pc) return tl::unexpected(std::move(match_pc.error()));
        Patch(frag->exits, *match_pc);

        LinearRegex compiled;
        compiled.instructions_ = std::move(insts_);
        compiled.classes_ = std::move(classes_);
        compiled.start_ = frag->start;
        return compiled;
    }

private:
    struct Fragment {
        uint32_t start = 0;
        // Encodes patch targets: (pc << 1) | slot, where slot 0 = out1, slot 1 = out2.
        std::vector<uint32_t> exits;
    };

    [[nodiscard]] tl::expected<uint32_t, std::string> Emit(LinearRegex::Inst inst) {
        if (insts_.size() >= kMaxInstructions) {
            return tl::unexpected("regex compiles to too many NFA states");
        }
        const auto pc = static_cast<uint32_t>(insts_.size());
        insts_.push_back(inst);
        return pc;
    }

    static void AppendExits(std::vector<uint32_t>& dst, std::vector<uint32_t>&& src) {
        dst.insert(dst.end(), src.begin(), src.end());
    }

    void Patch(const std::vector<uint32_t>& exits, uint32_t target) noexcept {
        for (const uint32_t ref : exits) {
            const uint32_t pc = ref >> 1;
            if ((ref & 1u) == 0) insts_[pc].out1 = target;
            else insts_[pc].out2 = target;
        }
    }

    [[nodiscard]] tl::expected<Fragment, std::string> CloneSnapshot(
        uint32_t begin_pc, const std::vector<LinearRegex::Inst>& snapshot,
        const Fragment& original) {
        const auto count = static_cast<uint32_t>(snapshot.size());
        const uint32_t end_pc = begin_pc + count;
        if (insts_.size() + count > kMaxInstructions) {
            return tl::unexpected("regex quantifier expansion exceeds NFA state limit");
        }
        const auto base = static_cast<uint32_t>(insts_.size());
        const auto delta = base - begin_pc;
        insts_.reserve(insts_.size() + count);
        for (auto copy : snapshot) {
            if (copy.op == LinearRegex::Op::Jump || copy.op == LinearRegex::Op::Split) {
                if (copy.out1 >= begin_pc && copy.out1 < end_pc) copy.out1 += delta;
                if (copy.op == LinearRegex::Op::Split &&
                    copy.out2 >= begin_pc && copy.out2 < end_pc) {
                    copy.out2 += delta;
                }
            } else if (copy.op != LinearRegex::Op::Match) {
                if (copy.out1 >= begin_pc && copy.out1 < end_pc) copy.out1 += delta;
            }
            insts_.push_back(copy);
        }
        Fragment cloned;
        cloned.start = original.start + delta;
        cloned.exits.reserve(original.exits.size());
        for (const uint32_t ref : original.exits) {
            const uint32_t pc = (ref >> 1) + delta;
            cloned.exits.push_back((pc << 1) | (ref & 1u));
        }
        return cloned;
    }

    [[nodiscard]] tl::expected<Fragment, std::string> MakeEmptyFragment() {
        auto pc = Emit(LinearRegex::Inst{.op = LinearRegex::Op::Jump});
        if (!pc) return tl::unexpected(std::move(pc.error()));
        return Fragment{.start = *pc, .exits = {(*pc) << 1}};
    }

    [[nodiscard]] tl::expected<Fragment, std::string> ParseAlternation(size_t depth) {
        if (depth > kMaxNestingDepth) {
            return tl::unexpected("regex nesting depth exceeded");
        }
        auto left = ParseConcat(depth);
        if (!left) return left;
        while (pos_ < pattern_.size() && pattern_[pos_] == '|') {
            ++pos_;
            auto right = ParseConcat(depth);
            if (!right) return right;
            auto split = Emit(LinearRegex::Inst{
                .op = LinearRegex::Op::Split,
                .out1 = left->start,
                .out2 = right->start,
            });
            if (!split) return tl::unexpected(std::move(split.error()));
            AppendExits(left->exits, std::move(right->exits));
            left->start = *split;
        }
        return left;
    }

    [[nodiscard]] tl::expected<Fragment, std::string> ParseConcat(size_t depth) {
        std::optional<Fragment> result;
        const bool saved_icase = icase_;
        while (pos_ < pattern_.size() && pattern_[pos_] != '|' && pattern_[pos_] != ')') {
            // Standalone inline case flags (?i) / (?-i) affect the remainder of this branch.
            if (pattern_[pos_] == '(' && pos_ + 2 < pattern_.size() && pattern_[pos_ + 1] == '?') {
                if (TryConsumeStandaloneFlag()) continue;
            }
            auto piece = ParseQuantified(depth);
            if (!piece) {
                icase_ = saved_icase;
                return piece;
            }
            if (!result) {
                result = std::move(*piece);
            } else {
                Patch(result->exits, piece->start);
                result->exits = std::move(piece->exits);
            }
        }
        icase_ = saved_icase;
        if (!result) return MakeEmptyFragment();
        return *result;
    }

    bool TryConsumeStandaloneFlag() noexcept {
        if (pattern_.substr(pos_).starts_with("(?i)")) {
            icase_ = true;
            pos_ += 4;
            return true;
        }
        if (pattern_.substr(pos_).starts_with("(?-i)")) {
            icase_ = false;
            pos_ += 5;
            return true;
        }
        return false;
    }

    [[nodiscard]] tl::expected<Fragment, std::string> ParseQuantified(size_t depth) {
        const auto atom_begin = static_cast<uint32_t>(insts_.size());
        auto atom = ParseAtom(depth);
        if (!atom) return atom;
        const auto atom_end = static_cast<uint32_t>(insts_.size());

        if (pos_ >= pattern_.size()) return atom;
        const char q = pattern_[pos_];
        if (q != '*' && q != '+' && q != '?' && q != '{') {
            return atom;
        }

        uint32_t min_rep = 0;
        std::optional<uint32_t> max_rep;
        if (q == '*') {
            ++pos_;
            min_rep = 0;
            max_rep = std::nullopt;
        } else if (q == '+') {
            ++pos_;
            min_rep = 1;
            max_rep = std::nullopt;
        } else if (q == '?') {
            ++pos_;
            min_rep = 0;
            max_rep = 1;
        } else {
            auto parsed = ParseBraceQuantifier();
            if (!parsed) return tl::unexpected(std::move(parsed.error()));
            if (!parsed->matched) return atom; // Literal '{' is not valid unescaped, handled below.
            min_rep = parsed->min_rep;
            max_rep = parsed->max_rep;
        }

        // Optional non-greedy modifier '?' (identical boolean Search() semantics).
        if (pos_ < pattern_.size() && pattern_[pos_] == '?') {
            ++pos_;
        }
        // Reject chained ungrouped quantifiers like a++ or a*+
        if (pos_ < pattern_.size() &&
            (pattern_[pos_] == '*' || pattern_[pos_] == '+' || pattern_[pos_] == '?')) {
            return tl::unexpected("nested quantifier in regex");
        }

        return ApplyQuantifier(atom_begin, atom_end, std::move(*atom), min_rep, max_rep);
    }

    struct BraceQuantifier {
        bool matched = false;
        uint32_t min_rep = 0;
        std::optional<uint32_t> max_rep;
    };

    [[nodiscard]] tl::expected<BraceQuantifier, std::string> ParseBraceQuantifier() {
        size_t cursor = pos_ + 1;
        if (cursor >= pattern_.size() || !std::isdigit(static_cast<unsigned char>(pattern_[cursor]))) {
            return tl::unexpected("invalid quantifier '{' in regex");
        }
        uint32_t min_val = 0;
        while (cursor < pattern_.size() && std::isdigit(static_cast<unsigned char>(pattern_[cursor]))) {
            min_val = min_val * 10 + static_cast<uint32_t>(pattern_[cursor] - '0');
            if (min_val > kMaxQuantifierBound) {
                return tl::unexpected("regex quantifier bound exceeds limit");
            }
            ++cursor;
        }
        if (cursor < pattern_.size() && pattern_[cursor] == '}') {
            pos_ = cursor + 1;
            return BraceQuantifier{.matched = true, .min_rep = min_val, .max_rep = min_val};
        }
        if (cursor >= pattern_.size() || pattern_[cursor] != ',') {
            return tl::unexpected("malformed quantifier in regex");
        }
        ++cursor;
        if (cursor < pattern_.size() && pattern_[cursor] == '}') {
            pos_ = cursor + 1;
            return BraceQuantifier{.matched = true, .min_rep = min_val, .max_rep = std::nullopt};
        }
        if (cursor >= pattern_.size() || !std::isdigit(static_cast<unsigned char>(pattern_[cursor]))) {
            return tl::unexpected("malformed upper quantifier bound in regex");
        }
        uint32_t max_val = 0;
        while (cursor < pattern_.size() && std::isdigit(static_cast<unsigned char>(pattern_[cursor]))) {
            max_val = max_val * 10 + static_cast<uint32_t>(pattern_[cursor] - '0');
            if (max_val > kMaxQuantifierBound) {
                return tl::unexpected("regex quantifier bound exceeds limit");
            }
            ++cursor;
        }
        if (cursor >= pattern_.size() || pattern_[cursor] != '}') {
            return tl::unexpected("unterminated quantifier '}' in regex");
        }
        if (max_val < min_val) {
            return tl::unexpected("regex quantifier min exceeds max");
        }
        pos_ = cursor + 1;
        return BraceQuantifier{.matched = true, .min_rep = min_val, .max_rep = max_val};
    }

    [[nodiscard]] tl::expected<Fragment, std::string> ApplyQuantifier(
        uint32_t atom_begin, uint32_t atom_end, Fragment first,
        uint32_t min_rep, std::optional<uint32_t> max_rep) {
        if (min_rep == 0 && max_rep && *max_rep == 0) {
            // {0}: discard emitted atom and match empty.
            insts_.resize(atom_begin);
            return MakeEmptyFragment();
        }
        if (min_rep == 0 && !max_rep) {
            // *
            auto split = Emit(LinearRegex::Inst{
                .op = LinearRegex::Op::Split,
                .out1 = first.start,
            });
            if (!split) return tl::unexpected(std::move(split.error()));
            Patch(first.exits, *split);
            return Fragment{.start = *split, .exits = {((*split) << 1) | 1u}};
        }
        if (min_rep == 1 && !max_rep) {
            // +
            auto split = Emit(LinearRegex::Inst{
                .op = LinearRegex::Op::Split,
                .out1 = first.start,
            });
            if (!split) return tl::unexpected(std::move(split.error()));
            Patch(first.exits, *split);
            return Fragment{.start = first.start, .exits = {((*split) << 1) | 1u}};
        }
        if (min_rep == 0 && max_rep && *max_rep == 1) {
            // ?
            auto split = Emit(LinearRegex::Inst{
                .op = LinearRegex::Op::Split,
                .out1 = first.start,
            });
            if (!split) return tl::unexpected(std::move(split.error()));
            first.exits.push_back(((*split) << 1) | 1u);
            return Fragment{.start = *split, .exits = std::move(first.exits)};
        }

        // General {min_rep, max_rep} expansion using an immutable snapshot of [atom_begin, atom_end).
        const std::vector<LinearRegex::Inst> snapshot(
            insts_.begin() + atom_begin, insts_.begin() + atom_end);
        std::optional<Fragment> result;
        bool used_first = false;
        auto take_copy = [&]() -> tl::expected<Fragment, std::string> {
            if (!used_first) {
                used_first = true;
                return first;
            }
            return CloneSnapshot(atom_begin, snapshot, first);
        };

        for (uint32_t i = 0; i < min_rep; ++i) {
            auto copy = take_copy();
            if (!copy) return copy;
            if (!result) {
                result = std::move(*copy);
            } else {
                Patch(result->exits, copy->start);
                result->exits = std::move(copy->exits);
            }
        }

        if (!max_rep) {
            // {min_rep,}: append atom*
            auto copy = take_copy();
            if (!copy) return copy;
            auto split = Emit(LinearRegex::Inst{
                .op = LinearRegex::Op::Split,
                .out1 = copy->start,
            });
            if (!split) return tl::unexpected(std::move(split.error()));
            Patch(copy->exits, *split);
            Fragment star{.start = *split, .exits = {((*split) << 1) | 1u}};
            if (!result) return star;
            Patch(result->exits, star.start);
            result->exits = std::move(star.exits);
            return *result;
        }

        const uint32_t optional_count = *max_rep - min_rep;
        for (uint32_t i = 0; i < optional_count; ++i) {
            auto copy = take_copy();
            if (!copy) return copy;
            auto split = Emit(LinearRegex::Inst{
                .op = LinearRegex::Op::Split,
                .out1 = copy->start,
            });
            if (!split) return tl::unexpected(std::move(split.error()));
            copy->exits.push_back(((*split) << 1) | 1u);
            Fragment opt{.start = *split, .exits = std::move(copy->exits)};
            if (!result) {
                result = std::move(opt);
            } else {
                Patch(result->exits, opt.start);
                result->exits = std::move(opt.exits);
            }
        }
        return *result;
    }

    [[nodiscard]] tl::expected<Fragment, std::string> ParseAtom(size_t depth) {
        const char ch = pattern_[pos_];
        if (ch == '*' || ch == '+' || ch == '?' || ch == '{') {
            return tl::unexpected("nothing to repeat in regex");
        }
        if (ch == '(') {
            return ParseGroup(depth);
        }
        if (ch == '[') {
            return ParseCharClass();
        }
        if (ch == '.') {
            ++pos_;
            auto pc = Emit(LinearRegex::Inst{.op = LinearRegex::Op::Any});
            if (!pc) return tl::unexpected(std::move(pc.error()));
            return Fragment{.start = *pc, .exits = {(*pc) << 1}};
        }
        if (ch == '^') {
            ++pos_;
            auto pc = Emit(LinearRegex::Inst{.op = LinearRegex::Op::AnchorStart});
            if (!pc) return tl::unexpected(std::move(pc.error()));
            return Fragment{.start = *pc, .exits = {(*pc) << 1}};
        }
        if (ch == '$') {
            ++pos_;
            auto pc = Emit(LinearRegex::Inst{.op = LinearRegex::Op::AnchorEnd});
            if (!pc) return tl::unexpected(std::move(pc.error()));
            return Fragment{.start = *pc, .exits = {(*pc) << 1}};
        }
        if (ch == '\\') {
            return ParseEscapeAtom();
        }
        ++pos_;
        return EmitLiteral(static_cast<uint8_t>(ch));
    }

    [[nodiscard]] tl::expected<Fragment, std::string> EmitLiteral(uint8_t byte) {
        const bool fold = icase_ &&
            ((byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z'));
        auto pc = Emit(LinearRegex::Inst{
            .op = fold ? LinearRegex::Op::LiteralICase : LinearRegex::Op::Literal,
            .byte = fold ? FoldAsciiLower(byte) : byte,
        });
        if (!pc) return tl::unexpected(std::move(pc.error()));
        return Fragment{.start = *pc, .exits = {(*pc) << 1}};
    }

    [[nodiscard]] tl::expected<Fragment, std::string> EmitClass(LinearRegex::CharClass cc) {
        if (classes_.size() >= std::numeric_limits<uint16_t>::max()) {
            return tl::unexpected("too many character classes in regex");
        }
        const auto idx = static_cast<uint16_t>(classes_.size());
        classes_.push_back(cc);
        auto pc = Emit(LinearRegex::Inst{.op = LinearRegex::Op::Class, .class_index = idx});
        if (!pc) return tl::unexpected(std::move(pc.error()));
        return Fragment{.start = *pc, .exits = {(*pc) << 1}};
    }

    [[nodiscard]] tl::expected<Fragment, std::string> ParseGroup(size_t depth) {
        ++pos_; // consume '('
        const bool saved_icase = icase_;
        if (pos_ < pattern_.size() && pattern_[pos_] == '?') {
            ++pos_;
            if (pos_ >= pattern_.size()) {
                return tl::unexpected("unterminated group extension in regex");
            }
            if (pattern_[pos_] == ':') {
                ++pos_;
            } else if (pattern_[pos_] == 'i' && pos_ + 1 < pattern_.size() && pattern_[pos_ + 1] == ':') {
                icase_ = true;
                pos_ += 2;
            } else if (pattern_[pos_] == '-' && pos_ + 2 < pattern_.size() &&
                       pattern_[pos_ + 1] == 'i' && pattern_[pos_ + 2] == ':') {
                icase_ = false;
                pos_ += 3;
            } else {
                return tl::unexpected("unsupported group construct in linear regex");
            }
        }
        auto inner = ParseAlternation(depth + 1);
        icase_ = saved_icase;
        if (!inner) return inner;
        if (pos_ >= pattern_.size() || pattern_[pos_] != ')') {
            return tl::unexpected("unclosed '(' in regex");
        }
        ++pos_; // consume ')'
        return inner;
    }

    static void AddShorthandClass(LinearRegex::CharClass& cc, char code) noexcept {
        switch (code) {
        case 'd':
            for (uint8_t b = '0'; b <= '9'; ++b) cc.Set(b);
            break;
        case 'D':
            for (int b = 0; b < 256; ++b) {
                if (b < '0' || b > '9') cc.Set(static_cast<uint8_t>(b));
            }
            break;
        case 'w':
            for (int b = 0; b < 256; ++b) {
                if (IsWordByte(b)) cc.Set(static_cast<uint8_t>(b));
            }
            break;
        case 'W':
            for (int b = 0; b < 256; ++b) {
                if (!IsWordByte(b)) cc.Set(static_cast<uint8_t>(b));
            }
            break;
        case 's':
            for (int b = 0; b < 256; ++b) {
                if (IsSpaceByte(static_cast<uint8_t>(b))) cc.Set(static_cast<uint8_t>(b));
            }
            break;
        case 'S':
            for (int b = 0; b < 256; ++b) {
                if (!IsSpaceByte(static_cast<uint8_t>(b))) cc.Set(static_cast<uint8_t>(b));
            }
            break;
        default:
            break;
        }
    }

    [[nodiscard]] tl::expected<uint8_t, std::string> ParseEscapedByte(char code) {
        switch (code) {
        case 't': return static_cast<uint8_t>('\t');
        case 'n': return static_cast<uint8_t>('\n');
        case 'r': return static_cast<uint8_t>('\r');
        case 'f': return static_cast<uint8_t>('\f');
        case 'v': return static_cast<uint8_t>('\v');
        case 'x': {
            if (pos_ + 2 > pattern_.size()) {
                return tl::unexpected("truncated \\x escape in regex");
            }
            const int hi = HexDigit(pattern_[pos_]);
            const int lo = HexDigit(pattern_[pos_ + 1]);
            if (hi < 0 || lo < 0) {
                return tl::unexpected("invalid \\x hex escape in regex");
            }
            pos_ += 2;
            return static_cast<uint8_t>((hi << 4) | lo);
        }
        default:
            return static_cast<uint8_t>(code);
        }
    }

    [[nodiscard]] tl::expected<Fragment, std::string> ParseEscapeAtom() {
        ++pos_; // consume '\\'
        if (pos_ >= pattern_.size()) {
            return tl::unexpected("trailing backslash in regex");
        }
        const char code = pattern_[pos_++];
        if (code >= '1' && code <= '9') {
            return tl::unexpected("backreferences are not supported in linear regex");
        }
        if (code == 'b') {
            auto pc = Emit(LinearRegex::Inst{.op = LinearRegex::Op::WordBoundary});
            if (!pc) return tl::unexpected(std::move(pc.error()));
            return Fragment{.start = *pc, .exits = {(*pc) << 1}};
        }
        if (code == 'B') {
            auto pc = Emit(LinearRegex::Inst{.op = LinearRegex::Op::NonWordBoundary});
            if (!pc) return tl::unexpected(std::move(pc.error()));
            return Fragment{.start = *pc, .exits = {(*pc) << 1}};
        }
        if (code == 'd' || code == 'D' || code == 'w' || code == 'W' || code == 's' || code == 'S') {
            LinearRegex::CharClass cc;
            AddShorthandClass(cc, code);
            return EmitClass(cc);
        }
        auto byte = ParseEscapedByte(code);
        if (!byte) return tl::unexpected(std::move(byte.error()));
        return EmitLiteral(*byte);
    }

    void SetClassByte(LinearRegex::CharClass& cc, uint8_t b) const noexcept {
        cc.Set(b);
        if (icase_) {
            if (b >= 'A' && b <= 'Z') cc.Set(static_cast<uint8_t>(b + ('a' - 'A')));
            else if (b >= 'a' && b <= 'z') cc.Set(static_cast<uint8_t>(b - ('a' - 'A')));
        }
    }

    [[nodiscard]] tl::expected<Fragment, std::string> ParseCharClass() {
        ++pos_; // consume '['
        if (pos_ >= pattern_.size()) {
            return tl::unexpected("unterminated character class '[' in regex");
        }
        bool negated = false;
        if (pattern_[pos_] == '^') {
            negated = true;
            ++pos_;
        }
        if (pos_ >= pattern_.size()) {
            return tl::unexpected("unterminated character class '[' in regex");
        }

        LinearRegex::CharClass cc;
        bool first = true;
        bool closed = false;
        while (pos_ < pattern_.size()) {
            if (pattern_[pos_] == ']' && !first) {
                ++pos_;
                closed = true;
                break;
            }
            first = false;

            auto read_item = [&]() -> tl::expected<std::pair<bool, uint8_t>, std::string> {
                if (pattern_[pos_] == '\\') {
                    ++pos_;
                    if (pos_ >= pattern_.size()) {
                        return tl::unexpected("trailing backslash inside character class");
                    }
                    const char code = pattern_[pos_++];
                    if (code == 'd' || code == 'D' || code == 'w' || code == 'W' ||
                        code == 's' || code == 'S') {
                        AddShorthandClass(cc, code);
                        return std::pair<bool, uint8_t>{false, 0};
                    }
                    auto b = ParseEscapedByte(code);
                    if (!b) return tl::unexpected(std::move(b.error()));
                    return std::pair<bool, uint8_t>{true, *b};
                }
                return std::pair<bool, uint8_t>{true, static_cast<uint8_t>(pattern_[pos_++])};
            };

            auto start_item = read_item();
            if (!start_item) return tl::unexpected(std::move(start_item.error()));
            if (!start_item->first) continue; // shorthand class already added

            if (pos_ + 1 < pattern_.size() && pattern_[pos_] == '-' && pattern_[pos_ + 1] != ']') {
                ++pos_; // consume '-'
                auto end_item = read_item();
                if (!end_item) return tl::unexpected(std::move(end_item.error()));
                if (!end_item->first) {
                    return tl::unexpected("invalid character class range with shorthand");
                }
                if (start_item->second > end_item->second) {
                    return tl::unexpected("reversed character class range in regex");
                }
                for (int b = start_item->second; b <= end_item->second; ++b) {
                    SetClassByte(cc, static_cast<uint8_t>(b));
                }
            } else {
                SetClassByte(cc, start_item->second);
            }
        }
        if (!closed) {
            return tl::unexpected("unterminated character class '[' in regex");
        }
        if (negated) cc.Invert();
        return EmitClass(cc);
    }

    std::string_view pattern_;
    size_t pos_ = 0;
    bool icase_ = false;
    std::vector<LinearRegex::Inst> insts_;
    std::vector<LinearRegex::CharClass> classes_;
};

tl::expected<LinearRegex, std::string> LinearRegex::Compile(
    std::string_view pattern, Options options) {
    LinearRegexCompiler compiler(pattern, options);
    return compiler.Build();
}

LinearRegex LinearRegex::CompileOrThrow(std::string_view pattern, Options options) {
    auto compiled = Compile(pattern, options);
    if (!compiled) {
        throw std::invalid_argument(compiled.error());
    }
    return std::move(*compiled);
}

bool LinearRegex::Search(std::string_view text) const noexcept {
    const size_t n_insts = instructions_.size();
    if (n_insts == 0) return false;

    std::array<uint32_t, kStackStateLimit> stack_visited{};
    std::array<uint32_t, kStackStateLimit> stack_curr{};
    std::array<uint32_t, kStackStateLimit> stack_next{};
    std::array<uint32_t, kStackStateLimit> stack_eps{};

    std::vector<uint32_t> heap_visited;
    std::vector<uint32_t> heap_curr;
    std::vector<uint32_t> heap_next;
    std::vector<uint32_t> heap_eps;

    uint32_t* visited = stack_visited.data();
    uint32_t* curr = stack_curr.data();
    uint32_t* next = stack_next.data();
    uint32_t* eps = stack_eps.data();

    if (n_insts > kStackStateLimit) {
        try {
            heap_visited.assign(n_insts, 0);
            heap_curr.resize(n_insts);
            heap_next.resize(n_insts);
            heap_eps.resize(n_insts);
        } catch (...) {
            return false;
        }
        visited = heap_visited.data();
        curr = heap_curr.data();
        next = heap_next.data();
        eps = heap_eps.data();
    }

    uint32_t generation = 0;
    auto next_generation = [&]() noexcept -> uint32_t {
        if (++generation == 0) {
            std::fill(visited, visited + n_insts, uint32_t{0});
            generation = 1;
        }
        return generation;
    };

    const auto add_state = [&](uint32_t start_pc, size_t pos, uint32_t gen,
                               uint32_t* dst, size_t& dst_size) noexcept -> bool {
        if (visited[start_pc] == gen) return false;
        visited[start_pc] = gen;
        size_t top = 0;
        eps[top++] = start_pc;
        while (top > 0) {
            const uint32_t pc = eps[--top];
            const auto& inst = instructions_[pc];
            switch (inst.op) {
            case Op::Match:
                return true;
            case Op::Jump:
                if (visited[inst.out1] != gen) {
                    visited[inst.out1] = gen;
                    eps[top++] = inst.out1;
                }
                break;
            case Op::Split:
                if (visited[inst.out2] != gen) {
                    visited[inst.out2] = gen;
                    eps[top++] = inst.out2;
                }
                if (visited[inst.out1] != gen) {
                    visited[inst.out1] = gen;
                    eps[top++] = inst.out1;
                }
                break;
            case Op::AnchorStart:
                if (pos == 0 && visited[inst.out1] != gen) {
                    visited[inst.out1] = gen;
                    eps[top++] = inst.out1;
                }
                break;
            case Op::AnchorEnd:
                if (pos == text.size() && visited[inst.out1] != gen) {
                    visited[inst.out1] = gen;
                    eps[top++] = inst.out1;
                }
                break;
            case Op::WordBoundary:
            case Op::NonWordBoundary: {
                const int prev_ch = pos > 0 ? static_cast<unsigned char>(text[pos - 1]) : -1;
                const int curr_ch = pos < text.size() ? static_cast<unsigned char>(text[pos]) : -1;
                const bool boundary = IsWordByte(prev_ch) != IsWordByte(curr_ch);
                const bool want = inst.op == Op::WordBoundary;
                if (boundary == want && visited[inst.out1] != gen) {
                    visited[inst.out1] = gen;
                    eps[top++] = inst.out1;
                }
                break;
            }
            case Op::Literal:
            case Op::LiteralICase:
            case Op::Any:
            case Op::Class:
                dst[dst_size++] = pc;
                break;
            }
        }
        return false;
    };

    size_t curr_size = 0;
    uint32_t curr_gen = next_generation();
    if (add_state(start_, 0, curr_gen, curr, curr_size)) return true;

    for (size_t pos = 0; pos < text.size(); ++pos) {
        const uint8_t byte = static_cast<uint8_t>(text[pos]);
        const uint8_t lower_byte = FoldAsciiLower(byte);
        size_t next_size = 0;
        const uint32_t next_gen = next_generation();

        // Advance active states on `byte`.
        for (size_t i = 0; i < curr_size; ++i) {
            const auto& inst = instructions_[curr[i]];
            bool matched = false;
            switch (inst.op) {
            case Op::Literal:
                matched = (byte == inst.byte);
                break;
            case Op::LiteralICase:
                matched = (lower_byte == inst.byte);
                break;
            case Op::Any:
                matched = (byte != '\n');
                break;
            case Op::Class:
                matched = classes_[inst.class_index].Test(byte);
                break;
            default:
                break;
            }
            if (matched && add_state(inst.out1, pos + 1, next_gen, next, next_size)) {
                return true;
            }
        }

        // Unanchored search: also allow a match starting at pos + 1.
        if (add_state(start_, pos + 1, next_gen, next, next_size)) {
            return true;
        }

        std::swap(curr, next);
        curr_size = next_size;
    }

    return false;
}

}  // namespace common
