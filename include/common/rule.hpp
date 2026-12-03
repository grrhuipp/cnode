#pragma once

#include "common/hash.hpp"
#include "common/linear_regex.hpp"

#include <memory>
#include <string_view>
#include <vector>
#include <string>
#include <unordered_map>

namespace common {

struct Context;

struct DetectRule {
    LinearRegex Pattern;
};

class DetectRulePolicy final {
public:
    using RuleList = std::vector<DetectRule>;
    using RuleListPtr = std::shared_ptr<const RuleList>;
    using InboundRule = std::unordered_map<
        std::string,
        RuleListPtr,
        TransparentStringHash,
        TransparentStringEq>;

    DetectRulePolicy();
    ~DetectRulePolicy();

    DetectRulePolicy(const DetectRulePolicy&) = delete;
    DetectRulePolicy& operator=(const DetectRulePolicy&) = delete;
    DetectRulePolicy(DetectRulePolicy&&) = delete;
    DetectRulePolicy& operator=(DetectRulePolicy&&) = delete;

    void Prepare(std::string_view tag, RuleListPtr rules);
    void Finish(bool commit) noexcept;
    void Remove(std::string_view tag) noexcept;
    [[nodiscard]] bool Blocked(
        const Context& ctx, bool use_candidate = false);
private:
    InboundRule rules_;
    InboundRule::value_type* replacement_ = nullptr;
    RuleListPtr candidate_;
};

}  // namespace common
