#include "common/rule.hpp"

#include "common/ip_address.hpp"
#include "common/session.hpp"

#include <charconv>
#include <cstring>
#include <string>

namespace common {

DetectRulePolicy::DetectRulePolicy() = default;
DetectRulePolicy::~DetectRulePolicy() = default;

void DetectRulePolicy::Prepare(std::string_view tag, RuleListPtr rules) {
    auto it = rules_.find(tag);
    if (rules && rules->empty()) rules.reset();
    if (it == rules_.end()) {
        if (!rules) return;
        it = rules_.try_emplace(std::string(tag)).first;
    }
    replacement_ = &*it;
    candidate_ = std::move(rules);
}

void DetectRulePolicy::Finish(bool commit) noexcept {
    if (!replacement_) return;
    if (commit) replacement_->second = std::move(candidate_);
    if (!replacement_->second) rules_.erase(replacement_->first);
    replacement_ = nullptr;
    candidate_.reset();
}

void DetectRulePolicy::Remove(std::string_view tag) noexcept {
    const auto it = rules_.find(tag);
    if (it != rules_.end()) rules_.erase(it);
}

bool DetectRulePolicy::Blocked(const Context& ctx, bool use_candidate) {
    if (ctx.inbound.user_id <= 0 || rules_.empty()) {
        return false;
    }
    const auto rules_it = rules_.find(ctx.inbound.tag);
    if (rules_it == rules_.end()) return false;
    const auto& rules = use_candidate && &*rules_it == replacement_
        ? candidate_ : rules_it->second;
    if (!rules) return false;
    const auto& rule_list = *rules;

    auto matches_host_port = [&](std::string_view host, uint16_t port) {
        if (host.empty()) {
            return false;
        }

        char buf[280];
        char* out = buf;
        const bool bracket_ipv6 = NeedsIpv6Brackets(host);
        const std::size_t max_host_len = sizeof(buf) - (bracket_ipv6 ? 2 : 0) - 6;
        // 合法目标受 DNS/IP 长度边界约束；未来扩展若超出预算，也不能匹配截断后的目标。
        if (host.size() > max_host_len) return true;
        const std::size_t host_len = host.size();
        if (bracket_ipv6) {
            *out++ = '[';
        }
        if (host_len > 0) {
            std::memcpy(out, host.data(), host_len);
            out += host_len;
        }
        if (bracket_ipv6) {
            *out++ = ']';
        }
        *out++ = ':';
        auto [end, ec] = std::to_chars(out, buf + sizeof(buf), port);
        (void)ec;

        const std::string_view candidate(buf, static_cast<size_t>(end - buf));
        for (const auto& rule : rule_list) {
            if (rule.Pattern.Search(candidate)) {
                return true;
            }
        }
        return false;
    };

    auto matches_target = [&](const TargetAddress& target) {
        if (!target.IsValid()) {
            return false;
        }
        const std::string_view host(target.host.data(), target.host.size());
        if (!host.empty() && matches_host_port(host, target.port)) {
            return true;
        }
        if (target.resolved_addr) {
            const AddressText addr_text(*target.resolved_addr);
            if (addr_text.View() != host &&
                matches_host_port(addr_text.View(), target.port)) {
                return true;
            }
        }
        return false;
    };

    auto same_target = [](const TargetAddress& a, const TargetAddress& b) {
        return a.SameEndpoint(b) && a.resolved_addr == b.resolved_addr;
    };

    if (matches_target(ctx.outbound.target)) {
        return true;
    }
    if (ctx.outbound.route_target.IsValid() &&
        !same_target(ctx.outbound.route_target, ctx.outbound.target) &&
        matches_target(ctx.outbound.route_target)) {
        return true;
    }
    if (ctx.outbound.original_target.IsValid() &&
        !same_target(ctx.outbound.original_target, ctx.outbound.target) &&
        (!ctx.outbound.route_target.IsValid() ||
         !same_target(ctx.outbound.original_target, ctx.outbound.route_target)) &&
        matches_target(ctx.outbound.original_target)) {
        return true;
    }
    return false;
}

}  // namespace common
