#pragma once

#include "common/asio_types.hpp"
#include "common/hash.hpp"
#include "common/linear_regex.hpp"

#include <compare>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace geo {

// ============================================================================
// CidrSet - IPv4/IPv6 前缀集合，回答“地址是否落入任一前缀”。
// 路由 ip/source 条件与 GeoIP 分类共用这一份实现。构建完成后只读。
// ============================================================================
class CidrSet {
public:
    CidrSet();

    // network 为 4（IPv4）或 16（IPv6）字节网络序地址，prefix 不得超过其位宽。
    void Insert(std::span<const uint8_t> network, uint8_t prefix);
    // 批量加载阶段追加，调用 Compact() 一次性 O(N log N) 排序合并并回缩容量。
    void StageInsert(std::span<const uint8_t> network, uint8_t prefix);
    void Compact();

    [[nodiscard]] bool Match(const net::ip::address& ip) const noexcept;
    [[nodiscard]] bool Empty() const noexcept { return v4_.empty() && v6_.empty(); }
    [[nodiscard]] size_t Ipv4RangeCount() const noexcept { return v4_.size(); }
    [[nodiscard]] size_t Ipv6RangeCount() const noexcept { return v6_.size(); }

private:
    struct Ipv6Value {
        uint64_t hi = 0;
        uint64_t lo = 0;
        auto operator<=>(const Ipv6Value&) const noexcept = default;
    };
    struct Ipv4Range {
        uint32_t first = 0;
        uint32_t last = 0;
    };
    struct Ipv6Range {
        Ipv6Value first{};
        Ipv6Value last{};
    };

    std::vector<Ipv4Range> v4_;
    std::vector<Ipv6Range> v6_;
    bool unmerged_ = false;
};

// ============================================================================
// DomainRuleSet - full / suffix / keyword / regex 域名条件，任一命中即匹配。
// 规则与查询统一按 DNS 主机名规范化（去根点、ASCII 小写）；suffix 只在标签
// 边界命中。路由 domain 条件与 GeoSite 分类共用这一份实现。构建完成后只读。
// ============================================================================
class DomainRuleSet {
public:
    DomainRuleSet();

    void AddFull(std::string_view domain);
    void AddSuffix(std::string_view suffix);
    void AddKeyword(std::string_view keyword);
    // 无效或非正则（含回溯引用/环视）pattern 抛出 std::invalid_argument。
    void AddRegex(const std::string& pattern);

    [[nodiscard]] bool Match(std::string_view domain) const;
    [[nodiscard]] bool Empty() const noexcept {
        return domains_.empty() && keywords_.empty() && regexes_.empty();
    }

private:
    static constexpr uint8_t kMatchFull = 1u << 0;
    static constexpr uint8_t kMatchSuffix = 1u << 1;

    [[nodiscard]] bool MatchDomain(std::string_view lower_domain) const noexcept;

    std::unordered_map<std::string, uint8_t, common::TransparentStringHash, common::TransparentStringEq>
        domains_;
    std::vector<std::string> keywords_;
    std::vector<common::LinearRegex> regexes_;
    bool has_suffix_ = false;
};

// ============================================================================
// GeoDatabase - 启动期从 geoip.dat / geosite.dat 加载路由引用的分类，之后只读，
// 可被所有 Worker 并发查询。
// ============================================================================
class GeoDatabase {
public:
    // 只加载 tags 列出的分类（大小写不敏感）。文件不可读、protobuf 损坏、
    // 请求的 tag 缺失或重复、或包含非法/不支持回溯特性的 regexp 条目时抛出
    // std::runtime_error，不发布部分数据。
    GeoDatabase(const std::filesystem::path& geoip_path,
                std::span<const std::string> geoip_tags,
                const std::filesystem::path& geosite_path,
                std::span<const std::string> geosite_tags);
    ~GeoDatabase();

    GeoDatabase(const GeoDatabase&) = delete;
    GeoDatabase& operator=(const GeoDatabase&) = delete;

    // 冷路径：tag 大小写不敏感；未加载返回 nullptr。返回指针与数据库同寿命。
    [[nodiscard]] const CidrSet* FindGeoIP(std::string_view tag) const;
    [[nodiscard]] const DomainRuleSet* FindGeoSite(std::string_view tag) const;

    struct Stats {
        size_t geoip_tags_loaded = 0;
        size_t geosite_tags_loaded = 0;
    };
    [[nodiscard]] Stats GetStats() const noexcept;

private:
    std::unordered_map<std::string, CidrSet, common::TransparentStringHash, common::TransparentStringEq> geoip_;
    std::unordered_map<std::string, DomainRuleSet, common::TransparentStringHash, common::TransparentStringEq>
        geosite_;
};

}  // namespace geo
