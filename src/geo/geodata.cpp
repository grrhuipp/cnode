#include "geo/geodata.hpp"
#include "common/byte_reader.hpp"
#include "common/domain_name.hpp"
#include "common/ip_address.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <fstream>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace geo {

namespace {

template <typename Fn>
decltype(auto) WithLowerAscii(std::string_view input, Fn&& fn) {
    if (!std::ranges::any_of(input, [](char ch) { return 'A' <= ch && ch <= 'Z'; })) {
        return fn(input);
    }
    std::array<char, 256> stack_buf;
    std::optional<std::string> heap_buf;
    char* lower = stack_buf.data();
    if (input.size() > stack_buf.size()) {
        lower = heap_buf.emplace(input.size(), '\0').data();
    }
    std::ranges::transform(input, lower, [](char ch) {
        return common::ToLowerAscii(ch);
    });
    return fn(std::string_view(lower, input.size()));
}

}  // namespace

// ============================================================================
// CidrSet
// ============================================================================

namespace {

[[nodiscard]] constexpr bool TouchesOrOverlaps(uint32_t left_last, uint32_t right_first) noexcept {
    return right_first <= left_last || right_first - left_last == 1u;
}

bool TouchesOrOverlapsIpv6(const auto& left_last, const auto& right_first) noexcept {
    if (right_first <= left_last) return true;
    if (left_last.lo == ~uint64_t{0}) {
        return right_first.lo == 0 && right_first.hi - left_last.hi == 1u;
    }
    return right_first.hi == left_last.hi && right_first.lo - left_last.lo == 1u;
}

template <typename Range, typename TouchFn>
void SortAndMergeRanges(std::vector<Range>& ranges, TouchFn touches) {
    if (ranges.size() <= 1) return;
    std::sort(ranges.begin(), ranges.end(), [](const Range& a, const Range& b) noexcept {
        return a.first < b.first || (a.first == b.first && a.last < b.last);
    });
    size_t write = 0;
    for (size_t read = 1; read < ranges.size(); ++read) {
        if (touches(ranges[write].last, ranges[read].first)) {
            if (ranges[write].last < ranges[read].last) {
                ranges[write].last = ranges[read].last;
            }
        } else {
            ranges[++write] = ranges[read];
        }
    }
    ranges.resize(write + 1);
}

template <typename Range, typename Value, typename TouchFn>
void InsertMergedRange(std::vector<Range>& ranges, Range r, TouchFn touches) {
    if (ranges.empty()) {
        ranges.push_back(r);
        return;
    }
    if (!(r.first < ranges.back().first)) {
        if (touches(ranges.back().last, r.first)) {
            if (ranges.back().last < r.last) {
                ranges.back().last = r.last;
            }
        } else {
            ranges.push_back(r);
        }
        return;
    }
    auto it = std::lower_bound(
        ranges.begin(), ranges.end(), r.first,
        [&](const Range& existing, const Value& target_first) noexcept {
            return !touches(existing.last, target_first);
        });
    if (!touches(r.last, it->first)) {
        ranges.insert(it, r);
        return;
    }
    if (it->first < r.first) r.first = it->first;
    if (r.last < it->last) r.last = it->last;
    auto end_it = it + 1;
    while (end_it != ranges.end() && touches(r.last, end_it->first)) {
        if (r.last < end_it->last) r.last = end_it->last;
        ++end_it;
    }
    *it = r;
    ranges.erase(it + 1, end_it);
}

template <typename Range, typename Value>
[[nodiscard]] bool MatchMergedRange(std::span<const Range> ranges, const Value& target) noexcept {
    if (ranges.empty()) {
        return false;
    }
    const auto it = std::upper_bound(
        ranges.begin(), ranges.end(), target,
        [](const Value& lhs, const Range& rhs) noexcept {
            return lhs < rhs.first;
        });
    if (it == ranges.begin()) {
        return false;
    }
    return !(std::prev(it)->last < target);
}

}  // namespace

CidrSet::CidrSet() = default;

void CidrSet::Insert(std::span<const uint8_t> network, uint8_t prefix) {
    if (unmerged_) {
        SortAndMergeRanges(v4_, [](uint32_t a, uint32_t b) noexcept { return TouchesOrOverlaps(a, b); });
        SortAndMergeRanges(v6_, [](const Ipv6Value& a, const Ipv6Value& b) noexcept {
            return TouchesOrOverlapsIpv6(a, b);
        });
        unmerged_ = false;
    }
    if ((network.size() != 4 && network.size() != 16) || prefix > network.size() * 8) {
        throw std::invalid_argument("CIDR network must be 4 or 16 bytes with prefix within its width");
    }
    if (network.size() == 4) {
        const uint32_t raw = common::LoadU32BE(network.data());
        uint32_t first = 0;
        uint32_t last = 0xFFFFFFFFu;
        if (prefix > 0) {
            const uint32_t mask = prefix == 32 ? 0xFFFFFFFFu : (~uint32_t{0} << (32 - prefix));
            first = raw & mask;
            last = first | ~mask;
        }
        InsertMergedRange<Ipv4Range, uint32_t>(
            v4_, Ipv4Range{first, last},
            [](uint32_t a, uint32_t b) noexcept { return TouchesOrOverlaps(a, b); });
        return;
    }

    const uint64_t raw_hi = common::LoadU64BE(network.data());
    const uint64_t raw_lo = common::LoadU64BE(network.data() + 8);
    Ipv6Value first{0, 0};
    Ipv6Value last{~uint64_t{0}, ~uint64_t{0}};
    if (prefix == 128) {
        first = {raw_hi, raw_lo};
        last = first;
    } else if (prefix > 64) {
        const uint64_t lo_mask = ~uint64_t{0} << (128 - prefix);
        first = {raw_hi, raw_lo & lo_mask};
        last = {raw_hi, first.lo | ~lo_mask};
    } else if (prefix == 64) {
        first = {raw_hi, 0};
        last = {raw_hi, ~uint64_t{0}};
    } else if (prefix > 0) {
        const uint64_t hi_mask = ~uint64_t{0} << (64 - prefix);
        first = {raw_hi & hi_mask, 0};
        last = {first.hi | ~hi_mask, ~uint64_t{0}};
    }
    InsertMergedRange<Ipv6Range, Ipv6Value>(
        v6_, Ipv6Range{first, last},
        [](const Ipv6Value& a, const Ipv6Value& b) noexcept { return TouchesOrOverlapsIpv6(a, b); });
}

void CidrSet::StageInsert(std::span<const uint8_t> network, uint8_t prefix) {
    if ((network.size() != 4 && network.size() != 16) || prefix > network.size() * 8) {
        throw std::invalid_argument("CIDR network must be 4 or 16 bytes with prefix within its width");
    }
    unmerged_ = true;
    if (network.size() == 4) {
        const uint32_t raw = common::LoadU32BE(network.data());
        uint32_t first = 0;
        uint32_t last = 0xFFFFFFFFu;
        if (prefix > 0) {
            const uint32_t mask = prefix == 32 ? 0xFFFFFFFFu : (~uint32_t{0} << (32 - prefix));
            first = raw & mask;
            last = first | ~mask;
        }
        v4_.push_back(Ipv4Range{first, last});
        return;
    }

    const uint64_t raw_hi = common::LoadU64BE(network.data());
    const uint64_t raw_lo = common::LoadU64BE(network.data() + 8);
    Ipv6Value first{0, 0};
    Ipv6Value last{~uint64_t{0}, ~uint64_t{0}};
    if (prefix == 128) {
        first = {raw_hi, raw_lo};
        last = first;
    } else if (prefix > 64) {
        const uint64_t lo_mask = ~uint64_t{0} << (128 - prefix);
        first = {raw_hi, raw_lo & lo_mask};
        last = {raw_hi, first.lo | ~lo_mask};
    } else if (prefix == 64) {
        first = {raw_hi, 0};
        last = {raw_hi, ~uint64_t{0}};
    } else if (prefix > 0) {
        const uint64_t hi_mask = ~uint64_t{0} << (64 - prefix);
        first = {raw_hi & hi_mask, 0};
        last = {first.hi | ~hi_mask, ~uint64_t{0}};
    }
    v6_.push_back(Ipv6Range{first, last});
}

void CidrSet::Compact() {
    if (unmerged_) {
        SortAndMergeRanges(v4_, [](uint32_t a, uint32_t b) noexcept { return TouchesOrOverlaps(a, b); });
        SortAndMergeRanges(v6_, [](const Ipv6Value& a, const Ipv6Value& b) noexcept {
            return TouchesOrOverlapsIpv6(a, b);
        });
        unmerged_ = false;
    }
    v4_.shrink_to_fit();
    v6_.shrink_to_fit();
}

bool CidrSet::Match(const net::ip::address& ip) const noexcept {
    const auto normalized = common::NormalizeAddress(ip);
    if (normalized.is_v4()) {
        const auto bytes = normalized.to_v4().to_bytes();
        return MatchMergedRange<Ipv4Range, uint32_t>(v4_, common::LoadU32BE(bytes.data()));
    }
    const auto bytes = normalized.to_v6().to_bytes();
    const Ipv6Value value{
        common::LoadU64BE(bytes.data()),
        common::LoadU64BE(bytes.data() + 8),
    };
    return MatchMergedRange<Ipv6Range, Ipv6Value>(v6_, value);
}

// ============================================================================
// DomainRuleSet
// ============================================================================

DomainRuleSet::DomainRuleSet() = default;

void DomainRuleSet::AddFull(std::string_view domain) {
    std::string lower(domain);
    common::NormalizeDnsHostnameInPlace(lower);
    if (lower.empty()) {
        return;
    }
    domains_[std::move(lower)] |= kMatchFull;
}

void DomainRuleSet::AddSuffix(std::string_view suffix) {
    while (!suffix.empty() && suffix.front() == '.') {
        suffix.remove_prefix(1);
    }
    std::string lower(suffix);
    common::NormalizeDnsHostnameInPlace(lower);
    if (lower.empty()) {
        return;
    }
    domains_[std::move(lower)] |= (kMatchFull | kMatchSuffix);
    has_suffix_ = true;
}

void DomainRuleSet::AddKeyword(std::string_view keyword) {
    if (keyword.empty()) {
        return;
    }
    std::string lower = common::LowerAscii(keyword);
    if (std::ranges::find(keywords_, lower) == keywords_.end()) {
        keywords_.push_back(std::move(lower));
    }
}

void DomainRuleSet::AddRegex(const std::string& pattern) {
    regexes_.push_back(common::LinearRegex::CompileOrThrow(pattern, {.ignore_case = true}));
}

bool DomainRuleSet::Match(std::string_view domain) const {
    domain = common::WithoutTrailingRootDot(domain);
    if (domain.empty()) {
        return false;
    }

    return WithLowerAscii(domain, [this](std::string_view lower_domain) {
        if (MatchDomain(lower_domain)) {
            return true;
        }
        for (const auto& keyword : keywords_) {
            if (lower_domain.find(keyword) != std::string_view::npos) {
                return true;
            }
        }
        for (const auto& regex : regexes_) {
            if (regex.Search(lower_domain)) {
                return true;
            }
        }
        return false;
    });
}

bool DomainRuleSet::MatchDomain(std::string_view lower_domain) const noexcept {
    if (domains_.empty()) {
        return false;
    }
    if (domains_.contains(lower_domain)) {
        return true;
    }
    if (!has_suffix_) {
        return false;
    }
    for (size_t dot = lower_domain.find('.');
         dot != std::string_view::npos;
         dot = lower_domain.find('.', dot + 1)) {
        const auto it = domains_.find(lower_domain.substr(dot + 1));
        if (it != domains_.end() && (it->second & kMatchSuffix) != 0) {
            return true;
        }
    }
    return false;
}

// ============================================================================
// geoip.dat / geosite.dat（v2ray protobuf）
//
// message GeoIP      { string country_code = 1; repeated CIDR cidr = 2; bool reverse_match = 3; }
// message CIDR       { bytes ip = 1; uint32 prefix = 2; }
// message GeoIPList  { repeated GeoIP entry = 1; }
// message Domain     { Type type = 1; string value = 2; repeated Attribute attribute = 3; }
//                    // Type: Plain = 0, Regex = 1, Domain = 2, Full = 3
// message GeoSite    { string country_code = 1; repeated Domain domain = 2; }
// message GeoSiteList{ repeated GeoSite entry = 1; }
// ============================================================================

namespace {

constexpr uint32_t kWireVarint = 0;
constexpr uint32_t kWireFixed64 = 1;
constexpr uint32_t kWireBytes = 2;
constexpr uint32_t kWireFixed32 = 5;
constexpr uint64_t kMaxFieldNumber = (uint64_t{1} << 29) - 1;

[[noreturn]] void ThrowCorrupt(const std::filesystem::path& path, std::string_view what) {
    throw std::runtime_error(std::format("geodata '{}' is corrupt: {}", path.string(), what));
}

struct ProtoField {
    uint64_t number;
    uint32_t wire_type;
};

// 只覆盖 geodata 用到的 protobuf wire 子集；任何越界、截断或未知 wire type
// 都按文件损坏拒绝，不信任声明长度。
class ProtoReader {
public:
    ProtoReader(std::span<const uint8_t> bytes, const std::filesystem::path& path) noexcept
        : reader_(bytes), path_(path) {}

    [[nodiscard]] bool AtEnd() const noexcept { return reader_.Empty(); }
    [[nodiscard]] size_t Position() const noexcept { return reader_.Position(); }

    [[nodiscard]] ProtoField NextField() {
        const uint64_t key = Varint();
        const ProtoField field{key >> 3, static_cast<uint32_t>(key & 0x7)};
        if (field.number == 0 || field.number > kMaxFieldNumber) {
            ThrowCorrupt(path_, "invalid protobuf field number");
        }
        return field;
    }

    [[nodiscard]] uint64_t Varint() {
        const auto value = reader_.ReadVarintU64();
        if (!value) {
            ThrowCorrupt(path_, "invalid or truncated varint");
        }
        return *value;
    }

    [[nodiscard]] std::span<const uint8_t> Bytes() {
        const uint64_t length = Varint();
        if (length > reader_.Remaining()) {
            ThrowCorrupt(path_, "length-delimited field exceeds its message");
        }
        return reader_.ReadBytes(static_cast<size_t>(length));
    }

    void Skip(uint32_t wire_type) {
        switch (wire_type) {
            case kWireVarint: (void)Varint(); return;
            case kWireFixed64: Advance(8); return;
            case kWireBytes: (void)Bytes(); return;
            case kWireFixed32: Advance(4); return;
            default: ThrowCorrupt(path_, "unsupported protobuf wire type");
        }
    }

private:
    void Advance(size_t count) {
        if (!reader_.Skip(count)) {
            ThrowCorrupt(path_, "truncated fixed-width field");
        }
    }

    common::ByteReader reader_;
    const std::filesystem::path& path_;
};

[[nodiscard]] std::string_view AsText(std::span<const uint8_t> bytes) noexcept {
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

[[nodiscard]] std::vector<uint8_t> ReadWholeFile(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) {
        throw std::runtime_error(std::format("failed to open geodata '{}'", path.string()));
    }
    const std::streamoff size = file.tellg();
    if (size < 0) {
        throw std::runtime_error(std::format("failed to size geodata '{}'", path.string()));
    }
    std::vector<uint8_t> bytes(static_cast<size_t>(size));
    file.seekg(0);
    if (!file.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(size))) {
        throw std::runtime_error(std::format("failed to read geodata '{}'", path.string()));
    }
    return bytes;
}

struct EntryCountryCodeResult {
    std::string_view code;
    std::span<const uint8_t> prefix;
    ProtoReader tail;
};

[[nodiscard]] EntryCountryCodeResult EntryCountryCode(
    std::span<const uint8_t> entry,
    const std::filesystem::path& path) {
    ProtoReader reader(entry, path);
    while (!reader.AtEnd()) {
        const size_t field_start = reader.Position();
        const auto field = reader.NextField();
        if (field.number == 1) {
            if (field.wire_type != kWireBytes) {
                ThrowCorrupt(path, "invalid country_code wire type");
            }
            const std::string_view code = AsText(reader.Bytes());
            if (code.empty()) {
                ThrowCorrupt(path, "empty country_code");
            }
            return EntryCountryCodeResult{
                .code = code,
                .prefix = entry.first(field_start),
                .tail = reader,
            };
        }
        reader.Skip(field.wire_type);
    }
    ThrowCorrupt(path, "missing country_code");
}

void AddGeoIPCidr(std::span<const uint8_t> message, const std::filesystem::path& path,
                  CidrSet& set) {
    ProtoReader reader(message, path);
    std::span<const uint8_t> ip;
    uint64_t prefix = 0;
    while (!reader.AtEnd()) {
        const auto field = reader.NextField();
        if (field.number == 1) {
            if (field.wire_type != kWireBytes) {
                ThrowCorrupt(path, "invalid CIDR ip wire type");
            }
            ip = reader.Bytes();
        } else if (field.number == 2) {
            if (field.wire_type != kWireVarint) {
                ThrowCorrupt(path, "invalid CIDR prefix wire type");
            }
            prefix = reader.Varint();
        } else {
            reader.Skip(field.wire_type);
        }
    }
    if (ip.size() != 4 && ip.size() != 16) {
        ThrowCorrupt(path, "CIDR address must be 4 or 16 bytes");
    }
    if (prefix > ip.size() * 8) {
        ThrowCorrupt(path, "CIDR prefix exceeds address width");
    }
    set.StageInsert(ip, static_cast<uint8_t>(prefix));
}

void FillGeoIP(ProtoReader& reader, const std::filesystem::path& path,
               CidrSet& set) {
    while (!reader.AtEnd()) {
        const auto field = reader.NextField();
        if (field.number == 1) {
            ThrowCorrupt(path, "duplicate GeoIP country_code");
        } else if (field.number == 2) {
            if (field.wire_type != kWireBytes) {
                ThrowCorrupt(path, "invalid GeoIP cidr wire type");
            }
            AddGeoIPCidr(reader.Bytes(), path, set);
        } else if (field.number == 3) {
            if (field.wire_type != kWireVarint) {
                ThrowCorrupt(path, "invalid GeoIP reverse_match wire type");
            }
            if (reader.Varint() != 0) {
                throw std::runtime_error(std::format(
                    "geodata '{}' uses unsupported reverse_match", path.string()));
            }
        } else {
            reader.Skip(field.wire_type);
        }
    }
}

void AddGeoSiteDomain(std::span<const uint8_t> message, const std::filesystem::path& path,
                      DomainRuleSet& set) {
    ProtoReader reader(message, path);
    uint64_t type = 0;
    std::string_view value;
    while (!reader.AtEnd()) {
        const auto field = reader.NextField();
        if (field.number == 1) {
            if (field.wire_type != kWireVarint) {
                ThrowCorrupt(path, "invalid Domain type wire type");
            }
            type = reader.Varint();
        } else if (field.number == 2) {
            if (field.wire_type != kWireBytes) {
                ThrowCorrupt(path, "invalid Domain value wire type");
            }
            value = AsText(reader.Bytes());
        } else if (field.number == 3) {
            if (field.wire_type != kWireBytes) {
                ThrowCorrupt(path, "invalid Domain attribute wire type");
            }
            (void)reader.Bytes();
        } else {
            reader.Skip(field.wire_type);
        }
    }
    if (type > 3) {
        ThrowCorrupt(path, "unknown geosite domain type");
    }
    if (value.empty()) {
        return;
    }
    switch (type) {
        case 0: set.AddKeyword(value); break;
        case 1:
            try {
                set.AddRegex(std::string(value));
            } catch (const std::invalid_argument& error) {
                ThrowCorrupt(path, std::format("unsupported geosite regex '{}': {}", value, error.what()));
            }
            break;
        case 2: set.AddSuffix(value); break;
        case 3: set.AddFull(value); break;
    }
}

void FillGeoSite(ProtoReader& reader, const std::filesystem::path& path,
                 DomainRuleSet& set) {
    while (!reader.AtEnd()) {
        const auto field = reader.NextField();
        if (field.number == 1) {
            ThrowCorrupt(path, "duplicate GeoSite country_code");
        } else if (field.number == 2) {
            if (field.wire_type != kWireBytes) {
                ThrowCorrupt(path, "invalid GeoSite domain wire type");
            }
            AddGeoSiteDomain(reader.Bytes(), path, set);
        } else {
            reader.Skip(field.wire_type);
        }
    }
}

// GeoIPList 与 GeoSiteList 同构（repeated entry = 1，entry 带 country_code = 1）：
// 单遍扫描列表，只解析被请求的分类。
template <class Set>
void LoadCategories(
    const std::filesystem::path& path,
    std::span<const std::string> tags,
    std::string_view kind,
    std::unordered_map<std::string, Set, common::TransparentStringHash, common::TransparentStringEq>& out,
    void (*fill)(ProtoReader&, const std::filesystem::path&, Set&)) {
    std::vector<std::string> wanted;
    wanted.reserve(tags.size());
    for (const auto& tag : tags) {
        wanted.push_back(common::LowerAscii(tag));
    }
    std::ranges::sort(wanted);
    const auto duplicates = std::ranges::unique(wanted);
    wanted.erase(duplicates.begin(), duplicates.end());
    if (wanted.empty()) {
        return;
    }

    const auto less_ignore_case = [](std::string_view lhs, std::string_view rhs) noexcept {
        return std::ranges::lexicographical_compare(
            lhs, rhs, {},
            [](char ch) { return common::ToLowerAscii(ch); },
            [](char ch) { return common::ToLowerAscii(ch); });
    };

    const auto bytes = ReadWholeFile(path);
    ProtoReader list(bytes, path);
    while (!list.AtEnd()) {
        const auto field = list.NextField();
        if (field.number != 1) {
            list.Skip(field.wire_type);
            continue;
        }
        if (field.wire_type != kWireBytes) {
            ThrowCorrupt(path, "invalid geodata entry wire type");
        }
        const auto entry = list.Bytes();
        auto parsed_code = EntryCountryCode(entry, path);
        const auto wanted_it = std::ranges::lower_bound(
            wanted, parsed_code.code, less_ignore_case);
        if (wanted_it == wanted.end() ||
            less_ignore_case(parsed_code.code, *wanted_it)) {
            continue;
        }
        auto [it, inserted] = out.try_emplace(*wanted_it);
        if (!inserted) {
            ThrowCorrupt(path, std::format("duplicate {} tag '{}'", kind, it->first));
        }
        if (!parsed_code.prefix.empty()) {
            ProtoReader prefix_reader(parsed_code.prefix, path);
            fill(prefix_reader, path, it->second);
        }
        fill(parsed_code.tail, path, it->second);
    }

    for (const auto& tag : wanted) {
        if (!out.contains(tag)) {
            throw std::runtime_error(std::format(
                "{} tag '{}' was not found in '{}'", kind, tag, path.string()));
        }
    }
}

template <class Map>
[[nodiscard]] const typename Map::mapped_type* FindCategory(
    const Map& map, std::string_view tag) {
    return WithLowerAscii(tag, [&](std::string_view lower_tag) -> const typename Map::mapped_type* {
        const auto it = map.find(lower_tag);
        return it == map.end() ? nullptr : &it->second;
    });
}

}  // namespace

// ============================================================================
// GeoDatabase
// ============================================================================

GeoDatabase::GeoDatabase(const std::filesystem::path& geoip_path,
                         std::span<const std::string> geoip_tags,
                         const std::filesystem::path& geosite_path,
                         std::span<const std::string> geosite_tags) {
    LoadCategories<CidrSet>(geoip_path, geoip_tags, "geoip", geoip_, &FillGeoIP);
    for (auto& [tag, set] : geoip_) {
        (void)tag;
        set.Compact();
    }
    LoadCategories<DomainRuleSet>(geosite_path, geosite_tags, "geosite", geosite_, &FillGeoSite);
}

GeoDatabase::~GeoDatabase() = default;

const CidrSet* GeoDatabase::FindGeoIP(std::string_view tag) const {
    return FindCategory(geoip_, tag);
}

const DomainRuleSet* GeoDatabase::FindGeoSite(std::string_view tag) const {
    return FindCategory(geosite_, tag);
}

GeoDatabase::Stats GeoDatabase::GetStats() const noexcept {
    return Stats{
        .geoip_tags_loaded = geoip_.size(),
        .geosite_tags_loaded = geosite_.size(),
    };
}

}  // namespace geo
