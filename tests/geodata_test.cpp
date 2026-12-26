#include <gtest/gtest.h>

#include "geo/geodata.hpp"
#include <array>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using ::geo::GeoDatabase;
namespace fs = std::filesystem;

void AppendVarint(std::string& out, uint64_t value) {
    while (value >= 0x80) {
        out.push_back(static_cast<char>((value & 0x7F) | 0x80));
        value >>= 7;
    }
    out.push_back(static_cast<char>(value));
}

void AppendBytes(std::string& out, uint32_t field, std::string_view value) {
    AppendVarint(out, (uint64_t{field} << 3) | 2);
    AppendVarint(out, value.size());
    out.append(value);
}

void AppendUint(std::string& out, uint32_t field, uint64_t value) {
    AppendVarint(out, uint64_t{field} << 3);
    AppendVarint(out, value);
}

std::string Cidr(std::string_view ip, uint64_t prefix) {
    std::string message;
    AppendBytes(message, 1, ip);
    AppendUint(message, 2, prefix);
    return message;
}

std::string Domain(uint64_t type, std::string_view value) {
    std::string message;
    AppendUint(message, 1, type);
    AppendBytes(message, 2, value);
    return message;
}

std::string Entry(std::string_view code, const std::vector<std::string>& items) {
    std::string entry;
    AppendBytes(entry, 1, code);
    for (const auto& item : items) {
        AppendBytes(entry, 2, item);
    }
    return entry;
}

std::string List(const std::vector<std::string>& entries) {
    std::string list;
    for (const auto& entry : entries) {
        AppendBytes(list, 1, entry);
    }
    return list;
}

const std::string kV4Net{"\x01\x02\x03\x00", 4};
const std::string kV6Net{"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", 16};

class TempDir {
public:
    TempDir() {
        std::string pattern = (fs::temp_directory_path() / "cnode_geodata_test_XXXXXX").string();
        const char* created = ::mkdtemp(pattern.data());
        if (!created) throw std::runtime_error("cannot create geodata test directory");
        path_ = created;
    }
    ~TempDir() {
        std::error_code ignored;
        fs::remove_all(path_, ignored);
    }

    fs::path Write(std::string_view name, std::string_view bytes) const {
        const auto file = path_ / name;
        std::ofstream out(file, std::ios::binary | std::ios::trunc);
        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        return file;
    }

    [[nodiscard]] fs::path Path(std::string_view name) const { return path_ / name; }

private:
    fs::path path_;
};

TEST(Geodata, LoadsOnlyRequestedIpCategoriesAndMatchesBothFamilies) {
    const TempDir dir;
    const auto geoip = dir.Write("geoip.dat", List({
        Entry("CN", {Cidr(kV4Net, 24), Cidr(kV6Net, 32)}),
        Entry("US", {Cidr(std::string("\x08\x08\x08\x08", 4), 32)}),
    }));
    const GeoDatabase db(geoip, std::vector<std::string>{"cn"},
                         dir.Write("empty.dat", ""), std::vector<std::string>{});
    EXPECT_EQ(db.GetStats().geoip_tags_loaded, 1);
    EXPECT_EQ(db.FindGeoIP("us"), nullptr);
    const auto* cn = db.FindGeoIP("CN");
    ASSERT_NE(cn, nullptr);
    EXPECT_TRUE(cn->Match(asio::ip::make_address("1.2.3.200")));
    EXPECT_FALSE(cn->Match(asio::ip::make_address("1.2.4.1")));
    EXPECT_TRUE(cn->Match(asio::ip::make_address("2001:db8:1::1")));
    EXPECT_FALSE(cn->Match(asio::ip::make_address("2001:db9::1")));
}

TEST(Geodata, MatchesDomainCategoriesWithLabelBoundaries) {
    const TempDir dir;
    const auto geosite = dir.Write("geosite.dat", List({
        Entry("TEST", {Domain(2, "Example.com"), Domain(3, "full.org"),
                       Domain(0, "kw"), Domain(1, "^re")}),
    }));
    const GeoDatabase db(dir.Write("empty.dat", ""), std::vector<std::string>{},
                         geosite, std::vector<std::string>{"Test"});
    EXPECT_EQ(db.GetStats().geosite_tags_loaded, 1);
    const auto* site = db.FindGeoSite("TEST");
    ASSERT_NE(site, nullptr);
    EXPECT_TRUE(site->Match("a.example.com"));
    EXPECT_TRUE(site->Match("EXAMPLE.com."));
    EXPECT_FALSE(site->Match("badexample.com"));
    EXPECT_TRUE(site->Match("FULL.org"));
    EXPECT_FALSE(site->Match("x.full.org"));
    EXPECT_TRUE(site->Match("abkwcd.net"));
    EXPECT_TRUE(site->Match("re.net"));
    EXPECT_FALSE(site->Match("pre.net"));
}

TEST(Geodata, CompilesRegexOnlyForRequestedSitesAndNormalizesDomainQueries) {
    const TempDir dir;
    const auto geosite = dir.Write("geosite.dat", List({
        Entry("UNUSED", {Domain(1, "(?=bad)")}),
        Entry("EDGE", {Domain(1, R"((^|\.)CDN[0-9]+\.example$)")}),
    }));
    const GeoDatabase db({}, {}, geosite, std::vector<std::string>{"edge"});
    EXPECT_EQ(db.FindGeoSite("unused"), nullptr);
    const auto* site = db.FindGeoSite("edge");
    ASSERT_NE(site, nullptr);
    EXPECT_TRUE(site->Match("cdn12.example"));
    EXPECT_TRUE(site->Match("img.CdN7.EXAMPLE."));
    EXPECT_FALSE(site->Match("notcdn12.example"));
    EXPECT_FALSE(site->Match("cdn.example"));
    EXPECT_FALSE(site->Match("cdn12.example.org"));
}

TEST(Geodata, RejectsInvalidOrUnsupportedRegexEvenAfterValidEntries) {
    const TempDir dir;
    for (const auto pattern : {"[", "(?=test)", R"((abc)\1)"}) {
        SCOPED_TRACE(pattern);
        const auto geosite = dir.Write("geosite.dat", List({
            Entry("TEST", {Domain(3, "valid.example"), Domain(1, pattern)}),
        }));
        EXPECT_THROW((GeoDatabase({}, {}, geosite, std::vector<std::string>{"test"})),
                     std::runtime_error);
    }
}

class InvalidGeodata : public ::testing::TestWithParam<int> {};
TEST_P(InvalidGeodata, RejectsCorruptOrIncompleteRequestedData) {
    const TempDir dir;
    const std::vector<std::string> cn{"cn"};
    const std::vector<std::string> none;
    const auto empty_site = dir.Write("empty_site.dat", "");
    auto bytes = List({Entry("CN", {Cidr(kV4Net, 24)})});
    auto requested = cn;
    switch (GetParam()) {
    case 0: requested = {"jp"}; break;
    case 1: bytes.pop_back(); break;
    case 2:
        bytes.clear();
        AppendVarint(bytes, (1 << 3) | 2);
        AppendVarint(bytes, 1000);
        bytes.append("CN");
        break;
    case 3: bytes = List({Entry("CN", {Cidr(kV4Net, 33)})}); break;
    case 4: bytes = List({Entry("CN", {Cidr(std::string("\x01\x02\x03", 3), 8)})}); break;
    case 5:
        bytes = List({Entry("CN", {Cidr(kV4Net, 24)}),
                      Entry("cn", {Cidr(kV4Net, 16)})});
        break;
    }
    const auto file = dir.Write("geoip.dat", bytes);
    EXPECT_THROW((GeoDatabase(file, requested, empty_site, none)), std::runtime_error);
}
INSTANTIATE_TEST_SUITE_P(FileErrors, InvalidGeodata, ::testing::Values(0, 1, 2, 3, 4, 5),
    ([](const ::testing::TestParamInfo<int>& info) {
        constexpr const char* names[]{"MissingTag", "Truncated", "OverlongField",
                                     "WidePrefix", "InvalidAddressLength", "DuplicateTag"};
        return names[info.param];
    }));

TEST(Geodata, MatchesIpv4MappedIpv6AddressesAgainstIpv4Cidr) {
    const TempDir dir;
    const auto geoip = dir.Write("geoip.dat", List({
        Entry("PRIVATE", {Cidr(std::string("\x7f\x00\x00\x00", 4), 8)}),
    }));
    const GeoDatabase db(geoip, std::vector<std::string>{"private"},
                         dir.Write("empty.dat", ""), std::vector<std::string>{});
    const auto* priv = db.FindGeoIP("private");
    ASSERT_NE(priv, nullptr);
    EXPECT_TRUE(priv->Match(asio::ip::make_address("::ffff:127.0.0.1")));
    EXPECT_FALSE(priv->Match(asio::ip::make_address("::ffff:8.8.8.8")));
}

TEST(Geodata, RejectsUnreadableRequestedGeositeFile) {
    const TempDir dir;
    const auto geoip = dir.Write("geoip.dat", List({Entry("CN", {Cidr(kV4Net, 24)})}));
    EXPECT_THROW((GeoDatabase(geoip, std::vector<std::string>{"cn"}, dir.Path("absent.dat"),
                              std::vector<std::string>{"cn"})), std::runtime_error);
}

TEST(Geodata, CidrSetMergesAdjacentOverlappingAndBoundaryRanges) {
    ::geo::CidrSet set;
    EXPECT_TRUE(set.Empty());

    auto insert_v4 = [&](std::string_view text, uint8_t prefix) {
        const auto bytes = asio::ip::make_address_v4(text).to_bytes();
        set.Insert(bytes, prefix);
    };
    auto insert_v6 = [&](std::string_view text, uint8_t prefix) {
        const auto bytes = asio::ip::make_address_v6(text).to_bytes();
        set.Insert(bytes, prefix);
    };

    // Out-of-order adjacent /25s + subset /32 + adjacent /24 collapse into one [10.0.0.0, 10.0.1.255].
    insert_v4("10.0.1.0", 24);
    insert_v4("10.0.0.0", 25);
    insert_v4("10.0.0.42", 32);
    insert_v4("10.0.0.128", 25);
    insert_v4("255.255.255.255", 32);
    insert_v4("0.0.0.0", 32);
    EXPECT_FALSE(set.Empty());
    EXPECT_EQ(set.Ipv4RangeCount(), 3u);
    EXPECT_TRUE(set.Match(asio::ip::make_address("0.0.0.0")));
    EXPECT_FALSE(set.Match(asio::ip::make_address("0.0.0.1")));
    EXPECT_FALSE(set.Match(asio::ip::make_address("9.255.255.255")));
    EXPECT_TRUE(set.Match(asio::ip::make_address("10.0.0.0")));
    EXPECT_TRUE(set.Match(asio::ip::make_address("10.0.0.127")));
    EXPECT_TRUE(set.Match(asio::ip::make_address("10.0.0.128")));
    EXPECT_TRUE(set.Match(asio::ip::make_address("10.0.1.255")));
    EXPECT_FALSE(set.Match(asio::ip::make_address("10.0.2.0")));
    EXPECT_FALSE(set.Match(asio::ip::make_address("255.255.255.254")));
    EXPECT_TRUE(set.Match(asio::ip::make_address("255.255.255.255")));

    // IPv6 64-bit carry adjacency: [2001:db8::, 2001:db8::ffff:ffff:ffff:ffff]
    // + [2001:db8:0:1::, 2001:db8:0:1:ffff:ffff:ffff:ffff] collapse into one /63.
    insert_v6("2001:db8:0:1::", 64);
    insert_v6("2001:db8::", 64);
    insert_v6("2001:db8::1", 128);
    insert_v6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 128);
    EXPECT_EQ(set.Ipv6RangeCount(), 2u);
    EXPECT_FALSE(set.Match(asio::ip::make_address("2001:db7:ffff:ffff:ffff:ffff:ffff:ffff")));
    EXPECT_TRUE(set.Match(asio::ip::make_address("2001:db8::")));
    EXPECT_TRUE(set.Match(asio::ip::make_address("2001:db8:0:1:ffff:ffff:ffff:ffff")));
    EXPECT_FALSE(set.Match(asio::ip::make_address("2001:db8:0:2::")));
    EXPECT_TRUE(set.Match(asio::ip::make_address("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")));

    // Full-space /0 absorbs all existing ranges into a single range.
    insert_v4("192.0.2.1", 0);
    insert_v6("2001:db8::1", 0);
    EXPECT_EQ(set.Ipv4RangeCount(), 1u);
    EXPECT_EQ(set.Ipv6RangeCount(), 1u);
    EXPECT_TRUE(set.Match(asio::ip::make_address("0.0.0.1")));
    EXPECT_TRUE(set.Match(asio::ip::make_address("8.8.8.8")));
    EXPECT_TRUE(set.Match(asio::ip::make_address("::")));
    EXPECT_TRUE(set.Match(asio::ip::make_address("2001:db9::1")));
}
}  // namespace
