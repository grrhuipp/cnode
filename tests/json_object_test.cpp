#include <gtest/gtest.h>

#include "infra/json.hpp"

#include <string>
#include <string_view>
#include <utility>

namespace {

struct ParsedObject {
    ::infra::value source;
    tl::expected<const ::infra::object*, std::string> result;

    explicit ParsedObject(std::string_view body)
        : source(::infra::parse(body)),
          result(::infra::ParseJsonObject(source.as_object(), "camelObject")) {}
};

TEST(JsonObject, MissingOptionalObjectRemainsUnconfigured) {
    const ParsedObject absent(R"({})");
    ASSERT_TRUE(absent.result);
    EXPECT_EQ(*absent.result, nullptr);
    const ParsedObject unrelated(R"({"otherObject":{"value":1}})");
    ASSERT_TRUE(unrelated.result);
    EXPECT_EQ(*unrelated.result, nullptr);
}

TEST(JsonObject, ReadsConfiguredObject) {
    const ParsedObject parsed(R"({"camelObject":{"value":1}})");
    ASSERT_TRUE(parsed.result);
    ASSERT_NE(*parsed.result, nullptr);
    EXPECT_EQ((*parsed.result)->at("value").as_int64(), 1);
}

class InvalidOptionalObject : public ::testing::TestWithParam<const char*> {};
TEST_P(InvalidOptionalObject, RejectsConfiguredNonObject) {
    const ParsedObject parsed(GetParam());
    EXPECT_FALSE(parsed.result);
}
INSTANTIATE_TEST_SUITE_P(ConfigurationErrors, InvalidOptionalObject,
    ::testing::Values(R"({"camelObject":[]})", R"({"camelObject":null})"));

TEST(JsonObject, ExactLookupPreservesCaseNonAsciiAndKeyBoundaries) {
    const auto parsed = ::infra::parse(
        R"({"CaMeLKey":1,"camel_key":2,"\u00c4":3,"\u00e4":4,"camelKey":5})");
    const auto& object = parsed.as_object();
    EXPECT_FALSE(object.contains("CAMELKEY"));
    EXPECT_EQ(object.at("CaMeLKey").as_int64(), 1);
    EXPECT_EQ(object.at("camel_key").as_int64(), 2);
    EXPECT_EQ(object.at("\xc3\x84").as_int64(), 3);
    EXPECT_EQ(object.at("\xc3\xa4").as_int64(), 4);
    EXPECT_EQ(object.at("camelKey").as_int64(), 5);
    const std::string_view bounded_key = "xCaMeLKeyx";
    EXPECT_NE(object.if_contains(bounded_key.substr(1, 8)), nullptr);
    EXPECT_FALSE(object.contains("camel"));
    EXPECT_FALSE(object.contains("camelKeyExtra"));
    EXPECT_FALSE(object.contains("missing"));
}

TEST(JsonObject, NestedObjectsAndInsertionsKeepDistinctSpellings) {
    auto parsed = ::infra::parse(R"({"settings":{"panels":[{"deep":{"Value":"Original"}}]},"empty":{}})");
    auto& deep = parsed.as_object().at("settings").as_object().at("panels").as_array()[0]
                     .as_object().at("deep").as_object();
    deep["value"] = "Second";
    EXPECT_FALSE(deep.insert_or_assign("Value", "Updated").second);
    EXPECT_TRUE(deep.insert_or_assign("VALUE", "Third").second);
    EXPECT_EQ(deep.at("value").as_string(), "Second");
    EXPECT_EQ(deep.at("Value").as_string(), "Updated");
    EXPECT_EQ(deep.at("VALUE").as_string(), "Third");
    auto& empty = parsed.as_object().at("empty").as_object();
    empty["NewKey"] = 1;
    EXPECT_FALSE(empty.contains("newkey"));
    EXPECT_EQ(empty.at("NewKey").as_int64(), 1);
    const auto array_root = ::infra::parse(R"([[{"MiXeD":true}]])");
    const auto& nested = array_root.as_array()[0].as_array()[0].as_object();
    EXPECT_TRUE(nested.at("MiXeD").as_bool());
    EXPECT_FALSE(nested.contains("mixed"));
}

TEST(JsonObject, CopiesOwnTheirNestedValuesAndPreserveExactKeysAfterMove) {
    const auto original = ::infra::parse(R"({"Outer":[{"Inner":"Original","inner":"Other"}]})");
    auto copied = original;
    copied.as_object().at("Outer").as_array()[0].as_object()["Inner"] = "Changed";
    const auto moved = std::move(copied);
    EXPECT_EQ(moved.as_object().at("Outer").as_array()[0].as_object().at("Inner").as_string(),
              "Changed");
    ::infra::value assigned;
    assigned = original;
    ::infra::value transferred;
    transferred = std::move(assigned);
    const auto& nested = transferred.as_object().at("Outer").as_array()[0].as_object();
    EXPECT_EQ(nested.at("Inner").as_string(), "Original");
    EXPECT_EQ(nested.at("inner").as_string(), "Other");
    EXPECT_FALSE(nested.contains("INNER"));
}

TEST(JsonObject, AssigningContainedObjectPreservesStorageAndExactKeys) {
    auto moved = ::infra::parse(R"({"child":{"GrandChild":"Kept"},"sibling":1})").as_object();
    moved = std::move(moved["child"].as_object());
    EXPECT_EQ(moved.size(), 1);
    EXPECT_EQ(moved.at("GrandChild").as_string(), "Kept");
    EXPECT_FALSE(moved.contains("GRANDCHILD"));
    auto copied = ::infra::parse(R"({"child":{"GrandChild":"Copied"},"sibling":2})").as_object();
    copied = copied["child"].as_object();
    EXPECT_EQ(copied.size(), 1);
    EXPECT_EQ(copied.at("GrandChild").as_string(), "Copied");
    EXPECT_FALSE(copied.contains("GRANDCHILD"));
}

TEST(JsonObject, AssigningContainedArrayPreservesElements) {
    auto moved = ::infra::parse(R"([["KeptElement",42],"Sibling"])").as_array();
    moved = std::move(moved[0].as_array());
    ASSERT_EQ(moved.size(), 2);
    EXPECT_EQ(moved[0].as_string(), "KeptElement");
    EXPECT_EQ(moved[1].as_int64(), 42);
    auto copied = ::infra::parse(R"([["CopiedElement",7],"Sibling"])").as_array();
    copied = copied[0].as_array();
    ASSERT_EQ(copied.size(), 2);
    EXPECT_EQ(copied[0].as_string(), "CopiedElement");
    EXPECT_EQ(copied[1].as_int64(), 7);
}

TEST(JsonObject, IntegerEqualityRespectsSignedRange) {
    EXPECT_EQ(::infra::value(int64_t{42}), ::infra::value(uint64_t{42}));
    EXPECT_EQ(::infra::value(uint64_t{0}), ::infra::value(int64_t{0}));
    EXPECT_NE(::infra::value(int64_t{-1}), ::infra::value(uint64_t{1}));
    EXPECT_NE(::infra::value(int64_t{-1}), ::infra::value(static_cast<uint64_t>(-1)));
}

TEST(JsonObject, StructuralEqualityIgnoresObjectOrderButNotValues) {
    EXPECT_EQ(::infra::parse(R"({"b":[1,true,"x"],"a":null})"),
              ::infra::parse(R"({"a":null,"b":[1,true,"x"]})"));
    EXPECT_NE(::infra::parse(R"({"a":1})"), ::infra::parse(R"({"a":2})"));
}

class DuplicateJsonKey : public ::testing::TestWithParam<const char*> {};
TEST_P(DuplicateJsonKey, RejectsRepeatedDecodedKeys) {
    EXPECT_THROW(static_cast<void>(::infra::parse(GetParam())), ::infra::parse_error);
}
INSTANTIATE_TEST_SUITE_P(DuplicateKeys, DuplicateJsonKey, ::testing::Values(
    R"({"key":1,"key":2})", R"({"":1,"":2})", R"({"key":1,"\u006bey":2})",
    R"({"Nested":{"Key":1,"Key":2}})", R"([{"Key":1,"Key":2}])",
    R"({"users":[{"id":1,"uuid":"a","uuid":"b"}]})"));

TEST(JsonObject, KeysInSiblingObjectsAreIndependent) {
    const auto siblings = ::infra::parse(R"([{"key":1},{"key":2}])");
    EXPECT_EQ(siblings.as_array()[0].as_object().at("key").as_int64(), 1);
    EXPECT_EQ(siblings.as_array()[1].as_object().at("key").as_int64(), 2);
}

TEST(JsonObject, EnforcesNestingDepthWithoutLeakingAcrossSiblings) {
    const auto nested = [](size_t depth) {
        return std::string(depth, '[') + std::string(depth, ']');
    };
    EXPECT_TRUE(::infra::parse(nested(128)).is_array());
    EXPECT_THROW(static_cast<void>(::infra::parse(nested(129))), ::infra::parse_error);
    EXPECT_THROW(static_cast<void>(::infra::parse(std::string(1'000'000, '['))), ::infra::parse_error);
    std::string nested_objects;
    for (size_t i = 1; i < 127; ++i) nested_objects += R"({"k":)";
    nested_objects += "{}" + std::string(126, '}');
    const std::string siblings = "[" + nested(127) + "," + nested_objects + "," + nested_objects + "]";
    EXPECT_TRUE(::infra::parse(siblings).is_array());
}

TEST(JsonObject, SerializationPreservesDistinctKeysAndOpaqueValues) {
    ::infra::object object{{"Key", "VaLuE/ABC_def"}, {"key", "OtherValue"}};
    object["SuBscript"] = "MixedValue";
    object.insert_or_assign("InSert", "Inserted");
    const auto stored = ::infra::parse(::infra::serialize(object));
    EXPECT_EQ(stored.as_object().at("Key").as_string(), "VaLuE/ABC_def");
    EXPECT_EQ(stored.as_object().at("key").as_string(), "OtherValue");
    EXPECT_EQ(stored.as_object().at("SuBscript").as_string(), "MixedValue");
    EXPECT_EQ(stored.as_object().at("InSert").as_string(), "Inserted");
}

TEST(JsonObject, DecodesUnicodeSurrogatePair) {
    EXPECT_EQ(::infra::parse(R"("\uD83D\uDE00")").as_string(), "\xF0\x9F\x98\x80");
}

class LoneSurrogate : public ::testing::TestWithParam<const char*> {};
TEST_P(LoneSurrogate, RejectsInvalidUnicodeEscape) {
    EXPECT_THROW(static_cast<void>(::infra::parse(GetParam())), ::infra::parse_error);
}
INSTANTIATE_TEST_SUITE_P(InvalidUnicode, LoneSurrogate,
    ::testing::Values(R"("\uD83D")", R"("\uDE00")"));
}  // namespace
