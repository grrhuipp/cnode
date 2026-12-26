#include "config_panel_common.hpp"
#include "config_panel_cases.hpp"

#include <optional>

namespace cnode::e2e::config_panel {
namespace {
std::string ExpandFixture(std::string text, std::optional<Socket>& listener) {
    constexpr std::string_view source = "@SOURCE@";
    constexpr std::string_view port = "@PORT@";
    for (size_t at; (at = text.find(source)) != std::string::npos;)
        text.replace(at, source.size(), SourceRoot().string());
    if (const auto at = text.find(port); at != std::string::npos) {
        listener.emplace(Socket::ReserveTcp());
        text.replace(at, port.size(), std::to_string(listener->Port()));
    }
    return text;
}
class ConfigSources : public testing::TestWithParam<ConfigCase> {};
TEST_P(ConfigSources, RejectsInvalidSourcesAndStartsValidSources) {
    const auto& value = GetParam();
    SCOPED_TRACE(value.name);
    TempDir directory;
    std::optional<Socket> listener;
    // Write the text verbatim, including malformed input and duplicate object keys.
    WriteFile(directory.Path() / "config.json", ExpandFixture(value.main, listener));
    if (value.fragment) WriteFile(directory.Path() / "fragment.json", ExpandFixture(value.fragment, listener));
    if (value.error) {
        // Supply a real inbound for sources testing only logs, routing or outbounds.
        // --check prepares all resources but never binds the fixed --test port.
        Child child({Binary().string(), "--check", "--test", "-c", (directory.Path() / "config.json").string()},
            directory.Path() / "child.log", directory.Path());
        ASSERT_EQ(child.Wait(5s), 1) << ReadFile(child.LogPath());
        const auto output = ReadFile(child.LogPath());
        EXPECT_NE(output.find(value.error), std::string::npos) << value.error << " not found in " << output;
    } else {
        auto child = Start(directory.Path());
        child->WaitForServerStart();
        EXPECT_TRUE(child->Running());
        if (listener) EXPECT_TRUE(Listening(listener->Port()));
        EXPECT_EQ(child->Stop(), 0);
    }
}
INSTANTIATE_TEST_SUITE_P(CompleteMatrix, ConfigSources, testing::ValuesIn(ConfigCases),
    [](const testing::TestParamInfo<ConfigCase>& info) { return info.param.name; });

class StaticRouting : public testing::TestWithParam<bool> {};
TEST_P(StaticRouting, DefaultDirectForcedOutboundAndOptInRouting) {
    TempDir directory;
    auto default_reservation = Socket::ReserveTcp();
    auto forced_reservation = Socket::ReserveTcp();
    auto routed_reservation = Socket::ReserveTcp();
    const auto direct_port = default_reservation.Port(), forced_port = forced_reservation.Port(), routed_port = routed_reservation.Port();
    auto direct = Inbound(direct_port, "vless", UserA);
    direct["tag"] = "default-direct";
    auto forced = Inbound(forced_port, "vless", UserA);
    forced.update({{"tag", "forced"}, {"outbound", "Chosen"}});
    auto routed = Inbound(routed_port, "vless", UserA);
    routed.update({{"tag", "routed"}, {"outbound", Json::object()}});
    auto fallback_reservation = Socket::ReserveTcp();
    auto fallback = Inbound(fallback_reservation.Port(), "vless", UserA);
    fallback.update({{"tag", "fallback"}, {"outbound", {{"fallback", "chosen"}}}});
    const bool split = GetParam();
    const auto root = split ? directory.Path() / "Config" : directory.Path();
    std::filesystem::create_directories(root);
    Json main = {{"workers", 1}, {"log", {{"logDir", (directory.Path() / "CaseSensitiveLogs").string()}}}};
    const Json collections = {
        {"inbounds", Json::array({direct, forced, routed, fallback})},
        {"outbounds", Json::array({{{"tag", "Chosen"}, {"protocol", split ? "FrEeDoM" : "freedom"}},
                                   {{"tag", "chosen"}, {"protocol", "blackhole"}}})},
        {"routing", {{"rules", Json::array({{{"inboundTag", {"default-direct", "forced", "routed"}},
                                           {"outboundTag", "blackhole"}}})}}}};
    std::vector<std::string> args{Binary().string()};
    if (split) {
        args.insert(args.end(), {"--config", (root / "config.json").string()});
        main["includes"] = {"inbounds.json", "outbounds.json", "routing.json"};
        for (const auto& [name, collection] : collections.items())
            WriteJson(root, name + ".json", {{name, collection}});
    } else {
        main.update(collections);
        for (const auto* name : {"inbounds.json", "outbounds.json", "routing.json"})
            WriteFile(root / name, "{");
    }
    WriteJson(root, "config.json", main);
    auto backend = Socket::Listen();
    std::atomic<int> reached = 0;
    PeerThread peer([&] {
        for (int i = 0; i < 2; ++i) {
            auto socket = backend.Accept();
            EXPECT_EQ(socket.ReadExact(Payload.size()), Payload);
            ++reached;
            socket.Write(Payload);
        }
    });
    Child child(std::move(args), directory.Path() / "child.log", directory.Path());
    child.WaitForServerStart();
    EXPECT_TRUE(Echo(direct_port, backend.Port()));
    EXPECT_TRUE(Echo(forced_port, backend.Port()));
    peer.Join();
    EXPECT_FALSE(Echo(routed_port, backend.Port()));
    EXPECT_FALSE(Echo(fallback_reservation.Port(), backend.Port()));
    pollfd pending{backend.Fd(), POLLIN, 0};
    EXPECT_EQ(::poll(&pending, 1, 100), 0) << "routed request reached blackholed destination";
    EXPECT_EQ(reached, 2);
    EXPECT_EQ(child.Stop(), 0);
    ASSERT_TRUE(std::filesystem::is_directory(directory.Path() / "CaseSensitiveLogs"));
    bool log_found = false;
    for (const auto& entry : std::filesystem::directory_iterator(directory.Path() / "CaseSensitiveLogs"))
        log_found |= entry.path().extension() == ".log";
    EXPECT_TRUE(log_found);
}
INSTANTIATE_TEST_SUITE_P(InlineAndIncluded, StaticRouting, testing::Bool());

class BlackholeResponse : public testing::TestWithParam<bool> {};
TEST_P(BlackholeResponse, RejectsWithoutDialingAndClosesAfterOptionalHttpResponse) {
    TempDir directory;
    PortReservation reservation;
    auto backend = Socket::Listen();
    Json settings = Json::object();
    if (GetParam()) settings["response"] = {{"type", "http"}};
    Configure(directory.Path(), Inbound(reservation.port, "vless", UserA),
        {{"protocol", "blackhole"}, {"settings", std::move(settings)}}, 2);
    auto child = Start(directory.Path());
    child->WaitForServerStart();
    auto socket = Socket::Connect(reservation.port);
    socket.Write(VlessRequest(backend.Port(),
        "GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n", 1, "127.0.0.1", UserA));
    if (GetParam()) {
        EXPECT_EQ(socket.ReadExact(2), std::string("\0\0", 2));
        std::string response;
        const auto deadline = std::chrono::steady_clock::now() + 3s;
        while (response.find("\r\n\r\n") == std::string::npos) {
            const auto remaining = deadline - std::chrono::steady_clock::now();
            Require(remaining > std::chrono::steady_clock::duration::zero(),
                "blackhole HTTP response deadline exceeded");
            Require(response.size() < 1024, "oversized blackhole HTTP response");
            auto part = socket.Read(1024 - response.size(),
                std::chrono::ceil<Milliseconds>(remaining));
            Require(!part.empty(), "truncated blackhole HTTP response");
            response += part;
        }
        std::istringstream status_line(response);
        std::string version;
        unsigned status = 0;
        status_line >> version >> status;
        EXPECT_EQ(version, "HTTP/1.1");
        EXPECT_EQ(status, 403u);
        EXPECT_TRUE(response.ends_with("\r\n\r\n"));
    }
    EXPECT_TRUE(ReadClosed(socket));
    EXPECT_EQ(child->Stop(), 0);
    pollfd pending{backend.Fd(), POLLIN, 0};
    EXPECT_EQ(::poll(&pending, 1, 0), 0) << "blackhole request reached its destination";
}
INSTANTIATE_TEST_SUITE_P(ReplyPolicy, BlackholeResponse, testing::Bool());

TEST(ConfigRouting, RejectsInvalidSelectionsAndUnknownInboundRoutingControls) {
    const std::vector<std::pair<Json, std::string_view>> invalid = {
        {{{"outbound", "missing"}}, "references unknown outbound"},
        {{{"outbound", "chosen"}}, "references unknown outbound"},
        {{{"outbound", ""}}, "outbound tag must not be empty"},
        {{{"outbound", 3}}, "outbound must be"},
        {{{"outbound", {{"fallback", "missing"}}}}, "references unknown outbound"},
        {{{"outbound", {{"fallback", ""}}}}, "fallback must not be empty"},
        {{{"outbound", {{"fallback", 3}}}}, "fallback must be a string"},
        {{{"outbound", {{"Fallback", "Chosen"}}}}, "unknown field 'Fallback'"},
        {{{"routingEnabled", "true"}}, "unknown field 'routingEnabled'"},
        {{{"routingEnabled", true}}, "unknown field 'routingEnabled'"},
        {{{"outboundTag", "Chosen"}}, "unknown field 'outboundTag'"},
        {{{"routing_enabled", true}}, "unknown field 'routing_enabled'"},
        {{{"outbound_tag", "Chosen"}}, "unknown field 'outbound_tag'"},
    };
    for (const auto& [fields, reason] : invalid) {
        SCOPED_TRACE(fields.dump());
        TempDir directory;
        auto reservation = Socket::ReserveTcp();
        auto inbound = Inbound(reservation.Port());
        inbound["tag"] = "fin-in";
        inbound.update(fields);
        WriteJson(directory.Path(), "config.json", {{"workers", 1}, {"inbounds", Json::array({inbound})},
            {"outbounds", Json::array({{{"tag", "Chosen"}, {"protocol", "freedom"}}})},
            {"routing", {{"rules", Json::array()}}}});
        auto child = Start(directory.Path());
        EXPECT_EQ(child->Wait(5s), 1) << ReadFile(child->LogPath());
        const auto output = ReadFile(child->LogPath());
        EXPECT_NE(output.find(reason), std::string::npos) << output;
    }
}
} // namespace
} // namespace cnode::e2e::config_panel
