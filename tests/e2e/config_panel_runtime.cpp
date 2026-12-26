#include "config_panel_common.hpp"
#include "panel_http_fixture.hpp"

#include <arpa/inet.h>
#include <ctime>
#include <iomanip>

namespace cnode::e2e::config_panel {
namespace {
struct PanelConsoleEntry {
    std::string timestamp;
    std::string message;
    std::string name;
    std::string node;

    bool Matches(std::string_view event, std::string_view node_id) const {
        return name == "replay-panel" && node == node_id && message.starts_with(event);
    }
};

PanelConsoleEntry ParsePanelConsole(const std::string& line) {
    PanelConsoleEntry entry;
    std::istringstream fields(line);
    std::string key, value;
    while (std::getline(fields >> std::ws, key, '=') && fields >> std::quoted(value)) {
        if (key == "time") entry.timestamp = value;
        else if (key == "msg") entry.message = value;
        else if (key == "Name") entry.name = value;
        else if (key == "ID") entry.node = value;
    }
    return entry;
}

size_t CountPanelEvents(const std::string& output, std::string_view event, int node,
                       std::string_view detail = {}) {
    const auto node_id = std::to_string(node);
    std::istringstream lines(output);
    std::string line;
    size_t count = 0;
    while (std::getline(lines, line)) {
        const auto entry = ParsePanelConsole(line);
        if (entry.Matches(event, node_id) && entry.message.find(detail) != std::string::npos) ++count;
    }
    return count;
}

bool HasFixedPanelHeartbeat(const std::string& output) {
    std::istringstream lines(output);
    std::string line;
    std::vector<std::time_t> times;
    bool ready = false;
    while (std::getline(lines, line)) {
        const auto entry = ParsePanelConsole(line);
        if (!entry.Matches("Panel status:", "1")) continue;
        std::tm timestamp{};
        std::istringstream prefix(entry.timestamp);
        prefix >> std::get_time(&timestamp, "%Y-%m-%dT%H:%M:%S");
        char sign = 0, colon = 0;
        int hours = 0, minutes = 0;
        prefix >> sign >> hours >> colon >> minutes;
        if (prefix.fail() || (sign != '+' && sign != '-') || colon != ':' ||
            hours > 23 || minutes > 59) return false;
        const int offset = (hours * 60 + minutes) * 60 * (sign == '+' ? 1 : -1);
        times.push_back(timegm(&timestamp) - offset);
        ready = entry.message.find("state=ready inbound=ready") != std::string::npos;
    }
    if (times.size() != 2 || !ready) return false;
    // Log timestamps have second resolution; allow scheduler jitter without
    // accepting two startup messages or a heartbeat tied to the 2-second push.
    const double elapsed = std::difftime(times[1], times[0]);
    std::cout << "panel heartbeat count=" << times.size() << " gap=" << elapsed
              << "s while the same POST remained pending\n";
    return elapsed >= 59 && elapsed <= 62;
}
size_t Events(const std::filesystem::path& path, std::string_view event, int node,
              std::string_view detail = {}) {
    return CountPanelEvents(ReadFile(path), event, node, detail);
}
void WaitEvent(Child& child, std::string_view event, int node, Milliseconds timeout = 12s) {
    Until([&] {
        if (!child.Running()) throw std::runtime_error("runtime child exited");
        return Events(child.LogPath(), event, node) != 0;
    }, timeout);
}

void ShutdownConfig(const std::filesystem::path& root, const std::vector<uint16_t>& ports,
                    uint16_t panel, std::string_view listen) {
    Json config = {{"workers", 2}, {"log", {{"logDir", (root / "logs").string()}}},
        {"dns", {{"servers", {"127.0.0.1", "::1"}}, {"timeout", 5}, {"cacheSize", 1000}, {"minTtl", 30}, {"maxTtl", 3600}}},
        {"limits", {{"maxConnections", 0}, {"maxConnectionsPerIp", 100}}},
        {"timeouts", {{"handshake", 60}, {"dial", 10}, {"write", 30}, {"connIdle", 300}, {"uplinkOnly", 5}, {"downlinkOnly", 5}}},
        {"panels", Json::array({{{"name", "shutdown-panel"}, {"type", "V2board"},
            {"apiHost", "http://127.0.0.1:" + std::to_string(panel)}, {"key", "shutdown-key"},
            {"listenIp", "auto"}, {"sendThrough", "auto"},
            {"nodes", Json::array({{{"nodeIds", {1}}, {"nodeType", "vmess"}}})}}})}};
    Json inbounds = Json::array();
    for (const auto port : ports) inbounds.push_back({{"tag", "shutdown-test-" + std::to_string(inbounds.size())},
        {"protocol", "shadowsocks"}, {"listen", listen}, {"port", port},
        {"settings", {{"method", "aes-128-gcm"}, {"clients", Json::array({{{"password", "shutdown-fixture"}}})}}},
        {"streamSettings", {{"network", "tcp"}, {"security", "none"}}}});
    config["inbounds"] = std::move(inbounds);
    config["outbounds"] = Json::array({{{"tag", "explicit-bind"}, {"protocol", "freedom"}, {"sendThrough", "127.0.0.1"}}});
    config["routing"] = {{"rules", Json::array({{{"port", "80,443,1000-2000"},
        {"sourcePort", Json::array({53, "1024-65535"})}, {"outboundTag", "direct"}}})}};
    WriteJson(root, "config.json", config);
}
void ExpectPortsReleased(uint16_t port, std::string_view address) {
    EXPECT_NO_THROW({ auto tcp = Socket::Listen(port, address); auto udp = Socket::BindUdp(port, address); });
}
TEST(RuntimeExit, StartupFailureRollsBackEarlierTcpAndUdpListeners) {
    TempDir directory;
    auto reservation = ReserveRuntimePort();
    auto blocked = Socket::Listen(0, reservation.address);
    auto unavailable_panel = Socket::Listen();
    const auto port = reservation.tcp.Port();
    ShutdownConfig(directory.Path(), {port, blocked.Port()}, unavailable_panel.Port(), reservation.address);
    reservation.tcp.Close();
    reservation.udp.Close();
    auto child = Start(directory.Path());
    EXPECT_EQ(child->Wait(), 1) << ReadFile(child->LogPath());
    const auto failure = "static inbound startup failed tag=shutdown-test-1 port=" +
        std::to_string(blocked.Port()) + " stage=tcp-listen";
    EXPECT_NE(ReadFile(child->LogPath()).find(failure), std::string::npos) << ReadFile(child->LogPath());
    ExpectPortsReleased(port, reservation.address);
}
TEST(RuntimeExit, SigtermJoinsPendingTcpUdpAndHangingPanelOperations) {
    TempDir directory;
    auto reservation = ReserveRuntimePort();
    auto panel = Socket::Listen();
    const auto port = reservation.tcp.Port();
    ShutdownConfig(directory.Path(), {port}, panel.Port(), reservation.address);
    std::atomic<bool> connected{false}, closed{false};
    PeerThread peer([&] {
        auto socket = panel.Accept(8s);
        ReadHttp(socket);
        connected = true;
        closed = ReadClosed(socket, 10s);
    });
    reservation.tcp.Close();
    reservation.udp.Close();
    auto child = Start(directory.Path());
    child->WaitForServerStart();
    Until([&] { return connected.load(); }, 8s);
    auto held = Socket::Connect(port, reservation.address);
    held.Write("z");
    auto udp = Socket::BindUdp();
    udp.SendTo("z", port, reservation.address);
    EXPECT_THROW(Socket::BindUdp(port, reservation.address), std::exception);
    EXPECT_EQ(child->Stop(), 0);
    peer.Join();
    EXPECT_TRUE(closed.load());
    EXPECT_TRUE(ReadClosed(held, 2s));
    ExpectPortsReleased(port, reservation.address);
}
class TestMode : public testing::TestWithParam<std::string> {};
TEST_P(TestMode, OnlyExplicitTestModeOwnsTheBuiltinListener) {
    const auto& mode = GetParam();
    TestPortLock lock;
    TempDir directory;
    auto reservation = Socket::ReserveTcp();
    const uint16_t port = mode == "port_collision" ? 10086 : reservation.Port();
    Json config = {{"workers", 2}, {"log", {{"logDir", (directory.Path() / "logs").string()}}}};
    if (mode != "implicit" && mode != "explicit") {
        auto inbound = Inbound(port, "vmess", "22f6ee21-7dd1-4e62-9cf3-96ca6c7e8b72");
        inbound["tag"] = mode == "tag_collision" ? "test-vmess-10086" : "static-test-owner";
        config["inbounds"] = Json::array({std::move(inbound)});
    }
    WriteJson(directory.Path(), "config.json", config);
    std::vector<std::string> args{Binary().string()};
    if (mode != "implicit") args.push_back(mode == "explicit" ? "-t" : "--test");
    Child child(std::move(args), directory.Path() / "child.log", directory.Path());
    if (mode == "coexist" || mode == "explicit") {
        child.WaitForServerStart();
        EXPECT_TRUE(Listening(10086));
        if (mode == "coexist") EXPECT_TRUE(Listening(port));
        EXPECT_EQ(child.Stop(), 0);
    } else {
        EXPECT_EQ(child.Wait(), 1) << ReadFile(child.LogPath());
        const auto reason = mode == "implicit" ? "no panels or static inbounds" :
            mode == "tag_collision" ? "duplicates tag" : "duplicates listen endpoint";
        EXPECT_NE(ReadFile(child.LogPath()).find(reason), std::string::npos) << ReadFile(child.LogPath());
        EXPECT_FALSE(Listening(10086));
        EXPECT_FALSE(Listening(reservation.Port()));
    }
}
INSTANTIATE_TEST_SUITE_P(CliContract, TestMode,
    testing::Values("tag_collision", "port_collision", "coexist", "implicit", "explicit"));

TEST(CliContract, CheckPreparesConfigurationWithoutBindingListeners) {
    TempDir directory;
    auto occupied = Socket::Listen();
    Configure(directory.Path(), Inbound(occupied.Port()), Direct());
    Child child({Binary().string(), "--check", "-c", (directory.Path() / "config.json").string()},
        directory.Path() / "check.log", directory.Path());
    ASSERT_EQ(child.Wait(5s), 0) << ReadFile(child.LogPath());
    EXPECT_NE(ReadFile(child.LogPath()).find("Configuration valid"), std::string::npos);
}

TEST(CliContract, RejectsDirectoryAndRetiredOptions) {
    TempDir directory;
    auto reservation = Socket::ReserveTcp();
    Configure(directory.Path(), Inbound(reservation.Port()), Direct());
    for (const auto* option : {"--config", "--config-dir", "--config-file"}) {
        SCOPED_TRACE(option);
        const bool directory_argument = std::string_view(option) != "--config-file";
        const auto path = directory_argument ? directory.Path() : directory.Path() / "config.json";
        Child child({Binary().string(), option, path.string()}, directory.Path() / "cli.log", directory.Path());
        const bool supported_option = std::string_view(option) == "--config";
        EXPECT_EQ(child.Wait(5s), supported_option ? 1 : 2) << ReadFile(child.LogPath());
        const auto reason = supported_option ? "expects a file" : "Unknown option";
        EXPECT_NE(ReadFile(child.LogPath()).find(reason), std::string::npos) << ReadFile(child.LogPath());
    }
}

class PanelRuntime : public testing::TestWithParam<PanelHttpFixture::Mode> {};
TEST_P(PanelRuntime, RequestLifecycleAndListenerOwnership) {
    using Mode = PanelHttpFixture::Mode;
    const auto mode = GetParam();
    TempDir directory;
    PanelHttpFixture fixture(mode);
    fixture.WriteConfig(directory.Path());
    auto child = Start(directory.Path());
    child->WaitForServerStart();
    const bool collision = mode == Mode::Collision || mode == Mode::CollisionRace || mode == Mode::StaticCollision;
    if (collision) {
        const auto port = fixture.NodePort();
        int loser = 2;
        if (mode == Mode::StaticCollision) child->WaitForLog("server started workers=2");
        else if (mode == Mode::CollisionRace) {
            int winner = 0;
            Until([&] {
                for (const int node : {1, 2})
                    if (Events(child->LogPath(), "Panel configuration ready:", node)) { winner = node; return true; }
                return false;
            }, 12s);
            loser = winner == 1 ? 2 : 1;
        } else WaitEvent(*child, "Panel configuration ready:", 1);
        EXPECT_TRUE(Listening(port, fixture.ListenAddress()));
        fixture.ReleaseCompanion();
        WaitEvent(*child, "Panel sync unavailable: operation=pull", loser, 8s);
        const auto expected = mode == Mode::StaticCollision ?
            "tag=panel/replay-panel/2/vmess/" + std::to_string(port) + " owner=static-owner port=" + std::to_string(port) :
            "owner=replay-panel/vmess/" + std::to_string(3 - loser) + " port=" + std::to_string(port);
        Until([&] { return Logs(directory.Path() / "logs").find(expected) != std::string::npos; }, 1s);
        EXPECT_TRUE(Listening(port, fixture.ListenAddress()));
        EXPECT_EQ(child->Stop(), 0);
        EXPECT_EQ(Events(child->LogPath(), "Panel configuration ready:", loser), 0u);
        return;
    }
    if (mode == Mode::Lifecycle) {
        const auto node = fixture.NodePort(), companion = fixture.CompanionPort();
        const auto& addr = fixture.ListenAddress();
        Until([&] { return Listening(node, addr) && Listening(companion, addr); }, 12s);
        EXPECT_TRUE(fixture.WaitForConfigStatus(503));
        EXPECT_TRUE(Listening(node, addr)); EXPECT_TRUE(Listening(companion, addr));
        EXPECT_TRUE(fixture.WaitForUserRequests(2));
        EXPECT_TRUE(Listening(node, addr)); EXPECT_TRUE(Listening(companion, addr));
        EXPECT_TRUE(fixture.WaitForConfigStatus(404));
        EXPECT_TRUE(Listening(node, addr)); EXPECT_TRUE(Listening(companion, addr));
        EXPECT_TRUE(fixture.WaitForUserRequests(3));
        EXPECT_TRUE(Listening(node, addr)); EXPECT_TRUE(Listening(companion, addr));
        EXPECT_EQ(child->Stop(), 0);
        return;
    }
    ASSERT_TRUE(fixture.WaitForPost());
    if (mode == Mode::Timeout) EXPECT_TRUE(fixture.WaitForClientClose());
    if (mode == Mode::Heartbeat) {
        // 状态心跳周期固定 60s（common::kPanelStatusLogInterval，不可配置）：等第二条状态日志出现即止。
        Until([&] { return Events(child->LogPath(), "Panel status:", 1) >= 2; }, 70s);
        EXPECT_TRUE(fixture.RequestPending());
    } else std::this_thread::sleep_for(500ms);
    EXPECT_EQ(child->Stop(), 0);
    if (mode == Mode::Heartbeat) EXPECT_TRUE(fixture.WaitForClientClose());
    const auto posts = fixture.Posts();
    ASSERT_EQ(posts.size(), 1u);
    EXPECT_EQ(posts[0].address, mode == Mode::Fallback ? "127.77.0.3" : "127.77.0.2");
    EXPECT_EQ(posts[0].body, "{}");
    const auto output = ReadFile(child->LogPath());
    if (mode == Mode::Heartbeat) {
        EXPECT_TRUE(HasFixedPanelHeartbeat(output));
        EXPECT_EQ(CountPanelEvents(output, "Panel report:", 1), 0u);
    } else EXPECT_GT(CountPanelEvents(output, "Panel report:", 1,
        mode == Mode::Fallback ? "traffic=ok traffic_users=0" : "traffic=failed traffic_users=0"), 0u);
}
INSTANTIATE_TEST_SUITE_P(HttpAndController, PanelRuntime, testing::Values(
    PanelHttpFixture::Mode::Replay, PanelHttpFixture::Mode::Fallback, PanelHttpFixture::Mode::Timeout,
    PanelHttpFixture::Mode::Heartbeat, PanelHttpFixture::Mode::Lifecycle, PanelHttpFixture::Mode::Collision,
    PanelHttpFixture::Mode::CollisionRace, PanelHttpFixture::Mode::StaticCollision));

void ExpectSilentTcpProbeClose(uint16_t port, std::string_view address) {
    auto probe = Socket::Connect(port, address, 2s);
    pollfd descriptor{probe.Fd(), POLLIN, 0};
    ASSERT_GT(::poll(&descriptor, 1, 2000), 0);
    char byte = 0;
    const auto received = ::recv(probe.Fd(), &byte, 1, 0);
    EXPECT_EQ(received, 0);
}

TEST(Hysteria2TcpProbe, PanelNodeAcceptsAndClosesTcpWithoutSendingBytes) {
    TempDir directory;
    auto reservation = ReserveRuntimePort();
    const auto port = reservation.tcp.Port();
    const auto address = reservation.address;
    LoopServer panel([port](Socket socket) {
        const auto request = ReadHttp(socket);
        if (request.path.starts_with("/api/v1/server/UniProxy/config?")) {
            Reply(socket, 200, Json{{"version", 2}, {"server_port", port},
                {"server_name", "localhost"}, {"up_mbps", 100}, {"down_mbps", 100}}.dump());
        } else if (request.path.starts_with("/api/v1/server/UniProxy/user?")) {
            Reply(socket, 200, Json{{"users", Json::array({
                {{"id", 1}, {"uuid", UserId}, {"speed_limit", 0}, {"device_limit", 0}}})}}.dump());
        } else {
            Reply(socket, 200, "{}");
        }
    });
    WriteJson(directory.Path(), "config.json", {
        {"workers", 2}, {"log", {{"logDir", (directory.Path() / "logs").string()}}},
        {"panels", Json::array({{{"name", "hy2-probe"}, {"type", "V2Board"},
            {"apiHost", "http://127.0.0.1:" + std::to_string(panel.Port())}, {"key", "probe-key"},
            {"listenIp", address}, {"nodes", Json::array({{{"nodeIds", {1}}, {"nodeType", "hysteria2"},
                {"tls", {{"enabled", true}, {"selfSigned", true}}}}})}}})}});
    reservation.tcp.Close();
    reservation.udp.Close();
    auto child = Start(directory.Path());
    child->WaitForLog("Panel configuration ready: tag=panel/hy2-probe/1/hysteria2/");
    for (int i = 0; i < 4; ++i) ExpectSilentTcpProbeClose(port, address);
    EXPECT_THROW(Socket::BindUdp(port, address), std::exception);
    EXPECT_EQ(child->Stop(), 0);
    panel.Join();
    ExpectPortsReleased(port, address);
}

TEST(Hysteria2TcpProbe, PanelNodeNeverJoinsAnExternalReuseportGroup) {
    TempDir directory;
    auto reservation = ReserveRuntimePort();
    const auto port = reservation.tcp.Port();
    const auto address = reservation.address;
    LoopServer panel([port](Socket socket) {
        const auto request = ReadHttp(socket);
        if (request.path.starts_with("/api/v1/server/UniProxy/config?")) {
            Reply(socket, 200, Json{{"version", 2}, {"server_port", port},
                {"server_name", "localhost"}, {"up_mbps", 100}, {"down_mbps", 100}}.dump());
        } else if (request.path.starts_with("/api/v1/server/UniProxy/user?")) {
            Reply(socket, 200, Json{{"users", Json::array({
                {{"id", 1}, {"uuid", UserId}, {"speed_limit", 0}, {"device_limit", 0}}})}}.dump());
        } else {
            Reply(socket, 200, "{}");
        }
    });
    WriteJson(directory.Path(), "config.json", {
        {"workers", 2}, {"log", {{"logDir", (directory.Path() / "logs").string()}}},
        {"panels", Json::array({{{"name", "hy2-busy-tcp"}, {"type", "V2Board"},
            {"apiHost", "http://127.0.0.1:" + std::to_string(panel.Port())}, {"key", "probe-key"},
            {"listenIp", address}, {"nodes", Json::array({{{"nodeIds", {1}}, {"nodeType", "hysteria2"},
                {"tls", {{"enabled", true}, {"selfSigned", true}}}}})}}})}});
    // The child runs under the same UID, so a reuseport-enabled probe could
    // otherwise join this live group and increasingly steal production TCP.
    Socket external(::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    ASSERT_GE(external.Fd(), 0);
    const int enabled = 1;
    ASSERT_EQ(::setsockopt(external.Fd(), SOL_SOCKET, SO_REUSEPORT, &enabled, sizeof(enabled)), 0);
    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    endpoint.sin_port = htons(port);
    ASSERT_EQ(::inet_pton(AF_INET, address.c_str(), &endpoint.sin_addr), 1);
    reservation.tcp.Close();
    ASSERT_EQ(::bind(external.Fd(), reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)), 0);
    ASSERT_EQ(::listen(external.Fd(), 16), 0);
    reservation.udp.Close();
    auto child = Start(directory.Path());
    child->WaitForLog("Panel configuration ready: tag=panel/hy2-busy-tcp/1/hysteria2/");
    EXPECT_THROW(Socket::BindUdp(port, address), std::exception);
    Until([&] {
        return Logs(directory.Path() / "logs").find("TCP probe listener skipped") != std::string::npos;
    }, 3s);
    // The external TCP listener still owns TCP connections on this port.
    for (int i = 0; i < 8; ++i) {
        auto client = Socket::Connect(port, address, 2s);
        auto accepted = external.Accept(2s);
        client.Write("ok");
        EXPECT_EQ(accepted.ReadExact(2), "ok");
    }
    EXPECT_EQ(child->Stop(), 0);
    panel.Join();
    EXPECT_NO_THROW({ auto udp = Socket::BindUdp(port, address); });
}

TEST(Hysteria2TcpProbe, StaticHysteria2ProbesTcpWhileHysteriaV1StaysUdpOnly) {
    TempDir directory;
    auto v2 = ReserveRuntimePort();
    auto v1 = ReserveRuntimePort();
    const auto v2_port = v2.tcp.Port();
    const auto v1_port = v1.tcp.Port();
    Json config = {{"workers", 2}, {"log", {{"logDir", (directory.Path() / "logs").string()}}}};
    config["inbounds"] = Json::array({
        {{"tag", "hy2-static"}, {"protocol", "hysteria2"}, {"listen", v2.address}, {"port", v2_port},
         {"settings", {{"clients", Json::array({{{"password", "secret-v2"}}})}}},
         {"streamSettings", {{"security", "tls"}, {"tlsSettings", {{"selfSigned", true}}}}}},
        {{"tag", "hy1-static"}, {"protocol", "hysteria"}, {"listen", v1.address}, {"port", v1_port},
         {"settings", {{"clients", Json::array({{{"password", "secret-v1"}}})}}},
         {"streamSettings", {{"security", "tls"}, {"tlsSettings", {{"selfSigned", true}}}}}},
    });
    WriteJson(directory.Path(), "config.json", config);
    v2.tcp.Close();
    v2.udp.Close();
    v1.tcp.Close();
    v1.udp.Close();
    auto child = Start(directory.Path());
    child->WaitForServerStart();
    for (int i = 0; i < 4; ++i) ExpectSilentTcpProbeClose(v2_port, v2.address);
    EXPECT_FALSE(Listening(v1_port, v1.address));
    EXPECT_THROW(Socket::BindUdp(v2_port, v2.address), std::exception);
    EXPECT_THROW(Socket::BindUdp(v1_port, v1.address), std::exception);
    EXPECT_EQ(child->Stop(), 0);
    ExpectPortsReleased(v2_port, v2.address);
    ExpectPortsReleased(v1_port, v1.address);
}

TEST(Hysteria2TcpProbe, StaticProbeYieldsToRequiredPanelTcp) {
    TempDir directory;
    auto reservation = ReserveRuntimePort();
    const auto port = reservation.tcp.Port();
    std::atomic<bool> allow_panel{false};
    LoopServer panel([&](Socket socket) {
        const auto request = ReadHttp(socket);
        if (request.path.find("/config?") != std::string::npos) {
            Until([&] { return allow_panel.load(std::memory_order_relaxed); }, 5s);
            Reply(socket, 200, Json{{"server_port", port}, {"network", "tcp"}, {"tls", 0}}.dump());
        } else if (request.path.find("/user?") != std::string::npos) {
            Reply(socket, 200, Json{{"users", Json::array({{{"id", 1}, {"uuid", UserA}}})}}.dump());
        } else {
            Reply(socket, 200, "{}");
        }
    });
    LoopServer echo(EchoPeer);
    auto config = PanelConfig(directory.Path(), panel.Port(), "priority", reservation.address);
    config["panels"][0]["requestTimeout"] = 5;
    config["inbounds"] = Json::array({
        {{"tag", "hy2-static"}, {"protocol", "hysteria2"}, {"listen", reservation.address},
         {"port", port}, {"settings", {{"clients", Json::array({{{"password", "secret-v2"}}})}}},
         {"streamSettings", {{"security", "tls"}, {"tlsSettings", {{"selfSigned", true}}}}}},
    });
    WriteJson(directory.Path(), "config.json", config);
    reservation.tcp.Close();
    reservation.udp.Close();
    auto child = Start(directory.Path());
    child->WaitForServerStart();
    ExpectSilentTcpProbeClose(port, reservation.address);
    allow_panel.store(true, std::memory_order_relaxed);
    child->WaitForLog("Panel configuration ready: tag=panel/priority/1/vless/");
    for (int i = 0; i < 8; ++i)
        EXPECT_TRUE(Echo(port, echo.Port(), UserA, "127.0.0.1", reservation.address));
    EXPECT_THROW(Socket::BindUdp(port, reservation.address), std::exception);
    EXPECT_EQ(child->Stop(), 0);
}

TEST(Hysteria2TcpProbe, AutoListenOmitsAFamilyWhereQuicCouldNotBind) {
    TempDir directory;
    Socket occupied_ipv6_udp;
    try {
        occupied_ipv6_udp = Socket::BindUdp(0, "::1");
    } catch (const std::system_error& error) {
        if (error.code() == std::errc::address_family_not_supported ||
            error.code() == std::errc::address_not_available) GTEST_SKIP() << "no IPv6 loopback";
        throw;
    }
    const auto port = occupied_ipv6_udp.Port();
    auto tcp_reservation = Socket::Listen(port, "0.0.0.0");
    auto udp_reservation = Socket::BindUdp(port, "0.0.0.0");
    auto ipv6_tcp_reservation = Socket::Listen(port, "::");
    Json config = {{"workers", 2}, {"log", {{"logDir", (directory.Path() / "logs").string()}}}};
    config["inbounds"] = Json::array({
        {{"tag", "hy2-auto"}, {"protocol", "hysteria2"}, {"listen", "auto"}, {"port", port},
         {"settings", {{"clients", Json::array({{{"password", "secret-v2"}}})}}},
         {"streamSettings", {{"security", "tls"}, {"tlsSettings", {{"selfSigned", true}}}}}},
    });
    WriteJson(directory.Path(), "config.json", config);
    tcp_reservation.Close();
    udp_reservation.Close();
    ipv6_tcp_reservation.Close();
    auto child = Start(directory.Path());
    child->WaitForServerStart();
    ExpectSilentTcpProbeClose(port, "127.0.0.1");
    EXPECT_FALSE(Listening(port, "::1"));
    EXPECT_THROW(Socket::BindUdp(port, "127.0.0.1"), std::exception);
    EXPECT_EQ(child->Stop(), 0);
}
} // namespace
} // namespace cnode::e2e::config_panel
