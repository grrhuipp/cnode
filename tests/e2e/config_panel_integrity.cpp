#include "config_panel_common.hpp"

namespace cnode::e2e::config_panel {
namespace {
class IntegrityPanel {
public:
    explicit IntegrityPanel(uint16_t node) : node_(node), server_([this](Socket socket) { Serve(socket); }) {}
    uint16_t Port() const { return server_.Port(); }
    void Join() { server_.Join(); }
    void Mode(std::string mode) { std::lock_guard lock(mutex_); mode_ = std::move(mode); }
    void Rules(std::string rules) { std::lock_guard lock(mutex_); rules_ = std::move(rules); }
    void PushInterval(unsigned interval) { std::lock_guard lock(mutex_); push_interval_ = interval; }
    size_t Posts(bool nonempty = false) {
        std::lock_guard lock(mutex_);
        return nonempty ? std::count_if(posts_.begin(), posts_.end(), [](const Json& post) { return !post.empty(); }) : posts_.size();
    }
    std::vector<std::pair<std::string, std::string>> Gets() { std::lock_guard lock(mutex_); return gets_; }
    void EmptyCycles(Child& child) {
        // Pull and push are both due every second. A POST alone does not mean
        // the concurrent user-list request has finished before SIGTERM.
        child.WaitForLog("Panel configuration ready:");
        size_t posts, users;
        {
            std::lock_guard lock(mutex_);
            posts = posts_.size() + 2;
            users = user_responses_ + 2;
        }
        Until([&] {
            if (!child.Running()) throw std::runtime_error("panel child exited");
            std::lock_guard lock(mutex_);
            return posts_.size() >= posts && user_responses_ >= users;
        }, 12s);
    }
private:
    void Serve(Socket& socket) {
        const auto request = ReadHttp(socket);
        if (request.method == "GET") {
            if (request.path.find("/config?") == std::string::npos) {
                Reply(socket, 200, Json({{"users", Json::array({{{"id", 1}, {"uuid", UserA}}})}}).dump(), "users");
                std::lock_guard lock(mutex_);
                ++user_responses_;
                return;
            }
            std::string phase;
            unsigned interval;
            {
                std::lock_guard lock(mutex_);
                phase = rules_; interval = push_interval_;
                const auto validator = request.headers.find("if-none-match");
                gets_.emplace_back(phase, validator == request.headers.end() ? "" : validator->second);
            }
            Json routes = Json::array();
            if (phase == "blocked") routes.push_back({{"action", "block"}, {"match", {R"(127\.0\.0\.1)"}}});
            if (phase == "invalid") {
                routes.push_back({{"action", "block"}, {"match", {R"(127\.0\.0\.2)"}}});
                routes.push_back({{"action", "block"}, {"match", {"["}}});
            }
            Reply(socket, 200, Json({{"server_port", node_}, {"network", "tcp"}, {"tls", 0}, {"routes", routes},
                {"base_config", {{"pull_interval", 1}, {"push_interval", interval}}}}).dump(), "rules-" + phase);
            return;
        }
        if (request.path.find("/push?") == std::string::npos) { Reply(socket, 200, R"({"data":true})"); return; }
        auto data = Json::parse(request.body);
        std::string mode;
        { std::lock_guard lock(mutex_); mode = mode_; }
        if (mode == "shutdown" && !data.empty()) {
            {
                std::lock_guard lock(mutex_);
                posts_.push_back(std::move(data));
            }
            EXPECT_TRUE(ReadClosed(socket, 5s));
            return;
        }
        if (data.empty() || mode == "ok") Reply(socket, 200, R"({"data":true})");
        else if (mode == "non2xx") Reply(socket, 503, R"({"message":"partial application is possible"})");
        else if (mode == "truncated") socket.Write("HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{");
        // lost: accept the full request and close without any response.
        std::lock_guard lock(mutex_);
        posts_.push_back(std::move(data));
    }
    uint16_t node_;
    std::mutex mutex_;
    std::string mode_ = "ok", rules_ = "none";
    unsigned push_interval_ = 1;
    size_t user_responses_ = 0;
    std::vector<Json> posts_;
    std::vector<std::pair<std::string, std::string>> gets_;
    LoopServer server_;
};
void WaitEcho(Child& child, uint16_t node, uint16_t echo, std::string_view host = "127.0.0.1",
              std::string_view inbound_address = "127.0.0.1") {
    Until([&] {
        if (!child.Running()) throw std::runtime_error("panel child exited");
        try { return Echo(node, echo, UserA, host, inbound_address); }
        catch (const std::system_error& error) {
            if (error.code() == std::errc::connection_refused) return false;
            throw;
        }
    }, 12s);
}
class AccountingFault : public testing::TestWithParam<std::string> {};
TEST_P(AccountingFault, DropsFailedPushWithoutRetryOrLocalState) {
    const auto mode = GetParam();
    TempDir directory;
    auto reservation = ReserveRuntimePort();
    const auto node = reservation.tcp.Port();
    LoopServer echo(EchoPeer, "0.0.0.0");
    IntegrityPanel panel(node);
    panel.Mode(mode);
    auto config = PanelConfig(directory.Path(), panel.Port(), "integrity", reservation.address);
    if (mode == "shutdown") config["panels"][0]["requestTimeout"] = 10;
    WriteJson(directory.Path(), "config.json", config);
    reservation.tcp.Close();
    reservation.udp.Close();
    auto child = Start(directory.Path());
    child->WaitForServerStart();
    WaitEcho(*child, node, echo.Port(), "127.0.0.1", reservation.address);
    Until([&] { return panel.Posts(true) != 0; }, 12s);
    if (mode == "shutdown") {
        panel.Mode("ok");
        EXPECT_EQ(child->Stop(5s), 0);
        panel.Join();
        EXPECT_EQ(panel.Posts(true), 1u) << "final collection replayed a cancelled POST";
        EXPECT_NE(ReadFile(child->LogPath()).find("Traffic dropped"), std::string::npos);
        echo.Join();
        return;
    }
    child->WaitForLog("Traffic dropped");
    // The panel recovers: the failed additive push must still never be resent.
    panel.Mode("ok");
    const auto count = panel.Posts(true);
    panel.EmptyCycles(*child);
    EXPECT_EQ(panel.Posts(true), count) << "failed additive push was retried";
    EXPECT_EQ(child->Stop(), 0);
    EXPECT_EQ(panel.Posts(true), count) << "shutdown resent dropped traffic";
    EXPECT_FALSE(std::filesystem::exists(directory.Path() / "traffic-journal"));
    panel.Join();
    echo.Join();
}
INSTANTIATE_TEST_SUITE_P(HttpFailure, AccountingFault, testing::Values("non2xx", "truncated", "lost", "shutdown"));

TEST(PanelIntegrity, GracefulShutdownReportsUnsampledCountersOnce) {
    TempDir directory;
    auto reservation = ReserveRuntimePort();
    const auto node = reservation.tcp.Port();
    LoopServer echo(EchoPeer);
    IntegrityPanel panel(node);
    panel.PushInterval(3600);
    WriteJson(directory.Path(), "config.json",
        PanelConfig(directory.Path(), panel.Port(), "integrity", reservation.address));
    reservation.tcp.Close();
    reservation.udp.Close();
    auto child = Start(directory.Path());
    child->WaitForServerStart();
    WaitEcho(*child, node, echo.Port(), "127.0.0.1", reservation.address);
    EXPECT_EQ(panel.Posts(true), 0u);
    EXPECT_EQ(child->Stop(), 0);
    EXPECT_EQ(panel.Posts(true), 1u) << "graceful shutdown must report the final deltas";
    EXPECT_FALSE(std::filesystem::exists(directory.Path() / "traffic-journal"));
    panel.PushInterval(1);
    child = Start(directory.Path());
    child->WaitForServerStart();
    panel.EmptyCycles(*child);
    EXPECT_EQ(panel.Posts(true), 1u) << "restart resent reported traffic";
    EXPECT_EQ(child->Stop(), 0);
    panel.Join();
    echo.Join();
}

TEST(PanelIntegrity, InvalidRuleCandidateNeverAdmitsOrPartiallyReplacesCommittedRules) {
    TempDir directory;
    auto reservation = ReserveRuntimePort();
    const auto node = reservation.tcp.Port();
    LoopServer echo(EchoPeer, "0.0.0.0");
    IntegrityPanel panel(node);
    panel.Rules("invalid");
    WriteJson(directory.Path(), "config.json",
        PanelConfig(directory.Path(), panel.Port(), "integrity", reservation.address));
    reservation.tcp.Close();
    reservation.udp.Close();
    auto child = Start(directory.Path());
    child->WaitForServerStart();
    // A rejected initial candidate cannot publish its one-second pull interval;
    // without committed state the controller retains the 60-second default.
    // Wait for completed rejection, not three requests or an arbitrary sleep.
    Until([&] {
        if (!child->Running()) throw std::runtime_error("panel child exited");
        return ReadFile(child->LogPath()).find(
            "Panel sync unavailable: operation=pull reason=Invalid block route detect rule 1 (match 0):") !=
            std::string::npos;
    }, 12s);
    const auto initial_requests = panel.Gets();
    ASSERT_FALSE(initial_requests.empty());
    for (const auto& [phase, validator] : initial_requests) {
        EXPECT_EQ(phase, "invalid");
        EXPECT_TRUE(validator.empty()) << "invalid initial rules committed a validator";
    }
    SCOPED_TRACE("default loopback port remains owned by this fixture, not the child");
    EXPECT_TRUE(Listening(node)) << "the unrelated default-address listener must remain live";
    EXPECT_FALSE(Listening(node, reservation.address)) << "invalid initial rules admitted a listener";
    EXPECT_EQ(child->Stop(), 0);
    panel.Rules("blocked");
    child = Start(directory.Path(), "committed.log");
    child->WaitForServerStart();
    WaitEcho(*child, node, echo.Port(), "127.0.0.2", reservation.address);
    EXPECT_FALSE(Echo(node, echo.Port(), UserA, "127.0.0.1", reservation.address));
    const auto baseline = panel.Gets().size();
    panel.Rules("invalid");
    Until([&] { return panel.Gets().size() >= baseline + 3; }, 12s);
    EXPECT_FALSE(Echo(node, echo.Port(), UserA, "127.0.0.1", reservation.address));
    EXPECT_TRUE(Echo(node, echo.Port(), UserA, "127.0.0.2", reservation.address));
    const auto requests = panel.Gets();
    size_t invalid = 0;
    for (size_t i = baseline; i < requests.size(); ++i)
        if (requests[i].first == "invalid") { ++invalid; EXPECT_EQ(requests[i].second, "rules-blocked"); }
    EXPECT_GT(invalid, 0u);
    panel.Rules("none");
    WaitEcho(*child, node, echo.Port(), "127.0.0.1", reservation.address);
    EXPECT_TRUE(Echo(node, echo.Port(), UserA, "127.0.0.2", reservation.address))
        << "valid recovery retained a prefix from the invalid candidate";
    EXPECT_EQ(child->Stop(), 0);
    EXPECT_FALSE(Listening(node, reservation.address));
    EXPECT_TRUE(Listening(node));
    panel.Join();
    echo.Join();
}
enum class ReportBody { Json, Text, Boundary };
class ReportErrorLog : public testing::TestWithParam<ReportBody> {};

TEST_P(ReportErrorLog, PrintsBoundedResponseDetailsWithoutLeakingTheRequestKey) {
    TempDir directory;
    auto reservation = ReserveRuntimePort();
    const auto node = reservation.tcp.Port();
    const auto mode = GetParam();
    LoopServer echo([](Socket socket) {
        const auto bytes = socket.ReadExact(Payload.size(), 3s);
        socket.Write(bytes);
        EXPECT_TRUE(socket.Read(1, 10s).empty());
    });
    LoopServer panel([&](Socket socket) {
        const auto request = ReadHttp(socket);
        if (request.method == "GET") {
            if (request.path.find("/config?") != std::string::npos) {
                Reply(socket, 200, Json({{"server_port", node}, {"network", "tcp"}, {"tls", 0},
                    {"base_config", {{"pull_interval", 1}, {"push_interval", 1}}}}).dump());
            } else {
                Reply(socket, 200, Json({{"users", Json::array({{{"id", 1}, {"uuid", UserA}}})}}).dump());
            }
            return;
        }
        const bool traffic = request.path.find("/push?") != std::string::npos;
        const std::string marker = traffic ? "TRAFFIC_RESPONSE_DETAIL" : "ONLINE_RESPONSE_DETAIL";
        const auto& key = request.headers.at("x-api-key");
        std::string body;
        if (mode == ReportBody::Json) {
            body = Json({{"message", marker}, {"token", key}}).dump();
        } else if (mode == ReportBody::Text) {
            body = marker + "\r\nFORGED_RECORD";
            body.push_back('\x1b');
            body += "[31m token=" + key + std::string(1024, 'x') + "OUTSIDE_PREVIEW";
        } else {
            body = marker;
            body.append(247 - body.size(), 'x');
            body += key + std::string(1024, 'x') + "OUTSIDE_PREVIEW";
        }
        Reply(socket, traffic ? 503 : 401, body);
    });
    WriteJson(directory.Path(), "config.json",
        PanelConfig(directory.Path(), panel.Port(), "report-errors", reservation.address));
    reservation.tcp.Close();
    reservation.udp.Close();
    auto child = Start(directory.Path());
    child->WaitForServerStart();
    WaitEcho(*child, node, echo.Port(), "127.0.0.1", reservation.address);
    auto link = Socket::Connect(node, reservation.address, 1s);
    link.Write("PROXY TCP4 192.0.2.7 " + reservation.address + " 12345 " + std::to_string(node) + "\r\n" +
               VlessRequest(echo.Port(), Payload, 1, "127.0.0.1", UserA));
    EXPECT_EQ(link.ReadExact(Payload.size() + 2, 3s), std::string("\0\0", 2) + std::string(Payload));
    child->WaitForLog("ONLINE_RESPONSE_DETAIL");
    link.Close();
    EXPECT_EQ(child->Stop(), 0);
    panel.Join();
    echo.Join();

    const auto logs = Logs(directory.Path());
    for (const auto marker : {"TRAFFIC_RESPONSE_DETAIL", "ONLINE_RESPONSE_DETAIL"}) {
        const auto offset = logs.find(marker);
        ASSERT_NE(offset, std::string::npos);
        const auto end = logs.find('\n', offset);
        EXPECT_LT(logs.substr(offset, end - offset).size(), 1024u);
    }
    EXPECT_EQ(logs.find("fixture-secret-must-not-persist"), std::string::npos);
    EXPECT_EQ(logs.find("OUTSIDE_PREVIEW"), std::string::npos);
    EXPECT_EQ(logs.find("\nFORGED_RECORD"), std::string::npos);
}

INSTANTIATE_TEST_SUITE_P(ResponseForms, ReportErrorLog,
    testing::Values(ReportBody::Json, ReportBody::Text, ReportBody::Boundary));

} // namespace
} // namespace cnode::e2e::config_panel
