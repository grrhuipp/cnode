#include "config_panel_common.hpp"

namespace cnode::e2e::config_panel {
namespace {
class SyncPanel {
public:
    SyncPanel(uint16_t node, uint16_t blocked) : node_(node), blocked_(blocked), server_([this](Socket socket) { Serve(socket); }) {}
    uint16_t Port() const { return server_.Port(); }
    void Join() { server_.Join(); }
    void Enter(std::string phase) { std::lock_guard lock(mutex_); phase_ = std::move(phase); }
    void WaitCycles(Child& child) {
        Until([&] {
            if (!child.Running()) throw std::runtime_error("cnode exited during panel sync");
            std::lock_guard lock(mutex_);
            return std::count_if(requests_.begin(), requests_.end(), [&](const auto& request) {
                return request.phase == phase_ && request.config;
            }) >= 3;
        }, 12s);
    }
    void WaitForRetiredDevice(Child& child) {
        Until([&] {
            if (!child.Running()) throw std::runtime_error("node exited before online report");
            std::lock_guard lock(mutex_);
            return !alive_.empty();
        }, 6s);
        std::lock_guard lock(mutex_);
        EXPECT_EQ(alive_, Json({{"1", Json::array({"127.0.0.1_1"})}}));
    }
    void WaitForValidators(Child& child, std::string_view phase,
                           std::string_view config, std::string_view user_list) {
        Until([&] {
            if (!child.Running()) throw std::runtime_error("cnode exited during panel sync");
            const auto configs = Headers(phase, true);
            const auto users = Headers(phase, false);
            return !configs.empty() && configs.back() == config &&
                !users.empty() && users.back() == user_list;
        }, 12s);
    }
    std::vector<std::string> Headers(std::string_view phase, bool config) {
        std::lock_guard lock(mutex_);
        std::vector<std::string> result;
        for (const auto& request : requests_)
            if (request.phase == phase && request.config == config) result.push_back(request.etag);
        return result;
    }
private:
    void Serve(Socket& socket) {
        const auto request = ReadHttp(socket);
        if (request.method != "GET") {
            if (request.path.find("/alive?") != std::string::npos) {
                std::lock_guard lock(mutex_);
                alive_ = Json::parse(request.body);
            }
            Reply(socket, 200, R"({"data":true})");
            return;
        }
        const bool config = request.path.find("/config?") != std::string::npos;
        const auto found = request.headers.find("if-none-match");
        const std::string etag = found == request.headers.end() ? "" : found->second;
        std::string phase;
        {
            std::lock_guard lock(mutex_);
            if (config) pull_phase_ = phase_;
            phase = pull_phase_;
            requests_.push_back({phase, config, etag});
        }
        if (config) {
            if (phase == "config404" || phase == "config503") {
                Reply(socket, phase == "config404" ? 404 : 503, R"({"message":"panel unavailable"})"); return;
            }
            if (phase == "config-invalid") { Reply(socket, 200, R"({"message":"not a node configuration"})", "invalid-config"); return; }
            if (phase == "invalid-candidate") {
                Reply(socket, 200, Json({{"server_port", node_}, {"network", "invalid-transport"}, {"tls", 0},
                    {"base_config", {{"pull_interval", 1}, {"push_interval", 3600}}}}).dump(), "invalid-candidate-config"); return;
            }
            const auto port = phase == "rejected-update" ? blocked_ : node_;
            const bool upgrade = phase == "same-endpoint-upgrade";
            const auto validator = phase == "config-updated-user500" ? "uncommitted-rules"
                : upgrade ? "config-upgrade" : "config-" + std::to_string(port);
            Json routes = Json::array();
            if (phase == "rejected-update") {
                routes.push_back({{"action", "block"}, {"match", {R"(127\.0\.0\.2)"}}});
            } else if (phase == "config-updated-user500") {
                routes.push_back({{"action", "block"}, {"match", {R"(127\.0\.0\.1)"}}});
            }
            if (etag == validator) Reply(socket, 304, "");
            else Reply(socket, 200, Json({{"server_port", std::to_string(port)},
                {"network", upgrade ? "httpupgrade" : "TCP"}, {"tls", "0"},
                {"routes", routes}, {"networkSettings", upgrade
                    ? Json{{"path", "/new"}} : Json::array()},
                {"base_config", {{"pull_interval", "1"},
                                 {"push_interval", phase == "rejected-update" ? "1" : "3600"}}}}).dump(), validator);
            return;
        }
        if (phase == "user404" || phase == "user500" || phase == "config-updated-user500") {
            Reply(socket, phase == "user404" ? 404 : 500, R"({"message":"panel unavailable"})"); return;
        }
        if (phase == "user-timeout") {
            std::this_thread::sleep_for(1300ms);
            // The product intentionally cancels this timed-out HTTP request.
            try { Reply(socket, 200, R"({"users":[]})", "invalid-timeout"); } catch (const std::exception&) {}
            return;
        }
        if (phase == "user-http-malformed") {
            socket.Write("HTTP/1.1 200 OK\r\nETag: invalid-framing\r\n"
                         "Transfer-Encoding: chunked\r\nContent-Length: 12\r\n\r\n"
                         "c\r\n{\"users\":[]}\r\n0\r\n\r\n");
            return;
        }
        if (phase == "user-http-oversized") {
            socket.Write("HTTP/1.1 200 OK\r\nETag: invalid-budget\r\n"
                         "Content-Length: 67108865\r\n\r\n");
            return;
        }
        if (phase == "user-http-truncated") {
            socket.Write("HTTP/1.1 200 OK\r\nETag: invalid-truncated\r\n"
                         "Content-Length: 100\r\n\r\n{\"users\":[]}");
            return;
        }
        if (phase == "user-json") { Reply(socket, 200, R"({"users":)", "invalid-json"); return; }
        if (phase == "user-schema") { Reply(socket, 200, R"({"message":"not a user list"})", "invalid-schema"); return; }
        if (phase == "user-credentials") {
            Reply(socket, 200, Json({{"users", Json::array({{{"id", 1}, {"uuid", std::string(100, 'x')}}})}}).dump(), "invalid-credentials"); return;
        }
        if (phase == "unexpected304") { Reply(socket, 304, ""); return; }
        std::string version = "v1";
        std::string_view user = UserA;
        if (phase == "rejected-update" || phase == "invalid-candidate" ||
            phase == "recovered" || phase == "same-endpoint-upgrade") {
            version = "v2"; user = UserB;
        }
        else if (phase == "restored") { version = "v4"; user = UserB; }
        else if (phase == "empty") version = "empty";
        const auto validator = phase == "no-etag" ? "" : "users-" + version;
        if (!validator.empty() && etag == validator) Reply(socket, 304, "");
        else {
            const auto users = phase == "empty" ? Json::array() : Json::array({{{"id", "1"}, {"uuid", user},
                {"speed_limit", nullptr}, {"device_limit", "0"}}});
            const auto body = Json({{"users", users}}).dump();
            if (phase == "recovered") {
                const auto length = std::to_string(body.size());
                socket.Write("HTTP/1.1 103 Early Hints\r\nLink: </schema>; rel=preload\r\n\r\n"
                             "HTTP/1.1 200 OK\r\nETag: " + validator + "\r\nContent-Length: " +
                             length + ", " + length + "\r\nContent-Length: " + length +
                             "\r\nConnection: close\r\n\r\n" + body);
            } else {
                Reply(socket, 200, body, validator);
            }
        }
    }
    struct Request { std::string phase; bool config; std::string etag; };
    uint16_t node_, blocked_;
    std::mutex mutex_;
    std::string phase_ = "ready", pull_phase_ = "ready";
    Json alive_;
    std::vector<Request> requests_;
    LoopServer server_;
};
void CheckUsers(uint16_t node, uint16_t target, const std::vector<std::string_view>& accepted,
                const std::vector<std::string_view>& rejected) {
    for (int attempt = 0; attempt < 4; ++attempt) {
        for (const auto user : accepted) EXPECT_TRUE(Echo(node, target, user)) << user;
        for (const auto user : rejected) EXPECT_FALSE(Echo(node, target, user)) << user;
    }
}
TEST(PanelUserSync, FailuresPreserveCommittedUsersAndValidatorsThenRevokeAndRecover) {
    TempDir directory;
    auto blocked = Socket::Listen();
    auto reservation = Socket::ReserveTcp();
    const auto node = reservation.Port();
    LoopServer echo(EchoPeer);
    SyncPanel panel(node, blocked.Port());
    WriteJson(directory.Path(), "config.json", PanelConfig(directory.Path(), panel.Port(), "user-sync"));
    auto child = Start(directory.Path());
    child->WaitForServerStart();
    panel.WaitCycles(*child);
    CheckUsers(node, echo.Port(), {UserA}, {UserB});
    const auto ready = panel.Headers("ready", false);
    ASSERT_GE(ready.size(), 2u);
    EXPECT_TRUE(ready[0].empty());
    EXPECT_EQ(ready[1], "users-v1");
    for (const auto phase : {"config404", "config503", "config-invalid", "user404", "user500", "user-timeout",
             "user-http-malformed", "user-http-oversized", "user-http-truncated",
             "user-json", "user-schema", "user-credentials", "unchanged", "invalid-candidate",
             "config-updated-user500", "rejected-update"}) {
        SCOPED_TRACE(phase);
        panel.Enter(phase);
        panel.WaitCycles(*child);
        CheckUsers(node, echo.Port(), {UserA}, {UserB});
        const auto configs = panel.Headers(phase, true);
        EXPECT_FALSE(configs.empty());
        for (const auto& etag : configs) EXPECT_EQ(etag, "config-" + std::to_string(node));
        if (!std::string_view(phase).starts_with("config") ||
            std::string_view(phase) == "config-updated-user500") {
            const auto users = panel.Headers(phase, false);
            EXPECT_FALSE(users.empty());
            for (const auto& etag : users) EXPECT_EQ(etag, "users-v1");
        }
    }
    struct Transition { const char* phase; std::vector<std::string_view> accepted, rejected; const char* previous; };
    const std::vector<Transition> transitions = {
        {"recovered", {UserB}, {UserA}, "users-v1"}, {"no-etag", {UserA}, {UserB}, "users-v2"},
        {"unexpected304", {UserA}, {UserB}, ""}, {"empty", {}, {UserA, UserB}, ""},
        {"restored", {UserB}, {UserA}, "users-empty"}};
    for (const auto& transition : transitions) {
        SCOPED_TRACE(transition.phase);
        panel.Enter(transition.phase);
        panel.WaitCycles(*child);
        CheckUsers(node, echo.Port(), transition.accepted, transition.rejected);
        const auto headers = panel.Headers(transition.phase, false);
        ASSERT_FALSE(headers.empty());
        EXPECT_EQ(headers.front(), transition.previous);
    }
    EXPECT_EQ(child->Stop(), 0);
    panel.Join();
    echo.Join();
}

TEST(PanelUserSync, FailedThenSuccessfulRolloverDoesNotInterruptAnAdmittedRelay) {
    TempDir directory;
    auto current = Socket::ReserveTcp();
    auto blocked = Socket::Listen();
    const auto node = current.Port(), replacement = blocked.Port();
    auto persistent = Socket::Listen();
    PeerThread relay([&] {
        auto peer = persistent.Accept(6s);
        for (int i = 0; i < 3; ++i) {
            const auto bytes = peer.ReadExact(Payload.size(), 12s);
            EXPECT_EQ(bytes, Payload);
            peer.Write(bytes);
        }
    });
    LoopServer echo(EchoPeer, "0.0.0.0");
    SyncPanel panel(node, replacement);
    WriteJson(directory.Path(), "config.json", PanelConfig(directory.Path(), panel.Port(), "rollover"));
    current.Close();
    auto child = Start(directory.Path());
    child->WaitForLog("Panel configuration ready: tag=panel/rollover/1/vless/");

    auto link = Socket::Connect(node);
    link.Write(VlessRequest(persistent.Port(), Payload, 1, "127.0.0.1", UserA));
    EXPECT_EQ(link.ReadExact(Payload.size() + 2, 3s), std::string("\0\0", 2) + std::string(Payload));

    panel.Enter("rejected-update");
    panel.WaitCycles(*child);
    const auto configs = panel.Headers("rejected-update", true);
    ASSERT_GE(configs.size(), 3u);
    for (const auto& validator : configs) EXPECT_EQ(validator, "config-" + std::to_string(node));
    const auto users = panel.Headers("rejected-update", false);
    ASSERT_GE(users.size(), 2u);
    for (const auto& validator : users) EXPECT_EQ(validator, "users-v1");
    EXPECT_TRUE(Echo(node, echo.Port(), UserA, "127.0.0.2"));
    EXPECT_FALSE(Echo(node, echo.Port(), UserB));
    link.Write(Payload);
    EXPECT_EQ(link.ReadExact(Payload.size(), 3s), Payload);

    blocked.Close();
    panel.WaitForValidators(*child, "rejected-update",
        "config-" + std::to_string(replacement), "users-v2");
    EXPECT_FALSE(Listening(node));
    // No authenticated user has connected to the new port yet.
    panel.WaitForRetiredDevice(*child);
    EXPECT_TRUE(Echo(replacement, echo.Port(), UserB));
    EXPECT_FALSE(Echo(replacement, echo.Port(), UserA));
    EXPECT_FALSE(Echo(replacement, echo.Port(), UserB, "127.0.0.2"));
    link.Write(Payload);
    EXPECT_EQ(link.ReadExact(Payload.size(), 3s), Payload);
    link.Close();
    relay.Join();
    EXPECT_EQ(child->Stop(), 0);
    panel.Join();
    echo.Join();
}

TEST(PanelUserSync, SameEndpointSwitchesTransportForNewConnectionsOnly) {
    TempDir directory;
    auto current = Socket::ReserveTcp();
    const auto node = current.Port();
    auto persistent = Socket::Listen();
    PeerThread relay([&] {
        auto peer = persistent.Accept(6s);
        for (int i = 0; i < 2; ++i) {
            const auto bytes = peer.ReadExact(Payload.size(), 10s);
            EXPECT_EQ(bytes, Payload);
            peer.Write(bytes);
        }
    });
    LoopServer echo(EchoPeer);
    SyncPanel panel(node, 0);
    WriteJson(directory.Path(), "config.json", PanelConfig(directory.Path(), panel.Port(), "same-endpoint"));
    current.Close();
    auto child = Start(directory.Path());
    child->WaitForLog("Panel configuration ready: tag=panel/same-endpoint/1/vless/");
    auto link = Socket::Connect(node);
    link.Write(VlessRequest(persistent.Port(), Payload, 1, "127.0.0.1", UserA));
    EXPECT_EQ(link.ReadExact(Payload.size() + 2, 3s), std::string("\0\0", 2) + std::string(Payload));

    panel.Enter("same-endpoint-upgrade");
    panel.WaitForValidators(*child, "same-endpoint-upgrade", "config-upgrade", "users-v2");
    auto upgraded = Socket::Connect(node);
    upgraded.Write("GET /new HTTP/1.1\r\nHost: localhost\r\n"
                   "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
                   + VlessRequest(echo.Port(), Payload, 1, "127.0.0.1", UserB));
    std::string response;
    while (!response.ends_with("\r\n\r\n")) {
        ASSERT_LT(response.size(), 1024u);
        response += upgraded.ReadExact(1, 1s);
    }
    EXPECT_TRUE(response.starts_with("HTTP/1.1 101 "));
    EXPECT_EQ(upgraded.ReadExact(Payload.size() + 2, 3s),
        std::string("\0\0", 2) + std::string(Payload));

    link.Write(Payload);
    EXPECT_EQ(link.ReadExact(Payload.size(), 3s), Payload);
    link.Close();
    relay.Join();
    EXPECT_EQ(child->Stop(), 0);
    panel.Join();
    echo.Join();
}
} // namespace
} // namespace cnode::e2e::config_panel
