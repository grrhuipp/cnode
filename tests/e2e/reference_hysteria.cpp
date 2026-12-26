#include "reference_support.hpp"
#include "config_panel_common.hpp"
#include <openssl/rand.h>
#include <csignal>
#include <iostream>

namespace cnode::e2e::reference {
namespace {
using Clock = std::chrono::steady_clock;
// RFC 9000 §10.1: an endpoint drops a connection once it stays silent for the smaller of the
// two advertised max_idle_timeout values. The daemon advertises timeouts.connIdle, set here
// below both reference clients' defaults (Hysteria 1: 20 s, Hysteria 2: 30 s).
constexpr std::chrono::seconds QuicIdleTimeout = 15s;
// How long traffic on a live connection may legitimately take. Loss is repaired on a probe
// timeout that starts from the measured RTT and doubles on every expiry (RFC 9002 §6.2.1); a
// scheduling stall of any process on the path inflates that RTT, so only the idle timeout
// bounds recovery. The margin lets the resulting stream close reach the fixture first.
constexpr Milliseconds LivenessBound = QuicIdleTimeout + 5s;
std::string Random(size_t count) {
    std::string result(count, '\0');
    Require(RAND_bytes(reinterpret_cast<unsigned char*>(result.data()), count) == 1, "RAND_bytes failed");
    return result;
}
std::string ReceiveDatagram(int fd, sockaddr_in& peer) {
    std::array<char, 65536> bytes{}; socklen_t size = sizeof(peer);
    const auto count = recvfrom(fd, bytes.data(), bytes.size(), MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&peer), &size);
    if (count < 0 && (errno == EAGAIN || errno == EINTR)) return {};
    Require(count >= 0, "UDP receive failed");
    return {bytes.data(), static_cast<size_t>(count)};
}
void SendDatagram(int fd, std::string_view data, const sockaddr_in& peer) {
    Require(sendto(fd, data.data(), data.size(), 0, reinterpret_cast<const sockaddr*>(&peer), sizeof(peer)) ==
        static_cast<ssize_t>(data.size()), "UDP send failed");
}
class UdpTarget {
public:
    UdpTarget() : socket_(Socket::BindUdp()), thread_([this] {
        while (!stop_) {
            pollfd fd{socket_.Fd(), POLLIN, 0};
            if (poll(&fd, 1, 50) <= 0) continue;
            sockaddr_in peer{}; auto data = ReceiveDatagram(socket_.Fd(), peer);
            if (data.empty()) continue;
            { std::lock_guard lock(mutex_); peers_.insert({peer.sin_addr.s_addr, peer.sin_port}); }
            data.append(reinterpret_cast<const char*>(&peer.sin_addr), 4);
            data.append(reinterpret_cast<const char*>(&peer.sin_port), 2);
            SendDatagram(socket_.Fd(), data, peer);
        }
    }) {}
    ~UdpTarget() { stop_ = true; }
    uint16_t Port() const { return socket_.Port(); }
    size_t Count() const { std::lock_guard lock(mutex_); return peers_.size(); }
    void Join() { stop_ = true; thread_.Join(); }
private:
    Socket socket_;
    std::atomic<bool> stop_{false};
    mutable std::mutex mutex_;
    std::set<std::pair<uint32_t, uint16_t>> peers_;
    PeerThread thread_;
};
class NatRelay {
public:
    explicit NatRelay(uint16_t server_port) : front_(BindRelaySocket()), server_port_(server_port) {
        paths_.push_back(BindRelaySocket());
        thread_ = std::make_unique<PeerThread>([this] {
            while (!stop_) {
                std::vector<pollfd> fds{{front_.Fd(), POLLIN, 0}};
                { std::lock_guard lock(mutex_); for (const auto& path : paths_) fds.push_back({path.Fd(), POLLIN, 0}); }
                if (poll(fds.data(), fds.size(), 30) <= 0) continue;
                for (size_t index = 0; index < fds.size(); ++index) {
                    if (!(fds[index].revents & POLLIN)) continue;
                    sockaddr_in peer{}; auto packet = ReceiveDatagram(fds[index].fd, peer);
                    if (packet.empty()) continue;
                    std::lock_guard lock(mutex_);
                    if (index == 0) {
                        client_ = peer; have_client_ = true;
                        if (!(static_cast<unsigned char>(packet[0]) & 0x80) && packet.size() >= 19) cid_ = packet.substr(1, 18);
                        paths_[active_].SendTo(packet, server_port_);
                    } else if (ntohs(peer.sin_port) == server_port_ && have_client_) {
                        if (index - 1 == blocked_) { blocked_response_ = true; continue; }
                        SendDatagram(front_.Fd(), packet, client_);
                    }
                }
            }
        });
    }
    ~NatRelay() { stop_ = true; }
    uint16_t Port() const { return front_.Port(); }
    size_t Active() const { std::lock_guard lock(mutex_); return active_; }
    size_t Add() { std::lock_guard lock(mutex_); paths_.push_back(BindRelaySocket()); return paths_.size() - 1; }
    uint16_t Switch(size_t index) { std::lock_guard lock(mutex_); active_ = index; return paths_.at(index).Port(); }
    uint16_t PathPort(size_t index) const { std::lock_guard lock(mutex_); return paths_.at(index).Port(); }
    std::string Cid() const { std::lock_guard lock(mutex_); return cid_; }
    void Forge(size_t index) {
        std::lock_guard lock(mutex_); Require(cid_.size() == 18, "no short-header QUIC CID observed");
        paths_.at(index).SendTo(std::string(1, '\x40') + cid_ + Random(80), server_port_);
    }
    void Block(size_t index) { std::lock_guard lock(mutex_); blocked_ = index; blocked_response_ = false; }
    bool BlockedResponse() const { return blocked_response_; }
    void Join() { stop_ = true; thread_->Join(); }
private:
    // The relay stands in for a NAT, not for a lossy link. One exchange round bursts more
    // datagrams per direction than a default SO_RCVBUF holds, so a relay thread waiting for
    // the CPU would itself drop the tail of a flight. The kernel clamps the request to rmem_max.
    static Socket BindRelaySocket() {
        auto socket = Socket::BindUdp();
        const int bytes = 4 << 20;
        Require(::setsockopt(socket.Fd(), SOL_SOCKET, SO_RCVBUF, &bytes, sizeof(bytes)) == 0, "relay receive buffer");
        return socket;
    }
    Socket front_;
    uint16_t server_port_;
    std::atomic<bool> stop_{false}, blocked_response_{false};
    mutable std::mutex mutex_;
    std::vector<Socket> paths_;
    size_t active_ = 0, blocked_ = static_cast<size_t>(-1);
    sockaddr_in client_{};
    bool have_client_ = false;
    std::string cid_;
    // Destroy/join before the state used by the worker is destroyed.
    std::unique_ptr<PeerThread> thread_;
};
class ControlStream {
public:
    explicit ControlStream(Socket socket) : socket_(std::move(socket)), thread_([this] {
        while (!stop_) {
            const auto payload = "independent-session:" + BigEndian(rounds_, 8) + Random(1024);
            const auto started = Clock::now(); socket_.Write(payload, LivenessBound);
            Require(socket_.ReadExact(payload.size(), LivenessBound) == payload, "independent session corrupted");
            Require(Clock::now() - started < LivenessBound, "independent session stalled");
            ++rounds_; std::this_thread::sleep_for(10ms);
        }
    }) {}
    ~ControlStream() { stop_ = true; }
    size_t Rounds() const { return rounds_; }
    void Join() { stop_ = true; thread_.Join(); }
private:
    Socket socket_;
    std::atomic<bool> stop_{false};
    std::atomic<size_t> rounds_{0};
    PeerThread thread_;
};
struct Commit { int worker; uint16_t port; std::string evidence; };
std::vector<Commit> Commits(const std::string& logs) {
    const std::regex pattern("QUIC path (?:validated|updated) worker=(\\d+) remote=[^\\n]*?:(\\d+) path_evidence=(challenge|reused)");
    std::vector<Commit> result;
    for (auto it = std::sregex_iterator(logs.begin(), logs.end(), pattern); it != std::sregex_iterator(); ++it)
        result.push_back({std::stoi((*it)[1]), static_cast<uint16_t>(std::stoi((*it)[2])), (*it)[3]});
    return result;
}
std::vector<std::pair<int, uint16_t>> Rejections(const std::string& logs) {
    const std::regex pattern("QUIC path packet rejected receiving_worker=(\\d+) remote=[^\\n]*?:(\\d+) reason=no-path-evidence");
    std::vector<std::pair<int, uint16_t>> result;
    for (auto it = std::sregex_iterator(logs.begin(), logs.end(), pattern); it != std::sregex_iterator(); ++it)
        result.emplace_back(std::stoi((*it)[1]), static_cast<uint16_t>(std::stoi((*it)[2])));
    return result;
}
void VerifyHysteria(const std::string& binary, int version) {
    const auto metadata = Command({CNODE_REFERENCE_GO, "version", "-m", binary});
    const auto expected = version == 1 ? "path\tgithub.com/apernet/hysteria/app/cmd\n" : "path\tgithub.com/apernet/hysteria/app/v2\n";
    Require(metadata.find(expected) != std::string::npos, "Hysteria reference is not the official github.com/apernet/hysteria app");
    const bool official_release = version == 2 &&
        Digest(binary) == "907ba8c9693edb104b20582681fb7dc15639d5b64a9cbb616a7b539190a86691";
    Require(official_release || (metadata.find("vcs.modified=false") != std::string::npos &&
        std::regex_search(metadata, std::regex("vcs.revision=[0-9a-f]{40}"))),
        "Hysteria must be a clean source build or the pinned official v2.13.0 linux-amd64 release");
    const auto banner = Command({binary, version == 1 ? "--version" : "version"});
    Require(std::regex_search(banner, std::regex("[vV]?" + std::to_string(version) + "\\.[0-9]+\\.[0-9]+")), "wrong Hysteria reference major version");
}

std::vector<int> ConfiguredVersions() {
#if defined(CNODE_REFERENCE_HYSTERIA1) && defined(CNODE_REFERENCE_HYSTERIA2)
    return {1, 2};
#elif defined(CNODE_REFERENCE_HYSTERIA1)
    return {1};
#elif defined(CNODE_REFERENCE_HYSTERIA2)
    return {2};
#else
#error A Hysteria reference executable must be configured
#endif
}
std::string ReferenceBinary(int version) {
#ifdef CNODE_REFERENCE_HYSTERIA1
    if (version == 1) return CNODE_REFERENCE_HYSTERIA1;
#endif
#ifdef CNODE_REFERENCE_HYSTERIA2
    if (version == 2) return CNODE_REFERENCE_HYSTERIA2;
#endif
    throw std::runtime_error("unconfigured Hysteria version registered");
}

#ifdef CNODE_REFERENCE_HYSTERIA2
TEST(HysteriaReference, PanelV2_AutoSignsWithoutCertificateFiles) {
    const auto binary = ReferenceBinary(2);
    VerifyHysteria(binary, 2);
    TempDir root;
    auto server_reservation = Socket::ReserveUdp();
    auto socks_reservation = Socket::ReserveTcp();
    const auto server_port = server_reservation.Port();
    const auto socks_port = socks_reservation.Port();
    config_panel::LoopServer panel([server_port](Socket socket) {
        const auto request = config_panel::ReadHttp(socket);
        if (request.path.starts_with("/api/v1/server/UniProxy/config?")) {
            config_panel::Reply(socket, 200, Json{{"version", 2}, {"server_port", server_port},
                {"server_name", "localhost"}, {"up_mbps", 100}, {"down_mbps", 100}}.dump());
        } else if (request.path.starts_with("/api/v1/server/UniProxy/user?")) {
            config_panel::Reply(socket, 200, Json{{"users", Json::array({
                {{"id", 1}, {"uuid", UserId}, {"speed_limit", 0}, {"device_limit", 0}}})}}.dump());
        } else {
            config_panel::Reply(socket, 200, "{}");
        }
    });
    WriteJson(root.Path(), "config.json", {
        {"workers", 2}, {"log", {{"logDir", (root.Path() / "logs").string()}}},
        {"panels", Json::array({{{"name", "hy2"}, {"type", "V2Board"},
            {"apiHost", "http://127.0.0.1:" + std::to_string(panel.Port())}, {"key", "local-test-key"},
            {"listenIp", "127.0.0.1"},
            {"nodes", Json::array({{{"nodeIds", {1}}, {"nodeType", "hysteria2"},
                {"tls", {{"enabled", true}, {"selfSigned", true}}}}})}}})}});
    constexpr std::string_view payload = "hy2-panel-autosign";
    TcpServer target([payload](Socket socket, size_t) {
        const auto received = socket.ReadExact(payload.size());
        EXPECT_EQ(received, payload);
        socket.Write(received);
    });
    Child server({Binary().string(), "-c", (root.Path() / "config.json").string()}, root.Path() / "cnode.log");
    server.WaitForLog("Panel configuration ready: tag=panel/hy2/1/hysteria2/");
    const auto config = root.Path() / "client.yaml";
    WriteFile(config, "server: " + Address(server_port) + "\nauth: " + std::string(UserId) +
        "\ntls:\n  sni: localhost\n  insecure: true\nsocks5:\n  listen: " + Address(socks_port) + "\n");
    Child client({binary, "client", "-c", config.string()}, root.Path() / "client.log");
    {
        auto socket = Connect(socks_port);
        Socks(socket, target.Port());
        socket.Write(payload);
        EXPECT_EQ(socket.ReadExact(payload.size()), payload);
    }
    client.Stop();
    server.Signal(SIGTERM);
    EXPECT_EQ(server.Wait(10s), 0);
    target.Join();
    panel.Join();
}
#endif

Json ReferenceInbound(int version, uint16_t port) {
    return {{"protocol", version == 1 ? "hysteria" : "hysteria2"}, {"listen", "127.0.0.1"},
        {"port", port}, {"settings", {{"upMbps", 100}, {"downMbps", 100},
        {"clients", Json::array({{{"password", "smoke-secret"}}})}}}, {"streamSettings", TlsSettings(true)}};
}

Json V1SocksClient(uint16_t server_port, uint16_t socks_port) {
    return {{"server", Address(server_port)}, {"protocol", "udp"},
        {"up_mbps", 100}, {"down_mbps", 100}, {"auth_str", "smoke-secret"}, {"server_name", "localhost"},
        {"insecure", true}, {"socks5", {{"listen", Address(socks_port)}}}};
}

#ifdef CNODE_REFERENCE_HYSTERIA1
TEST(HysteriaReference, V1FragmentsLargeDatagramsWithoutStallingAssociation) {
    const auto binary = ReferenceBinary(1);
    VerifyHysteria(binary, 1);
    TempDir root;
    auto server_reservation = Socket::ReserveUdp();
    auto socks_reservation = Socket::ReserveTcp();
    const auto server_port = server_reservation.Port(), socks_port = socks_reservation.Port();
    Configure(root.Path(), ReferenceInbound(1, server_port), Freedom());
    WriteJson(root.Path(), "client.json", V1SocksClient(server_port, socks_port));
    Child server({Binary().string(), "-c", (root.Path() / "config.json").string()}, root.Path() / "cnode.log");
    server.WaitForServerStart();
    Child client({binary, "client", "--no-check", "-c", (root.Path() / "client.json").string()},
        root.Path() / "client.log");
    auto association = Connect(socks_port);
    const auto port = Socks(association, 0, 3);
    auto udp = Socket::BindUdp();
    UdpTarget target;
    const auto header = std::string("\0\0\0", 3) + SocksAddress(target.Port());

    // A 1472-byte UDP payload already fills a 1500-byte IPv4 path
    // before encapsulation. A stuck frame also blocks subsequent packets.
    for (const auto bytes : {1200u, 1472u, 32u}) {
        SCOPED_TRACE(bytes);
        auto packet = header;
        packet.append(bytes / 2, '\x01').append(bytes / 2, '\x02');
        udp.SendTo(packet, port);
        const auto reply = udp.Read(4096, 4s);
        ASSERT_EQ(reply.size(), packet.size() + 6);
        EXPECT_TRUE(reply.starts_with(packet));
    }
    target.Join();
    EXPECT_EQ(target.Count(), 1u);
    client.Stop();
    EXPECT_EQ(server.Stop(), 0);
}
#endif

class HysteriaReference : public testing::TestWithParam<std::tuple<int, std::string>> {};
TEST_P(HysteriaReference, AuthenticatedCrossWorkerReturnAndFailClosedShutdown) {
    const auto [version, outbound_kind] = GetParam();
    const std::string binary = ReferenceBinary(version);
    VerifyHysteria(binary, version);
    BinaryGuard binaries{Binary(), binary};
    TempDir root, upstream_root;
    constexpr size_t tcp_streams = 32, udp_associations = 16, required_returns = 8;
    auto socks_reservation = Socket::ReserveTcp(), control_reservation = Socket::ReserveTcp();
    auto server_reservation = Socket::ReserveUdp();
    const auto server_port = server_reservation.Port(), socks_port = socks_reservation.Port(),
               control_port = control_reservation.Port();
    TcpServer target([](Socket socket, size_t) {
        while (true) { auto data = socket.Read(65536, 20s); if (data.empty()) break; socket.Write(data); }
    });
    UdpTarget udp_target;
    Socket upstream_reservation;
    std::unique_ptr<Child> upstream;
    std::unique_ptr<Bridge> tap;
    Json outbound = Freedom();
    if (outbound_kind != "direct") {
        upstream_reservation = Socket::ReserveTcp();
        const auto upstream_port = upstream_reservation.Port();
        tap = std::make_unique<Bridge>(upstream_port);
        if (outbound_kind == "anytls") {
            Configure(upstream_root.Path(), {{"protocol", "anytls"}, {"listen", "127.0.0.1"}, {"port", upstream_port},
                {"settings", {{"clients", Json::array({{{"password", "secret"}}})}}}, {"streamSettings", TlsSettings(true)}}, Freedom());
            outbound = {{"protocol", "anytls"}, {"settings", {{"address", "127.0.0.1"}, {"port", tap->Port()},
                {"password", "secret"}, {"minIdleSession", 1}}}, {"streamSettings", TlsSettings(false)}};
        } else {
            Configure(upstream_root.Path(), VlessInbound(upstream_port), Freedom());
            outbound = {{"protocol", "vless"}, {"settings", {{"address", "127.0.0.1"}, {"port", tap->Port()},
                {"id", UserId}, {"encryption", "none"}}}};
        }
        upstream = std::make_unique<Child>(std::vector<std::string>{
            Binary().string(), "-c", (upstream_root.Path() / "config.json").string()},
            upstream_root.Path() / "cnode.log");
    }
    Configure(root.Path(), ReferenceInbound(version, server_port), outbound, 4);
    DebugConfig(root.Path());
    {
        auto settings = Json::parse(ReadFile(root.Path() / "config.json"));
        settings["timeouts"]["connIdle"] = QuicIdleTimeout.count();
        WriteJson(root.Path(), "config.json", settings);
    }
    Child server({Binary().string(), "-c", (root.Path() / "config.json").string()}, root.Path() / "cnode.log");
    NatRelay relay(server_port);
    auto config = [&](std::string_view name, uint16_t remote, uint16_t local) {
        const auto path = root.Path() / (std::string(name) + (version == 1 ? ".json" : ".yaml"));
        if (version == 1) WriteJson(root.Path(), path.filename().string(), V1SocksClient(remote, local));
        else WriteFile(path, "server: " + Address(remote) + "\nauth: smoke-secret\ntls:\n  sni: localhost\n  insecure: true\nsocks5:\n  listen: " + Address(local) + "\n");
        return path.string();
    };
    Child client({binary, "client", "-c", config("client", relay.Port(), socks_port)}, root.Path() / "client.log");
    Child control_client({binary, "client", "-c", config("control", server_port, control_port)}, root.Path() / "control.log");
    std::vector<Socket> tcp, associations, udp;
    std::vector<uint16_t> udp_ports;
    tcp.reserve(tcp_streams);
    associations.reserve(udp_associations);
    udp.reserve(udp_associations);
    for (size_t i = 0; i < tcp_streams; ++i) {
        auto socket = Connect(socks_port); Socks(socket, target.Port());
        tcp.push_back(std::move(socket));
    }
    for (size_t i = 0; i < udp_associations; ++i) {
        auto association = Connect(socks_port);
        udp_ports.push_back(Socks(association, 0, 3));
        associations.push_back(std::move(association));
        udp.push_back(Socket::BindUdp());
    }
    auto control_socket = Connect(control_port); Socks(control_socket, target.Port());
    ControlStream control(std::move(control_socket));
    Until([&] { return control.Rounds() > 0; }, 15s);
    const auto nonce = Random(16);
    const auto udp_header = std::string("\0\0\0", 3) + SocksAddress(udp_target.Port());
    std::vector<std::string> udp_peers(udp_associations);
    size_t rounds = 0, upstream_baseline = 0, udp_attempts = 0;
    double longest_exchange_seconds = 0;
    auto exchange = [&] {
        const auto started = Clock::now(), deadline = started + LivenessBound;
        auto remaining = [&] {
            Require(Clock::now() < deadline, "migration traffic deadline");
            return std::chrono::ceil<Milliseconds>(deadline - Clock::now());
        };
        const auto payload = nonce + BigEndian(rounds, 8) + Random(4096);
        for (size_t i = 0; i < tcp.size(); ++i)
            tcp[i].Write(payload + BigEndian(i, 8), remaining());
        for (size_t i = 0; i < tcp.size(); ++i)
            Require(tcp[i].ReadExact(payload.size() + 8, remaining()) == payload + BigEndian(i, 8),
                    "persistent TCP stream corrupted or misrouted");
        for (size_t i = 0; i < udp.size(); ++i) {
            udp[i].SendTo(udp_header + nonce + BigEndian(rounds, 8) + BigEndian(i, 8), udp_ports[i]);
            ++udp_attempts;
        }
        for (size_t i = 0; i < udp.size(); ++i) {
            const auto datagram = nonce + BigEndian(rounds, 8) + BigEndian(i, 8);
            bool received = false;
            while (Clock::now() < deadline) {
                pollfd fd{udp[i].Fd(), POLLIN, 0};
                if (poll(&fd, 1, static_cast<int>(std::min<int64_t>(remaining().count(), 100))) <= 0) {
                    udp[i].SendTo(udp_header + datagram, udp_ports[i]);
                    ++udp_attempts;
                    continue;
                }
                sockaddr_in peer{}; auto reply = ReceiveDatagram(udp[i].Fd(), peer);
                Require(reply.size() >= 16 && reply.substr(0, 4) == std::string("\0\0\0\1", 4),
                        "SOCKS UDP response framing changed");
                const auto body = reply.substr(10);
                if (body.substr(0, body.size() - 6) != datagram) continue;
                if (udp_peers[i].empty()) udp_peers[i] = body.substr(body.size() - 6);
                Require(body.substr(body.size() - 6) == udp_peers[i], "UDP egress tuple changed (redial)");
                received = true;
                break;
            }
            Require(received, "persistent UDP association stopped");
        }
        longest_exchange_seconds = std::max(longest_exchange_seconds,
            std::chrono::duration<double>(Clock::now() - started).count());
        EXPECT_EQ(target.Count(), tcp_streams + 1); EXPECT_EQ(udp_target.Count(), udp_associations);
        if (tap && upstream_baseline) EXPECT_EQ(tap->Count(), upstream_baseline) << "upstream tunnel redialed";
        ++rounds;
    };
    for (int i = 0; i != 4; ++i) exchange();
    if (tap) { upstream_baseline = tap->Count(); ASSERT_GT(upstream_baseline, 0u); }
    const auto control_before = control.Rounds();
    ASSERT_EQ(relay.Cid().size(), 18u);
    std::set<uint16_t> forged_ports;
    bool rejected = false;
    for (int attempt = 0; attempt != 32; ++attempt) {
        const auto index = relay.Add(); const auto port = relay.PathPort(index);
        forged_ports.insert(port); relay.Forge(index); std::this_thread::sleep_for(20ms); exchange();
        for (const auto& commit : Commits(Logs(root.Path()))) EXPECT_FALSE(forged_ports.contains(commit.port));
        for (const auto& [worker, source] : Rejections(Logs(root.Path()))) if (forged_ports.contains(source)) rejected = true;
        if (rejected) break;
    }
    const auto rejection_deadline = Clock::now() + 7s;
    while (!rejected && Clock::now() < rejection_deadline) {
        exchange(); std::this_thread::sleep_for(50ms);
        for (const auto& [worker, source] : Rejections(Logs(root.Path()))) if (forged_ports.contains(source)) rejected = true;
        for (const auto& commit : Commits(Logs(root.Path()))) EXPECT_FALSE(forged_ports.contains(commit.port));
    }
    ASSERT_TRUE(rejected) << "no foreign-Worker forged-CID rejection";
    size_t completed_returns = 0, path_switches = 0;
    const auto memory_before = server.ReadMemorySnapshot();
    uint64_t largest_rss = memory_before.smaps_rollup_rss_bytes;
    for (int attempt = 0; attempt != 64 && completed_returns < required_returns; ++attempt) {
        const auto first_commit = Commits(Logs(root.Path())).size();
        const auto previous = relay.Active(); const auto path = relay.Add();
        const auto source = relay.Switch(path);
        ++path_switches;
        for (int i = 0; i != 6; ++i) exchange();
        const auto return_port = relay.Switch(previous);
        ++path_switches;
        for (int i = 0; i != 6; ++i) exchange();
        bool returned = false;
        const auto deadline = Clock::now() + 1500ms;
        while (Clock::now() < deadline && !returned) {
            const auto commits = Commits(Logs(root.Path()));
            for (size_t i = first_commit; i < commits.size(); ++i) {
                const auto& outward = commits[i];
                if (outward.port != source) continue;
                for (size_t j = i + 1; j < commits.size(); ++j) {
                    const auto& back = commits[j];
                    if (back.port == return_port && back.evidence == "reused" &&
                        back.worker == outward.worker) returned = true;
                }
            }
            if (!returned) { exchange(); std::this_thread::sleep_for(20ms); }
        }
        if (returned) ++completed_returns;
        largest_rss = std::max(largest_rss, server.ReadMemorySnapshot().smaps_rollup_rss_bytes);
    }
    ASSERT_EQ(completed_returns, required_returns) << "insufficient authenticated cross-Worker A -> B -> A returns";
    std::cout << Json{{"benchmark", "hysteria_passive_migration"}, {"version", version},
        {"outbound", outbound_kind}, {"tcp_streams", tcp_streams}, {"udp_associations", udp_associations},
        {"completed_returns", completed_returns}, {"path_switches", path_switches}, {"exchange_rounds", rounds},
        {"udp_retransmissions", udp_attempts - rounds * udp_associations},
        {"longest_exchange_seconds", longest_exchange_seconds},
        {"rss_before", memory_before.smaps_rollup_rss_bytes}, {"largest_sampled_rss", largest_rss}}.dump() << '\n';
    for (int i = 0; i != 20; ++i) exchange();
    EXPECT_GT(control.Rounds(), control_before);
    EXPECT_TRUE(client.Running()); EXPECT_TRUE(control_client.Running()); EXPECT_TRUE(server.Running());
    // Pick a proven foreign, never-validated path, suppress PATH_RESPONSE, then stop the owned server.
    std::vector<size_t> candidates;
    for (int i = 0; i != 32; ++i) { const auto index = relay.Add(); candidates.push_back(index); relay.Forge(index); exchange(); }
    size_t chosen = static_cast<size_t>(-1); int receiving_worker = -1;
    const auto shutdown_deadline = Clock::now() + 7s;
    while (Clock::now() < shutdown_deadline && receiving_worker < 0) {
        for (const auto& [worker, port] : Rejections(Logs(root.Path())))
            for (auto index : candidates) if (relay.PathPort(index) == port) { chosen = index; receiving_worker = worker; }
        if (receiving_worker < 0) { exchange(); std::this_thread::sleep_for(20ms); }
    }
    ASSERT_GE(receiving_worker, 0) << "no fresh foreign-Worker path for shutdown";
    relay.Block(chosen); relay.Switch(chosen);
    tcp.front().Write(nonce + "interrupted-path-validation");
    Until([&] { return relay.BlockedResponse(); }, LivenessBound);
    control.Join();
    server.Signal(SIGTERM); EXPECT_EQ(server.Wait(10s), 0);
    tcp.clear(); associations.clear(); udp.clear(); client.Stop(); control_client.Stop();
    if (upstream) upstream->Stop();
    relay.Join(); if (tap) tap->Join(); udp_target.Join(); target.Join(); binaries.Check();
}
INSTANTIATE_TEST_SUITE_P(ProtocolsAndOutbounds, HysteriaReference,
    testing::Combine(testing::ValuesIn(ConfiguredVersions()), testing::Values("direct", "tcp", "anytls")), [](const auto& info) {
        return "V" + std::to_string(std::get<0>(info.param)) + "_" + std::get<1>(info.param);
    });
} // namespace
} // namespace cnode::e2e::reference
