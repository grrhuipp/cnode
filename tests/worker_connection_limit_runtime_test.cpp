#include <gtest/gtest.h>

#include "app/dns.hpp"
#include "app/relay.hpp"
#include "app/prepared_inbound.hpp"
#include "app/inbound_handler.hpp"
#include "app/rate_limiter.hpp"
#include "app/stats.hpp"
#include "app/worker.hpp"
#include "worker_coordinator_fixture.hpp"
#include "common/allocator.hpp"
#include "common/rule.hpp"
#include "proxy/inbound_process.hpp"
#include "transport/async_stream.hpp"

#include <asio/co_spawn.hpp>
#include <asio/steady_timer.hpp>
#include <asio/use_future.hpp>
#include <array>
#include <atomic>
#include <chrono>
#include <exception>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
using namespace std::chrono_literals;
constexpr std::string_view kProtocol = "worker-budget-fixture";


struct FixtureState {
    std::thread::id owner = std::this_thread::get_id();
    unsigned created = 0;
    unsigned destroyed = 0;
    bool wrong_thread = false;
    const app::UserStore::WorkerViews* users = nullptr;
    const app::ConnectionLimiter* limiter = nullptr;
};
thread_local FixtureState* fixture = nullptr;


// Observe actor identity without extending its lifetime. Request admission still
// travels through the real Worker handlers and physical session capabilities.
class HoldingInbound final : public proxy::Inbound {
public:
    HoldingInbound(const app::AdmissionEnvironment& environment, FixtureState& state)
        : Inbound(std::in_place_type<HoldingInbound>),
          environment_(environment), state_(state) { ++state_.created; }
    ~HoldingInbound() override {
        state_.wrong_thread |= std::this_thread::get_id() != state_.owner;
        ++state_.destroyed;
    }
    struct Session {
        Session() = default;
        Session(const Session&) = delete;
        Session(Session&&) = delete;
        net::awaitable<tl::expected<app::AuthenticatedInbound, common::ErrorCode>>
        Authenticate(transport::AsyncStream& stream, app::InboundAuthentication,
                     proxy::InboundContext&) {
            const std::array<char, 1> admitted{'A'};
            const net::const_buffer admitted_buffer = net::buffer(admitted);
            co_await stream.WriteBuffers({&admitted_buffer, 1});
            std::array<char, 1> input{};
            while (co_await stream.AsyncRead(net::buffer(input)) != 0) {}
            co_return tl::unexpected(common::ErrorCode::SOCKET_EOF);
        }
        proxy::InboundPrepared Prepare(std::unique_ptr<transport::AsyncStream>&,
                                        proxy::InboundContext&) {
            throw std::logic_error("closed holding fixture must not dispatch");
        }
    };
    const app::AdmissionEnvironment& Environment() const noexcept { return environment_; }
    auto SessionArguments() const noexcept { return std::tuple{}; }
private:
    const app::AdmissionEnvironment& environment_;
    FixtureState& state_;
};

void RegisterProtocol() {
    static const auto registered = [] {
        app::RegisterProxy(kProtocol, {
            .user_protocol = std::nullopt,
            .create_tcp_handler = [](const app::AdmissionEnvironment& environment,
                                     const app::BuildRequest&) -> std::unique_ptr<proxy::Inbound> {
                auto* limiter = &environment.limiter;
                if (!fixture) throw std::runtime_error("missing admission fixture");
                fixture->users = &environment.users;
                if (fixture->created == 0) {
                    fixture->limiter = limiter;
                } else {
                    EXPECT_EQ(fixture->limiter, limiter)
                        << "handler replacement changed the live admission actor";
                }
                return std::make_unique<HoldingInbound>(environment, *fixture);
            },
        });
        return true;
    }();
    (void)registered;
}

net::awaitable<void> Pause(net::io_context& io) {
    net::steady_timer timer(io, 1ms);
    co_await timer.async_wait(net::use_awaitable);
}

app::InboundInstallFailure StageListener(
    app::Worker& worker, const std::shared_ptr<const app::Publication>& publication,
    const std::string& tag, uint16_t port, std::string_view previous_tag = {},
    const app::UserStore::Snapshot* users = nullptr) {
    const auto listen = transport::InboundListen::Parse("127.0.0.1");
    if (!listen) throw std::runtime_error("invalid loopback fixture address");
    const app::PreparedInbound inbound{
        .binding = {.port = port, .protocol = std::string(kProtocol), .tag = tag,
                    .listen = *listen, .listeners = app::RegisteredListeners(kProtocol).value()},
        .receiver = {
            .inbound_tag = tag, .inbound_tags = {}, .protocol = std::string(kProtocol),
            .stream_settings = {},
            .dispatch_policy = {{}, routing::ForceOutbound{"unused"}},
            .proxy_protocol = transport::ProxyProtocolMode::Off},
        .build_request = {.tag = tag, .protocol = std::string(kProtocol), .settings = {}},
        .users = {}};
    const app::WorkerPublication candidate{
        .tag = inbound.binding.tag, .previous_tag = previous_tag, .inbound = &inbound, .rules = {}};
    return worker.PreparePublication(publication, candidate, users).failure;
}

app::InboundInstallFailure TryPublishListener(
    app::Worker& worker, const std::string& tag, uint16_t port, std::string_view previous_tag = {}) {
    auto publication = std::make_shared<app::Publication>();
    const auto failure = StageListener(worker, publication, tag, port, previous_tag);
    if (failure == app::InboundInstallFailure::None) publication->Commit();
    else publication->Rollback();
    worker.FinishPublication(*publication);
    return failure;
}

uint16_t Listen(net::io_context& io, app::Worker& worker, const std::string& tag) {
    for (unsigned attempt = 0; attempt < 32; ++attempt) {
        tcp::acceptor reservation(io, {net::ip::address_v4::loopback(), 0});
        const auto port = reservation.local_endpoint().port();
        reservation.close();
        const auto failure = TryPublishListener(worker, tag, port);
        if (failure == app::InboundInstallFailure::None) return port;
        if (failure != app::InboundInstallFailure::TcpListen) break;
    }
    throw std::runtime_error("TCP fixture listener failed");
}

net::awaitable<tcp::socket> Connect(net::io_context& io, uint16_t port, bool admitted) {
    tcp::socket client(io);
    co_await client.async_connect({net::ip::address_v4::loopback(), port}, net::use_awaitable);
    client.non_blocking(true);
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    for (;;) {
        std::array<char, 1> marker{};
        IoErrorCode ec;
        const auto count = client.read_some(net::buffer(marker), ec);
        if (ec == net::error::would_block || ec == net::error::try_again) {
            EXPECT_LT(std::chrono::steady_clock::now(), deadline) << "admission response timed out";
            if (std::chrono::steady_clock::now() >= deadline) {
                throw std::runtime_error("admission response timed out");
            }
            co_await Pause(io);
            continue;
        }
        if (admitted) {
            EXPECT_FALSE(ec);
            EXPECT_EQ(count, 1u);
            EXPECT_EQ(marker[0], 'A');
        } else {
            EXPECT_TRUE((count == 0 && (ec == net::error::eof || ec == net::error::connection_reset))) << "different inbound tag bypassed the shared connection budget";
        }
        co_return std::move(client);
    }
}

TEST(WorkerPublication, DelayedRollbackAndCommitCannotFinalizeAnotherListener) {
    RegisterProtocol();
    net::io_context io;
    WorkerCoordinatorFixture coordinator(io);
    app::DNSWorker dns(io, app::DnsConfig{.servers = {{net::ip::address_v4::loopback(), 53}}}, 8);
    app::StatsShard stats;
    FixtureState state;
    fixture = &state;
    struct ResetFixture {
        ~ResetFixture() { fixture = nullptr; }
    } reset;
    app::Worker worker(0, io, {}, stats, dns, coordinator.Get());
    const auto exercise = [&]() -> net::awaitable<void> {
        std::exception_ptr failure;
        try {
            worker.StartRuntime();
            const auto local = net::ip::address_v4::loopback();
            const auto stage = [&](const char* tag, const auto& gate) {
                const auto users = app::UserStore::PrepareUsers(tag, app::PreparedVlessUsers{
                    app::PreparedVlessUser{.flow = {}, .profile = {.user_id = 17, .email = {}}}});
                tcp::acceptor reserve(io, {local, 0});
                const auto port = reserve.local_endpoint().port();
                reserve.close();
                if (StageListener(worker, gate, tag, port, {}, users.get()) != app::InboundInstallFailure::None)
                    throw std::runtime_error("listener staging failed");
                return port;
            };
            auto first = std::make_shared<app::Publication>();
            stage("discarded", first);
            auto second = std::make_shared<app::Publication>();
            EXPECT_THROW((void)worker.PreparePublication(second, {}, {}), std::logic_error);
            first->Rollback();
            const auto live = stage("live", second);
            worker.FinishPublication(*first);
            const auto& users = *state.users;
            EXPECT_FALSE(users.FindVlessUser("discarded", {}));
            EXPECT_FALSE(users.FindVlessUser("live", {}));
            second->Commit();
            const auto session = users.FindVlessUser("live", {});
            EXPECT_TRUE(session);

            auto rules = std::make_shared<app::Publication>();
            auto replacement = std::make_shared<std::vector<common::DetectRule>>();
            replacement->push_back({common::LinearRegex::CompileOrThrow("^blocked:443$")});
            const app::WorkerPublication rules_only{
                .tag = "live", .previous_tag = "live", .rules = std::move(replacement)};
            EXPECT_EQ(worker.PreparePublication(rules, rules_only, nullptr).failure,
                      app::InboundInstallFailure::None);
            worker.FinishPublication(*second);
            rules->Commit();
            const auto unchanged = users.FindVlessUser("live", {});
            EXPECT_EQ(unchanged, session);
            EXPECT_FALSE(session.owner_before(unchanged) || unchanged.owner_before(session));

            auto third = std::make_shared<app::Publication>();
            const auto aborted = stage("aborted", third);
            worker.FinishPublication(*rules);
            third->Rollback();
            worker.FinishPublication(*third);
            EXPECT_FALSE(users.FindVlessUser("aborted", {}));
            EXPECT_EQ(users.FindVlessUser("live", {}), session);

            auto client = co_await Connect(io, live, true);
            tcp::acceptor reclaimed(io, {local, aborted});
            EXPECT_EQ(reclaimed.local_endpoint().port(), aborted);
        } catch (...) {
            failure = std::current_exception();
        }
        worker.RequestStop();
        co_await worker.AsyncJoin();
        co_await coordinator.Finish();
        if (failure) std::rethrow_exception(failure);
    };
    auto result = net::co_spawn(io, exercise(), net::use_future);
    io.run();
    result.get();
    EXPECT_EQ(state.created, state.destroyed);
}

net::awaitable<void> WaitActive(net::io_context& io, app::Worker& worker, uint32_t expected) {
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    while (worker.CollectRuntimeStats(false).active_connections != expected) {
        EXPECT_LT(std::chrono::steady_clock::now(), deadline) << "active request guards did not drain";
        if (std::chrono::steady_clock::now() >= deadline) {
            throw std::runtime_error("active request guards did not drain");
        }
        co_await Pause(io);
    }
}

net::awaitable<void> Exercise(net::io_context& io, app::Worker& worker, FixtureState& state,
                             std::atomic<unsigned>& ready, bool limited, bool replace_handler) {
    std::exception_ptr failure;
    std::optional<tcp::socket> shutdown_client;
    try {
        worker.StartRuntime();
        const auto first_port = Listen(io, worker, "first");
        const auto second_port = Listen(io, worker, "second");
        auto first = co_await Connect(io, first_port, true);
        ready.fetch_add(1, std::memory_order_release);
        const auto deadline = std::chrono::steady_clock::now() + 3s;
        while (ready.load(std::memory_order_acquire) < 2) {
            EXPECT_LT(std::chrono::steady_clock::now(), deadline) << "another Worker could not consume its shared admission slot";
            if (std::chrono::steady_clock::now() >= deadline) {
                throw std::runtime_error("other Worker did not reach admission barrier");
            }
            co_await Pause(io);
        }
        auto second = co_await Connect(io, second_port, !limited);
        second.close();
        co_await WaitActive(io, worker, 1);

        if (replace_handler) {
            // Reconfiguration must preserve reservations held by live sessions.
            worker.StartRuntime();
            EXPECT_EQ(TryPublishListener(worker, "first", first_port, "first"),
                      app::InboundInstallFailure::None);
            co_await WaitActive(io, worker, 1);
            auto after_replace = co_await Connect(io, second_port, !limited);
            after_replace.close();
            co_await WaitActive(io, worker, 1);
        }
        ready.fetch_add(1, std::memory_order_release);
        const auto rejection_deadline = std::chrono::steady_clock::now() + 3s;
        while (ready.load(std::memory_order_acquire) < 4) {
            EXPECT_LT(std::chrono::steady_clock::now(), rejection_deadline) << "another Worker did not finish its shared-budget rejection checks";
            if (std::chrono::steady_clock::now() >= rejection_deadline) {
                throw std::runtime_error("other Worker did not reach release barrier");
            }
            co_await Pause(io);
        }

        first.close();
        co_await WaitActive(io, worker, 0);
        shutdown_client.emplace(co_await Connect(io, second_port, true));
        (void)Listen(io, worker, "idle");
    } catch (...) {
        failure = std::current_exception();
    }
    worker.RequestStop();
    co_await worker.AsyncJoin();
    co_await worker.AsyncJoin();
    EXPECT_EQ(state.created, state.destroyed);
    EXPECT_FALSE(state.wrong_thread);
    if (failure) std::rethrow_exception(failure);
    std::array<char, 1> byte{};
    IoErrorCode error;
    shutdown_client->read_some(net::buffer(byte), error);
    EXPECT_TRUE((error == net::error::eof || error == net::error::connection_reset)) << "Worker join left the physical TCP read alive";
}

void ExerciseWorkers(app::DNSWorker& dns, uint32_t global, uint32_t per_ip,
                     bool limited, bool replace_handler) {
    net::io_context control;
    WorkerCoordinatorFixture control_fixture(control, {
        .max_connections = global, .max_conn_per_ip = per_ip});
    auto coordinator = control_fixture.Get();
    coordinator->Start();
    std::exception_ptr control_failure;
    std::thread control_thread([&] {
        try { control.run(); }
        catch (...) { control_failure = std::current_exception(); }
    });
    std::atomic<unsigned> ready{0};
    std::array<std::exception_ptr, 2> failures{};
    std::array<std::thread, 2> threads;
    for (uint32_t id = 0; id < threads.size(); ++id) {
        threads[id] = std::thread([&, id] {
            try {
                net::io_context io;
                app::StatsShard stats;
                FixtureState state;
                fixture = &state;
                struct ResetFixture {
                    ~ResetFixture() { fixture = nullptr; }
                } reset_fixture;
                app::WorkerRuntimeConfig config;
                config.workers = 2;
                config.timeouts.idle = 0;
                auto worker = std::make_unique<app::Worker>(id, io, config, stats, dns, coordinator);
                net::co_spawn(io, Exercise(io, *worker, state, ready, limited, replace_handler),
                    [&](std::exception_ptr error) { failures[id] = error; });
                io.run();
                worker.reset();
                io.restart();
                while (io.poll() != 0) {}
                EXPECT_EQ(state.created, state.destroyed);
                EXPECT_FALSE(state.wrong_thread);
                EXPECT_EQ(state.limiter, &coordinator->Limiter())
                    << "Worker did not use the group admission budget";
            } catch (...) {
                failures[id] = std::current_exception();
            }
        });
    }
    for (auto& thread : threads) thread.join();
    net::co_spawn(control, [](std::shared_ptr<app::GroupCoordinator> owner) -> net::awaitable<void> {
        owner->CloseAdmission();
        co_await owner->AsyncJoin();
        co_await owner->Finalize();
    }(coordinator), [&](std::exception_ptr error) {
        if (error) control_failure = error;
    });
    control_thread.join();
    if (control_failure) std::rethrow_exception(control_failure);
    for (const auto& failure : failures) if (failure) std::rethrow_exception(failure);
    EXPECT_FALSE(coordinator->HasServices());
}
} // namespace

namespace {
struct LimitMode { uint32_t global; uint32_t per_ip; bool limited; const char* name; };
class WorkerConnectionLimitRuntime : public testing::TestWithParam<LimitMode> {
protected:
    static void SetUpTestSuite() { RegisterProtocol(); }
    net::io_context control;
    app::DnsConfig config{.servers = {{net::ip::address_v4::loopback(), 53}}};
    app::DNSWorker dns{control, config, 8};
};
TEST_P(WorkerConnectionLimitRuntime, SharesBudgetAcrossWorkersAndTagsAndReturnsReleasedSlots) {
    const auto mode = GetParam();
    ExerciseWorkers(dns, mode.global, mode.per_ip, mode.limited, false);
}
TEST_P(WorkerConnectionLimitRuntime, HandlerReplacementPreservesLiveReservationsAndJoinReleasesOwners) {
    const auto mode = GetParam();
    ExerciseWorkers(dns, mode.global, mode.per_ip, mode.limited, true);
}
INSTANTIATE_TEST_SUITE_P(Limits, WorkerConnectionLimitRuntime, testing::Values(
    LimitMode{2, 0, true, "Global"}, LimitMode{0, 2, true, "PerIp"},
    LimitMode{0, 0, false, "Unlimited"},
    LimitMode{std::numeric_limits<uint32_t>::max(), 0, false, "MaximumGlobal"},
    LimitMode{0, std::numeric_limits<uint32_t>::max(), false, "MaximumPerIp"}),
    [](const testing::TestParamInfo<LimitMode>& info) { return info.param.name; });
}
