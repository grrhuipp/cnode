#pragma once

#include "app/group_coordinator.hpp"
#include "app/worker_extension.hpp"
#include "proxy/register_builtins.hpp"

#include <asio/co_spawn.hpp>
#include <asio/executor_work_guard.hpp>
#include <asio/use_future.hpp>
#include <array>
#include <chrono>
#include <cstddef>
#include <future>
#include <memory>
#include <thread>

class ReplayWorkerPair final {
public:
    ReplayWorkerPair() {
        proxy::EnsureBuiltinProtocolsRegistered();
        app::InstallWorkerExtensions(workers);
    }

    // Before starting the threads, tests can poll the sender alone to leave
    // accepted calls queued on the owner without blocking either reactor.
    void Start() {
        first_thread_ = std::jthread([this] { first.run(); });
        second_thread_ = std::jthread([this] { second.run(); });
    }

    static net::awaitable<void> Stop(net::io_context& io) {
        app::StopWorkerExtensionSessions(io);
        co_await app::JoinWorkerExtensionSessions(io);
        app::StopWorkerExtensionMeshes(io);
        co_await app::JoinWorkerExtensionTasks(io);
    }

    const std::shared_future<void>& RequestStop(size_t index) {
        auto& done = stopped_[index];
        if (!done.valid()) {
            auto& io = *workers[index];
            done = net::co_spawn(io, Stop(io), net::use_future).share();
        }
        return done;
    }

    ~ReplayWorkerPair() {
        if (!first_thread_.joinable()) Start();
        for (size_t i = 0; i < workers.size(); ++i) RequestStop(i);
        for (const auto& done : stopped_) done.get();
    }

    net::io_context first, second;
    std::array<net::io_context*, 2> workers{&first, &second};

private:
    std::array<std::shared_future<void>, 2> stopped_;
    std::jthread first_thread_, second_thread_;
    net::executor_work_guard<net::io_context::executor_type> first_work_{first.get_executor()};
    net::executor_work_guard<net::io_context::executor_type> second_work_{second.get_executor()};
};

// 调用方先收束全部数据 Worker；夹具随后在显式控制执行器上收束协调器。
class WorkerCoordinatorFixture final {
public:
    explicit WorkerCoordinatorFixture(net::io_context& control, app::RateLimitConfig limits = {},
                                      size_t session_capacity = app::SessionOwnerDirectory::kDefaultCapacity)
        : control_(control), coordinator_(std::make_shared<app::GroupCoordinator>(
              control, app::CoordinatorConfig{
                  .session_capacity = session_capacity, .limits = limits,
                  .protocols = proxy::PrepareCoordinatorServices()})) {}
    ~WorkerCoordinatorFixture() {
        auto result = net::co_spawn(control_, Finish(), net::use_future);
        while (result.wait_for(std::chrono::seconds::zero()) != std::future_status::ready) {
            if (control_.stopped()) control_.restart();
            control_.run_one();
        }
        try { result.get(); } catch (...) { std::terminate(); }
    }
    net::awaitable<void> Finish() {
        coordinator_->CloseAdmission();
        co_await coordinator_->AsyncJoin();
        co_await coordinator_->Finalize();
    }
    [[nodiscard]] const std::shared_ptr<app::GroupCoordinator>& Get() const noexcept {
        return coordinator_;
    }
private:
    net::io_context& control_;
    std::shared_ptr<app::GroupCoordinator> coordinator_;
};
