#pragma once

#include <algorithm>
#include <atomic>
#include <cstdint>

namespace app {

// Worker 本地的请求压力；物理连接数与在途分发数取较大者，不相加。
// 只在所属 Worker 线程修改，可选以单写者 relaxed store 镜像至本核 StatsShard。
class RequestLoadState final {
public:
    RequestLoadState(uint32_t pressure_threshold,
                     uint32_t pressure_idle_timeout,
                     std::atomic<uint64_t>* active_mirror = nullptr) noexcept
        : pressure_threshold_(std::max<uint32_t>(pressure_threshold, 1)),
          pressure_idle_timeout_(pressure_idle_timeout),
          active_mirror_(active_mirror) {
        PublishActiveConnections();
    }

    [[nodiscard]] uint32_t ActiveConnections() const noexcept {
        return std::max(physical_connections_, active_dispatches_);
    }

    [[nodiscard]] uint32_t PressureIdleTimeout() const noexcept {
        return ActiveConnections() >= pressure_threshold_
            ? pressure_idle_timeout_
            : 0;
    }

    void OnPhysicalConnectionOpened() noexcept {
        ++physical_connections_;
        PublishActiveConnections();
    }
    void OnPhysicalConnectionClosed() noexcept {
        --physical_connections_;
        PublishActiveConnections();
    }

    class PhysicalConnectionScope final {
    public:
        explicit PhysicalConnectionScope(RequestLoadState& state) noexcept
            : state_(&state) {
            state_->OnPhysicalConnectionOpened();
        }

        ~PhysicalConnectionScope() noexcept {
            state_->OnPhysicalConnectionClosed();
        }

        PhysicalConnectionScope(const PhysicalConnectionScope&) = delete;
        PhysicalConnectionScope& operator=(const PhysicalConnectionScope&) = delete;
        PhysicalConnectionScope(PhysicalConnectionScope&&) = delete;
        PhysicalConnectionScope& operator=(PhysicalConnectionScope&&) = delete;

    private:
        RequestLoadState* state_;
    };

    class DispatchScope final {
    public:
        explicit DispatchScope(RequestLoadState& state) noexcept
            : state_(state) {
            ++state_.active_dispatches_;
            state_.PublishActiveConnections();
        }

        ~DispatchScope() noexcept {
            --state_.active_dispatches_;
            state_.PublishActiveConnections();
        }

        DispatchScope(const DispatchScope&) = delete;
        DispatchScope& operator=(const DispatchScope&) = delete;
        DispatchScope(DispatchScope&&) = delete;
        DispatchScope& operator=(DispatchScope&&) = delete;

    private:
        RequestLoadState& state_;
    };

private:
    void PublishActiveConnections() const noexcept {
        if (active_mirror_) {
            active_mirror_->store(ActiveConnections(), std::memory_order_relaxed);
        }
    }

    uint32_t physical_connections_ = 0;
    uint32_t active_dispatches_ = 0;
    const uint32_t pressure_threshold_;
    const uint32_t pressure_idle_timeout_;
    std::atomic<uint64_t>* active_mirror_ = nullptr;
};

}  // namespace app
