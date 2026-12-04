#pragma once

#include "common/hash.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <unordered_map>
#include <vector>

/**
 * 连接统计系统
 *
 * 设计要点：
 * 1. 每个 Worker 独占一个分片，仅所属 Worker 线程以单写者 relaxed store 更新（零 lock 前缀），
 *    监控循环无锁 relaxed load 直读分片，不跨核投递唤醒空闲 Worker
 * 2. 转发经本地累加器批量提交
 * 3. Cache line 对齐只隔离相邻 Worker 的分片，避免伪共享
 */

// ============================================================================
// 统计数据聚合结果
// ============================================================================
namespace app {

struct StatsSnapshot {
    uint64_t connections_total = 0;
    uint64_t connections_active = 0;
    uint64_t bytes_in = 0;
    uint64_t bytes_out = 0;
    uint64_t errors = 0;

    double bytes_in_rate = 0;
    double bytes_out_rate = 0;
};

// Sampled only on the owning Worker; passed to the control plane by value.
struct WorkerResourceStats {
    size_t udp_listeners = 0;
    size_t udp_receive_loops = 0;
    uint64_t udp_resource_drops = 0;
    size_t udp_associations = 0;
    size_t udp_closed_associations = 0;
    size_t udp_input_datagrams = 0;
    size_t udp_input_bytes = 0;
    size_t udp_reply_datagrams = 0;
    size_t udp_reply_bytes = 0;
    size_t udp_reply_senders = 0;
    size_t udp_native_dispatches = 0;
    size_t quic_listeners = 0;
    size_t quic_connections = 0;
    size_t quic_connection_ids = 0;
    size_t quic_queued_packets = 0;
    size_t timeout_events = 0;
    size_t timeout_heap_capacity = 0;
    size_t timeout_waiters = 0;
};

struct WorkerRuntimeStatsSnapshot {
    size_t udp_sockets = 0;
    std::optional<WorkerResourceStats> resources;
    StatsSnapshot stats;
    uint32_t worker_id = 0;
    // Effective Worker load: max(physical transports, active dispatches).
    uint32_t active_connections = 0;
};

// ============================================================================
// 统计分片：一个 Worker 一片，占一个缓存行
//
// 原子证明（单写者计数器与计量镜像）：
// - 每个分片只由所属数据 Worker 线程通过 store(load(relaxed) +/- delta, relaxed)
//   更新，不存在并发写者，x86-64 下不生成 lock RMW 指令。
// - 主控线程监控循环以 load(relaxed) 无锁采样速率与静默边沿，不建立跨对象同步。
// ============================================================================
struct alignas(64) StatsShard {
    std::atomic<uint64_t> bytes_in{0};
    std::atomic<uint64_t> bytes_out{0};
    std::atomic<uint64_t> connections_total{0};
    std::atomic<uint64_t> connections_active{0};
    std::atomic<uint64_t> errors{0};
    std::atomic<uint64_t> active_load_connections{0};
    std::atomic<uint64_t> udp_sockets{0};
    std::atomic<uint64_t> cold_generation{0};

    static void AddRelaxed(std::atomic<uint64_t>& counter, uint64_t delta) noexcept {
        counter.store(counter.load(std::memory_order_relaxed) + delta,
                      std::memory_order_relaxed);
    }
    static void SubRelaxed(std::atomic<uint64_t>& counter, uint64_t delta) noexcept {
        counter.store(counter.load(std::memory_order_relaxed) - delta,
                      std::memory_order_relaxed);
    }

    void AddBytesIn(uint64_t delta) noexcept { AddRelaxed(bytes_in, delta); }
    void AddBytesOut(uint64_t delta) noexcept { AddRelaxed(bytes_out, delta); }
    void OnConnectionAccepted() noexcept {
        AddRelaxed(connections_total, 1);
        AddRelaxed(connections_active, 1);
    }
    void OnConnectionClosed() noexcept { SubRelaxed(connections_active, 1); }
    void OnError() noexcept { AddRelaxed(errors, 1); }
    void OnColdChange() noexcept { AddRelaxed(cold_generation, 1); }

    [[nodiscard]] StatsSnapshot Snapshot() const noexcept {
        StatsSnapshot snapshot;
        snapshot.connections_total = connections_total.load(std::memory_order_relaxed);
        snapshot.connections_active = connections_active.load(std::memory_order_relaxed);
        snapshot.bytes_in = bytes_in.load(std::memory_order_relaxed);
        snapshot.bytes_out = bytes_out.load(std::memory_order_relaxed);
        snapshot.errors = errors.load(std::memory_order_relaxed);
        return snapshot;
    }

    [[nodiscard]] WorkerRuntimeStatsSnapshot RuntimeSnapshot(uint32_t worker_id = 0) const noexcept {
        WorkerRuntimeStatsSnapshot snapshot;
        snapshot.udp_sockets = static_cast<size_t>(udp_sockets.load(std::memory_order_relaxed));
        snapshot.stats = Snapshot();
        snapshot.worker_id = worker_id;
        snapshot.active_connections = static_cast<uint32_t>(
            active_load_connections.load(std::memory_order_relaxed));
        return snapshot;
    }
};

static_assert(sizeof(StatsShard) == 64);

// The single accepted/closed accounting of one connection or logical
// substream: accepted on construction, closed once on destruction. Moving
// transfers the pending close.
class ConnectionStatsScope {
public:
    explicit ConnectionStatsScope(StatsShard& stats) noexcept
        : stats_(&stats) {
        stats_->OnConnectionAccepted();
    }

    ~ConnectionStatsScope() noexcept {
        if (stats_) {
            stats_->OnConnectionClosed();
        }
    }

    ConnectionStatsScope(ConnectionStatsScope&& other) noexcept
        : stats_(std::exchange(other.stats_, nullptr)) {}
    ConnectionStatsScope(const ConnectionStatsScope&) = delete;
    ConnectionStatsScope& operator=(const ConnectionStatsScope&) = delete;
    ConnectionStatsScope& operator=(ConnectionStatsScope&&) = delete;

private:
    StatsShard* stats_;
};

// ============================================================================
// 优化的分片统计管理器
// ============================================================================
class ShardedStats {
public:
    // Requires at least one Worker; each Worker owns exactly one shard.
    explicit ShardedStats(uint32_t num_workers)
        : num_workers_(num_workers)
        , shards_(num_workers > 0 ? std::make_unique<StatsShard[]>(num_workers) : nullptr)
        , last_sample_time_(std::chrono::steady_clock::now()) {
        if (num_workers_ == 0) {
            throw std::invalid_argument("stats require at least one worker shard");
        }
    }

    [[nodiscard]] uint32_t ShardCount() const noexcept { return num_workers_; }

    // A Worker id outside the configured range has no owner shard; sharing
    // another Worker's executor-exclusive shard would race, so it throws.
    StatsShard& GetShard(uint32_t worker_id) {
        if (worker_id >= num_workers_) {
            throw std::out_of_range("stats worker_id out of range");
        }
        return shards_[worker_id];
    }

    const StatsShard& GetShard(uint32_t worker_id) const {
        if (worker_id >= num_workers_) {
            throw std::out_of_range("stats worker_id out of range");
        }
        return shards_[worker_id];
    }

    [[nodiscard]] StatsSnapshot WithCurrentRate(StatsSnapshot snapshot) const {
        snapshot.bytes_in_rate  = current_in_rate_;
        snapshot.bytes_out_rate = current_out_rate_;
        return snapshot;
    }

    // 采样（每秒调用）
    void SampleNow(const StatsSnapshot& snapshot) {
        auto now = std::chrono::steady_clock::now();
        auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            now - last_sample_time_).count();
        if (elapsed_ms <= 0) return;

        const uint64_t delta_in = snapshot.bytes_in >= last_bytes_in_
            ? snapshot.bytes_in - last_bytes_in_
            : 0;
        const uint64_t delta_out = snapshot.bytes_out >= last_bytes_out_
            ? snapshot.bytes_out - last_bytes_out_
            : 0;

        // 写入环形缓冲区：start_time = 本周期起始（上次采样时间）
        samples_[sample_index_] = {delta_in, delta_out, last_sample_time_, true};
        sample_index_ = (sample_index_ + 1) % kWindowSize;

        // 滑动窗口：遍历所有有效采样点，累加增量 / 计算时间跨度
        uint64_t window_in  = 0;
        uint64_t window_out = 0;
        std::chrono::steady_clock::time_point oldest_start = now;
        bool has_valid = false;

        for (const auto& s : samples_) {
            if (!s.valid) continue;
            window_in  += s.bytes_in;
            window_out += s.bytes_out;
            if (s.start_time < oldest_start) oldest_start = s.start_time;
            has_valid = true;
        }

        if (has_valid) {
            // 时间窗口 = 最旧采样起始 → 本次采样结束（now）
            auto window_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                now - oldest_start).count();
            if (window_ms > 0) {
                current_in_rate_ = window_in  * 1000.0 / window_ms;
                current_out_rate_ = window_out * 1000.0 / window_ms;
            }
        }

        last_bytes_in_    = snapshot.bytes_in;
        last_bytes_out_   = snapshot.bytes_out;
        last_sample_time_ = now;
    }

private:
    uint32_t num_workers_ = 0;
    std::unique_ptr<StatsShard[]> shards_;

    // 速率计算（10 秒滑动平均窗口）
    static constexpr size_t kWindowSize = 10;

    struct Sample {
        uint64_t bytes_in   = 0;
        uint64_t bytes_out  = 0;
        std::chrono::steady_clock::time_point start_time;   // 本采样周期的起始时刻（= 上次采样时间）
        bool valid = false;      // 是否已写入有效数据
    };

    std::array<Sample, kWindowSize> samples_;
    size_t sample_index_ = 0;

    uint64_t last_bytes_in_ = 0;
    uint64_t last_bytes_out_ = 0;
    std::chrono::steady_clock::time_point last_sample_time_;

    double current_in_rate_ = 0;
    double current_out_rate_ = 0;
};

// 格式化字节数
[[nodiscard]] inline std::string FormatBytes(uint64_t bytes) {
    constexpr std::string_view units[] = {"B", "KB", "MB", "GB", "TB"};
    int unit_index = 0;
    double value = static_cast<double>(bytes);

    while (value >= 1024 && unit_index < 4) {
        value /= 1024;
        unit_index++;
    }

    if (unit_index == 0) {
        return std::format("{}{}", bytes, units[unit_index]);
    }
    return std::format("{:.2f}{}", value, units[unit_index]);
}

}  // namespace app


namespace common {
struct Traffic;
}  // namespace common

namespace app {

struct UserTraffic {
    uint64_t upload = 0;
    uint64_t download = 0;
};

struct UserTrafficCounters {
    std::unordered_map<int64_t, UserTraffic> users;

    [[nodiscard]] bool empty() const noexcept { return users.empty(); }
    [[nodiscard]] size_t size() const noexcept { return users.size(); }

    auto begin() noexcept { return users.begin(); }
    auto end() noexcept { return users.end(); }
    auto begin() const noexcept { return users.begin(); }
    auto end() const noexcept { return users.end(); }
};


class SessionTrackingState {
    struct Account {
        UserTraffic completed;
        size_t active = 0;
    };
    struct AccountBucket;

public:
    struct ActiveSession {
        ActiveSession* prev = nullptr;
        ActiveSession* next = nullptr;
        int64_t user_id = 0;
        common::Traffic* traffic = nullptr;
        uint64_t last_reported_up = 0;
        uint64_t last_reported_down = 0;
        // 非空即已挂入 bucket 的活跃链表。
        AccountBucket* bucket = nullptr;
        Account* account = nullptr;
    };

    SessionTrackingState();
    ~SessionTrackingState();

    // Active sessions borrow bucket and account addresses inside this owner.
    SessionTrackingState(const SessionTrackingState&) = delete;
    SessionTrackingState& operator=(const SessionTrackingState&) = delete;
    SessionTrackingState(SessionTrackingState&&) = delete;
    SessionTrackingState& operator=(SessionTrackingState&&) = delete;

    void RegisterActiveSession(ActiveSession& node,
                               std::string_view tag,
                               int64_t user_id,
                               common::Traffic& traffic);

    void UnregisterActiveSession(ActiveSession& node) noexcept;

    // Moves every pending delta of `tag` out of the ledger. Live sessions keep
    // counting from here; only idle accounts are released.
    [[nodiscard]] UserTrafficCounters TakeTraffic(std::string_view tag);

private:
    struct AccountBucket {
        std::string_view key;
        std::unordered_map<int64_t, Account> traffic;
        ActiveSession* active_head = nullptr;
    };

    std::unordered_map<std::string,
                       AccountBucket,
                       common::TransparentStringHash,
                       common::TransparentStringEq> accounts_;
};

}  // namespace app
