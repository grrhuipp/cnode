#pragma once

#include "common/constants.hpp"
#include "common/defaults.hpp"
#include "infra/log.hpp"
#include <chrono>
#include <cstdint>
#include <filesystem>

// ============================================================================
// 运行期轻量配置 POD（不引入路由、传输、协议等重型配置头）
// ============================================================================
namespace infra {

class object;

struct AuthFailureLimitConfig {
    bool enabled = false;
    uint32_t failure_limit = 10;
    uint32_t window_seconds = 60;
    uint32_t ban_seconds = 180;
};

struct LimitsConfig {
    uint32_t max_connections = common::kMaxConnections;
    uint32_t max_connections_per_ip = common::kMaxConnectionsPerIP;
    AuthFailureLimitConfig ip_ban;

    static LimitsConfig FromJson(const object& j);
};

struct TimeoutsConfig {
    uint32_t handshake = common::kHandshakeTimeout;       // 握手阶段预算（idle + absolute deadline）
    uint32_t dial = common::kDialTimeout;                 // 拨号超时
    uint32_t write = common::kWriteTimeout;               // 连接写方向 deadline
    uint32_t idle = common::kIdleTimeout;                 // UDP/会话空闲超时
    uint32_t uplink_only = common::kUplinkOnlyTimeout;    // 下行关闭后上行最多保留多久
    uint32_t downlink_only = common::kDownlinkOnlyTimeout;// 上行关闭后下行最多保留多久

    [[nodiscard]] std::chrono::seconds HandshakeTimeout() const noexcept {
        return std::chrono::seconds(handshake);
    }

    [[nodiscard]] std::chrono::seconds DialTimeout() const noexcept {
        return std::chrono::seconds(dial);
    }

    [[nodiscard]] std::chrono::seconds WriteTimeout() const noexcept {
        return std::chrono::seconds(write);
    }

    [[nodiscard]] std::chrono::seconds IdleTimeout() const noexcept {
        return std::chrono::seconds(idle);
    }

    [[nodiscard]] std::chrono::seconds UplinkOnlyTimeout() const noexcept {
        return std::chrono::seconds(uplink_only);
    }

    [[nodiscard]] std::chrono::seconds DownlinkOnlyTimeout() const noexcept {
        return std::chrono::seconds(downlink_only);
    }

    static TimeoutsConfig FromJson(const object& j);
};

struct LogConfig {
    LogLevel level = LogLevel::INFO;
    std::filesystem::path log_dir = std::filesystem::path(common::kDefaultLogDir);
    std::filesystem::path access_path;
    std::filesystem::path error_path;
    uint16_t max_days = common::kLogRetentionDays;  // 日志保留天数（按天切割）
    bool rotate_daily = true;                       // 按本地日期切割日志
    bool gzip = true;                               // 历史日志 gzip 压缩

    static LogConfig FromJson(const object& j);
};

}  // namespace infra
