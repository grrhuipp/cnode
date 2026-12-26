#pragma once

#include "common/asio_types.hpp"
#include "common/defaults.hpp"
#include "common/error.hpp"
#include "common/rule.hpp"
#include "common/constants.hpp"
#include "proxy/anytls_padding.hpp"
#include "transport/stream_settings.hpp"

#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <vector>


namespace transport {
class DnsResolver;
}  // namespace transport

namespace api {

// ============================================================================
// Config - XrayR api.Config style single-node panel client configuration
// ============================================================================
struct Config {
    std::string Name;
    std::string Type = std::string(common::kV2Board);
    std::string APIHost;
    std::string Key;
    std::chrono::seconds RequestTimeout{common::kPanelRequestTimeout};
    int NodeID = 0;
    std::string NodeType = std::string(common::kDefaultNodeProtocol);
};

// ============================================================================
// UserInfo / NodeInfo / UserTraffic - XrayR api model names
// ============================================================================
struct UserInfo {
    int64_t UID = 0;
    std::string Email;
    uint64_t SpeedLimit = 0;  // Bps, 0 = unlimited
    uint32_t DeviceLimit = 0;
    std::string UUID;
    std::string Flow;
};

struct NodeInfo {
    std::string NodeType = std::string(common::kDefaultNodeProtocol);
    uint16_t Port = 0;
    std::string TransportProtocol = std::string(common::kTcp);
    std::string Host;
    std::string Path;
    bool EnableTLS = false;
    bool EnableReality = false;
    std::string Flow;
    std::string ServiceName;
    transport::RealityConfig Reality;
    std::string CypherMethod;
    std::string ShadowsocksServerKey;
    std::shared_ptr<const proxy::AnyTlsPaddingScheme> PaddingScheme;
    uint32_t HysteriaUpMbps = 0;
    uint32_t HysteriaDownMbps = 0;
    // cnode local runtime extensions that are normalized from panel/config cold path.
    std::string TLSServerName;
    int PullInterval = common::kPanelPullInterval;
    int PushInterval = common::kPanelPushInterval;
};

struct UserTraffic {
    int64_t UID = 0;
    int64_t Upload = 0;
    int64_t Download = 0;
};

struct OnlineUser {
    int64_t UID = 0;
    std::string IP;
};

struct NodeInfoFetchResult : common::ResultStatus {
    std::optional<api::NodeInfo> node_info;
    std::vector<common::DetectRule> rules;
    std::string etag;
    bool not_modified = false;

    [[nodiscard]] bool Ok() const noexcept {
        return common::ResultStatus::Ok() && (not_modified || node_info.has_value());
    }

    [[nodiscard]] static NodeInfoFetchResult Success(
        api::NodeInfo node_info, std::vector<common::DetectRule> rules, std::string etag) {
        NodeInfoFetchResult result;
        result.node_info = std::move(node_info);
        result.rules = std::move(rules);
        result.etag = std::move(etag);
        return result;
    }

    [[nodiscard]] static NodeInfoFetchResult Fail(common::ErrorCode code, std::string msg = {}) {
        NodeInfoFetchResult result;
        result.SetError(code, msg);
        return result;
    }

    [[nodiscard]] static NodeInfoFetchResult NotModified() {
        NodeInfoFetchResult result;
        result.not_modified = true;
        return result;
    }
};

struct UserListFetchResult : common::ResultStatus {
    std::vector<api::UserInfo> users;
    std::string etag;
    bool not_modified = false;

    [[nodiscard]] static UserListFetchResult Success(
        std::vector<api::UserInfo> value, std::string etag) {
        UserListFetchResult result;
        result.users = std::move(value);
        result.etag = std::move(etag);
        return result;
    }

    [[nodiscard]] static UserListFetchResult Fail(common::ErrorCode code, std::string msg = {}) {
        UserListFetchResult result;
        result.SetError(code, msg);
        return result;
    }

    [[nodiscard]] static UserListFetchResult NotModified() {
        UserListFetchResult result;
        result.not_modified = true;
        return result;
    }
};

enum class TrafficReportStatus : uint8_t {
    // HTTP 200 received: panel accepted the batch.
    Delivered,
    // Failed before attempting the first HTTP write: safe to retry.
    Unsent,
    // Request bytes were written (or started writing), then connection/timeout
    // or non-200 occurred: non-idempotent /push must not resend this batch.
    IndeterminateAfterWrite,
};

// ============================================================================
// API - XrayR api.API style panel interface
// ============================================================================
class API {
public:
    virtual ~API() noexcept = default;

    virtual net::awaitable<NodeInfoFetchResult>
    GetNodeInfo(std::string committed_etag) = 0;

    // The validator belongs to the last successfully published user snapshot.
    // A complete response body is decoded on `decode_executor`, off the
    // caller's event loop; the result resumes on the caller's executor.
    virtual net::awaitable<UserListFetchResult>
    GetUserList(std::string committed_etag, net::any_io_executor decode_executor) = 0;

    virtual net::awaitable<bool>
    ReportNodeOnlineUsers(const std::vector<api::OnlineUser>& online_users) = 0;

    // Once a write is attempted, even cancellation must return a definitive
    // retry decision. An exception escaping this call means no write began.
    virtual net::awaitable<TrafficReportStatus>
    ReportUserTraffic(const std::vector<api::UserTraffic>& data) = 0;

};

using PanelClientFactory = std::unique_ptr<API> (*)(
    net::io_context& io_context,
    Config config,
    transport::DnsResolver& dns_service);

void RegisterPanelClient(std::string_view type, PanelClientFactory factory);

[[nodiscard]] std::unique_ptr<API> CreatePanelClient(
    net::io_context& io_context,
    Config config,
    transport::DnsResolver& dns_service);

}  // namespace api

