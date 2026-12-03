#pragma once

#include "ss_udp.hpp"
#include "ss_stream.hpp"
#include "proxy/inbound.hpp"
#include <functional>

namespace app { struct AdmissionEnvironment; }

namespace proxy {
struct SsTcpSession;

// Snapshot-bound user index hint: invalidated automatically whenever a hot
// reload publishes a new ShadowsocksUserList snapshot pointer.
struct SsMatchedUserHint {
    const app::UserStore::ShadowsocksUserList* snapshot = nullptr;
    size_t index = 0;

    [[nodiscard]] size_t IndexFor(
        const app::UserStore::ShadowsocksUsersView& users) const noexcept {
        return users.users.get() == snapshot && index < users.size()
            ? index
            : users.size();
    }

    void Record(const app::UserStore::ShadowsocksUsersView& users,
                size_t matched_index) noexcept {
        snapshot = users.users.get();
        index = matched_index;
    }
};

class SsInboundHandler final : public ::proxy::Inbound {
public:
    SsInboundHandler(const ::app::AdmissionEnvironment& environment,
            ::proxy::SsCipherInfo cipher_info);

    using Session = SsTcpSession;
    const app::AdmissionEnvironment& Environment() const noexcept { return environment_; }
    auto SessionArguments() noexcept {
        return std::tuple{cipher_info_, std::ref(matched_user_)};
    }

private:
    const ::app::AdmissionEnvironment& environment_;
    ::proxy::SsCipherInfo cipher_info_;
    SsMatchedUserHint matched_user_;
};

// 原生 UDP 数据报解码与回包编码处理器（对应 xray-core proxy/shadowsocks/server.go
// 的 handleUDPPayload 路径），与流式 SsInboundHandler 职责正交。
class SsPacketInboundHandler final : public ::proxy::PacketInbound {
public:
    explicit SsPacketInboundHandler(::proxy::SsCipherInfo cipher_info) noexcept
        : cipher_info_(cipher_info) {}

    [[nodiscard]] tl::expected<
        ::proxy::InboundDatagramResult,
        ::common::ErrorCode> Process(
        const ::proxy::InboundDatagramRequest& request) override;

    [[nodiscard]] tl::expected<
        std::shared_ptr<::proxy::InboundDatagramResponse>, ::common::ErrorCode>
    CreateDatagramResponse(const ::proxy::InboundDatagramResult& decoded) override;

private:
    ::proxy::SsCipherInfo cipher_info_;
};


struct ReadTCPSessionResult {
    std::shared_ptr<const app::UserStore::ShadowsocksCredential> user;
    common::TargetAddress target;
    std::optional<common::ForwardedMetadata> forwarded;
    common::InitialPayload initial_payload;
    std::optional<BodyReader> body_reader;
    KeyBytes request_salt;
};

[[nodiscard]] net::awaitable<tl::expected<ReadTCPSessionResult, common::ErrorCode>>
ReadTCPSession(transport::AsyncStream& stream,
               const SsCipherInfo& cipher_info,
               std::string_view tag,
               SsMatchedUserHint& matched_user);

[[nodiscard]] tl::expected<SsStreamWriter, common::ErrorCode>
WriteTCPResponse(const app::UserStore::ShadowsocksCredential& user,
                 const SsCipherInfo& cipher_info,
                 const KeyBytes& request_salt,
                 transport::AsyncStream& stream);
}  // namespace proxy
