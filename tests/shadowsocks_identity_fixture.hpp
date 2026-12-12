#pragma once

#include "app/user_store.hpp"
#include "proxy/shadowsocks/ss_udp.hpp"
#include "proxy/shadowsocks/ss_inbound.hpp"
#include "proxy/shadowsocks/ss_outbound.hpp"
#include "proxy/shadowsocks/shadowsocks_protocol.hpp"
#include <asio/co_spawn.hpp>
#include <asio/use_future.hpp>
#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <span>
#include <unordered_map>
#include <vector>

namespace ss_identity_test {
using namespace app;
inline constexpr std::string_view kTag = "ss-identity-fixture";

inline void Require(bool condition) {
    if (!condition) throw std::runtime_error("SS identity fixture contract failed");
}

// Stands in for the ingress association directory: one production replay
// authority per authenticated credential and SS2022 session ID.
class UdpAssociations {
public:
    [[nodiscard]] bool Commit(const proxy::SsUdpDecodeResult& decoded) {
        proxy::InboundDatagramAssociationKey key{};
        Require(decoded.session_id && decoded.packet_id &&
                key.owner.Assign(decoded.session_owner.span()));
        key.session_id = *decoded.session_id;
        return rows_.try_emplace(key).first->second.Check(
            *decoded.packet_id, 0, {}, proxy::InboundDatagramCheck::Commit);
    }
    [[nodiscard]] size_t Size() const noexcept { return rows_.size(); }

private:
    std::unordered_map<proxy::InboundDatagramAssociationKey, proxy::Ss2022UdpAssociation,
                       proxy::InboundDatagramAssociationKeyHash> rows_;
};

// Only the transport is in memory: both ends use the production SS2022 codec.
class Wire final : public transport::AsyncStream {
public:
    std::vector<uint8_t> bytes;
    size_t offset = 0;
    net::awaitable<size_t> AsyncRead(net::mutable_buffer out) override {
        const size_t count = std::min(out.size(), bytes.size() - offset);
        if (count) std::memcpy(out.data(), bytes.data() + offset, count);
        offset += count;
        co_return count;
    }
    net::awaitable<void> WriteBuffers(std::span<const net::const_buffer> in) override {
        for (const auto& buffer : in) {
            const auto* first = static_cast<const uint8_t*>(buffer.data());
            bytes.insert(bytes.end(), first, first + buffer.size());
        }
        co_return;
    }
    net::awaitable<common::MultiBuffer> ReadMultiBuffer() override {
        co_return common::MultiBuffer{};
    }
    net::awaitable<void> WriteMultiBuffer(common::MultiBuffer input) override {
        const auto data = input.FrontSpan();
        bytes.insert(bytes.end(), data.begin(), data.end());
        co_return;
    }
    void ShutdownWrite() override {}
    void Cancel() noexcept override { NotifyCancellation(); }
    void Close() override { NotifyClosed(); }
    bool IsOpen() const override { return true; }
};

inline PreparedShadowsocksUsers Users(size_t count, const proxy::SsCipherInfo& cipher,
                                      size_t groups = 1) {
    PreparedShadowsocksUsers users;
    users.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        PreparedShadowsocksUser user;
        user.derived_key.size = cipher.key_size;
        user.derived_key.bytes.fill(0x31);
        for (size_t byte = 0; byte < sizeof(i); ++byte)
            user.derived_key.bytes[byte] = static_cast<uint8_t>((i + 1) >> (byte * 8));
        if (groups) {
            user.identity_key.size = cipher.key_size;
            user.identity_key.bytes.fill(0xa7);
            const size_t group = i % groups;
            for (size_t byte = 0; byte < sizeof(group); ++byte)
                user.identity_key.bytes[byte] = static_cast<uint8_t>(group >> (byte * 8));
        }
        Require(proxy::Hash2022Psk(user.derived_key.span(), user.psk_hash));
        user.profile.user_id = static_cast<int>(i + 1);
        users.push_back(std::move(user));
    }
    return users;
}

inline void Install(UserStore::WorkerViews& views, const PreparedShadowsocksUsers& users) {
    views.Install(UserStore::PrepareWorkerView(
        UserStore::PrepareUsers(kTag, UserSet{users})));
}

inline net::awaitable<void> PrepareWire(Wire& wire, const PreparedShadowsocksUser& user,
                                        const proxy::SsCipherInfo& cipher) {
    proxy::KeyBytes key;
    Require(key.assign(user.derived_key.span()));
    std::vector<proxy::KeyBytes> chain;
    if (!user.identity_key.empty()) {
        proxy::KeyBytes identity;
        Require(identity.assign(user.identity_key.span()));
        chain.push_back(identity);
        chain.push_back(key);
    }
    auto request = co_await proxy::WriteTCPRequest(
        common::TargetAddress("127.0.0.1", 443), cipher, key, chain, wire);
    Require(bool(request));
    common::MultiBuffer payload;
    const std::array<uint8_t, 3> data{0x17, 0x29, 0x41};
    Require(payload.AppendSpan(data));
    co_await request->request_writer.WriteMultiBuffer(std::move(payload));
}

inline void Prepare(net::io_context& io, Wire& wire, const PreparedShadowsocksUser& user,
                    const proxy::SsCipherInfo& cipher) {
    io.restart();
    auto done = net::co_spawn(io, PrepareWire(wire, user, cipher), net::use_future);
    io.run();
    done.get();
}

inline auto Authenticate(const UserStore::WorkerViews& views, net::io_context& io, Wire& wire,
                         const proxy::SsCipherInfo& cipher, proxy::SsMatchedUserHint& hint) {
    wire.offset = 0;
    io.restart();
    auto done = net::co_spawn(
        io, proxy::ReadTCPSession(wire, cipher, views, kTag, hint), net::use_future);
    io.run();
    return done.get();
}
} // namespace ss_identity_test
