#pragma once

#include "proxy/inbound_admission.hpp"
#include "proxy/packet_inbound.hpp"

#include <stdexcept>

// Native-datagram test fixture base implementing proxy::PacketInbound directly.
class DatagramOnlyTestInbound : public proxy::PacketInbound {
public:
    [[nodiscard]] tl::expected<
        std::shared_ptr<proxy::InboundDatagramResponse>, common::ErrorCode>
    CreateDatagramResponse(const proxy::InboundDatagramResult&) override {
        return tl::unexpected(common::ErrorCode::NOT_SUPPORTED);
    }
};

// Stream-side stub for registrations that require create_tcp_handler alongside
// a PacketInbound datagram fixture.
class UnexpectedStreamTestInbound final : public proxy::Inbound {
public:
    struct Session {
        Session() = default;
        Session(const Session&) = delete;
        Session(Session&&) = delete;
        net::awaitable<tl::expected<proxy::AuthenticatedInbound, common::ErrorCode>>
        Authenticate(transport::AsyncStream&, proxy::InboundAuthentication,
                     proxy::InboundContext&) {
            throw std::logic_error("unexpected datagram fixture stream authentication");
            co_return tl::unexpected(common::ErrorCode::NOT_SUPPORTED);
        }
        proxy::InboundPrepared Prepare(std::unique_ptr<transport::AsyncStream>&,
                                        proxy::InboundContext&) {
            throw std::logic_error("unexpected datagram fixture stream preparation");
        }
    };

    UnexpectedStreamTestInbound()
        : Inbound(std::in_place_type<UnexpectedStreamTestInbound>) {}
    const app::AdmissionEnvironment& Environment() const {
        throw std::logic_error("unexpected datagram fixture stream entry");
    }
    auto SessionArguments() const noexcept { return std::tuple{}; }
};
