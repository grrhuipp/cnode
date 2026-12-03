#include <gtest/gtest.h>

#include "transport/hysteria_ingress.hpp"
#include "common/asio_types.hpp"
#include "common/defaults.hpp"

#include <openssl/rand.h>
#include <ngtcp2/ngtcp2.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <array>
#include <vector>

using namespace ::transport;

namespace {
class QuicDirectory : public testing::TestWithParam<bool> {};

class ReuseportSockets {
public:
    explicit ReuseportSockets(uint32_t count) {
        sockets.reserve(count);
        for (uint32_t worker = 0; worker < count; ++worker) {
            auto& socket = sockets.emplace_back(io, udp::v4());
            const int enabled = 1;
            if (::setsockopt(socket.native_handle(), SOL_SOCKET, SO_REUSEPORT,
                             &enabled, sizeof(enabled)) != 0)
                throw std::system_error(errno, std::system_category(), "SO_REUSEPORT");
            socket.non_blocking(true);
            socket.bind(endpoint);
            if (worker == 0) endpoint = socket.local_endpoint();
        }
    }

    uint32_t Deliver(udp::socket& client, std::span<const uint8_t> packet) {
        client.send_to(net::buffer(packet.data(), packet.size()), endpoint);
        uint32_t delivery = UINT32_MAX;
        std::array<uint8_t, 2048> received{};
        udp::endpoint peer;
        for (uint32_t worker = 0; worker < sockets.size(); ++worker) {
            IoErrorCode error;
            const auto size = sockets[worker].receive_from(net::buffer(received), peer, 0, error);
            if (error) {
                EXPECT_EQ(error, net::error::would_block);
                continue;
            }
            EXPECT_EQ(delivery, UINT32_MAX);
            delivery = worker;
            EXPECT_EQ(size, packet.size());
            EXPECT_EQ(peer, client.local_endpoint());
            EXPECT_TRUE(std::equal(packet.begin(), packet.end(), received.begin()));
        }
        EXPECT_NE(delivery, UINT32_MAX);
        return delivery;
    }

    net::io_context io;
    std::vector<udp::socket> sockets;
    udp::endpoint endpoint{net::ip::address_v4::loopback(), 0};
};

TEST_P(QuicDirectory, ServerCidRoutesAcrossClientPortsAtTheWorkerLimit) {
    constexpr uint32_t kWorkers = common::kMaxWorkers;
    rlimit descriptor_limit{};
    ASSERT_EQ(::getrlimit(RLIMIT_NOFILE, &descriptor_limit), 0);
    if (descriptor_limit.rlim_cur < kWorkers + 64) GTEST_SKIP() << "not enough file descriptors";
    ReuseportSockets group(kWorkers);
    ASSERT_TRUE(AttachQuicReuseportBpf(group.sockets.front().native_handle(), kWorkers));

    for (uint32_t target_worker : {0u, 1u, 255u, 256u, kWorkers - 1, 256u}) {
        ngtcp2_cid scid{};
        ASSERT_EQ(RAND_bytes(scid.data, kServerConnectionIdLength), 1);
        EncodeWorkerServerCid(scid, kServerConnectionIdLength, target_worker);

        SCOPED_TRACE(target_worker);
        udp::socket client(group.io, udp::endpoint(net::ip::address_v4::loopback(), 0));
        const bool long_header = GetParam();
        const size_t cid_offset = long_header ? 6 : 1;
        std::vector<uint8_t> packet(cid_offset + kServerConnectionIdLength + 16, 0x42);
        packet[0] = long_header ? 0xe0 : 0x40;
        if (long_header) {
            packet[1] = 0; packet[2] = 0; packet[3] = 0; packet[4] = 1;
            packet[5] = static_cast<uint8_t>(kServerConnectionIdLength);
        }
        std::copy_n(scid.data, kServerConnectionIdLength, packet.begin() + cid_offset);
        EXPECT_EQ(group.Deliver(client, packet), target_worker);
    }
}

TEST(QuicDirectory, UnknownInitialUsesTheSameWorkerAsTheKernelFlowHash) {
    constexpr uint32_t kWorkers = 4;
    ReuseportSockets group(kWorkers);
    udp::socket client(group.io, udp::endpoint(net::ip::address_v4::loopback(), 0));
    std::array<uint8_t, 1200> initial{0xc0, 0, 0, 0, 1, kServerConnectionIdLength};
    const auto expected = group.Deliver(client, initial);
    ASSERT_TRUE(AttachQuicReuseportBpf(group.sockets.front().native_handle(), kWorkers));
    for (uint8_t dcid_first_byte = 0; dcid_first_byte < 16; ++dcid_first_byte) {
        initial[6] = dcid_first_byte;
        initial[9] = dcid_first_byte;
        EXPECT_EQ(group.Deliver(client, initial), expected);
    }

    ngtcp2_cid invalid_worker{};
    EncodeWorkerServerCid(invalid_worker, kServerConnectionIdLength, kWorkers);
    std::copy_n(invalid_worker.data, kServerConnectionIdLength, initial.begin() + 6);
    EXPECT_EQ(group.Deliver(client, initial), expected);
    EXPECT_EQ(group.Deliver(client, std::span(initial).first(12)), expected);
}

INSTANTIATE_TEST_SUITE_P(Headers, QuicDirectory, testing::Bool(),
    [](const testing::TestParamInfo<bool>& info) {
        return info.param ? "Long" : "Short";
    });
} // namespace
