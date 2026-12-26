#include <gtest/gtest.h>

#include "api/request_task.hpp"
#include "api/api.hpp"
#include "app/dns.hpp"
#include <asio/as_tuple.hpp>
#include <asio/bind_cancellation_slot.hpp>
#include <asio/cancellation_signal.hpp>
#include <asio/steady_timer.hpp>
#include <asio/read.hpp>
#include <asio/read_until.hpp>
#include <asio/streambuf.hpp>
#include <asio/thread_pool.hpp>
#include <asio/write.hpp>
#include <algorithm>
#include <zlib.h>

#include <exception>
#include <stdexcept>
#include <string_view>

namespace {

using Response = ::api::PanelHttpResponse;
using ::api::ExecutePanelHttpRequest;
using namespace std::chrono_literals;


struct ExchangeState {
    bool started = false;
    bool released = false;
    bool aborted = false;
};

struct ExchangeLifetime {
    ExchangeState& state;
    explicit ExchangeLifetime(ExchangeState& value) : state(value) { state.started = true; }
    ~ExchangeLifetime() { state.released = true; }
};

enum class WaitResult { Throw, FailureValue, CompleteResponse };

net::awaitable<Response> WaitingExchange(ExchangeState& state, WaitResult result) {
    ExchangeLifetime lifetime(state);
    net::steady_timer gate(co_await net::this_coro::executor,
                          net::steady_timer::time_point::max());
    if (result == WaitResult::Throw) {
        co_await gate.async_wait(net::use_awaitable);
    } else {
        const auto [error] = co_await gate.async_wait(net::as_tuple(net::use_awaitable));
        state.aborted = error == net::error::operation_aborted;
    }
    // CompleteResponse models an already received response followed by a
    // cancelled TLS close_notify. FailureValue models a parser/DNS I/O error.
    co_return result == WaitResult::CompleteResponse
        ? Response{200, "acknowledged", "response-etag", false}
        : Response{-1, "read failed", {}, false};
}

net::awaitable<Response> ImmediateExchange(bool fail) {
    if (fail) throw std::runtime_error("original request failure");
    co_return Response{304, {}, "cached-etag", true};
}

class OrdinaryRequest : public testing::TestWithParam<bool> {};
TEST_P(OrdinaryRequest, DrainsDeadlineAndPreservesCompletionCategory) {
    const bool fail = GetParam();
    net::io_context io;
    bool completed = false;
    std::exception_ptr failure;
    Response response;
    net::co_spawn(io, ExecutePanelHttpRequest(ImmediateExchange(fail), 30s),
        [&](std::exception_ptr error, Response value) {
            completed = true;
            failure = error;
            response = std::move(value);
        });
    // A long request deadline must be cancelled and drained on early completion.
    io.run();
    ASSERT_TRUE(completed);
    ASSERT_FALSE(failure);
    if (fail) {
        EXPECT_EQ(response.status, -1);
    } else {
        EXPECT_EQ(response.status, 304);
        EXPECT_TRUE(response.not_modified);
        EXPECT_EQ(response.etag, "cached-etag");
    }
}
INSTANTIATE_TEST_SUITE_P(Outcomes, OrdinaryRequest, testing::Bool());

class RequestTimeout : public testing::TestWithParam<WaitResult> {};
TEST_P(RequestTimeout, JoinsExchangeBeforeReturningAndPreservesCompletedResponse) {
    const auto result = GetParam();
    net::io_context io;
    ExchangeState state;
    bool completed = false;
    bool released_before_completion = false;
    std::exception_ptr failure;
    Response response;
    net::co_spawn(io, ExecutePanelHttpRequest(WaitingExchange(state, result), 20ms),
        [&](std::exception_ptr error, Response value) {
            completed = true;
            released_before_completion = state.released;
            failure = error;
            response = std::move(value);
        });
    io.run();
    ASSERT_TRUE(completed);
    EXPECT_TRUE(state.started);
    EXPECT_TRUE(released_before_completion);
    ASSERT_FALSE(failure);
    if (result == WaitResult::CompleteResponse) {
        EXPECT_TRUE(state.aborted);
        EXPECT_EQ(response.status, 200);
        EXPECT_EQ(response.body, "acknowledged");
        EXPECT_EQ(response.etag, "response-etag");
    } else {
        EXPECT_EQ(response.status, -1);
    }
}
INSTANTIATE_TEST_SUITE_P(ExchangeOutcomes, RequestTimeout, testing::Values(
    WaitResult::Throw, WaitResult::FailureValue, WaitResult::CompleteResponse));

class RequestCancellation : public testing::TestWithParam<WaitResult> {};
TEST_P(RequestCancellation, JoinsExchangeAndPropagatesCallerCancellation) {
    const auto result = GetParam();
    net::io_context io;
    net::cancellation_signal cancellation;
    ExchangeState state;
    bool completed = false;
    bool released_before_completion = false;
    std::exception_ptr failure;
    net::co_spawn(io, ExecutePanelHttpRequest(WaitingExchange(state, result), 30s),
        net::bind_cancellation_slot(cancellation.slot(),
            [&](std::exception_ptr error, Response) {
                completed = true;
                released_before_completion = state.released;
                failure = error;
            }));
    io.poll();
    EXPECT_TRUE(state.started);
    EXPECT_FALSE(completed);
    cancellation.emit(net::cancellation_type::terminal);
    io.run();
    ASSERT_TRUE(completed);
    EXPECT_TRUE(released_before_completion);
    ASSERT_TRUE(failure);
    try {
        std::rethrow_exception(failure);
    } catch (const std::system_error& error) {
        EXPECT_EQ(error.code(), net::error::operation_aborted);
    }
    catch (...) {
        FAIL() << "caller cancellation must propagate a system error";
    }
}
INSTANTIATE_TEST_SUITE_P(ExchangeOutcomes, RequestCancellation,
    testing::Values(WaitResult::Throw, WaitResult::FailureValue));

// Exercise the public panel consumer over a real socket, not a private parser.
std::string PaddingHeaders(size_t bytes) {
    std::string out;
    while (bytes != 0) {
        size_t wire = std::min(bytes, size_t{64 * 1024 + 2});
        if (bytes > wire && bytes - wire < 4) wire -= 4;
        out += "X:";
        out.append(wire - 4, 'p');
        out += "\r\n";
        bytes -= wire;
    }
    return out;
}

class PanelHttpConsumer : public testing::TestWithParam<std::string_view> {};
TEST_P(PanelHttpConsumer, PreservesResponseBoundariesAndValidatorIdentity) {
    const auto mode = GetParam();
    net::io_context io;
    // Decoding runs on a separate resident thread and resumes on `io`.
    net::thread_pool decoder(1);
    ::app::DnsConfig dns_config;
    dns_config.servers = {{net::ip::address_v4::loopback(), 53}};
    ::app::DNSWorker resolver(io, dns_config, 16);
    tcp::acceptor acceptor(io, {net::ip::address_v4::loopback(), 0});
    ::api::Config config;
    config.Name = "http-consumer";
    config.Key = "panel-consumer-secret";
    config.NodeID = 1;
    config.NodeType = "vless";
    config.APIHost = "http://127.0.0.1:" + std::to_string(acceptor.local_endpoint().port());
    config.RequestTimeout = 2s;
    auto client = ::api::CreatePanelClient(io, std::move(config), resolver);
    std::exception_ptr server_failure, client_failure;
    bool served = false, completed = false;
    api::UserListFetchResult result;
    auto serve = [&]() -> net::awaitable<void> {
        auto socket = co_await acceptor.async_accept(net::use_awaitable);
        net::streambuf request;
        co_await net::async_read_until(socket, request, "\r\n\r\n", net::use_awaitable);
        const auto bytes = request.data();
        const std::string text(static_cast<const char*>(bytes.data()), bytes.size());
        EXPECT_NE(text.find("If-None-Match: committed-users\r\n"), std::string::npos);
        EXPECT_TRUE(text.starts_with("GET /api/v1/server/UniProxy/user?"));
        const std::string body = R"({"users":[]})";
        std::string response = "HTTP/1.1 200 OK\r\nETag: \"candidate-users\"\r\n";
        const bool legal_boundary = mode.ends_with("-legal");
        if (mode.starts_with("head-")) {
            const std::string tail = "Content-Length: 12\r\n\r\n";
            if (mode.starts_with("head-line"))
                response += "X:" + std::string(64 * 1024 - 2 +
                    (legal_boundary ? 0 : 1), 'p') + "\r\n";
            else if (mode.starts_with("head-total"))
                response += PaddingHeaders(256 * 1024 +
                    (legal_boundary ? 0 : 1) - response.size() - tail.size());
            else
                response += PaddingHeaders(16 * 1024);
            response += tail + body;
        } else if (mode == "interim-large-legal") {
            response = "HTTP/1.1 103 Early Hints\r\n" + PaddingHeaders(16 * 1024) +
                "\r\n" + response + "Content-Length: 12\r\n\r\n" + body;
        } else if (mode == "interim-total-over") {
            const std::string interim = "HTTP/1.1 103 Early Hints\r\n";
            response = interim + PaddingHeaders(128 * 1024 - interim.size() - 2) +
                "\r\n" + response;
            response += PaddingHeaders(256 * 1024 + 1 - response.size() -
                std::string_view("Content-Length: 12\r\n\r\n").size());
            response += "Content-Length: 12\r\n\r\n" + body;
        } else if (mode.starts_with("chunk-line") || mode.starts_with("trailer-") ||
                   mode == "combined-budget-over") {
            if (mode == "combined-budget-over") response += PaddingHeaders(160 * 1024);
            response += "Transfer-Encoding: chunked\r\n\r\n";
            const size_t head_bytes = response.size();
            if (mode.starts_with("chunk-line"))
                response += "c;p=" + std::string(64 * 1024 - 4 +
                    (legal_boundary ? 0 : 1), 'p') + "\r\n";
            else
                response += "c\r\n";
            response += body + "\r\n0\r\n";
            if (mode.starts_with("trailer-line"))
                response += "X:" + std::string(64 * 1024 - 2 +
                    (legal_boundary ? 0 : 1), 'p') + "\r\n";
            else if (mode == "trailer-many-legal")
                for (size_t i = 0; i < 256; ++i) response += "X:p\r\n";
            else if (mode.starts_with("trailer-total"))
                response += PaddingHeaders(256 * 1024 - head_bytes - 2 +
                    (legal_boundary ? 0 : 1));
            else if (mode == "combined-budget-over")
                response += PaddingHeaders(110 * 1024);
            response += "\r\n";
        } else if (mode == "chunked" || mode == "bad-trailer" || mode == "chunk-residual") {
            response += "Transfer-Encoding: chunked\r\n\r\nc;source=panel\r\n" + body +
                "\r\n0\r\n" + (mode == "bad-trailer" ? "bad trailer\r\n" : "X-Panel: complete\r\n") + "\r\n";
            if (mode == "chunk-residual") response += "not-body";
        } else if (mode == "not-modified") {
            response = "HTTP/1.1 103 Early Hints\r\nLink: </panel>\r\n\r\n"
                       "HTTP/1.1 304 Not Modified\r\nContent-Length: 67108865\r\n\r\n";
        } else if (mode == "oversized") {
            response += "Content-Length: 67108865\r\n\r\n";
        } else if (mode == "oversized-chunk") {
            response += "Transfer-Encoding: chunked\r\n\r\n4000001\r\n";
        } else if (mode == "ambiguous") {
            response += "Transfer-Encoding: chunked\r\nContent-Length: 12\r\n\r\n"
                        "c\r\n" + body + "\r\n0\r\n\r\n";
        } else if (mode == "close-delimited") {
            response += "Connection: close\r\n\r\n" + body;
        } else {
            response += "Content-Length: " + std::to_string(mode == "truncated" ? 100 : body.size()) +
                "\r\n\r\n" + body;
            if (mode == "fixed-residual") response += "not-body";
        }
        served = true;
        const auto [write_error, written] = co_await net::async_write(
            socket, net::buffer(response), net::as_tuple(net::use_awaitable));
        (void)written;
        if (legal_boundary || mode == "fixed" || mode == "chunked" || mode == "close-delimited")
            EXPECT_FALSE(write_error);
    };
    net::co_spawn(io, serve(), [&](std::exception_ptr failure) { server_failure = failure; });
    net::co_spawn(io, client->GetUserList("committed-users", decoder.get_executor()),
        [&](std::exception_ptr failure, api::UserListFetchResult value) {
            client_failure = failure;
            result = std::move(value);
            completed = true;
        });
    io.run();
    io.restart();
    net::co_spawn(io, resolver.AsyncJoin(), [&](std::exception_ptr failure) {
        if (failure) client_failure = failure;
    });
    io.run();
    ASSERT_FALSE(server_failure);
    ASSERT_FALSE(client_failure);
    ASSERT_TRUE(served);
    ASSERT_TRUE(completed);
    if (mode == "not-modified") {
        EXPECT_TRUE(result.Ok());
        EXPECT_TRUE(result.not_modified);
    } else if (mode == "fixed" || mode == "chunked" || mode == "close-delimited" ||
               mode.ends_with("-legal")) {
        EXPECT_TRUE(result.Ok());
        EXPECT_FALSE(result.not_modified);
        EXPECT_TRUE(result.users.empty());
        EXPECT_EQ(result.etag, "candidate-users");
    } else {
        EXPECT_FALSE(result.Ok());
        EXPECT_FALSE(result.not_modified);
        EXPECT_TRUE(result.etag.empty());
        if (mode == "oversized" || mode == "oversized-chunk")
            EXPECT_NE(result.error_msg.find("HTTP body too large"), std::string::npos);
    }
}
INSTANTIATE_TEST_SUITE_P(RealHttp, PanelHttpConsumer, testing::Values(
    "fixed", "chunked", "close-delimited", "not-modified", "oversized",
    "ambiguous", "truncated", "bad-trailer", "fixed-residual", "chunk-residual", "oversized-chunk",
    "head-large-legal", "head-line-legal", "head-line-over", "head-total-legal", "head-total-over",
    "interim-large-legal", "interim-total-over", "chunk-line-legal", "chunk-line-over",
    "trailer-line-legal", "trailer-line-over", "trailer-many-legal",
    "trailer-total-legal", "trailer-total-over", "combined-budget-over"));

std::string GzipCompress(std::string_view input) {
    z_stream zs{};
    if (deflateInit2(&zs, Z_BEST_SPEED, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        throw std::runtime_error("deflateInit2 failed");
    }
    struct Guard {
        z_stream& s;
        ~Guard() { deflateEnd(&s); }
    } guard{zs};

    std::string out;
    std::array<uint8_t, 16384> chunk{};
    size_t offset = 0;
    while (offset < input.size()) {
        const size_t step = std::min<size_t>(input.size() - offset, 1u << 20);
        zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(input.data() + offset));
        zs.avail_in = static_cast<uInt>(step);
        offset += step;
        const int flush = offset == input.size() ? Z_FINISH : Z_NO_FLUSH;
        int rc = Z_OK;
        do {
            zs.next_out = chunk.data();
            zs.avail_out = static_cast<uInt>(chunk.size());
            rc = deflate(&zs, flush);
            if (rc == Z_STREAM_ERROR) throw std::runtime_error("deflate failed");
            out.append(reinterpret_cast<const char*>(chunk.data()), chunk.size() - zs.avail_out);
        } while (zs.avail_out == 0);
    }
    if (input.empty()) {
        zs.next_in = nullptr;
        zs.avail_in = 0;
        int rc = Z_OK;
        do {
            zs.next_out = chunk.data();
            zs.avail_out = static_cast<uInt>(chunk.size());
            rc = deflate(&zs, Z_FINISH);
            out.append(reinterpret_cast<const char*>(chunk.data()), chunk.size() - zs.avail_out);
        } while (rc != Z_STREAM_END);
    }
    return out;
}

net::awaitable<std::pair<std::string, std::string>> ReadSingleHttpRequest(
    tcp::socket& socket, net::streambuf& buffer) {
    co_await net::async_read_until(socket, buffer, "\r\n\r\n", net::use_awaitable);
    const auto raw = buffer.data();
    const std::string_view all(static_cast<const char*>(raw.data()), raw.size());
    const size_t head_end = all.find("\r\n\r\n") + 4;
    std::string head(all.substr(0, head_end));
    buffer.consume(head_end);

    size_t content_length = 0;
    size_t pos = 0;
    while (pos < head.size()) {
        const size_t eol = head.find("\r\n", pos);
        if (eol == std::string::npos || eol == pos) break;
        std::string_view line(head.data() + pos, eol - pos);
        if (line.starts_with("Content-Length: ")) {
            content_length = std::stoull(std::string(line.substr(16)));
        }
        pos = eol + 2;
    }
    if (buffer.size() < content_length) {
        co_await net::async_read(
            socket, buffer, net::transfer_exactly(content_length - buffer.size()), net::use_awaitable);
    }
    std::string body(content_length, '\0');
    std::istream is(&buffer);
    is.read(body.data(), static_cast<std::streamsize>(content_length));
    co_return std::pair{std::move(head), std::move(body)};
}

TEST(PanelKeepAlivePool, OnlyPreWriteFailureAllowsAnAdditivePushToBeRetried) {
    net::io_context io;
    app::DnsConfig dns_config{.servers = {{net::ip::address_v4::loopback(), 53}}};
    app::DNSWorker resolver(io, dns_config, 16);
    tcp::acceptor peer(io);
    peer.open(tcp::v4());
    peer.bind({net::ip::address_v4::loopback(), 0});
    api::Config config;
    config.Name = "push-cancellation";
    config.APIHost = "http://127.0.0.1:" + std::to_string(peer.local_endpoint().port());
    config.Key = "test-key";
    config.NodeID = 1;
    config.RequestTimeout = 2s;
    auto client = api::CreatePanelClient(io, std::move(config), resolver);
    const std::vector<api::UserTraffic> batch{{.UID = 9, .Upload = 23, .Download = 42}};
    net::cancellation_signal stop;
    bool received = false;
    unsigned completions = 0;
    std::exception_ptr failure;
    auto push = [&]() -> net::awaitable<void> {
        // The endpoint is reserved, but is not listening yet.
        EXPECT_EQ(co_await client->ReportUserTraffic(batch), api::TrafficReportStatus::Unsent);
        peer.listen();
        auto serve = [&]() -> net::awaitable<void> {
            auto socket = co_await peer.async_accept(net::use_awaitable);
            net::streambuf buffer;
            auto [head, body] = co_await ReadSingleHttpRequest(socket, buffer);
            EXPECT_TRUE(head.starts_with("POST /api/v1/server/UniProxy/push?"));
            EXPECT_EQ(body, R"({"9":[23,42]})");
            received = true;
            stop.emit(net::cancellation_type::terminal);
            std::array<char, 1> byte;
            const auto [error, count] = co_await socket.async_read_some(
                net::buffer(byte), net::as_tuple(net::use_awaitable));
            EXPECT_EQ(count, 0u);
            EXPECT_TRUE(error == net::error::eof || error == net::error::connection_reset);
        };
        net::co_spawn(io, client->ReportUserTraffic(batch), net::bind_cancellation_slot(stop.slot(),
            [&failure, &peer, &completions](std::exception_ptr error, api::TrafficReportStatus status) {
                ++completions;
                if (error) failure = error;
                EXPECT_EQ(status, api::TrafficReportStatus::IndeterminateAfterWrite);
                peer.close();
            }));
        co_await serve();
        co_await resolver.AsyncJoin();
    };
    net::co_spawn(io, push(), [&](std::exception_ptr error) { if (error) failure = error; });
    io.run_for(5s);
    if (failure) std::rethrow_exception(failure);
    EXPECT_TRUE(io.stopped()) << "cancelled HTTP exchange did not drain";
    EXPECT_TRUE(received);
    EXPECT_EQ(completions, 1u);
}

TEST(PanelKeepAlivePool, SharesSingleTcpConnectionAcrossMultipleNodesOfSamePanel) {
    net::io_context io;
    net::thread_pool decoder(1);
    ::app::DnsConfig dns_config{.servers = {{net::ip::address_v4::loopback(), 53}}};
    ::app::DNSWorker resolver(io, dns_config, 16);
    tcp::acceptor acceptor(io, {net::ip::address_v4::loopback(), 0});
    const std::string host = "http://127.0.0.1:" + std::to_string(acceptor.local_endpoint().port());

    auto make_node = [&](int node_id) {
        ::api::Config cfg;
        cfg.Name = "shared-panel";
        cfg.Key = "shared-secret";
        cfg.NodeID = node_id;
        cfg.NodeType = "vless";
        cfg.APIHost = host;
        cfg.RequestTimeout = 2s;
        return ::api::CreatePanelClient(io, std::move(cfg), resolver);
    };
    auto node1 = make_node(1);
    auto node2 = make_node(2);

    size_t accepted_connections = 0;
    size_t requests_served = 0;
    std::exception_ptr failure;

    auto serve = [&]() -> net::awaitable<void> {
        auto socket = co_await acceptor.async_accept(net::use_awaitable);
        ++accepted_connections;
        net::streambuf buf;
        for (int i = 0; i < 4; ++i) {
            auto [head, req_body] = co_await ReadSingleHttpRequest(socket, buf);
            EXPECT_NE(head.find("Connection: keep-alive\r\n"), std::string::npos);
            EXPECT_NE(head.find("Accept-Encoding: gzip\r\n"), std::string::npos);
            EXPECT_NE(head.find("token=shared-secret"), std::string::npos);
            ++requests_served;
            std::string body = R"({"users":[]})";
            if (head.find("/config?") != std::string::npos) {
                const bool first = head.find("node_id=1&") != std::string::npos;
                body = first ? R"({"server_port":10001,"network":"tcp","tls":0})"
                             : R"({"server_port":10002,"network":"tcp","tls":0})";
            } else if (head.starts_with("POST ")) {
                EXPECT_EQ(req_body, R"({"7":[100,200]})");
                body = R"({"data":"ok"})";
            }
            const std::string resp =
                "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: " +
                std::to_string(body.size()) + "\r\n\r\n" + body;
            co_await net::async_write(socket, net::buffer(resp), net::use_awaitable);
        }
    };

    auto client_flow = [&]() -> net::awaitable<void> {
        const auto info1 = co_await node1->GetNodeInfo({});
        EXPECT_TRUE(info1.Ok());
        EXPECT_EQ(info1.node_info->Port, 10001);

        const auto info2 = co_await node2->GetNodeInfo({});
        EXPECT_TRUE(info2.Ok());
        EXPECT_EQ(info2.node_info->Port, 10002);

        const auto users1 = co_await node1->GetUserList({}, decoder.get_executor());
        EXPECT_TRUE(users1.Ok());

        const auto pushed = co_await node2->ReportUserTraffic(
            {::api::UserTraffic{.UID = 7, .Upload = 100, .Download = 200}});
        EXPECT_EQ(pushed, api::TrafficReportStatus::Delivered);

        co_await resolver.AsyncJoin();
    };

    net::co_spawn(io, serve(), [&](std::exception_ptr e) { if (e) failure = e; });
    net::co_spawn(io, client_flow(), [&](std::exception_ptr e) { if (e) failure = e; });
    io.run();
    if (failure) std::rethrow_exception(failure);
    EXPECT_EQ(accepted_connections, 1u);
    EXPECT_EQ(requests_served, 4u);
}

TEST(PanelKeepAlivePool, EvictsConnectionCloseAndPeerClosedIdleSocketsAndNeverRetriesStartedPush) {
    net::io_context io;
    net::thread_pool decoder(1);
    ::app::DnsConfig dns_config{.servers = {{net::ip::address_v4::loopback(), 53}}};
    ::app::DNSWorker resolver(io, dns_config, 16);
    tcp::acceptor acceptor(io, {net::ip::address_v4::loopback(), 0});

    ::api::Config cfg;
    cfg.Name = "evict-panel";
    cfg.Key = "evict-secret";
    cfg.NodeID = 1;
    cfg.NodeType = "vless";
    cfg.APIHost = "http://127.0.0.1:" + std::to_string(acceptor.local_endpoint().port());
    cfg.RequestTimeout = 2s;
    auto client = ::api::CreatePanelClient(io, std::move(cfg), resolver);

    size_t accepted_connections = 0;
    size_t push_attempts = 0;
    std::exception_ptr failure;

    auto serve = [&]() -> net::awaitable<void> {
        // Conn 1: responds with explicit Connection: close -> client must not pool it.
        {
            auto s1 = co_await acceptor.async_accept(net::use_awaitable);
            ++accepted_connections;
            net::streambuf b1;
            (void)co_await ReadSingleHttpRequest(s1, b1);
            const std::string body = R"({"users":[]})";
            const std::string resp =
                "HTTP/1.1 200 OK\r\nETag: \"e1\"\r\nConnection: close\r\nContent-Length: " +
                std::to_string(body.size()) + "\r\n\r\n" + body;
            co_await net::async_write(s1, net::buffer(resp), net::use_awaitable);
        }
        // Conn 2: responds keep-alive, then server closes idle socket before next request.
        {
            auto s2 = co_await acceptor.async_accept(net::use_awaitable);
            ++accepted_connections;
            net::streambuf b2;
            (void)co_await ReadSingleHttpRequest(s2, b2);
            const std::string body = R"({"users":[]})";
            const std::string resp =
                "HTTP/1.1 200 OK\r\nETag: \"e2\"\r\nContent-Length: " +
                std::to_string(body.size()) + "\r\n\r\n" + body;
            co_await net::async_write(s2, net::buffer(resp), net::use_awaitable);
            s2.close();
        }
        // Conn 3: client detected s2 FIN via MSG_PEEK, reconnected on s3, then /push
        // starts on s3 (reused) and server drops mid-response -> client MUST NOT retry /push!
        {
            auto s3 = co_await acceptor.async_accept(net::use_awaitable);
            ++accepted_connections;
            net::streambuf b3;
            (void)co_await ReadSingleHttpRequest(s3, b3);
            const std::string body = R"({"users":[]})";
            const std::string resp =
                "HTTP/1.1 200 OK\r\nETag: \"e3\"\r\nContent-Length: " +
                std::to_string(body.size()) + "\r\n\r\n" + body;
            co_await net::async_write(s3, net::buffer(resp), net::use_awaitable);

            // Second request on s3 is POST /push: read full request, then drop without response!
            (void)co_await ReadSingleHttpRequest(s3, b3);
            ++push_attempts;
            s3.close();
        }
    };

    auto client_flow = [&]() -> net::awaitable<void> {
        const auto r1 = co_await client->GetUserList({}, decoder.get_executor());
        EXPECT_TRUE(r1.Ok());
        EXPECT_EQ(r1.etag, "e1");

        const auto r2 = co_await client->GetUserList({}, decoder.get_executor());
        EXPECT_TRUE(r2.Ok());
        EXPECT_EQ(r2.etag, "e2");

        // Let kernel deliver s2's FIN on loopback before next checkout.
        net::steady_timer pause(io, 10ms);
        co_await pause.async_wait(net::use_awaitable);

        const auto r3 = co_await client->GetUserList({}, decoder.get_executor());
        EXPECT_TRUE(r3.Ok());
        EXPECT_EQ(r3.etag, "e3");

        const auto pushed = co_await client->ReportUserTraffic(
            {::api::UserTraffic{.UID = 1, .Upload = 10, .Download = 20}});
        EXPECT_EQ(pushed, api::TrafficReportStatus::IndeterminateAfterWrite);

        co_await resolver.AsyncJoin();
    };

    net::co_spawn(io, serve(), [&](std::exception_ptr e) { if (e) failure = e; });
    net::co_spawn(io, client_flow(), [&](std::exception_ptr e) { if (e) failure = e; });
    io.run();
    if (failure) std::rethrow_exception(failure);
    EXPECT_EQ(accepted_connections, 3u);
    EXPECT_EQ(push_attempts, 1u);
}

TEST(PanelKeepAlivePool, DecompressesGzipResponsesAndRejectsOversizedGzipBomb) {
    net::io_context io;
    net::thread_pool decoder(1);
    ::app::DnsConfig dns_config{.servers = {{net::ip::address_v4::loopback(), 53}}};
    ::app::DNSWorker resolver(io, dns_config, 16);
    tcp::acceptor acceptor(io, {net::ip::address_v4::loopback(), 0});

    ::api::Config cfg;
    cfg.Name = "gzip-panel";
    cfg.Key = "gzip-secret";
    cfg.NodeID = 1;
    cfg.NodeType = "vless";
    cfg.APIHost = "http://127.0.0.1:" + std::to_string(acceptor.local_endpoint().port());
    cfg.RequestTimeout = 5s;
    auto client = ::api::CreatePanelClient(io, std::move(cfg), resolver);

    const std::string compressed_ok = GzipCompress(
        R"({"users":[{"id":9,"uuid":"00112233-4455-6677-8899-aabbccddeeff","speed_limit":0,"device_limit":0}]})");
    // 64 MiB + 1 KiB of zeros compresses to ~286 KiB on the wire, testing the 64 MiB decoded cap!
    const std::string bomb_plain(64 * 1024 * 1024 + 1024, '0');
    const std::string compressed_bomb = GzipCompress(bomb_plain);
    ASSERT_LT(compressed_bomb.size(), 512 * 1024u);

    size_t accepted_connections = 0;
    std::exception_ptr failure;

    auto serve = [&]() -> net::awaitable<void> {
        auto socket = co_await acceptor.async_accept(net::use_awaitable);
        ++accepted_connections;
        net::streambuf buf;

        // Exchange 1: valid gzip 200 OK over keep-alive.
        (void)co_await ReadSingleHttpRequest(socket, buf);
        const std::string r1 =
            "HTTP/1.1 200 OK\r\nETag: \"gz-1\"\r\nContent-Encoding: gzip\r\nContent-Length: " +
            std::to_string(compressed_ok.size()) + "\r\n\r\n" + compressed_ok;
        co_await net::async_write(socket, net::buffer(r1), net::use_awaitable);

        // Exchange 2 (same socket!): 304 Not Modified carrying Content-Encoding: gzip metadata.
        (void)co_await ReadSingleHttpRequest(socket, buf);
        const std::string r2 =
            "HTTP/1.1 304 Not Modified\r\nETag: \"gz-1\"\r\nContent-Encoding: gzip\r\n\r\n";
        co_await net::async_write(socket, net::buffer(r2), net::use_awaitable);

        // Exchange 3 (same socket!): gzip bomb (> 64 MiB decoded).
        (void)co_await ReadSingleHttpRequest(socket, buf);
        const std::string r3 =
            "HTTP/1.1 200 OK\r\nETag: \"gz-bomb\"\r\nContent-Encoding: gzip\r\nContent-Length: " +
            std::to_string(compressed_bomb.size()) + "\r\n\r\n" + compressed_bomb;
        IoErrorCode ignored;
        co_await net::async_write(socket, net::buffer(r3),
            net::redirect_error(net::use_awaitable, ignored));
    };

    auto client_flow = [&]() -> net::awaitable<void> {
        const auto ok_res = co_await client->GetUserList({}, decoder.get_executor());
        EXPECT_TRUE(ok_res.Ok());
        EXPECT_EQ(ok_res.users.size(), 1u);
        if (ok_res.users.size() == 1u) {
            EXPECT_EQ(ok_res.users[0].UID, 9);
        }
        EXPECT_EQ(ok_res.etag, "gz-1");

        const auto nm_res = co_await client->GetUserList("gz-1", decoder.get_executor());
        EXPECT_TRUE(nm_res.Ok());
        EXPECT_TRUE(nm_res.not_modified);

        const auto bomb_res = co_await client->GetUserList("gz-1", decoder.get_executor());
        EXPECT_FALSE(bomb_res.Ok());
        EXPECT_NE(bomb_res.error_msg.find("HTTP body too large"), std::string::npos)
            << "actual: " << bomb_res.error_msg;

        co_await resolver.AsyncJoin();
    };

    net::co_spawn(io, serve(), [&](std::exception_ptr e) { if (e) failure = e; });
    net::co_spawn(io, client_flow(), [&](std::exception_ptr e) { if (e) failure = e; });
    io.run();
    if (failure) std::rethrow_exception(failure);
    EXPECT_EQ(accepted_connections, 1u);
}
}  // namespace

