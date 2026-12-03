#include <gtest/gtest.h>

#include "allocation_hook.hpp"
#include "app/dns_internal.hpp"
#include "app/worker_mailbox.hpp"
#include "common/allocator.hpp"

#include <asio/bind_cancellation_slot.hpp>
#include <asio/cancellation_signal.hpp>
#include <asio/co_spawn.hpp>
#include <asio/post.hpp>
#include <asio/steady_timer.hpp>
#include <asio/use_future.hpp>

#include <array>
#include <chrono>
#include <cstdlib>
#include <exception>
#include <new>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>

namespace {

using ::app::DnsResult;
using ::app::InflightResolves;

using namespace std::chrono_literals;

thread_local size_t fail_size = 0;
thread_local size_t injected_failures = 0;



enum class Failure { None, Query, IoQuery, CancelledQuery, ResultCopy };
template<class Service>
void JoinService(net::io_context& io, Service& service) {
    io.restart();
    auto joined = net::co_spawn(io, service.AsyncJoin(), net::use_future);
    io.run();
    joined.get();
}


net::awaitable<DnsResult> Query(net::io_context& io, size_t& calls, Failure failure) {
    ++calls;
    co_await net::post(io, net::use_awaitable);
    if (failure == Failure::Query) throw std::runtime_error("query failed");
    if (failure == Failure::IoQuery) throw ::IoSystemError(::io_error::connection_reset);
    if (failure == Failure::CancelledQuery) throw ::IoSystemError(::io_error::operation_aborted);
    DnsResult result;
    result.addresses.assign(400, net::ip::make_address("192.0.2.1"));
    if (failure == Failure::ResultCopy) {
        fail_size = result.addresses.size() * sizeof(net::ip::address);
    }
    co_return result;
}

class DnsInflightCompletion : public testing::TestWithParam<Failure> {};
TEST_P(DnsInflightCompletion, SharesQueryOutcomeAndReleasesGenerationForRetry) {
    const auto failure = GetParam();
    net::io_context io;
    InflightResolves inflight(io, 1);
    size_t calls = 0;
    size_t completed = 0;
    constexpr size_t clients = 5;
    std::array<DnsResult, clients> results;
    std::array<std::exception_ptr, clients> errors;
    net::steady_timer watchdog(io, 2s);
    bool timed_out = false;
    watchdog.async_wait([&](const ::IoErrorCode& error) {
        if (!error) { timed_out = true; inflight.RequestStop(); }
    });
    const auto failures_before = injected_failures;
    for (size_t i = 0; i < clients; ++i) {
        net::co_spawn(io, inflight.Run("coalesced.example", [&](std::string_view) {
            return Query(io, calls, failure);
        }), [&, i](std::exception_ptr error, DnsResult result) {
            errors[i] = error;
            results[i] = std::move(result);
            if (++completed == clients) watchdog.cancel();
        });
    }
    io.run();
    fail_size = 0;
    EXPECT_FALSE(timed_out);
    EXPECT_EQ(completed, clients);
    EXPECT_EQ(calls, 1u);
    if (failure == Failure::ResultCopy) {
        EXPECT_GT(injected_failures, failures_before);
    }
    size_t copy_failures = 0;
    for (size_t i = 0; i < clients; ++i) {
        if (failure == Failure::Query || failure == Failure::IoQuery) {
            EXPECT_TRUE(errors[i]);
            if (!errors[i]) continue;
            try {
                std::rethrow_exception(errors[i]);
            } catch (const ::IoSystemError& error) {
                EXPECT_EQ(failure, Failure::IoQuery);
                EXPECT_EQ(error.code(), ::io_error::connection_reset);
            } catch (const std::runtime_error& error) {
                EXPECT_EQ(failure, Failure::Query);
                EXPECT_STREQ(error.what(), "query failed");
            }
        } else if (errors[i]) {
            EXPECT_EQ(failure, Failure::ResultCopy);
            try {
                std::rethrow_exception(errors[i]);
            } catch (const std::bad_alloc&) {
                ++copy_failures;
            }
        } else if (failure == Failure::CancelledQuery) {
            EXPECT_EQ(results[i].error, ::common::ErrorCode::CANCELLED);
        } else {
            EXPECT_TRUE(results[i].Ok());
            EXPECT_EQ(results[i].addresses.size(), 400u);
        }
    }
    EXPECT_EQ(copy_failures, failure == Failure::ResultCopy ? 1u : 0u);

    io.restart();
    bool retried = false;
    net::co_spawn(io, inflight.Run("coalesced.example", [&](std::string_view) {
        return Query(io, calls, Failure::None);
    }), [&](std::exception_ptr error, DnsResult result) {
        retried = !error && result.Ok();
    });
    io.run_for(1s);
    EXPECT_TRUE(retried && calls == 2) << "completion must erase the failed generation and return its only active quota slot";
    io.restart();
    bool joined = false;
    std::exception_ptr join_error;
    net::co_spawn(io, inflight.AsyncJoin(), [&](std::exception_ptr error) {
        join_error = error;
        joined = true;
    });
    io.run();
    if (join_error) std::rethrow_exception(join_error);
    EXPECT_TRUE(joined) << "subscriber exceptions must not prevent service task-group join";
}

net::awaitable<DnsResult> GatedQuery(
    net::experimental::channel<void(::IoErrorCode)>& gate, size_t& calls) {
    ++calls;
    (void)co_await gate.async_receive(net::as_tuple(net::use_awaitable));
    DnsResult result;
    result.addresses.push_back(net::ip::make_address("192.0.2.7"));
    co_return result;
}

TEST(DnsInflight, CancellingSubscriberPreservesOwnerAndOtherSubscribers) {
    net::io_context io;
    InflightResolves inflight(io, 8);
    net::experimental::channel<void(::IoErrorCode)> gate(io);
    net::cancellation_signal cancel;
    size_t calls = 0;
    std::array<DnsResult, 3> results;
    std::array<std::exception_ptr, 3> errors;
    size_t completed = 0;
    auto query = [&](std::string_view) { return GatedQuery(gate, calls); };
    auto handler = [&](size_t i) {
        return [&, i](std::exception_ptr error, DnsResult result) {
            errors[i] = error;
            results[i] = std::move(result);
            ++completed;
        };
    };
    net::co_spawn(io, inflight.Run("cancel.example", query), handler(0));
    net::co_spawn(io, inflight.Run("cancel.example", query),
                  net::bind_cancellation_slot(cancel.slot(), handler(1)));
    net::co_spawn(io, inflight.Run("cancel.example", query), handler(2));
    net::post(io, [&] {
        cancel.emit(net::cancellation_type::terminal);
        net::post(io, [&] { gate.close(); });
    });
    io.run_for(1s);
    JoinService(io, inflight);
    EXPECT_EQ(completed, 3u);
    EXPECT_EQ(calls, 1u);
    EXPECT_FALSE(errors[0]);
    EXPECT_FALSE(errors[2]);
    EXPECT_TRUE(results[0].Ok());
    EXPECT_TRUE(results[2].Ok());
    EXPECT_TRUE(errors[1] || results[1].error == ::common::ErrorCode::CANCELLED) << "the cancelled subscriber must observe cancellation";
}

net::awaitable<DnsResult> DelayedCancellationQuery(
    net::experimental::channel<void(::IoErrorCode)>& gate, size_t& calls) {
    // Model an upstream whose cleanup cannot complete until its final callback.
    co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
    co_return co_await GatedQuery(gate, calls);
}

TEST(DnsInflight, RetiredGenerationKeepsCapacityUntilCompletionWithoutRetiringReplacement) {
    net::io_context io;
    InflightResolves inflight(io, 2);
    net::experimental::channel<void(::IoErrorCode)> old_gate(io), new_gate(io);
    net::cancellation_signal cancel;
    size_t calls = 0, survivors = 0;
    bool cancelled = false, rejected = false;
    std::exception_ptr failure;
    auto old_query = [&](std::string_view) { return DelayedCancellationQuery(old_gate, calls); };
    auto new_query = [&](std::string_view) { return GatedQuery(new_gate, calls); };
    net::co_spawn(io, inflight.Run("generation.example", old_query),
        net::bind_cancellation_slot(cancel.slot(),
            [&](std::exception_ptr error, DnsResult result) {
                cancelled = error || result.error == ::common::ErrorCode::CANCELLED;
            }));
    io.poll();
    cancel.emit(net::cancellation_type::terminal);
    io.poll();
    EXPECT_TRUE(cancelled);
    EXPECT_EQ(calls, 1u);
    auto survivor = [&](std::exception_ptr error, DnsResult result) {
        if (error) failure = error;
        else if (result.Ok()) ++survivors;
    };
    net::co_spawn(io, inflight.Run("generation.example", new_query), survivor);
    io.poll();
    EXPECT_EQ(calls, 2) << "a new waiter must not attach to a cancelled generation";
    net::co_spawn(io, inflight.Run("capacity.example", new_query),
        [&](std::exception_ptr error, DnsResult result) {
            rejected = !error && result.error == ::common::ErrorCode::RESOURCE_EXHAUSTED;
        });
    io.poll();
    EXPECT_TRUE(rejected);
    EXPECT_EQ(calls, 2u);
    old_gate.close();
    io.poll();
    net::co_spawn(io, inflight.Run("generation.example", new_query), survivor);
    io.poll();
    EXPECT_EQ(calls, 2) << "old completion must not remove the new generation's registry entry";
    new_gate.close();
    io.run();
    EXPECT_EQ(survivors, 2) << "both new-generation waiters must receive the healthy answer";
    io.restart();
    bool joined = false;
    net::co_spawn(io, inflight.AsyncJoin(), [&](std::exception_ptr error) {
        if (error) failure = error;
        joined = true;
    });
    io.run();
    if (failure) std::rethrow_exception(failure);
    EXPECT_TRUE(joined) << "join must settle cancelled generations as well as active subscribers";
}

TEST(DnsWorker, ReturnsOwnedAnswersToIndependentCallerExecutors) {
    ::app::DnsConfig config;
    config.servers = {{net::ip::make_address("127.0.0.1"), 53}};
    net::io_context main_context;
    auto main_guard = net::make_work_guard(main_context);
    ::app::DNSWorker worker(main_context, config, 8);
    net::io_context first_io;
    net::io_context second_io;
    std::array<DnsResult, 2> answers;
    std::array<std::exception_ptr, 2> failures;
    size_t completed = 0;
    auto finish = [&] {
        net::post(main_context, [&] {
            if (++completed == 2) main_guard.reset();
        });
    };
    net::co_spawn(first_io, worker.Resolve("192.0.2.1"),
                  [&](std::exception_ptr error, DnsResult result) {
                      failures[0] = error;
                      answers[0] = std::move(result);
                      finish();
                  });
    net::co_spawn(second_io, worker.Resolve("192.0.2.2"),
                  [&](std::exception_ptr error, DnsResult result) {
                      failures[1] = error;
                      answers[1] = std::move(result);
                      finish();
                  });
    std::thread first_thread([&] { first_io.run(); });
    std::thread second_thread([&] { second_io.run(); });
    main_context.run();
    first_thread.join();
    second_thread.join();
    JoinService(main_context, worker);
    EXPECT_FALSE(failures[0]);
    EXPECT_FALSE(failures[1]);
    EXPECT_TRUE(answers[0].Ok());
    EXPECT_TRUE(answers[1].Ok());
    ASSERT_EQ(answers[0].addresses.size(), 1u);
    ASSERT_EQ(answers[1].addresses.size(), 1u);
    EXPECT_EQ(answers[0].addresses[0], net::ip::make_address("192.0.2.1"));
    EXPECT_EQ(answers[1].addresses[0], net::ip::make_address("192.0.2.2"));
}

TEST(DnsWorker, OwnsDomainBeforeDeferredTaskStarts) {
    net::io_context main_context;
    net::ip::udp::socket sink(main_context, {net::ip::address_v4::loopback(), 0});
    ::app::DnsConfig config;
    config.servers = {sink.local_endpoint()};
    ::app::DNSWorker worker(main_context, config, 8);
    std::string domain = "192.0.2.1";
    auto task = worker.Resolve(domain);
    // Resolve must capture owned input before the task is scheduled.
    // Reusing the caller's storage must not change the submitted DNS request.
    domain.assign("192.0.2.2");
    bool completed = false;
    std::exception_ptr failure;
    DnsResult answer;
    net::co_spawn(main_context, std::move(task),
        [&](std::exception_ptr error, DnsResult result) {
            failure = error;
            answer = std::move(result);
            completed = true;
        });
    main_context.run();
    JoinService(main_context, worker);
    EXPECT_TRUE(completed);
    EXPECT_FALSE(failure);
    EXPECT_TRUE(answer.Ok());
    ASSERT_EQ(answer.addresses.size(), 1u);
    EXPECT_EQ(answer.addresses.front(), net::ip::make_address("192.0.2.1"));
}

TEST(DnsWorker, CancellingCallerStopsWaitingForService) {
    net::io_context caller;
    net::ip::udp::socket sink(caller, {net::ip::address_v4::loopback(), 0});
    ::app::DnsConfig config;
    config.servers = {sink.local_endpoint()};
    config.timeout_sec = 2;
    ::app::DNSWorker worker(caller, config, 8);
    net::cancellation_signal signal;
    bool completed = false;
    net::co_spawn(caller, worker.Resolve("cancel-dns-worker.example"),
        net::bind_cancellation_slot(signal.slot(),
            [&](std::exception_ptr, DnsResult) { completed = true; }));
    net::steady_timer timer(caller, 50ms);
    timer.async_wait([&](const ::IoErrorCode& ec) {
        if (!ec) signal.emit(net::cancellation_type::terminal);
    });
    caller.run_for(1s);
    const bool completed_before_cleanup = completed;
    JoinService(caller, worker);
    EXPECT_TRUE(completed_before_cleanup);
    EXPECT_TRUE(completed) << "cancellation must stop waiting for the main control Worker's DNS service";
}

class DnsWorkerCapacity : public testing::TestWithParam<bool> {};
TEST_P(DnsWorkerCapacity, FullMailboxRejectsRequestsAndCancellationReturnsSlot) {
    const bool stats_request = GetParam();
    net::io_context main_context;
    net::ip::udp::socket sink(main_context, {net::ip::address_v4::loopback(), 0});
    ::app::DnsConfig config;
    config.servers = {sink.local_endpoint()};
    config.timeout_sec = 2;
    ::app::DNSWorker worker(main_context, config, 1);
    net::cancellation_signal cancel;
    bool owner_done = false;
    bool rejected = false;
    std::exception_ptr failure;
    net::steady_timer watchdog(main_context, 1s);
    watchdog.async_wait([&](const ::IoErrorCode& error) {
        if (!error) {
            cancel.emit(net::cancellation_type::terminal);
            sink.cancel();
        }
    });
    net::co_spawn(main_context, worker.Resolve("capacity.example"),
        net::bind_cancellation_slot(cancel.slot(),
            [&](std::exception_ptr, DnsResult) { owner_done = true; }));
    // Receiving the first upstream packet proves the only mailbox slot is held.
    std::array<uint8_t, 512> query{};
    net::ip::udp::endpoint sender;
    sink.async_receive_from(net::buffer(query), sender,
        [&](const ::IoErrorCode& error, size_t) {
            if (error) return;
            if (stats_request) {
                net::co_spawn(main_context, worker.GetCacheStats(),
                    [&](std::exception_ptr error, ::app::DnsCacheStats) {
                        failure = error;
                        try {
                            if (error) std::rethrow_exception(error);
                        } catch (const ::app::WorkerMailboxFull&) {
                            rejected = true;
                            failure = {};
                        } catch (...) {}
                        cancel.emit(net::cancellation_type::terminal);
                        watchdog.cancel();
                    });
            } else {
                net::co_spawn(main_context, worker.Resolve("overflow.example"),
                    [&](std::exception_ptr error, DnsResult result) {
                        failure = error;
                        rejected = result.error == ::common::ErrorCode::RESOURCE_EXHAUSTED;
                        cancel.emit(net::cancellation_type::terminal);
                        watchdog.cancel();
                    });
            }
        });
    main_context.run();
    EXPECT_TRUE(owner_done);
    EXPECT_FALSE(failure);
    EXPECT_TRUE(rejected);

    main_context.restart();
    bool recovered = false;
    if (stats_request) {
        net::co_spawn(main_context, worker.GetCacheStats(),
            [&](std::exception_ptr error, ::app::DnsCacheStats) {
                recovered = !error;
            });
    } else {
        auto reply_nxdomain = [&](auto& self) -> void {
            sink.async_receive_from(net::buffer(query), sender,
                [&](const ::IoErrorCode& error, size_t bytes) {
                    if (error || bytes < 12) return;
                    auto reply = query;
                    reply[2] = 0x81;
                    reply[3] = 0x83;
                    ::IoErrorCode ignored;
                    sink.send_to(net::buffer(reply.data(), bytes), sender, 0, ignored);
                    self(self);
                });
        };
        reply_nxdomain(reply_nxdomain);
        net::co_spawn(main_context, worker.Resolve("recovered.example"),
            [&](std::exception_ptr error, DnsResult result) {
                recovered = !error && result.error == ::common::ErrorCode::DNS_NO_RECORD;
                sink.cancel();
            });
    }
    main_context.run();
    JoinService(main_context, worker);
    EXPECT_TRUE(recovered) << "cancellation must release the DNS mailbox slot";
}

TEST(DnsWorker, FastPathLiteralInvalidAndCachedDomainsBypassFullMailbox) {
    net::io_context main_context;
    net::ip::udp::socket sink(main_context, {net::ip::address_v4::loopback(), 0});
    ::app::DnsConfig config;
    config.servers = {sink.local_endpoint()};
    config.timeout_sec = 2;
    config.min_ttl = 30;
    config.max_ttl = 60;
    ::app::DNSWorker worker(main_context, config, 1);

    // Prime one positive domain into cache and thread-local L1.
    std::array<uint8_t, 512> query{};
    net::ip::udp::endpoint sender;
    size_t primed_packets = 0;
    auto prime_reply = [&](auto& self) -> void {
        sink.async_receive_from(net::buffer(query), sender,
            [&](const ::IoErrorCode& error, size_t bytes) {
                if (error || bytes < 17 || primed_packets >= 2) return;
                ++primed_packets;
                size_t qend = 12;
                while (qend < bytes && query[qend] != 0) qend += 1 + query[qend];
                if (qend + 5 > bytes) return;
                const bool is_aaaa = query[qend + 2] == 28;
                std::vector<uint8_t> reply(query.begin(), query.begin() + qend + 5);
                reply[2] = 0x81;
                reply[3] = 0x80;
                reply[6] = 0;
                reply[7] = is_aaaa ? 0 : 1;
                reply[8] = reply[9] = reply[10] = reply[11] = 0;
                if (!is_aaaa) {
                    const std::array<uint8_t, 16> rr{
                        0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 88};
                    reply.insert(reply.end(), rr.begin(), rr.end());
                }
                ::IoErrorCode ignored;
                sink.send_to(net::buffer(reply), sender, 0, ignored);
                if (primed_packets < 2) self(self);
            });
    };
    prime_reply(prime_reply);

    DnsResult primed_result;
    net::co_spawn(main_context, worker.Resolve("warm.example"),
        [&](std::exception_ptr error, DnsResult result) {
            ASSERT_FALSE(error);
            primed_result = std::move(result);
        });
    main_context.run();
    ASSERT_TRUE(primed_result.Ok());
    ASSERT_EQ(primed_result.addresses.front(), net::ip::make_address("192.0.2.88"));

    // Hold the single mailbox slot with a stalled upstream query, then verify
    // IP literals, invalid names, and L1 positive cache hits succeed with zero
    // mailbox slots while a cold domain is rejected with RESOURCE_EXHAUSTED.
    main_context.restart();
    net::cancellation_signal cancel;
    bool stalled_done = false;
    DnsResult v4_literal, v6_literal, invalid_host, warm_hit, cold_miss;
    net::co_spawn(main_context, worker.Resolve("stalled.example"),
        net::bind_cancellation_slot(cancel.slot(),
            [&](std::exception_ptr, DnsResult) { stalled_done = true; }));
    sink.async_receive_from(net::buffer(query), sender,
        [&](const ::IoErrorCode& error, size_t) {
            if (error) return;
            auto check_all = [&]() -> net::awaitable<void> {
                v4_literal = co_await worker.Resolve("192.0.2.4");
                v6_literal = co_await worker.Resolve("2001:db8::4");
                invalid_host = co_await worker.Resolve("invalid..example");
                warm_hit = co_await worker.Resolve("WARM.EXAMPLE.");
                cold_miss = co_await worker.Resolve("cold.example");
                cancel.emit(net::cancellation_type::terminal);
            };
            net::co_spawn(main_context, check_all(), net::detached);
        });
    main_context.run();
    EXPECT_TRUE(stalled_done);
    EXPECT_TRUE(v4_literal.Ok());
    EXPECT_EQ(v4_literal.addresses, (std::vector<net::ip::address>{net::ip::make_address("192.0.2.4")}));
    EXPECT_TRUE(v6_literal.Ok());
    EXPECT_EQ(v6_literal.addresses, (std::vector<net::ip::address>{net::ip::make_address("2001:db8::4")}));
    EXPECT_EQ(invalid_host.error, ::common::ErrorCode::INVALID_ARGUMENT);
    EXPECT_TRUE(warm_hit.Ok());
    EXPECT_TRUE(warm_hit.from_cache);
    EXPECT_EQ(warm_hit.addresses, (std::vector<net::ip::address>{net::ip::make_address("192.0.2.88")}));
    EXPECT_EQ(cold_miss.error, ::common::ErrorCode::RESOURCE_EXHAUSTED);

    main_context.restart();
    ::app::DnsCacheStats stats{};
    net::co_spawn(main_context, worker.GetCacheStats(),
        [&](std::exception_ptr error, ::app::DnsCacheStats value) {
            ASSERT_FALSE(error);
            stats = value;
        });
    main_context.run();
    EXPECT_EQ(stats.hits, 1u);
    JoinService(main_context, worker);
}

TEST(DnsWorker, ThreadLocalL1CacheIsolatesDistinctWorkerInstances) {
    net::io_context io;
    auto serve_two = [](net::ip::udp::socket& sock, uint8_t last_octet) -> net::awaitable<void> {
        std::array<uint8_t, 512> buf{};
        net::ip::udp::endpoint peer;
        for (int i = 0; i < 2; ++i) {
            const size_t n = co_await sock.async_receive_from(
                net::buffer(buf), peer, net::use_awaitable);
            if (n < 17) continue;
            size_t qend = 12;
            while (qend < n && buf[qend] != 0) qend += 1 + buf[qend];
            if (qend + 5 > n) continue;
            const bool is_aaaa = buf[qend + 2] == 28;
            std::vector<uint8_t> reply(buf.begin(), buf.begin() + qend + 5);
            reply[2] = 0x81;
            reply[3] = 0x80;
            reply[6] = 0;
            reply[7] = is_aaaa ? 0 : 1;
            reply[8] = reply[9] = reply[10] = reply[11] = 0;
            if (!is_aaaa) {
                const std::array<uint8_t, 16> rr{
                    0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, last_octet};
                reply.insert(reply.end(), rr.begin(), rr.end());
            }
            co_await sock.async_send_to(net::buffer(reply), peer, net::use_awaitable);
        }
    };

    {
        net::ip::udp::socket sock1(io, {net::ip::address_v4::loopback(), 0});
        ::app::DnsConfig cfg1{.servers = {sock1.local_endpoint()}, .min_ttl = 60, .max_ttl = 60};
        ::app::DNSWorker worker1(io, cfg1, 8);
        net::co_spawn(io, serve_two(sock1, 11), net::detached);
        DnsResult r1;
        net::co_spawn(io, worker1.Resolve("isolated.example"),
            [&](std::exception_ptr e, DnsResult r) { ASSERT_FALSE(e); r1 = std::move(r); });
        io.run();
        ASSERT_TRUE(r1.Ok());
        EXPECT_EQ(r1.addresses.front(), net::ip::make_address("192.0.2.11"));
        JoinService(io, worker1);
    }
    {
        io.restart();
        net::ip::udp::socket sock2(io, {net::ip::address_v4::loopback(), 0});
        ::app::DnsConfig cfg2{.servers = {sock2.local_endpoint()}, .min_ttl = 60, .max_ttl = 60};
        ::app::DNSWorker worker2(io, cfg2, 8);
        net::co_spawn(io, serve_two(sock2, 22), net::detached);
        DnsResult r2;
        net::co_spawn(io, worker2.Resolve("isolated.example"),
            [&](std::exception_ptr e, DnsResult r) { ASSERT_FALSE(e); r2 = std::move(r); });
        io.run();
        ASSERT_TRUE(r2.Ok());
        EXPECT_FALSE(r2.from_cache);
        EXPECT_EQ(r2.addresses.front(), net::ip::make_address("192.0.2.22"));
        JoinService(io, worker2);
    }
}

TEST(DnsInflight, StopJoinsLeaderAndSubscribersBeforeDestruction) {
    net::io_context io;
    auto inflight = std::make_unique<InflightResolves>(io, 8);
    net::experimental::channel<void(::IoErrorCode)> gate(io);
    size_t calls = 0, completed = 0;
    std::array<DnsResult, 3> results;
    std::array<std::exception_ptr, 3> errors;
    bool expired = false;
    for (size_t i = 0; i < results.size(); ++i) {
        net::co_spawn(io, inflight->Run("stop-inflight.example", [&](std::string_view) {
            return GatedQuery(gate, calls);
        }), [&, i](std::exception_ptr error, DnsResult result) {
            errors[i] = error;
            results[i] = std::move(result);
            ++completed;
        });
    }
    net::steady_timer watchdog(io, 2s);
    watchdog.async_wait([&](::IoErrorCode error) {
        if (!error) { expired = true; gate.close(); }
    });
    while (calls == 0 && !expired) io.run_one();
    inflight->RequestStop();
    inflight->RequestStop();
    bool joined = false;
    std::exception_ptr join_error;
    net::co_spawn(io, inflight->AsyncJoin(), [&](std::exception_ptr error) {
        join_error = error;
        joined = true;
        watchdog.cancel();
    });
    io.run();
    inflight.reset();
    if (join_error) std::rethrow_exception(join_error);
    EXPECT_FALSE(expired);
    EXPECT_TRUE(joined);
    EXPECT_EQ(completed, results.size());
    EXPECT_EQ(calls, 1u);
    for (size_t i = 0; i < results.size(); ++i) {
        EXPECT_FALSE(errors[i]) << i;
        EXPECT_EQ(results[i].error, ::common::ErrorCode::CANCELLED) << i;
    }
}

TEST(DnsWorker, StopBeforeFirstQueryRejectsAdmissionAndJoinsIdempotently) {
    net::io_context io;
    ::app::DnsConfig config;
    config.servers = {{net::ip::address_v4::loopback(), 53}};
    auto worker = std::make_unique<::app::DNSWorker>(io, config, 1);
    worker->RequestStop();
    worker->RequestStop();
    bool done = false;
    std::exception_ptr failure;
    auto stop = [&]() -> net::awaitable<void> {
        const auto result = co_await worker->Resolve("192.0.2.1");
        EXPECT_EQ(result.error, ::common::ErrorCode::CANCELLED) << "an unused stopped service must reject queries without starting I/O";
        co_await worker->AsyncJoin();
        co_await worker->AsyncJoin();
        worker.reset();
    };
    net::co_spawn(io, stop(), [&](std::exception_ptr error) {
        failure = error;
        done = true;
    });
    io.run();
    if (failure) std::rethrow_exception(failure);
    EXPECT_TRUE(done) << "joining a never-started service must complete";
}

TEST(DnsWorker, CrossExecutorStopJoinsUdpQueriesAndCallerCompletions) {
    net::io_context main_context, first_io, second_io;
    net::ip::udp::socket sink(main_context, {net::ip::address_v4::loopback(), 0});
    ::app::DnsConfig config;
    config.servers = {sink.local_endpoint()};
    config.timeout_sec = 30;
    auto worker = std::make_unique<::app::DNSWorker>(main_context, config, 8);
    auto guard = net::make_work_guard(main_context);
    std::array<DnsResult, 4> results;
    std::array<std::exception_ptr, 4> errors;
    size_t completed = 0;
    bool joined = false, expired = false;
    std::exception_ptr join_error;
    net::steady_timer watchdog(main_context, 2s);
    auto finish = [&] {
        if (joined && completed == results.size()) {
            guard.reset();
            watchdog.cancel();
        }
    };
    auto handler = [&](size_t i) {
        return [&, i](std::exception_ptr error, DnsResult result) {
            errors[i] = error;
            results[i] = std::move(result);
            net::post(main_context, [&] { ++completed; finish(); });
        };
    };
    net::co_spawn(first_io, worker->Resolve("first-stop.example"), handler(0));
    net::co_spawn(first_io, worker->Resolve("first-stop.example"), handler(1));
    net::co_spawn(second_io, worker->Resolve("second-stop.example"), handler(2));
    net::co_spawn(second_io, worker->Resolve("second-stop.example"), handler(3));
    size_t packets = 0;
    auto stop = [&]() -> net::awaitable<void> {
        std::array<uint8_t, 512> packet{};
        net::ip::udp::endpoint sender;
        std::exception_ptr receive_error;
        try {
            // Two names, one A and one AAAA query each.
            for (; packets < 4; ++packets)
                co_await sink.async_receive_from(net::buffer(packet), sender, net::use_awaitable);
        } catch (...) {
            receive_error = std::current_exception();
        }
        worker->RequestStop();
        worker->RequestStop();
        co_await worker->AsyncJoin();
        sink.close();
        if (receive_error) std::rethrow_exception(receive_error);
    };
    net::co_spawn(main_context, stop(), [&](std::exception_ptr error) {
        join_error = error;
        joined = true;
        finish();
    });
    watchdog.async_wait([&](::IoErrorCode error) {
        if (error) return;
        expired = true;
        worker->RequestStop();
        sink.close();
    });
    std::thread first_thread([&] { first_io.run(); });
    std::thread second_thread([&] { second_io.run(); });
    main_context.run();
    first_thread.join();
    second_thread.join();
    // Caller executor callbacks, not just DNS registry removal, have finished.
    worker.reset();
    EXPECT_FALSE(expired);
    EXPECT_TRUE(joined);
    EXPECT_EQ(packets, 4u);
    EXPECT_EQ(completed, results.size());
    if (join_error) std::rethrow_exception(join_error);
    for (size_t i = 0; i < results.size(); ++i) {
        EXPECT_FALSE(errors[i]) << i;
        EXPECT_EQ(results[i].error, ::common::ErrorCode::CANCELLED) << i;
    }
}

void FailSize(std::size_t size) {
    if (fail_size && size == fail_size) {
        fail_size = 0;
        ++injected_failures;
        throw std::bad_alloc();
    }
}

}  // namespace

constinit allocation_hook::Hooks allocation_hook::hooks{.before_new = FailSize};

INSTANTIATE_TEST_SUITE_P(QueryOutcome, DnsInflightCompletion,
    testing::Values(Failure::None, Failure::Query, Failure::IoQuery,
                    Failure::CancelledQuery, Failure::ResultCopy),
    [](const testing::TestParamInfo<Failure>& info) {
        switch (info.param) {
        case Failure::None: return "Success";
        case Failure::Query: return "QueryException";
        case Failure::IoQuery: return "IoFailure";
        case Failure::CancelledQuery: return "Cancelled";
        case Failure::ResultCopy: return "WaiterCopyFailure";
        }
        return "Invalid";
    });

INSTANTIATE_TEST_SUITE_P(RequestKind, DnsWorkerCapacity, testing::Bool(),
    [](const testing::TestParamInfo<bool>& info) {
        return info.param ? "CacheStats" : "Resolve";
    });
