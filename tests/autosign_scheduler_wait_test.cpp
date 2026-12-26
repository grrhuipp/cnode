#include <gtest/gtest.h>

#include "transport/tls_context.hpp"
#include "transport/transport_security.hpp"
#include <asio/co_spawn.hpp>
#include <asio/detached.hpp>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <stdexcept>
#include <string>

#include <sys/timerfd.h>

// 本测试进程独占：通过链接期 --wrap=timerfd_settime 对主循环自动续期的绝对时钟
// 等待注入一次暂时性故障（ENOMEM）。其余调用原样转发给 __real_timerfd_settime。
namespace {
std::atomic<int> timerfd_arm_calls{0};
std::atomic<int> timerfd_arm_failures_remaining{0};
}  // namespace

extern "C" int __real_timerfd_settime(int fd, int flags,
                                      const struct itimerspec* new_value,
                                      struct itimerspec* old_value);

extern "C" int __wrap_timerfd_settime(int fd, int flags,
                                      const struct itimerspec* new_value,
                                      struct itimerspec* old_value) {
    if ((flags & (TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET)) ==
        (TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET)) {
        timerfd_arm_calls.fetch_add(1, std::memory_order_relaxed);
        int remaining = timerfd_arm_failures_remaining.load(std::memory_order_relaxed);
        while (remaining > 0) {
            if (timerfd_arm_failures_remaining.compare_exchange_weak(remaining, remaining - 1)) {
                errno = ENOMEM;
                return -1;
            }
        }
    }
    return __real_timerfd_settime(fd, flags, new_value, old_value);
}

namespace {

using Renewal = ::transport::AutoSignContextRenewal;

std::shared_ptr<Renewal> StartRenewal(std::string server_name) {
    constexpr long kThreeHundredDays = 300L * 24 * 60 * 60;
    auto certificate = ::transport::AutoSignCertificate::Create(server_name);
    if (!certificate || !X509_gmtime_adj(X509_get_notAfter(certificate->Certificate()), kThreeHundredDays) ||
        X509_sign(certificate->Certificate(), certificate->Key(), EVP_sha256()) <= 0)
        throw std::runtime_error("test certificate construction failed");
    bssl::UniquePtr<SSL_CTX> context(SSL_CTX_new(TLS_server_method()));
    if (!context || SSL_CTX_use_certificate(context.get(), certificate->Certificate()) != 1 ||
        SSL_CTX_use_PrivateKey(context.get(), certificate->Key()) != 1)
        throw std::runtime_error("test SSL_CTX construction failed");
    ::transport::TlsConfig config;
    config.self_signed = true;
    config.server_name = std::move(server_name);
    return Renewal::Start(std::move(context), std::move(config));
}

TEST(AutosignScheduler, TransientWaitFailureDoesNotStopRenewal) {
    net::io_context io;
    ::transport::AutoSignRenewalHost host(io);
    host.Start();

    timerfd_arm_failures_remaining = 1;
    const int calls_before = timerfd_arm_calls.load();
    auto first = StartRenewal("first.example");
    ASSERT_NE(first->Acquire(), nullptr);

    // The injected failure is consumed, then the host backs off and arms again.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (timerfd_arm_calls.load() < calls_before + 2 &&
           std::chrono::steady_clock::now() < deadline) {
        io.run_one_for(std::chrono::milliseconds(20));
    }
    EXPECT_EQ(timerfd_arm_failures_remaining.load(), 0);
    EXPECT_GE(timerfd_arm_calls.load(), calls_before + 2);

    std::shared_ptr<Renewal> second;
    EXPECT_NO_THROW(second = StartRenewal("second.example"));
    ASSERT_NE(second, nullptr);
    EXPECT_NE(second->Acquire(), nullptr);

    bool joined = false;
    net::co_spawn(io, [&]() -> net::awaitable<void> {
        co_await host.AsyncJoin();
        joined = true;
    }, net::detached);
    while (!joined) io.run_one();
}

}  // namespace
