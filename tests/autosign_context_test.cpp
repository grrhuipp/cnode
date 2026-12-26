#include <gtest/gtest.h>

#include "transport/tls_context.hpp"
#include "transport/tls_stream.hpp"
#include "transport/transport_security.hpp"
#include <asio/co_spawn.hpp>
#include <asio/detached.hpp>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>
#include <array>
#include <chrono>
#include <memory>
#include <stdexcept>
#include <string>

namespace {
using Renewal = ::transport::AutoSignContextRenewal;
using namespace std::chrono_literals;

bssl::UniquePtr<SSL_CTX> Context(long validity_seconds) {
    auto certificate = ::transport::AutoSignCertificate::Create("renewal.example");
    if (!certificate || !X509_gmtime_adj(X509_get_notAfter(certificate->Certificate()), validity_seconds) ||
        X509_sign(certificate->Certificate(), certificate->Key(), EVP_sha256()) <= 0)
        throw std::runtime_error("test certificate construction failed");
    bssl::UniquePtr<SSL_CTX> context(SSL_CTX_new(TLS_server_method()));
    if (!context || SSL_CTX_use_certificate(context.get(), certificate->Certificate()) != 1 ||
        SSL_CTX_use_PrivateKey(context.get(), certificate->Key()) != 1)
        throw std::runtime_error("test SSL_CTX construction failed");
    return context;
}

::transport::TlsConfig RenewalConfig(std::string server_name) {
    ::transport::TlsConfig config;
    config.self_signed = true;
    config.server_name = std::move(server_name);
    return config;
}

struct RenewalHarness {
    net::io_context io;
    ::transport::AutoSignRenewalHost host{io};

    RenewalHarness() { host.Start(); }
    ~RenewalHarness() {
        bool joined = false;
        net::co_spawn(io, [&]() -> net::awaitable<void> {
            co_await host.AsyncJoin();
            joined = true;
        }, net::detached);
        while (!joined) io.run_one();
    }

    template <class Predicate>
    bool Await(Predicate predicate) {
        const auto deadline = std::chrono::steady_clock::now() + 5s;
        while (!predicate()) {
            if (std::chrono::steady_clock::now() >= deadline) return false;
            io.run_one_for(5ms);
        }
        return true;
    }
};
}  // namespace

class RenewedTlsServer : public testing::TestWithParam<bool> {};
TEST_P(RenewedTlsServer, RequiresExplicitSelfSigningWithoutCertificateFiles) {
    const std::array<std::string, 1> alpn{"h3"};
    const auto create = [&](const transport::TlsConfig& config) {
        return GetParam() ? transport::SslContext::CreateQuicServer(config, alpn)
                          : transport::SslContext::CreateServer(config);
    };
    transport::TlsConfig config;
    config.server_name = "renewal.example";
    EXPECT_EQ(create(config), nullptr);
    config.self_signed = true;
    const auto context = create(config);
    ASSERT_NE(context, nullptr);
    auto* native = context->AcquireNative();
    ASSERT_NE(native, nullptr);
    auto* cert = SSL_CTX_get0_certificate(native);
    ASSERT_NE(cert, nullptr);
    EXPECT_EQ(X509_check_host(cert, config.server_name.c_str(), config.server_name.size(),
                              X509_CHECK_FLAG_NEVER_CHECK_SUBJECT, nullptr), 1);
}

TEST_P(RenewedTlsServer, PublishesNewSnapshotWithoutMutatingEstablishedConnection) {
    RenewalHarness harness;
    constexpr long kTenDays = 10L * 24 * 60 * 60;
    auto initial = Context(kTenDays);
    if (GetParam())
        ASSERT_EQ(ngtcp2_crypto_boringssl_configure_server_context(initial.get()), 0);
    SSL_CTX* initial_ptr = initial.get();
    std::unique_ptr<SSL, decltype(&SSL_free)> established(SSL_new(initial_ptr), SSL_free);
    ASSERT_NE(established, nullptr);
    auto config = RenewalConfig("renewal.example");
    if (GetParam()) config.alpn = {"h3"};
    auto renewal = Renewal::Start(std::move(initial), std::move(config),
        GetParam() ? ::transport::TlsServerTransport::Quic : ::transport::TlsServerTransport::Stream);
    ASSERT_TRUE(harness.Await([&] { return renewal->Acquire() != initial_ptr; }));
    SSL_CTX* replacement = renewal->Acquire();
    ASSERT_NE(replacement, nullptr);
    EXPECT_EQ(SSL_get_SSL_CTX(established.get()), initial_ptr);
    EXPECT_NE(SSL_CTX_get0_certificate(replacement), SSL_get_certificate(established.get()));
    bssl::UniquePtr<SSL> next(SSL_new(replacement));
    ASSERT_NE(next, nullptr);
    EXPECT_EQ(SSL_is_quic(next.get()) != 0, GetParam());
    EXPECT_EQ(renewal->Acquire(Renewal::Clock::now() + std::chrono::hours(24 * 11)), replacement);
}
INSTANTIATE_TEST_SUITE_P(Transports, RenewedTlsServer, testing::Bool());

TEST(AutosignContext, FailedRenewalRetainsValidSnapshotButRejectsExpiredSnapshot) {
    RenewalHarness harness;
    constexpr long kTenDays = 10L * 24 * 60 * 60;
    auto old = Context(kTenDays);
    SSL_CTX* old_ptr = old.get();
    auto config = RenewalConfig("failing.example");
    config.min_version = ::transport::TlsVersion::V1_3;
    config.max_version = ::transport::TlsVersion::V1_2;
    auto failing = Renewal::Start(std::move(old), config);

    // The main-loop host processes due registrations in order. A later successful
    // renewal is a barrier proving the earlier failed renewal was attempted.
    auto barrier_context = Context(kTenDays);
    SSL_CTX* barrier_ptr = barrier_context.get();
    auto barrier = Renewal::Start(std::move(barrier_context), RenewalConfig("renewal.example"));
    ASSERT_TRUE(harness.Await([&] { return barrier->Acquire() != barrier_ptr; }));
    EXPECT_EQ(failing->Acquire(), old_ptr);
    EXPECT_EQ(failing->Acquire(Renewal::Clock::now() + std::chrono::hours(24 * 11)), nullptr);
}

TEST(AutosignContext, RenewedSnapshotFailsClosedAfterNotAfter) {
    RenewalHarness harness;
    auto initial = Context(10L * 24 * 60 * 60);
    SSL_CTX* initial_ptr = initial.get();
    auto renewal = Renewal::Start(std::move(initial), RenewalConfig("renewal.example"));
    ASSERT_TRUE(harness.Await([&] { return renewal->Acquire() != initial_ptr; }));
    EXPECT_EQ(renewal->Acquire(Renewal::Clock::now() + std::chrono::hours(24 * 366)), nullptr);
}
