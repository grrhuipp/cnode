#pragma once

#include "common/asio_types.hpp"
#include <openssl/ssl.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace transport {

// Process-startup probe and optional auto-load of the Linux `tls` kernel
// module. Called once from TlsStream::InitializeIo() before Workers start.
void InitializeKtls() noexcept;

// True when the startup probe confirmed kernel `tls` ULP availability.
[[nodiscard]] bool IsKtlsAvailable() noexcept;

struct KtlsState {
    uint16_t version = 0;
    uint16_t cipher_type = 0;
    uint8_t secret_len = 0;
    std::array<uint8_t, 48> rx_secret{};
    std::array<uint8_t, 48> tx_secret{};
    bool received_shutdown = false;
    bool sent_shutdown = false;
    std::vector<uint8_t> handshake_buf;

    ~KtlsState() noexcept;
    KtlsState() = default;
    KtlsState(const KtlsState&) = delete;
    KtlsState& operator=(const KtlsState&) = delete;
};

enum class KtlsEnableStatus : uint8_t {
    Fallback,  // Socket untouched or passthrough; continue with BoringSSL.
    Enabled,   // Both TLS_RX and TLS_TX active in kernel.
    Fatal,     // Partial install (TLS_RX succeeded, TLS_TX failed); abort.
};

struct KtlsEnableResult {
    KtlsEnableStatus status = KtlsEnableStatus::Fallback;
    std::unique_ptr<KtlsState> state;
};

[[nodiscard]] KtlsEnableResult TryEnableKtls(
    int fd, const SSL* ssl, bool is_server) noexcept;

// TLS 1.3 KeyUpdate rekeying (Linux >= 6.13 supports setsockopt rekey).
[[nodiscard]] bool KtlsRekeyRx(int fd, KtlsState& state) noexcept;
[[nodiscard]] bool KtlsRekeyTx(int fd, KtlsState& state) noexcept;

// Nonblocking kTLS record receive. On return > 0, `record_type` holds the TLS
// content type (23 = application_data, 21 = alert, 22 = handshake, 20 = ccs).
// On return == 0, the peer closed TCP without close_notify (truncation).
// On return < 0, `error` holds the errno-mapped IoErrorCode.
[[nodiscard]] std::ptrdiff_t KtlsRecvRecord(
    int fd, void* data, std::size_t size,
    uint8_t& record_type, IoErrorCode& error) noexcept;

// Nonblocking kTLS control record send (alert = 21, handshake = 22).
[[nodiscard]] std::ptrdiff_t KtlsSendControlRecord(
    int fd, uint8_t record_type,
    std::span<const uint8_t> payload, IoErrorCode& error) noexcept;

}  // namespace transport
