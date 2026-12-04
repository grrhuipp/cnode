#include "ktls.hpp"
#include "infra/log.hpp"
#include <openssl/mem.h>
#include <cstring>

#if defined(__linux__)
#include <openssl/digest.h>
#include <openssl/hkdf.h>
#include <openssl/tls1.h>
#include <linux/tls.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <spawn.h>
#include <unistd.h>
#include <array>
#include <cerrno>

#ifndef TCP_ULP
#define TCP_ULP 31
#endif
#ifndef SOL_TLS
#define SOL_TLS 282
#endif
#ifndef TLS_1_3_VERSION
#define TLS_1_3_VERSION 0x0304
#endif
#ifndef TLS_CIPHER_AES_GCM_256
#define TLS_CIPHER_AES_GCM_256 52
#define TLS_CIPHER_AES_GCM_256_IV_SIZE 8
#define TLS_CIPHER_AES_GCM_256_KEY_SIZE 32
#define TLS_CIPHER_AES_GCM_256_SALT_SIZE 4
#define TLS_CIPHER_AES_GCM_256_TAG_SIZE 16
#define TLS_CIPHER_AES_GCM_256_REC_SEQ_SIZE 8
struct tls12_crypto_info_aes_gcm_256 {
    struct tls_crypto_info info;
    unsigned char iv[TLS_CIPHER_AES_GCM_256_IV_SIZE];
    unsigned char key[TLS_CIPHER_AES_GCM_256_KEY_SIZE];
    unsigned char salt[TLS_CIPHER_AES_GCM_256_SALT_SIZE];
    unsigned char rec_seq[TLS_CIPHER_AES_GCM_256_REC_SEQ_SIZE];
};
#endif
#ifndef TLS_CIPHER_CHACHA20_POLY1305
#define TLS_CIPHER_CHACHA20_POLY1305 54
#define TLS_CIPHER_CHACHA20_POLY1305_IV_SIZE 12
#define TLS_CIPHER_CHACHA20_POLY1305_KEY_SIZE 32
#define TLS_CIPHER_CHACHA20_POLY1305_SALT_SIZE 0
#define TLS_CIPHER_CHACHA20_POLY1305_TAG_SIZE 16
#define TLS_CIPHER_CHACHA20_POLY1305_REC_SEQ_SIZE 8
struct tls12_crypto_info_chacha20_poly1305 {
    struct tls_crypto_info info;
    unsigned char iv[TLS_CIPHER_CHACHA20_POLY1305_IV_SIZE];
    unsigned char key[TLS_CIPHER_CHACHA20_POLY1305_KEY_SIZE];
    unsigned char rec_seq[TLS_CIPHER_CHACHA20_POLY1305_REC_SEQ_SIZE];
};
#endif
#endif

namespace transport {

KtlsState::~KtlsState() noexcept {
    OPENSSL_cleanse(rx_secret.data(), rx_secret.size());
    OPENSSL_cleanse(tx_secret.data(), tx_secret.size());
    if (!handshake_buf.empty()) {
        OPENSSL_cleanse(handshake_buf.data(), handshake_buf.size());
    }
}

#if defined(__linux__)

namespace {

bool g_ktls_available = false;

void StoreU64BE(uint8_t out[8], uint64_t value) noexcept {
    for (int i = 7; i >= 0; --i) {
        out[i] = static_cast<uint8_t>(value & 0xffu);
        value >>= 8;
    }
}

[[nodiscard]] bool ProbeKtlsUlp() noexcept {
    int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        fd = ::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    }
    if (fd < 0) {
        return false;
    }
    const int rc = ::setsockopt(fd, SOL_TCP, TCP_ULP, "tls", sizeof("tls"));
    const int err = errno;
    ::close(fd);
    // When kernel tls ULP is registered (built-in or loaded module),
    // tcp_set_ulp() finds the ULP and tls_init() returns ENOTCONN on an
    // unconnected socket. Missing module returns ENOENT; unsupported kernel
    // returns ENOPROTOOPT.
    return rc == 0 || err == ENOTCONN;
}

[[nodiscard]] bool TryLoadTlsKernelModule() noexcept {
    static constexpr std::array<const char*, 4> kModprobePaths = {
        "/sbin/modprobe",
        "/usr/sbin/modprobe",
        "/bin/modprobe",
        "/usr/bin/modprobe",
    };
    const char* modprobe = nullptr;
    for (const char* candidate : kModprobePaths) {
        if (::access(candidate, X_OK) == 0) {
            modprobe = candidate;
            break;
        }
    }
    if (!modprobe) {
        return false;
    }

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        return false;
    }
    (void)posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    (void)posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    (void)posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);

    char arg0[] = "modprobe";
    char arg1[] = "tls";
    char* argv[] = {arg0, arg1, nullptr};
    char* envp[] = {nullptr};

    pid_t pid = -1;
    const int rc = posix_spawn(&pid, modprobe, &actions, nullptr, argv, envp);
    posix_spawn_file_actions_destroy(&actions);
    if (rc != 0 || pid <= 0) {
        return false;
    }

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return false;
        }
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

[[nodiscard]] bool HkdfExpandLabel(
    const EVP_MD* md,
    std::span<const uint8_t> secret,
    std::string_view label,
    std::span<uint8_t> out) noexcept {
    if (!md || out.size() > 0xffffu || label.size() > 240) {
        return false;
    }
    // RFC 8446 §7.1:
    // struct { uint16 length; opaque label<7..255> = "tls13 " + Label; opaque context<0..255> = ""; }
    std::array<uint8_t, 2 + 1 + 6 + 240 + 1> info{};
    const std::size_t full_label_len = 6 + label.size();
    std::size_t pos = 0;
    info[pos++] = static_cast<uint8_t>((out.size() >> 8) & 0xffu);
    info[pos++] = static_cast<uint8_t>(out.size() & 0xffu);
    info[pos++] = static_cast<uint8_t>(full_label_len);
    std::memcpy(info.data() + pos, "tls13 ", 6);
    pos += 6;
    std::memcpy(info.data() + pos, label.data(), label.size());
    pos += label.size();
    info[pos++] = 0;  // empty context
    return HKDF_expand(out.data(), out.size(), md,
                       secret.data(), secret.size(),
                       info.data(), pos) == 1;
}

struct CryptoInfoUnion {
    union {
        tls12_crypto_info_aes_gcm_128 aes128;
        tls12_crypto_info_aes_gcm_256 aes256;
        tls12_crypto_info_chacha20_poly1305 chacha;
    } u{};
    socklen_t len = 0;

    ~CryptoInfoUnion() noexcept {
        OPENSSL_cleanse(&u, sizeof(u));
    }
};

[[nodiscard]] const EVP_MD* Tls13HashForCipher(uint16_t cipher_type) noexcept {
    switch (cipher_type) {
    case TLS_CIPHER_AES_GCM_128:
    case TLS_CIPHER_CHACHA20_POLY1305:
        return EVP_sha256();
    case TLS_CIPHER_AES_GCM_256:
        return EVP_sha384();
    default:
        return nullptr;
    }
}

[[nodiscard]] bool BuildTls13CryptoInfo(
    uint16_t cipher_type,
    std::span<const uint8_t> secret,
    uint64_t seq,
    CryptoInfoUnion& out) noexcept {
    const EVP_MD* md = Tls13HashForCipher(cipher_type);
    if (!md) return false;

    std::array<uint8_t, 32> key{};
    std::array<uint8_t, 12> iv{};
    const auto cleanup = [&]() noexcept {
        OPENSSL_cleanse(key.data(), key.size());
        OPENSSL_cleanse(iv.data(), iv.size());
    };

    const std::size_t key_len = (cipher_type == TLS_CIPHER_AES_GCM_128) ? 16 : 32;
    if (!HkdfExpandLabel(md, secret, "key", std::span<uint8_t>(key.data(), key_len)) ||
        !HkdfExpandLabel(md, secret, "iv", iv)) {
        cleanup();
        return false;
    }

    switch (cipher_type) {
    case TLS_CIPHER_AES_GCM_128:
        out.u.aes128.info.version = TLS_1_3_VERSION;
        out.u.aes128.info.cipher_type = TLS_CIPHER_AES_GCM_128;
        std::memcpy(out.u.aes128.key, key.data(), TLS_CIPHER_AES_GCM_128_KEY_SIZE);
        std::memcpy(out.u.aes128.salt, iv.data(), TLS_CIPHER_AES_GCM_128_SALT_SIZE);
        std::memcpy(out.u.aes128.iv, iv.data() + TLS_CIPHER_AES_GCM_128_SALT_SIZE,
                    TLS_CIPHER_AES_GCM_128_IV_SIZE);
        StoreU64BE(out.u.aes128.rec_seq, seq);
        out.len = sizeof(out.u.aes128);
        break;
    case TLS_CIPHER_AES_GCM_256:
        out.u.aes256.info.version = TLS_1_3_VERSION;
        out.u.aes256.info.cipher_type = TLS_CIPHER_AES_GCM_256;
        std::memcpy(out.u.aes256.key, key.data(), TLS_CIPHER_AES_GCM_256_KEY_SIZE);
        std::memcpy(out.u.aes256.salt, iv.data(), TLS_CIPHER_AES_GCM_256_SALT_SIZE);
        std::memcpy(out.u.aes256.iv, iv.data() + TLS_CIPHER_AES_GCM_256_SALT_SIZE,
                    TLS_CIPHER_AES_GCM_256_IV_SIZE);
        StoreU64BE(out.u.aes256.rec_seq, seq);
        out.len = sizeof(out.u.aes256);
        break;
    case TLS_CIPHER_CHACHA20_POLY1305:
        out.u.chacha.info.version = TLS_1_3_VERSION;
        out.u.chacha.info.cipher_type = TLS_CIPHER_CHACHA20_POLY1305;
        std::memcpy(out.u.chacha.key, key.data(), TLS_CIPHER_CHACHA20_POLY1305_KEY_SIZE);
        std::memcpy(out.u.chacha.iv, iv.data(), TLS_CIPHER_CHACHA20_POLY1305_IV_SIZE);
        StoreU64BE(out.u.chacha.rec_seq, seq);
        out.len = sizeof(out.u.chacha);
        break;
    default:
        cleanup();
        return false;
    }

    cleanup();
    return true;
}

[[nodiscard]] bool BuildTls12CryptoInfo(
    uint16_t cipher_type,
    std::span<const uint8_t> key,
    std::span<const uint8_t> iv,
    uint64_t seq,
    CryptoInfoUnion& out) noexcept {
    switch (cipher_type) {
    case TLS_CIPHER_AES_GCM_128:
        if (key.size() != TLS_CIPHER_AES_GCM_128_KEY_SIZE ||
            iv.size() != TLS_CIPHER_AES_GCM_128_SALT_SIZE) return false;
        out.u.aes128.info.version = TLS_1_2_VERSION;
        out.u.aes128.info.cipher_type = TLS_CIPHER_AES_GCM_128;
        std::memcpy(out.u.aes128.key, key.data(), key.size());
        std::memcpy(out.u.aes128.salt, iv.data(), iv.size());
        StoreU64BE(out.u.aes128.iv, seq);
        StoreU64BE(out.u.aes128.rec_seq, seq);
        out.len = sizeof(out.u.aes128);
        return true;
    case TLS_CIPHER_AES_GCM_256:
        if (key.size() != TLS_CIPHER_AES_GCM_256_KEY_SIZE ||
            iv.size() != TLS_CIPHER_AES_GCM_256_SALT_SIZE) return false;
        out.u.aes256.info.version = TLS_1_2_VERSION;
        out.u.aes256.info.cipher_type = TLS_CIPHER_AES_GCM_256;
        std::memcpy(out.u.aes256.key, key.data(), key.size());
        std::memcpy(out.u.aes256.salt, iv.data(), iv.size());
        StoreU64BE(out.u.aes256.iv, seq);
        StoreU64BE(out.u.aes256.rec_seq, seq);
        out.len = sizeof(out.u.aes256);
        return true;
    case TLS_CIPHER_CHACHA20_POLY1305:
        if (key.size() != TLS_CIPHER_CHACHA20_POLY1305_KEY_SIZE ||
            iv.size() != TLS_CIPHER_CHACHA20_POLY1305_IV_SIZE) return false;
        out.u.chacha.info.version = TLS_1_2_VERSION;
        out.u.chacha.info.cipher_type = TLS_CIPHER_CHACHA20_POLY1305;
        std::memcpy(out.u.chacha.key, key.data(), key.size());
        std::memcpy(out.u.chacha.iv, iv.data(), iv.size());
        StoreU64BE(out.u.chacha.rec_seq, seq);
        out.len = sizeof(out.u.chacha);
        return true;
    default:
        return false;
    }
}

[[nodiscard]] bool RekeyDirection(
    int fd, int optname, KtlsState& state,
    std::array<uint8_t, 48>& secret_slot) noexcept {
    if (state.version != TLS_1_3_VERSION || state.secret_len == 0 ||
        state.secret_len > secret_slot.size()) {
        return false;
    }
    const EVP_MD* md = Tls13HashForCipher(state.cipher_type);
    if (!md) return false;

    std::array<uint8_t, 48> next_secret{};
    const bool derived = HkdfExpandLabel(
        md,
        std::span<const uint8_t>(secret_slot.data(), state.secret_len),
        "traffic upd",
        std::span<uint8_t>(next_secret.data(), state.secret_len));
    if (!derived) {
        OPENSSL_cleanse(next_secret.data(), next_secret.size());
        return false;
    }

    CryptoInfoUnion info;
    if (!BuildTls13CryptoInfo(
            state.cipher_type,
            std::span<const uint8_t>(next_secret.data(), state.secret_len),
            0, info)) {
        OPENSSL_cleanse(next_secret.data(), next_secret.size());
        return false;
    }

    if (::setsockopt(fd, SOL_TLS, optname, &info.u, info.len) != 0) {
        OPENSSL_cleanse(next_secret.data(), next_secret.size());
        return false;
    }

    std::memcpy(secret_slot.data(), next_secret.data(), state.secret_len);
    OPENSSL_cleanse(next_secret.data(), next_secret.size());
    return true;
}

}  // namespace

void InitializeKtls() noexcept {
    if (ProbeKtlsUlp()) {
        g_ktls_available = true;
        LOG_INFO("kTLS enabled (kernel tls ULP available)");
        return;
    }
    const bool loaded = TryLoadTlsKernelModule();
    if (ProbeKtlsUlp()) {
        g_ktls_available = true;
        LOG_INFO("kTLS enabled (loaded kernel tls module{})",
                 loaded ? "" : " via autoload");
        return;
    }
    g_ktls_available = false;
    LOG_INFO("kTLS unavailable, using userspace BoringSSL");
}

bool IsKtlsAvailable() noexcept {
    return g_ktls_available;
}

KtlsEnableResult TryEnableKtls(int fd, const SSL* ssl, bool is_server) noexcept {
    KtlsEnableResult result;
    if (!g_ktls_available || fd < 0 || !ssl) {
        return result;
    }
    const int version = SSL_version(ssl);
    const SSL_CIPHER* cipher = SSL_get_current_cipher(ssl);
    if (!cipher) {
        return result;
    }
    const uint16_t cipher_id = SSL_CIPHER_get_protocol_id(cipher);
    const uint64_t rx_seq = SSL_get_read_sequence(ssl);
    const uint64_t tx_seq = SSL_get_write_sequence(ssl);

    CryptoInfoUnion rx_info;
    CryptoInfoUnion tx_info;
    auto state = std::make_unique<KtlsState>();

    if (version == TLS1_3_VERSION) {
        uint16_t ktls_cipher = 0;
        std::size_t expected_secret_len = 0;
        switch (cipher_id) {
        case 0x1301:  // TLS_AES_128_GCM_SHA256
            ktls_cipher = TLS_CIPHER_AES_GCM_128;
            expected_secret_len = 32;
            break;
        case 0x1302:  // TLS_AES_256_GCM_SHA384
            ktls_cipher = TLS_CIPHER_AES_GCM_256;
            expected_secret_len = 48;
            break;
        case 0x1303:  // TLS_CHACHA20_POLY1305_SHA256
            ktls_cipher = TLS_CIPHER_CHACHA20_POLY1305;
            expected_secret_len = 32;
            break;
        default:
            return result;
        }
        bssl::Span<const uint8_t> read_secret;
        bssl::Span<const uint8_t> write_secret;
        if (!bssl::SSL_get_traffic_secrets(ssl, &read_secret, &write_secret) ||
            read_secret.size() != expected_secret_len ||
            write_secret.size() != expected_secret_len) {
            return result;
        }
        const std::span<const uint8_t> rx_span(read_secret.data(), read_secret.size());
        const std::span<const uint8_t> tx_span(write_secret.data(), write_secret.size());
        if (!BuildTls13CryptoInfo(ktls_cipher, rx_span, rx_seq, rx_info) ||
            !BuildTls13CryptoInfo(ktls_cipher, tx_span, tx_seq, tx_info)) {
            return result;
        }
        state->version = TLS_1_3_VERSION;
        state->cipher_type = ktls_cipher;
        state->secret_len = static_cast<uint8_t>(expected_secret_len);
        std::memcpy(state->rx_secret.data(), rx_span.data(), rx_span.size());
        std::memcpy(state->tx_secret.data(), tx_span.data(), tx_span.size());
    } else if (version == TLS1_2_VERSION) {
        uint16_t ktls_cipher = 0;
        std::size_t key_len = 0;
        std::size_t iv_len = 0;
        switch (cipher_id) {
        case 0x009c:  // RSA_WITH_AES_128_GCM_SHA256
        case 0xc02b:  // ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        case 0xc02f:  // ECDHE_RSA_WITH_AES_128_GCM_SHA256
            ktls_cipher = TLS_CIPHER_AES_GCM_128;
            key_len = TLS_CIPHER_AES_GCM_128_KEY_SIZE;
            iv_len = TLS_CIPHER_AES_GCM_128_SALT_SIZE;
            break;
        case 0x009d:  // RSA_WITH_AES_256_GCM_SHA384
        case 0xc02c:  // ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        case 0xc030:  // ECDHE_RSA_WITH_AES_256_GCM_SHA384
            ktls_cipher = TLS_CIPHER_AES_GCM_256;
            key_len = TLS_CIPHER_AES_GCM_256_KEY_SIZE;
            iv_len = TLS_CIPHER_AES_GCM_256_SALT_SIZE;
            break;
        case 0xcca8:  // ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        case 0xcca9:  // ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            ktls_cipher = TLS_CIPHER_CHACHA20_POLY1305;
            key_len = TLS_CIPHER_CHACHA20_POLY1305_KEY_SIZE;
            iv_len = TLS_CIPHER_CHACHA20_POLY1305_IV_SIZE;
            break;
        default:
            return result;
        }
        const std::size_t expected_len = 2 * (key_len + iv_len);
        if (SSL_get_key_block_len(ssl) != expected_len) {
            return result;
        }
        std::array<uint8_t, 96> key_block{};
        if (SSL_generate_key_block(ssl, key_block.data(), expected_len) != 1) {
            OPENSSL_cleanse(key_block.data(), key_block.size());
            return result;
        }
        const std::span<const uint8_t> client_key(key_block.data(), key_len);
        const std::span<const uint8_t> server_key(key_block.data() + key_len, key_len);
        const std::span<const uint8_t> client_iv(key_block.data() + 2 * key_len, iv_len);
        const std::span<const uint8_t> server_iv(key_block.data() + 2 * key_len + iv_len, iv_len);
        const bool ok =
            BuildTls12CryptoInfo(ktls_cipher, is_server ? client_key : server_key,
                                 is_server ? client_iv : server_iv, rx_seq, rx_info) &&
            BuildTls12CryptoInfo(ktls_cipher, is_server ? server_key : client_key,
                                 is_server ? server_iv : client_iv, tx_seq, tx_info);
        OPENSSL_cleanse(key_block.data(), key_block.size());
        if (!ok) {
            return result;
        }
        state->version = TLS_1_2_VERSION;
        state->cipher_type = ktls_cipher;
    } else {
        return result;
    }

    if (::setsockopt(fd, SOL_TCP, TCP_ULP, "tls", sizeof("tls")) != 0) {
        return result;
    }
    // Install RX before TX: every Linux kernel that supports a cipher/version
    // on RX also supports it on TX. If RX fails, the socket stays in TLS_BASE
    // passthrough mode so BoringSSL can continue seamlessly.
    if (::setsockopt(fd, SOL_TLS, TLS_RX, &rx_info.u, rx_info.len) != 0) {
        return result;
    }
    if (::setsockopt(fd, SOL_TLS, TLS_TX, &tx_info.u, tx_info.len) != 0) {
        result.status = KtlsEnableStatus::Fatal;
        return result;
    }

    result.status = KtlsEnableStatus::Enabled;
    result.state = std::move(state);
    return result;
}

bool KtlsRekeyRx(int fd, KtlsState& state) noexcept {
    return RekeyDirection(fd, TLS_RX, state, state.rx_secret);
}

bool KtlsRekeyTx(int fd, KtlsState& state) noexcept {
    return RekeyDirection(fd, TLS_TX, state, state.tx_secret);
}

std::ptrdiff_t KtlsRecvRecord(
    int fd, void* data, std::size_t size,
    uint8_t& record_type, IoErrorCode& error) noexcept {
    record_type = SSL3_RT_APPLICATION_DATA;
    error = {};

    iovec iov{};
    iov.iov_base = data;
    iov.iov_len = size;

    alignas(struct cmsghdr) char cmsg_buf[CMSG_SPACE(sizeof(uint8_t))]{};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf;
    msg.msg_controllen = sizeof(cmsg_buf);

    ssize_t n = 0;
    do {
        n = ::recvmsg(fd, &msg, MSG_DONTWAIT);
    } while (n < 0 && errno == EINTR);

    if (n < 0) {
        error = IoErrorCode(errno, io_error::get_system_category());
        return -1;
    }
    if (n == 0) {
        return 0;
    }

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
#endif
    for (cmsghdr* cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr;
         cmsg = CMSG_NXTHDR(&msg, cmsg)) {
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
        if (cmsg->cmsg_level == SOL_TLS && cmsg->cmsg_type == TLS_GET_RECORD_TYPE &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(uint8_t))) {
            std::memcpy(&record_type, CMSG_DATA(cmsg), sizeof(uint8_t));
            break;
        }
    }
    return n;
}

std::ptrdiff_t KtlsSendControlRecord(
    int fd, uint8_t record_type,
    std::span<const uint8_t> payload, IoErrorCode& error) noexcept {
    error = {};

    iovec iov{};
    iov.iov_base = const_cast<uint8_t*>(payload.data());
    iov.iov_len = payload.size();

    alignas(struct cmsghdr) char cmsg_buf[CMSG_SPACE(sizeof(uint8_t))]{};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf;
    msg.msg_controllen = sizeof(cmsg_buf);

    cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_TLS;
    cmsg->cmsg_type = TLS_SET_RECORD_TYPE;
    cmsg->cmsg_len = CMSG_LEN(sizeof(uint8_t));
    std::memcpy(CMSG_DATA(cmsg), &record_type, sizeof(uint8_t));

    ssize_t n = 0;
    do {
        n = ::sendmsg(fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);

    if (n < 0) {
        error = IoErrorCode(errno, io_error::get_system_category());
        return -1;
    }
    return n;
}

#else

void InitializeKtls() noexcept {}
bool IsKtlsAvailable() noexcept { return false; }

KtlsEnableResult TryEnableKtls(int, const SSL*, bool) noexcept {
    return {};
}

bool KtlsRekeyRx(int, KtlsState&) noexcept { return false; }
bool KtlsRekeyTx(int, KtlsState&) noexcept { return false; }

std::ptrdiff_t KtlsRecvRecord(
    int, void*, std::size_t, uint8_t&, IoErrorCode& error) noexcept {
    error = io_error::operation_not_supported;
    return -1;
}

std::ptrdiff_t KtlsSendControlRecord(
    int, uint8_t, std::span<const uint8_t>, IoErrorCode& error) noexcept {
    error = io_error::operation_not_supported;
    return -1;
}

#endif

}  // namespace transport
