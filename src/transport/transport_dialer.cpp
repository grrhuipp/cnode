#include "transport/outbound_target_builder.hpp"

#include "common/awaitable_task_group.hpp"
#include "common/ip_address.hpp"
#include "infra/log.hpp"
#include "transport/async_delay.hpp"
#include "transport/dns_resolver.hpp"
#include "transport/link.hpp"
#include "transport/tcp_stream.hpp"
#include "transport/transport_stack.hpp"
#include "xhttp_client.hpp"
#include <asio/as_tuple.hpp>
#include <asio/experimental/awaitable_operators.hpp>
#include <asio/this_coro.hpp>
#include <asio/use_awaitable.hpp>
#include <algorithm>
#include <chrono>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <string>


namespace transport {

namespace {

[[nodiscard]] bool IsXHttpSplitOutbound(const OutboundTransportTarget& target) noexcept {
    if (!target.stream_settings || !target.stream_settings->IsXHttp()) {
        return false;
    }
    const auto mode = ResolveXHttpOutboundMode(*target.stream_settings);
    return mode == XHttpMode::PacketUp || mode == XHttpMode::StreamUp;
}

// RFC 8305 §8 推荐的 Connection Attempt Delay。
constexpr std::chrono::milliseconds kConnectionAttemptDelay{250};

// RFC 8305 Happy Eyeballs v2 的 TCP 连接竞速，只存活在拨号协程帧上。
// 所有尝试、尝试间隔与整体截止期都是同一任务组的子任务：任务组 join 后
// 本对象才析构，借用的候选与组指针均不越过 join。
struct CandidateRace {
    CandidateRace(net::io_context& io_context,
                  uint64_t conn_id,
                  std::span<const OutboundDialCandidate> candidates,
                  std::chrono::seconds timeout)
        : io_context(io_context),
          conn_id(conn_id),
          candidates(candidates),
          timeout(timeout),
          preferred_v6(candidates.front().endpoint.address().is_v6()),
          attempt_delay(io_context),
          deadline(io_context) {}
    CandidateRace(const CandidateRace&) = delete;
    CandidateRace& operator=(const CandidateRace&) = delete;

    // RFC 8305 §4：从首选地址族开始交替两个地址族，族内保持候选顺序；
    // 一族耗尽后按序取另一族。两个游标只前进，整体 O(N) 且不分配。
    [[nodiscard]] const OutboundDialCandidate* NextCandidate() noexcept {
        const bool preferred_turn = launched % 2 == 0;
        const bool first_v6 = preferred_turn == preferred_v6;
        if (const auto* candidate = TakeNext(first_v6)) return candidate;
        return TakeNext(!first_v6);
    }

    // 胜者、全部失败或截止期任一到达即裁决；停止任务组以取消其余尝试、
    // 尝试间隔与截止期，任务组仍等待它们实际完成。
    void Conclude(DialResult outcome) {
        concluded = true;
        result = std::move(outcome);
        group->Cancel();
    }

    net::io_context& io_context;
    uint64_t conn_id;
    std::span<const OutboundDialCandidate> candidates;
    std::chrono::seconds timeout;
    bool preferred_v6;
    common::AwaitableTaskGroup* group = nullptr;
    AsyncDelay attempt_delay;
    AsyncDelay deadline;
    DialResult result =
        DialResult::Fail(common::ErrorCode::DIAL_CONNECT_FAILED, "all dial candidates failed");
    const OutboundDialCandidate* winner = nullptr;
    size_t launched = 0;
    size_t in_flight = 0;
    // 尝试失败时置位：发起方不再等待剩余的 Connection Attempt Delay。
    bool attempt_failed = false;
    bool concluded = false;

private:
    [[nodiscard]] const OutboundDialCandidate* TakeNext(bool v6) noexcept {
        size_t& cursor = v6 ? next_v6_ : next_v4_;
        while (cursor < candidates.size() &&
               candidates[cursor].endpoint.address().is_v6() != v6) {
            ++cursor;
        }
        return cursor < candidates.size() ? &candidates[cursor++] : nullptr;
    }

    size_t next_v4_ = 0;
    size_t next_v6_ = 0;
};

net::awaitable<void> AttemptRaceCandidate(CandidateRace& race,
                                          const OutboundDialCandidate& candidate) {
    auto attempt = co_await ConnectOutboundCandidate(race.io_context, candidate, race.timeout);
    --race.in_flight;
    // 已裁决后完成的连接（含同一轮事件中晚到的成功）随 attempt 析构关闭。
    if (race.concluded) co_return;
    if (attempt.Ok()) {
        race.winner = &candidate;
        race.Conclude(std::move(attempt));
        co_return;
    }
    LOG_CONN_DEBUG(race.conn_id,
                   "dial candidate failed endpoint={}:{} > {}",
                   common::AddressText(candidate.endpoint.address()).View(),
                   candidate.endpoint.port(),
                   attempt.error_msg);
    if (race.in_flight == 0 && race.launched == race.candidates.size()) {
        race.Conclude(std::move(attempt));
        co_return;
    }
    race.result = std::move(attempt);
    // RFC 8305 §5：前一次尝试失败时立即开始下一次，不等满尝试间隔。
    race.attempt_failed = true;
    race.attempt_delay.Cancel();
}

// 本协程被取消（裁决或父取消）后不得再 co_await 子协程：Asio 会在 await 处
// 抛出 operation_aborted，使任务组把已裁决的结果覆盖为取消异常。
net::awaitable<void> LaunchRaceAttempts(CandidateRace& race) {
    const auto cancellation = co_await net::this_coro::cancellation_state;
    while (const auto* candidate = race.NextCandidate()) {
        ++race.launched;
        ++race.in_flight;
        race.group->Spawn(AttemptRaceCandidate(race, *candidate));
        if (race.concluded || race.launched == race.candidates.size()) co_return;
        if (!race.attempt_failed) {
            co_await race.attempt_delay.WaitFor(kConnectionAttemptDelay);
            if (race.concluded || cancellation.cancelled() != net::cancellation_type::none) {
                co_return;
            }
        }
        race.attempt_failed = false;
    }
}

net::awaitable<void> EnforceRaceDeadline(CandidateRace& race) {
    const auto cancellation = co_await net::this_coro::cancellation_state;
    co_await race.deadline.WaitFor(race.timeout);
    if (race.concluded || cancellation.cancelled() != net::cancellation_type::none) co_return;
    race.Conclude(DialResult::Fail(common::ErrorCode::DIAL_TIMEOUT, "connection timed out"));
}

net::awaitable<DialResult> DialAndBuildTransport(
    net::io_context& io_context,
    common::Context& ctx,
    const OutboundTransportTarget& target,
    std::span<const OutboundDialCandidate> candidates) {

    auto connection = co_await ConnectOrRaceOutboundCandidates(
        io_context, ctx.conn_id, candidates, target.timeout);
    DialResult tcp_result = std::move(connection.tcp);
    if (!tcp_result.Ok()) {
        co_return tcp_result;
    }
    // A raw TCP stream gets no transport layer: nothing below would suspend
    // between arming and clearing the handshake deadlines.
    if (target.stream_settings->network_mode == NetworkMode::Tcp &&
        target.stream_settings->security_mode == SecurityMode::None) {
        co_return tcp_result;
    }

    tcp_result.stream->SetIdleTimeout(target.timeout);
    (void)tcp_result.stream->StartPhaseDeadline(target.timeout);

    auto build_result = co_await BuildOutboundTransport(
        std::move(tcp_result.stream),
        *target.stream_settings,
        target.security_context,
        target.tls_server_name,
        target.HttpHost(),
        ctx.conn_id);
    if (!build_result) {
        co_return DialResult::Fail(build_result.error());
    }

    auto stream = std::move(*build_result);
    stream->ClearPhaseDeadline();
    // 后续 outbound handler / relay 阶段会重新设置 idle/read/write timeout。
    stream->SetIdleTimeout(std::chrono::seconds(0));

    co_return DialResult::Success(std::move(stream));
}

[[nodiscard]] std::optional<OutboundDialer::OrderedBind> SelectOrderedBind(
    const OutboundBind& bind,
    std::string_view source_ip,
    int64_t user_id,
    std::string_view user_email,
    std::string_view inbound_tag) {
    if (bind.GetMode() != OutboundBind::Mode::Ordered) return std::nullopt;
    return OutboundDialer::OrderedBind{
        .v4 = bind.Select(net::ip::address_v4::any(), source_ip, user_id, user_email, inbound_tag),
        .v6 = bind.Select(net::ip::address_v6::any(), source_ip, user_id, user_email, inbound_tag),
    };
}

bool AutoPrefersIPv6(const OutboundBind& bind,
                     const tcp::endpoint* inbound_local_addr) noexcept {
    if (bind.GetMode() != OutboundBind::Mode::Auto || !inbound_local_addr) {
        return false;
    }
    const auto inbound_local =
        common::NormalizeAddress(inbound_local_addr->address());
    return inbound_local.is_v6() && !inbound_local.is_unspecified() &&
           !inbound_local.is_loopback() &&
           !inbound_local.to_v6().is_link_local();
}

[[nodiscard]] OutboundDialCandidate MakeDialCandidate(
    const net::ip::address& raw_remote_addr,
    uint16_t port,
    const OutboundBind& bind,
    const tcp::endpoint* inbound_local_addr,
    const OutboundDialer::OrderedBind* ordered) {
    const net::ip::address remote_addr = common::NormalizeAddress(raw_remote_addr);
    return OutboundDialCandidate{
        .endpoint = tcp::endpoint(remote_addr, port),
        .bind_local = (bind.GetMode() == OutboundBind::Mode::Ordered && ordered)
            ? (remote_addr.is_v6() ? ordered->v6.address : ordered->v4.address)
            : bind.BindAddressFor(inbound_local_addr, remote_addr),
    };
}

void AppendDialCandidate(OutboundTransportTarget& target,
                         OutboundDialCandidate candidate,
                         size_t max_candidates = 1) {
    if (!target.single_candidate && target.candidates.empty()) {
        target.single_candidate = std::move(candidate);
        return;
    }
    if (target.single_candidate) {
        target.candidates.reserve(std::max<size_t>(max_candidates, 2));
        target.candidates.push_back(std::move(*target.single_candidate));
        target.single_candidate.reset();
    }
    target.candidates.push_back(std::move(candidate));
}

template <class Range, class Pred>
void AppendMatchingCandidates(OutboundTransportTarget& target,
                              const Range& addresses,
                              uint16_t port,
                              const OutboundBind& bind,
                              const tcp::endpoint* inbound_local_addr,
                              const OutboundDialer::OrderedBind* ordered,
                              size_t max_candidates,
                              Pred&& pred) {
    for (const auto& raw_addr : addresses) {
        const auto addr = common::NormalizeAddress(raw_addr);
        if (pred(addr)) {
            AppendDialCandidate(
                target,
                MakeDialCandidate(addr, port, bind, inbound_local_addr, ordered),
                max_candidates);
        }
    }
}

template <class Range, class Pred>
void AppendPreferredFamilyCandidates(OutboundTransportTarget& target,
                                     const Range& addresses,
                                     uint16_t port,
                                     const OutboundBind& bind,
                                     const tcp::endpoint* inbound_local_addr,
                                     const OutboundDialer::OrderedBind* ordered,
                                     size_t max_candidates,
                                     bool prefer_v6,
                                     Pred&& pred) {
    for (const bool want_v6 : {prefer_v6, !prefer_v6}) {
        AppendMatchingCandidates(
            target, addresses, port, bind, inbound_local_addr, ordered, max_candidates,
            [&](const net::ip::address& addr) {
                return pred(addr) && addr.is_v6() == want_v6;
            });
    }
}

// The explicit host is resolved once by stream-settings normalization; only
// the dial-address fallback is formatted per target.
[[nodiscard]] std::string BuildHttpHostHeader(
    const StreamSettings& settings,
    std::string_view fallback_host,
    uint16_t port) {
    if (!settings.IsWs() && !settings.IsHttpUpgrade() &&
        !settings.IsHttp() && !settings.IsGrpc() && !settings.IsXHttp()) {
        return std::string{};
    }
    if (!settings.configured_http_host.empty()) {
        return std::string{};
    }
    if (settings.IsGrpc() && settings.IsReality()) {
        return std::string{};
    }
    const std::string_view effective_host =
        (settings.IsReality() && !settings.reality.server_name.empty())
            ? std::string_view(settings.reality.server_name)
            : fallback_host;
    std::string out;
    common::FormatHttpHostHeaderInto(
        out, effective_host, port, settings.IsTlsLike());
    return out;
}

net::awaitable<tl::expected<OutboundTransportTarget, common::ErrorCode>>
AttachXHttpDownloadTarget(
    OutboundTransportTarget target,
    const OutboundTargetOptions& options,
    const tcp::endpoint* inbound_local_addr,
    const std::optional<OutboundDialer::OrderedBind>& download_ordered) {
    if (!options.stream_settings ||
        !options.stream_settings->IsXHttp() ||
        !options.stream_settings->xhttp.download_settings) {
        co_return target;
    }

    const auto& upload_xhttp = options.stream_settings->xhttp;
    if (upload_xhttp.IsStreamOne()) {
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_UNSUPPORTED);
    }

    const auto& download = *upload_xhttp.download_settings;
    if (download.address.empty() || download.port == 0) {
        co_return tl::unexpected(common::ErrorCode::INVALID_ARGUMENT);
    }
    // A download target never carries its own downloadSettings; reject rather
    // than silently ignore a nested one.
    if (!download.stream_settings.IsXHttp() ||
        download.stream_settings.IsUnsupported() ||
        download.stream_settings.xhttp.IsStreamOne() ||
        download.stream_settings.xhttp.download_settings) {
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_UNSUPPORTED);
    }

    auto download_target = co_await BuildOutboundTransportTarget(
        OutboundTargetOptions{
            .dns_service = options.dns_service,
            .address = download.address,
            .literal_address = std::nullopt,
            .port = download.port,
            .stream_settings = &download.stream_settings,
            .security = options.security ? options.security->XHttpDownload() : nullptr,
            .timeout = options.timeout,
            .send_through = &download.send_through,
            .inbound_local_addr = inbound_local_addr,
            .inbound_user_id = options.inbound_user_id,
            .ordered_bind_v4 = download_ordered ? std::optional{download_ordered->v4} : std::nullopt,
            .ordered_bind_v6 = download_ordered ? std::optional{download_ordered->v6} : std::nullopt,
        });
    if (!download_target) {
        co_return tl::unexpected(download_target.error());
    }

    target.xhttp_download_target =
        std::make_unique<OutboundTransportTarget>(std::move(*download_target));
    co_return target;
}

// Synchronous fast path for IP-literal next hops without XHTTP downloadSettings:
// avoids allocating BuildOutboundTransportTarget + AttachXHttpDownloadTarget
// coroutine frames on steady-state proxy outbound dials.
[[nodiscard]] std::optional<tl::expected<OutboundTransportTarget, common::ErrorCode>>
TryBuildLiteralOutboundTarget(const OutboundTargetOptions& options) {
    if (!options.stream_settings || options.port == 0) {
        return tl::unexpected(common::ErrorCode::INVALID_ARGUMENT);
    }
    if (!options.literal_address && options.address.empty()) {
        return tl::unexpected(common::ErrorCode::INVALID_ARGUMENT);
    }
    if (options.stream_settings->IsXHttp() &&
        options.stream_settings->xhttp.download_settings) {
        return std::nullopt;
    }
    const auto literal = options.literal_address
        ? options.literal_address
        : common::ParseLiteral(options.address);
    if (!literal) {
        return std::nullopt;
    }

    const OutboundBind unbound;
    const auto& bind = options.send_through ? *options.send_through : unbound;
    const auto default_ordered =
        (!options.ordered_bind_v4 || !options.ordered_bind_v6)
            ? SelectOrderedBind(
                  bind,
                  options.inbound_source_ip,
                  options.inbound_user_id,
                  options.inbound_user_email,
                  options.inbound_tag)
            : std::nullopt;
    const OutboundDialer::OrderedBind resolved_ordered{
        .v4 = options.ordered_bind_v4
            ? *options.ordered_bind_v4
            : (default_ordered ? default_ordered->v4 : OutboundBind::Selection{}),
        .v6 = options.ordered_bind_v6
            ? *options.ordered_bind_v6
            : (default_ordered ? default_ordered->v6 : OutboundBind::Selection{}),
    };
    const OutboundDialer::OrderedBind* const ordered_ptr =
        bind.GetMode() == OutboundBind::Mode::Ordered ? &resolved_ordered : nullptr;

    OutboundTransportTarget target;
    target.timeout = options.timeout;
    target.stream_settings = options.stream_settings;
    target.security_context = options.security ? options.security->Context() : nullptr;
    target.tls_server_name = ResolveOutboundTlsServerName(
        *options.stream_settings, options.address);
    target.ws_host = BuildHttpHostHeader(
        *options.stream_settings, options.address, options.port);
    target.single_candidate = MakeDialCandidate(
        *literal, options.port, bind, options.inbound_local_addr, ordered_ptr);
    return target;
}

[[nodiscard]] net::awaitable<tl::expected<std::unique_ptr<AsyncStream>, common::ErrorCode>>
MakeImmediateDialError(common::ErrorCode code) {
    co_return tl::unexpected(code);
}
}  // namespace

net::awaitable<DialResult> ConnectOutboundCandidate(
    net::io_context& io_context,
    const OutboundDialCandidate& candidate,
    std::chrono::seconds timeout) {
    return TcpStream::Connect(
        io_context,
        candidate.endpoint,
        candidate.bind_local ? &*candidate.bind_local : nullptr,
        timeout);
}

// 多候选只竞速 TCP 建连：整场竞速受同一个拨号截止期约束，首个成功的连接
// 胜出，其余尝试被取消并 join 后才返回。传输层构建只在胜者上执行一次，
// 与 Xray 先竞速 TCP、再在所得连接上叠加安全层/传输层一致。
net::awaitable<OutboundCandidateConnection> RaceOutboundCandidates(
    net::io_context& io_context,
    uint64_t conn_id,
    std::span<const OutboundDialCandidate> candidates,
    std::chrono::seconds timeout) {
    CandidateRace race(io_context, conn_id, candidates, timeout);
    co_await common::RunAwaitableTaskGroup(
        net::any_io_executor(io_context.get_executor()),
        [&race](common::AwaitableTaskGroup& group) {
            race.group = &group;
            group.Spawn(EnforceRaceDeadline(race));
            // 子任务就地启动：非正截止期会在此前裁决并停止任务组。
            if (!race.concluded) group.Spawn(LaunchRaceAttempts(race));
        });
    race.group = nullptr;
    co_return OutboundCandidateConnection{.tcp = std::move(race.result), .candidate = race.winner};
}

net::awaitable<OutboundCandidateConnection> ConnectOrRaceOutboundCandidates(
    net::io_context& io_context,
    uint64_t conn_id,
    std::span<const OutboundDialCandidate> candidates,
    std::chrono::seconds timeout) {
    if (candidates.size() == 1) {
        auto tcp = co_await ConnectOutboundCandidate(io_context, candidates.front(), timeout);
        const OutboundDialCandidate* winner = tcp.Ok() ? &candidates.front() : nullptr;
        co_return OutboundCandidateConnection{.tcp = std::move(tcp), .candidate = winner};
    }
    co_return co_await RaceOutboundCandidates(io_context, conn_id, candidates, timeout);
}

__attribute__((weak)) net::awaitable<DialResult> DialOutboundTransport(
    net::io_context& io_context,
    common::Context& ctx,
    const OutboundTransportTarget& target) {
    const auto candidates = target.Candidates();
    if (candidates.empty() || target.stream_settings == nullptr) {
        return []() -> net::awaitable<DialResult> {
            co_return DialResult::Fail(
                common::ErrorCode::INVALID_ARGUMENT, "invalid outbound transport target");
        }();
    }
    if (IsXHttpSplitOutbound(target)) {
        return DialXHttpSplitOutboundTransport(io_context, ctx, target);
    }
    return DialAndBuildTransport(io_context, ctx, target, candidates);
}

std::string_view ResolveOutboundTlsServerName(
    const StreamSettings& settings,
    std::string_view fallback_server_name) {
    if (settings.IsReality() && !settings.reality.server_name.empty()) {
        return settings.reality.server_name;
    }
    if (!settings.tls.server_name.empty()) {
        return settings.tls.server_name;
    }
    return fallback_server_name;
}

net::awaitable<tl::expected<OutboundTransportTarget, common::ErrorCode>>
BuildOutboundTransportTarget(OutboundTargetOptions options) {
    if (auto sync_built = TryBuildLiteralOutboundTarget(options)) {
        co_return std::move(*sync_built);
    }
    const std::optional<tcp::endpoint> inbound_local = options.inbound_local_addr
        ? std::optional<tcp::endpoint>(*options.inbound_local_addr)
        : std::nullopt;
    const tcp::endpoint* const inbound_local_ptr =
        inbound_local ? &*inbound_local : nullptr;

    const OutboundBind unbound;
    const auto& bind = options.send_through ? *options.send_through : unbound;
    const auto default_ordered =
        (!options.ordered_bind_v4 || !options.ordered_bind_v6)
            ? SelectOrderedBind(
                  bind,
                  options.inbound_source_ip,
                  options.inbound_user_id,
                  options.inbound_user_email,
                  options.inbound_tag)
            : std::nullopt;
    const OutboundDialer::OrderedBind resolved_ordered{
        .v4 = options.ordered_bind_v4
            ? *options.ordered_bind_v4
            : (default_ordered ? default_ordered->v4 : OutboundBind::Selection{}),
        .v6 = options.ordered_bind_v6
            ? *options.ordered_bind_v6
            : (default_ordered ? default_ordered->v6 : OutboundBind::Selection{}),
    };
    const OutboundDialer::OrderedBind* const ordered_ptr =
        bind.GetMode() == OutboundBind::Mode::Ordered ? &resolved_ordered : nullptr;
    std::optional<OutboundDialer::OrderedBind> download_ordered;
    const bool has_download = options.stream_settings->IsXHttp() &&
        options.stream_settings->xhttp.download_settings;
    if (has_download) {
        download_ordered = SelectOrderedBind(
            options.stream_settings->xhttp.download_settings->send_through,
            options.inbound_source_ip,
            options.inbound_user_id,
            options.inbound_user_email,
            options.inbound_tag);
    }

    options.inbound_local_addr = nullptr;
    options.inbound_source_ip = {};
    options.inbound_user_email = {};
    options.inbound_tag = {};

    OutboundTransportTarget target;
    target.timeout = options.timeout;
    target.stream_settings = options.stream_settings;
    target.security_context = options.security ? options.security->Context() : nullptr;
    target.tls_server_name = ResolveOutboundTlsServerName(
        *options.stream_settings, options.address);
    target.ws_host = BuildHttpHostHeader(
        *options.stream_settings, options.address, options.port);

    if (const auto literal = options.literal_address
            ? options.literal_address
            : common::ParseLiteral(options.address)) {
        target.single_candidate = MakeDialCandidate(
            *literal, options.port, bind, inbound_local_ptr, ordered_ptr);
        if (!has_download) co_return target;
        co_return co_await AttachXHttpDownloadTarget(
            std::move(target),
            options,
            inbound_local_ptr,
            download_ordered);
    }
    if (!options.dns_service) {
        co_return tl::unexpected(common::ErrorCode::DNS_RESOLVE_FAILED);
    }

    auto dns_result = co_await options.dns_service->Resolve(options.address);
    if (!dns_result.Ok() || dns_result.addresses.empty()) {
        co_return tl::unexpected(common::ErrorCode::DNS_RESOLVE_FAILED);
    }
    const size_t max_candidates = dns_result.addresses.size();
    if (bind.GetMode() == OutboundBind::Mode::Explicit) {
        const bool want_v6 = bind.ExplicitAddress() &&
            common::NormalizeAddress(*bind.ExplicitAddress()).is_v6();
        AppendMatchingCandidates(
            target, dns_result.addresses, options.port, bind,
            inbound_local_ptr, ordered_ptr, max_candidates,
            [want_v6](const net::ip::address& addr) { return addr.is_v6() == want_v6; });
    } else if (bind.GetMode() == OutboundBind::Mode::Ordered ||
               AutoPrefersIPv6(bind, inbound_local_ptr)) {
        const bool prefer_v6 = bind.GetMode() == OutboundBind::Mode::Ordered
            ? bind.PrefersIPv6()
            : true;
        AppendPreferredFamilyCandidates(
            target, dns_result.addresses, options.port, bind,
            inbound_local_ptr, ordered_ptr, max_candidates, prefer_v6,
            [](const net::ip::address&) { return true; });
    } else {
        AppendMatchingCandidates(
            target, dns_result.addresses, options.port, bind,
            inbound_local_ptr, ordered_ptr, max_candidates,
            [](const net::ip::address& addr) { return addr.is_v4(); });
        if (!target.single_candidate && target.candidates.empty()) {
            AppendMatchingCandidates(
                target, dns_result.addresses, options.port, bind,
                inbound_local_ptr, ordered_ptr, max_candidates,
                [](const net::ip::address&) { return true; });
        }
    }
    if (target.candidates.empty() && !target.single_candidate) {
        co_return tl::unexpected(common::ErrorCode::DNS_RESOLVE_FAILED);
    }
    if (!has_download) {
        co_return target;
    }
    co_return co_await AttachXHttpDownloadTarget(
        std::move(target),
        options,
        inbound_local_ptr,
        download_ordered);
}

OutboundDialer::OutboundDialer(net::io_context& io_context,
                               DnsResolver& dns,
                               const OutboundSenderSettings& sender,
                               std::chrono::seconds timeout)
    : io_context_(io_context)
    , dns_(dns)
    , sender_(sender)
    , security_(sender.stream_settings, StreamEndpointRole::Outbound)
    , timeout_(timeout) {}

common::ForwardedMetadataView OutboundDialer::ForwardedMetadata(
    const common::Context& ctx) const noexcept {
    return sender_.passthrough ? ctx.inbound.MakeForwardedMetadata()
                               : common::ForwardedMetadataView{};
}

std::optional<OutboundDialer::OrderedBind> OutboundDialer::SelectOrderedBind(
    const common::Context& ctx) const {
    return transport::SelectOrderedBind(
        sender_.send_through,
        ctx.inbound.EffectiveClientIp(),
        ctx.inbound.EffectiveUserId(),
        ctx.inbound.EffectiveUserEmail(),
        ctx.inbound.EffectiveInboundTag());
}

net::awaitable<tl::expected<std::unique_ptr<AsyncStream>, common::ErrorCode>>
OutboundDialer::Dial(common::Context& ctx, const OutboundServer& server,
                     const OrderedBind* ordered) {
    const OutboundTargetOptions options{
        .dns_service = &dns_,
        .address = server.address,
        .literal_address = server.literal_address,
        .port = server.port,
        .stream_settings = &sender_.stream_settings,
        .security = &security_,
        .timeout = timeout_,
        .send_through = &sender_.send_through,
        .inbound_local_addr = ctx.inbound.local_endpoint
            ? &*ctx.inbound.local_endpoint : nullptr,
        .inbound_source_ip = ctx.inbound.EffectiveClientIp(),
        .inbound_user_id = ctx.inbound.EffectiveUserId(),
        .inbound_user_email = ctx.inbound.EffectiveUserEmail(),
        .inbound_tag = ctx.inbound.EffectiveInboundTag(),
        .ordered_bind_v4 = ordered ? std::optional{ordered->v4} : std::nullopt,
        .ordered_bind_v6 = ordered ? std::optional{ordered->v6} : std::nullopt,
    };
    if (auto sync_target = TryBuildLiteralOutboundTarget(options)) {
        if (!*sync_target) {
            return MakeImmediateDialError(sync_target->error());
        }
        return DialTarget(ctx, std::move(**sync_target));
    }
    return DialServerSlow(ctx, server, ordered);
}

net::awaitable<tl::expected<std::unique_ptr<AsyncStream>, common::ErrorCode>>
OutboundDialer::DialServerSlow(common::Context& ctx, const OutboundServer& server,
                               const OrderedBind* ordered) {
    auto target = co_await BuildOutboundTransportTarget(OutboundTargetOptions{
        .dns_service = &dns_,
        .address = server.address,
        .literal_address = server.literal_address,
        .port = server.port,
        .stream_settings = &sender_.stream_settings,
        .security = &security_,
        .timeout = timeout_,
        .send_through = &sender_.send_through,
        .inbound_local_addr = ctx.inbound.local_endpoint
            ? &*ctx.inbound.local_endpoint : nullptr,
        .inbound_source_ip = ctx.inbound.EffectiveClientIp(),
        .inbound_user_id = ctx.inbound.EffectiveUserId(),
        .inbound_user_email = ctx.inbound.EffectiveUserEmail(),
        .inbound_tag = ctx.inbound.EffectiveInboundTag(),
        .ordered_bind_v4 = ordered ? std::optional{ordered->v4} : std::nullopt,
        .ordered_bind_v6 = ordered ? std::optional{ordered->v6} : std::nullopt,
    });
    if (!target) {
        if (target.error() == common::ErrorCode::DNS_RESOLVE_FAILED) {
            LOG_CONN_WARN(ctx, "DNS resolve failed for {}", server.address);
        }
        co_return tl::unexpected(target.error());
    }
    co_return co_await DialTarget(ctx, std::move(*target));
}

net::awaitable<tl::expected<std::unique_ptr<AsyncStream>, common::ErrorCode>>
OutboundDialer::Dial(common::Context& ctx, const common::TargetAddress& target,
                     AddressFamilyPolicy policy) {
    if (!target.IsValid()) {
        return MakeImmediateDialError(common::ErrorCode::PROTOCOL_INVALID_ADDRESS);
    }
    if (!target.IsDomain()) {
        if (!target.resolved_addr) {
            return MakeImmediateDialError(common::ErrorCode::PROTOCOL_INVALID_ADDRESS);
        }
        if (!policy.restricts_literals) {
            policy.accepts_v4 = true;
            policy.accepts_v6 = true;
        }
        auto built = BuildResolvedTarget(ctx, {&*target.resolved_addr, 1}, target.port, policy);
        if (!built) {
            return MakeImmediateDialError(built.error());
        }
        return DialTarget(ctx, std::move(*built));
    }
    return DialDomainTarget(ctx, target, policy);
}

net::awaitable<tl::expected<std::unique_ptr<AsyncStream>, common::ErrorCode>>
OutboundDialer::DialDomainTarget(common::Context& ctx, const common::TargetAddress& target,
                                 AddressFamilyPolicy policy) {
    auto sync_resolved = dns_.TryResolveSync(target.host);
    auto resolved = sync_resolved
        ? std::move(*sync_resolved)
        : co_await dns_.Resolve(target.host);
    if (!resolved.Ok()) {
        co_return tl::unexpected(common::ErrorCode::DNS_RESOLVE_FAILED);
    }
    auto built = BuildResolvedTarget(ctx, resolved.addresses, target.port, policy);
    std::vector<net::ip::address>{}.swap(resolved.addresses);
    if (!built) {
        co_return tl::unexpected(built.error());
    }
    co_return co_await DialTarget(ctx, std::move(*built));
}

tl::expected<OutboundTransportTarget, common::ErrorCode>
OutboundDialer::BuildResolvedTarget(const common::Context& ctx,
                                    std::span<const net::ip::address> addresses,
                                    uint16_t port, AddressFamilyPolicy policy) const {
    const auto accepts = [&](const net::ip::address& remote) {
        return common::NormalizeAddress(remote).is_v6() ? policy.accepts_v6 : policy.accepts_v4;
    };
    const auto count = static_cast<size_t>(std::ranges::count_if(addresses, accepts));
    if (count == 0) {
        return tl::unexpected(common::ErrorCode::DNS_NO_RECORD);
    }
    const auto& bind = sender_.send_through;
    const auto ordered = SelectOrderedBind(ctx);
    const tcp::endpoint* inbound_local =
        ctx.inbound.local_endpoint ? &*ctx.inbound.local_endpoint : nullptr;
    OutboundTransportTarget target;
    target.timeout = timeout_;
    target.stream_settings = &sender_.stream_settings;
    target.security_context = security_.Context();
    if (policy.preserves_dns_order) {
        AppendMatchingCandidates(
            target, addresses, port, bind, inbound_local,
            ordered ? &*ordered : nullptr, count, accepts);
    } else {
        AppendPreferredFamilyCandidates(
            target, addresses, port, bind, inbound_local,
            ordered ? &*ordered : nullptr, count, policy.prefers_v6, accepts);
    }
    LOG_CONN_DEBUG(ctx, "dialing {} resolved candidates port={}", count, port);
    return target;
}

net::awaitable<tl::expected<std::unique_ptr<AsyncStream>, common::ErrorCode>>
OutboundDialer::DialTarget(common::Context& ctx, OutboundTransportTarget target) {
    auto dialed = co_await DialOutboundTransport(IoContext(), ctx, target);
    if (!dialed.Ok()) {
        ctx.outbound.connected_local_addr.reset();
        // The dispatcher reports every non-cancellation failure once.
        LOG_CONN_DEBUG(ctx, "dial failed {} -> {} > {}",
                       ctx.inbound.source_ip, ctx.outbound.target, dialed.error_msg);
        co_return tl::unexpected(dialed.error);
    }
    RecordConnected(ctx, *dialed.stream);
    co_return std::move(dialed.stream);
}

tl::expected<net::ip::address, common::ErrorCode> OutboundDialer::SelectDatagramBind(
    const common::Context& ctx, const DatagramRemote& remote) const {
    const auto& bind = sender_.send_through;
    const auto& policy = remote.family_policy;
    if (bind.GetMode() == OutboundBind::Mode::Explicit) {
        return common::NormalizeAddress(*bind.ExplicitAddress());
    }
    const std::optional<net::ip::address> remote_addr = remote.address
        ? std::optional<net::ip::address>(common::NormalizeAddress(*remote.address))
        : std::nullopt;
    const std::optional<net::ip::address> family_hint = remote.family_hint
        ? std::optional<net::ip::address>(common::NormalizeAddress(*remote.family_hint))
        : std::nullopt;
    // Same-in-same-out: reuse the inbound local address when it can source
    // the association (OutboundBind owns the family/scope rules).
    if (bind.GetMode() == OutboundBind::Mode::Auto && ctx.inbound.local_endpoint) {
        const auto* local = &*ctx.inbound.local_endpoint;
        if (remote_addr) {
            if (auto bound = bind.BindAddressFor(local, *remote_addr)) return *bound;
        } else {
            const auto local_ip = common::NormalizeAddress(local->address());
            if (local_ip.is_v6() ? policy.accepts_v6 : policy.accepts_v4) {
                if (auto bound = bind.BindAddressFor(local, local_ip)) return *bound;
            }
        }
    }
    const bool v6 = remote_addr ? remote_addr->is_v6()
        : (policy.prefers_v6 && policy.accepts_v6) ? true
        : !policy.accepts_v6 ? false
        : family_hint ? family_hint->is_v6()
        : bind.PrefersIPv6();
    const net::ip::address any = v6
        ? net::ip::address(net::ip::address_v6::any())
        : net::ip::address(net::ip::address_v4::any());
    if (bind.GetMode() != OutboundBind::Mode::Ordered) return any;

    const auto client_ip = ctx.inbound.EffectiveClientIp();
    const auto user_id = ctx.inbound.EffectiveUserId();
    const auto user_email = ctx.inbound.EffectiveUserEmail();
    const auto inbound_tag = ctx.inbound.EffectiveInboundTag();
    auto selected = bind.Select(remote_addr.value_or(any),
                                client_ip, user_id, user_email, inbound_tag);
    // A hostname may still be reached over the other accepted family.
    if (!selected.address && !remote_addr && (v6 ? policy.accepts_v4 : policy.accepts_v6)) {
        const net::ip::address other = v6
            ? net::ip::address(net::ip::address_v4::any())
            : net::ip::address(net::ip::address_v6::any());
        selected = bind.Select(other, client_ip, user_id, user_email, inbound_tag);
    }
    if (!selected.address) return tl::unexpected(common::ErrorCode::SOCKET_BIND_FAILED);
    return *selected.address;
}

void OutboundDialer::ReportDatagramFailure(const common::Context& ctx,
                                           const net::ip::address& bind,
                                           std::string_view reason) const {
    LOG_CONN_DEBUG(ctx, "failed to open UDP {} via {} > {}",
                   ctx.outbound.target, common::AddressText(bind).View(), reason);
}

void OutboundDialer::RecordConnected(common::Context& ctx, const AsyncStream& stream) const {
    const auto local = stream.LocalEndpoint();
    RecordEgress(ctx, local ? std::optional{local->address()} : std::nullopt);
}

void OutboundDialer::RecordEgress(common::Context& ctx,
                                  const std::optional<net::ip::address>& local) const {
    ctx.outbound.connected_local_addr.reset();
    if (local) {
        const auto local_ip = common::NormalizeAddress(*local);
        if (!local_ip.is_unspecified()) {
            ctx.outbound.connected_local_addr = local_ip;
        }
    }
    LOG_ACCESS(common::FormatAccessLog(ctx));
}

net::awaitable<tl::expected<udp::endpoint, common::ErrorCode>>
OutboundDialer::ResolveUdpEndpoint(
    DnsResolver& dns,
    const common::TargetAddress& target,
    DatagramSocket& socket,
    const DatagramSocket::WriteOperation& write) {
    const auto parent_cancellation = co_await net::this_coro::cancellation_state;
    if (write.Cancelled()) co_return tl::unexpected(write.CancellationReason());
    if (parent_cancellation.cancelled() != net::cancellation_type::none)
        co_return tl::unexpected(common::ErrorCode::CANCELLED);
    if (!target.IsValid()) co_return tl::unexpected(common::ErrorCode::INVALID_ARGUMENT);
    if (target.resolved_addr) {
        if (target.resolved_addr->is_v6() != socket.IsIPv6())
            co_return tl::unexpected(common::ErrorCode::INVALID_ARGUMENT);
        co_return udp::endpoint(*target.resolved_addr, target.port);
    }
    if (!target.IsDomain()) co_return tl::unexpected(common::ErrorCode::INVALID_ARGUMENT);
    if (!socket.Cancellation().Stopped()) {
        if (auto sync_answer = dns.TryResolveSync(target.host)) {
            if (!sync_answer->Ok()) co_return tl::unexpected(sync_answer->error);
            for (const auto& address : sync_answer->addresses) {
                if (!address.is_unspecified() && address.is_v6() == socket.IsIPv6())
                    co_return udp::endpoint(address, target.port);
            }
            co_return tl::unexpected(common::ErrorCode::DNS_NO_RECORD);
        }
    }

    struct CancellationWait final : common::CancellationSubscription {
        explicit CancellationWait(net::any_io_executor executor)
            : wake(std::move(executor), 1) {}
        common::SignalChannel wake;
        common::ErrorCode reason = common::ErrorCode::OK;

    private:
        void OnCancellation(common::Cancellation event) noexcept override {
            reason = event.reason;
            wake.close();
        }
    } cancellation(co_await net::this_coro::executor);
    cancellation.Resubscribe(socket.Cancellation());
    if (cancellation.reason != common::ErrorCode::OK)
        co_return tl::unexpected(cancellation.reason);

    // Both race participants return values even on cancellation: operator||
    // cancels and joins the loser before this scope releases borrowed state.
    auto resolve = [&]() -> net::awaitable<tl::expected<udp::endpoint, common::ErrorCode>> {
        try {
            auto answer = co_await dns.Resolve(target.host);
            if (!answer.Ok()) co_return tl::unexpected(answer.error);
            for (const auto& address : answer.addresses) {
                if (!address.is_unspecified() && address.is_v6() == socket.IsIPv6())
                    co_return udp::endpoint(address, target.port);
            }
            co_return tl::unexpected(common::ErrorCode::DNS_NO_RECORD);
        } catch (...) {
            co_return tl::unexpected(
                ClassifyFailure(std::current_exception(), common::ErrorCode::INTERNAL));
        }
    };
    auto cancelled = [&]() -> net::awaitable<common::ErrorCode> {
        (void)co_await cancellation.wake.async_receive(net::as_tuple(net::use_awaitable));
        co_return cancellation.reason == common::ErrorCode::OK
            ? common::ErrorCode::CANCELLED
            : cancellation.reason;
    };
    using namespace net::experimental::awaitable_operators;
    try {
        auto result = co_await (resolve() || cancelled());
        if (write.Cancelled()) co_return tl::unexpected(write.CancellationReason());
        if (cancellation.reason != common::ErrorCode::OK) co_return tl::unexpected(cancellation.reason);
        if (parent_cancellation.cancelled() != net::cancellation_type::none)
            co_return tl::unexpected(common::ErrorCode::CANCELLED);
        if (result.index() == 1) co_return tl::unexpected(std::get<1>(result));
        co_return std::move(std::get<0>(result));
    } catch (...) {
        // 类型分类交给 ClassifyFailure；无法分类的异常可能来自父取消在任一
        // 参与者报告结果前中止竞争（竞争已先收束两者），按取消阶段解释。
        const auto failure =
            ClassifyFailure(std::current_exception(), common::ErrorCode::INTERNAL);
        if (failure != common::ErrorCode::INTERNAL) co_return tl::unexpected(failure);
        if (write.Cancelled()) co_return tl::unexpected(write.CancellationReason());
        if (parent_cancellation.cancelled() != net::cancellation_type::none)
            co_return tl::unexpected(common::ErrorCode::CANCELLED);
        co_return tl::unexpected(common::ErrorCode::INTERNAL);
    }
}

}  // namespace transport
