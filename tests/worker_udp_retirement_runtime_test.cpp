#include <gtest/gtest.h>

#include "app/dns.hpp"
#include "app/relay.hpp"
#include "app/prepared_inbound.hpp"
#include "app/inbound_handler.hpp"
#include "app/outbound_handler.hpp"
#include "app/stats.hpp"
#include "app/worker.hpp"
#include "worker_coordinator_fixture.hpp"
#include "datagram_only_test_inbound.hpp"
#include "app/user_online_tracker.hpp"
#include "common/allocator.hpp"
#include "common/session.hpp"
#include "infra/config_types.hpp"
#include "proxy/inbound.hpp"
#include "proxy/outbound.hpp"
#include "transport/async_stream.hpp"
#include "transport/inbound_listen.hpp"
#include <asio/bind_cancellation_slot.hpp>
#include <asio/buffer.hpp>
#include <asio/cancellation_signal.hpp>
#include <asio/co_spawn.hpp>
#include <asio/redirect_error.hpp>
#include <asio/steady_timer.hpp>
#include <asio/this_coro.hpp>
#include <asio/use_awaitable.hpp>
#include <asio/use_future.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <exception>
#include <future>
#include <iostream>
#include <memory>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace {
using namespace std::chrono_literals;
constexpr std::string_view kTag = "udp-retirement-native";
constexpr std::string_view kProtocol = "udp-retirement-fixture";
constexpr std::string_view kDomain = "nativeJoin.example";
constexpr uint8_t kMarker = 0xd7;
constexpr uint8_t kReplacementMarker = 0xd8;

enum class RuntimeMode { Dns, DelayedRetirement, ShutdownDns, ShutdownDelayed };

struct ProcessEntered {
    bool first_payload_ok = false;
    std::string inbound_tag;
    std::string outbound_tag;
    std::string outbound_handler_tag;
    int64_t user_id = 0;
    std::string user_email;
};

[[noreturn]] void Fail(std::string_view what) {
    throw std::runtime_error(std::string(what));
}

struct FixtureState {
    unsigned created = 0;
    unsigned destroyed = 0;
    bool wrong_destructor_thread = false;
    std::thread::id owner;
    unsigned handlers_created = 0;
    unsigned handlers_destroyed = 0;
    bool shutdown_worker = false;
    uint16_t target_port = 0;
    bool delayed_mode = false;
    ::net::io_context* owner_io = nullptr;
    std::unique_ptr<::net::steady_timer> shutdown_signal;
    std::unique_ptr<::net::steady_timer> cleanup_gate;
    std::promise<ProcessEntered> process_entered;
    ProcessEntered entered_metadata;
    bool gate_waiting = false;
    std::optional<std::chrono::steady_clock::time_point> stop_observed;
};

class TrackedResponse final : public ::proxy::InboundDatagramResponse {
public:
    explicit TrackedResponse(FixtureState& state) : state_(state) {
        ++state_.created;
    }
    ~TrackedResponse() override {
        if (std::this_thread::get_id() != state_.owner)
            state_.wrong_destructor_thread = true;
        ++state_.destroyed;
    }
    ::common::MultiBuffer Encode(::proxy::UDPPacketView) override { return {}; }
private:
    FixtureState& state_;
};



class NativeDecoder final : public DatagramOnlyTestInbound {
public:
    NativeDecoder(FixtureState& state)
        : state_(state) {
        ++state_.handlers_created;
        profile_.user_id = 71;
        profile_.email = "udp-owner@example.test";
    }
    ~NativeDecoder() override {
        if (std::this_thread::get_id() != state_.owner)
            state_.wrong_destructor_thread = true;
        ++state_.handlers_destroyed;
    }
    tl::expected<::proxy::InboundDatagramResult, ::common::ErrorCode> Process(
        const ::proxy::InboundDatagramRequest& request) override {
        if (request.payload.size() != 1 ||
            (request.payload.front() != kMarker && request.payload.front() != kReplacementMarker))
            return tl::unexpected(::common::ErrorCode::PROTOCOL_AUTH_FAILED);
        const bool replacement_probe = request.payload.front() == kReplacementMarker;
        ::proxy::InboundDatagramResult decoded;
        decoded.target = state_.delayed_mode || replacement_probe
            ? ::common::TargetAddress(::net::ip::address_v4::loopback(), state_.target_port)
            : ::common::TargetAddress(kDomain, state_.target_port);
        decoded.session_id = 0x444e532d73657373;
        const std::array<uint8_t, 8> owner{0x44, 0x4e, 0x53, 0x2d, 0x6f, 0x77, 0x6e, 0x72};
        if (!decoded.session_owner.Assign(owner)) throw std::bad_alloc();
        decoded.user = &profile_;
        auto* first = ::common::Buffer::New();
        if (!first) throw std::bad_alloc();
        first->data[0] = 0x51;
        first->data[1] = replacement_probe ? 0x53 : 0x52;
        first->Produce(2);
        decoded.payload.push_back(::common::BufferGuard(first));
        return decoded;
    }
    tl::expected<std::shared_ptr<::proxy::InboundDatagramResponse>, ::common::ErrorCode>
    CreateDatagramResponse(const ::proxy::InboundDatagramResult&) override {
        return std::make_shared<TrackedResponse>(state_);
    }
private:
    FixtureState& state_;
    ::common::UserProfile profile_;
};

thread_local FixtureState* g_state = nullptr;
std::unique_ptr<::proxy::Inbound> MakeTcpHandler(
    const ::app::AdmissionEnvironment&,
    const ::app::BuildRequest&) {
    return std::make_unique<UnexpectedStreamTestInbound>();
}
std::unique_ptr<::proxy::PacketInbound> MakeDatagramHandler(
    const ::app::AdmissionEnvironment&,
    const ::app::BuildRequest&) {
    if (!g_state) throw std::logic_error("fixture state not installed on Worker thread");
    return std::make_unique<NativeDecoder>(*g_state);
}
void RegisterProtocol() {
    static const bool registered = [] {
        ::app::RegisterProxy(kProtocol, {
            .user_protocol = std::nullopt,
            .listeners = {.datagram = ::transport::DatagramTransport::Packet},
            .create_tcp_handler = MakeTcpHandler,
            .create_datagram_handler = MakeDatagramHandler,
        });
        return true;
    }();
    (void)registered;
}


class DelayedOutbound final : public ::proxy::Outbound {
public:
    class Endpoint final : public transport::MultiBufferReader,
                           public transport::MultiBufferWriter,
                           public transport::LinkControl {
    public:
        Endpoint(common::Context& ctx, const std::string& tag, FixtureState& state)
            : ctx_(ctx), tag_(tag), state_(state) {}

        common::CancellationSource& Cancellation() noexcept override { return cancellation_; }
        transport::EofAction ReadEofAction() const noexcept override {
            return transport::EofAction::CloseLink;
        }
        net::awaitable<common::MultiBuffer> ReadMultiBuffer() override {
            if (stopped_) co_return common::MultiBuffer{};
            read_gate_.emplace(co_await net::this_coro::executor);
            read_gate_->expires_at(std::chrono::steady_clock::time_point::max());
            IoErrorCode error;
            co_await read_gate_->async_wait(net::redirect_error(net::use_awaitable, error));
            co_return common::MultiBuffer{};
        }
        net::awaitable<void> WriteMultiBuffer(common::MultiBuffer first) override {
            if (!state_.cleanup_gate)
                throw std::logic_error("delayed outbound missing owner-local gate");
            std::array<uint8_t, 2> bytes{};
            const bool payload_ok = first.byte_size() == bytes.size() &&
                first.CopyPrefixTo(bytes) == bytes.size() &&
                bytes[0] == 0x51 && bytes[1] == 0x52;
            const ProcessEntered entered{
                .first_payload_ok = payload_ok,
                .inbound_tag = std::string(ctx_.inbound.tag),
                .outbound_tag = std::string(ctx_.outbound.tag),
                .outbound_handler_tag = tag_,
                .user_id = ctx_.inbound.user_id,
                .user_email = std::string(ctx_.inbound.user_email),
            };
            state_.entered_metadata = entered;
            state_.process_entered.set_value(entered);
            state_.gate_waiting = true;
            const bool previous_throw_setting = co_await net::this_coro::throw_if_cancelled();
            co_await net::this_coro::throw_if_cancelled(false);
            std::exception_ptr wait_failure;
            IoErrorCode wait_error;
            try {
                co_await state_.cleanup_gate->async_wait(
                    net::bind_cancellation_slot(net::cancellation_slot{},
                        net::redirect_error(net::use_awaitable, wait_error)));
                if (!wait_error)
                    wait_failure = std::make_exception_ptr(
                        std::logic_error("cleanup gate expired without explicit release"));
            } catch (...) {
                wait_failure = std::current_exception();
            }
            co_await net::this_coro::throw_if_cancelled(previous_throw_setting);
            if (wait_failure) std::rethrow_exception(wait_failure);
            const auto cancellation = co_await net::this_coro::cancellation_state;
            if (state_.stop_observed ||
                cancellation.cancelled() != net::cancellation_type::none)
                throw transport::LinkError(common::ErrorCode::CANCELLED);
        }
        net::awaitable<void> WriteBuffers(std::span<const net::const_buffer> buffers) override {
            common::MultiBuffer payload;
            for (const auto& buffer : buffers) {
                if (!payload.AppendSpan({static_cast<const uint8_t*>(buffer.data()), buffer.size()}))
                    throw std::bad_alloc();
            }
            return WriteMultiBuffer(std::move(payload));
        }
        net::awaitable<void> AsyncShutdownWrite() override { Close(); co_return; }
        bool WriteShutdownClosesLink() const noexcept override { return true; }
        void Cancel() noexcept override {
            if (stopped_) return;
            stopped_ = true;
            state_.stop_observed = std::chrono::steady_clock::now();
            cancellation_.Stop(common::ErrorCode::CANCELLED);
            if (read_gate_) read_gate_->cancel();
        }
        void Close() noexcept override { Cancel(); }
        [[nodiscard]] transport::Link AsLink() noexcept {
            return {this, this, this};
        }
    private:
        common::Context& ctx_;
        const std::string& tag_;
        FixtureState& state_;
        common::CancellationSource cancellation_;
        std::optional<net::steady_timer> read_gate_;
        bool stopped_ = false;
    };

    struct Session : proxy::OutboundSession {
        Session(proxy::OutboundPrepareContext& context, const std::string& tag, FixtureState& state)
            : endpoint(context.ctx, tag, state) {}
        proxy::OutboundPrepareResult Prepare() { return endpoint.AsLink(); }
        Endpoint endpoint;
    };

    DelayedOutbound(std::string tag, FixtureState& state)
        : Outbound(std::in_place_type<DelayedOutbound>),
          tag_(std::move(tag)), state_(state) {}
    auto SessionArguments() noexcept { return std::tuple{std::cref(tag_), std::ref(state_)}; }
private:
    std::string tag_;
    FixtureState& state_;
};

::app::PreparedOutboundConfig MakeDelayedOutbound(
    FixtureState& state, std::string tag) {
    struct DelayedState {
        FixtureState* owner_state = nullptr;
        std::string prepared_tag;
    };
    DelayedState delayed{.owner_state = &state, .prepared_tag = tag};
    return {
        .tag = std::move(tag),
        .protocol = "test-delayed-completion",
        .sender = {},
        .create = ::app::MakePreparedOutboundCreator<
            DelayedState,
            +[](std::string_view requested_tag,
                std::shared_ptr<const DelayedState> s,
                ::net::io_context&,
                ::common::AwaitableTaskGroup&) -> std::unique_ptr<::proxy::Outbound> {
                if (requested_tag != s->prepared_tag)
                    throw std::logic_error("prepared delayed outbound tag mismatch");
                return std::make_unique<DelayedOutbound>(std::string(requested_tag), *s->owner_state);
            }>(std::move(delayed)),
    };
}

::app::PreparedOutboundConfig MakeFreedomOutbound() {
    auto source = ::infra::OutboundSourceConfig{};
    source.tag = "native-test";
    source.protocol = "freedom";
    source.settings = infra::FreedomSettings{.domain_strategy = proxy::DomainStrategy::UseIP};
    auto prepared = ::app::PrepareOutboundConfig(source);
    if (!prepared) Fail("production Freedom outbound preparation failed");
    return std::move(*prepared);
}

struct DnsPacket {
    std::array<uint8_t, 512> bytes{};
    std::size_t size = 0;
    ::udp::endpoint peer;
};

// DNS peer receives the real question and deliberately retains the unanswered
// transaction. Its socket and coroutine both belong to the control executor.
::net::awaitable<DnsPacket> ReceiveQuery(::udp::socket& socket) {
    DnsPacket packet;
    packet.size = co_await socket.async_receive_from(
        asio::buffer(packet.bytes), packet.peer, asio::use_awaitable);
    if (packet.size < 12 || packet.bytes[2] != 1 || packet.bytes[3] != 0)
        Fail("control DNS peer did not receive a valid standard DNS query");
    co_return packet;
}

void SendLateDnsReply(::udp::socket& socket, DnsPacket& query) {
    if (query.size < 12) Fail("missing held DNS query");
    // Copy question from the actual request; answer nativeJoin.example as
    // loopback, allowing a late response to produce an observable UDP attempt.
    std::array<uint8_t, 512> reply{};
    const auto question_end = query.size;
    if (question_end + 16 > reply.size()) Fail("DNS question unexpectedly large");
    std::copy_n(query.bytes.begin(), question_end, reply.begin());
    reply[2] = 0x81; reply[3] = 0x80;
    reply[6] = 0; reply[7] = 1;
    auto p = question_end;
    reply[p++] = 0xc0; reply[p++] = 0x0c; // answer name pointer
    reply[p++] = 0; reply[p++] = 1;       // A
    reply[p++] = 0; reply[p++] = 1;       // IN
    reply[p++] = 0; reply[p++] = 0; reply[p++] = 0; reply[p++] = 30;
    reply[p++] = 0; reply[p++] = 4;
    reply[p++] = 127; reply[p++] = 0; reply[p++] = 0; reply[p++] = 1;
    ::IoErrorCode ec;
    socket.send_to(asio::buffer(reply.data(), p), query.peer, 0, ec);
    if (ec) Fail("sending delayed DNS response failed");
}

::net::awaitable<void> Pause(::net::io_context& io,
                                  std::chrono::milliseconds duration) {
    ::net::steady_timer timer(io, duration);
    co_await timer.async_wait(::net::use_awaitable);
}

std::chrono::steady_clock::time_point PublishUdpListener(
    ::app::Worker& worker, uint16_t port, ::app::PreparedOutboundConfig outbound,
    std::string_view previous_tag = {}) {
    const auto listen = ::transport::InboundListen::Parse("127.0.0.1");
    if (!listen) Fail("loopback inbound address could not be parsed");
    auto listeners = ::app::RegisteredListeners(kProtocol).value();
    // This fixture reserves only UDP ports; isolate retirement from unrelated TCP sockets.
    listeners.tcp = ::transport::TcpListenerMode::None;
    const ::app::PreparedInbound inbound{
        .binding = {.port = port, .protocol = std::string(kProtocol), .tag = std::string(kTag),
                    .listen = *listen, .listeners = listeners},
        .receiver = {
            .inbound_tag = std::string(kTag), .inbound_tags = {}, .protocol = std::string(kProtocol),
            .accounting_key = std::string(kTag),
            .stream_settings = {},
            .dispatch_policy = {{.enabled = false, .domains_excluded = {}},
                                ::routing::ForceOutbound{"native-test"}},
        },
        .build_request = {.tag = std::string(kTag), .protocol = std::string(kProtocol),
                          .settings = std::make_shared<const ::app::PreparedInboundSettings>()},
        .users = {},
    };
    const auto gate = std::make_shared<::app::Publication>();
    const std::shared_ptr<const ::app::Publication> publication = gate;
    const ::app::WorkerPublication candidate{
        .tag = kTag, .previous_tag = previous_tag, .inbound = &inbound, .outbound = &outbound,
        .rules = {},
    };
    ::app::PublicationPreparation prepared;
    std::exception_ptr failure;
    try {
        prepared = worker.PreparePublication(publication, candidate, {});
    } catch (...) {
        failure = std::current_exception();
    }
    if (failure || prepared.failure != ::app::InboundInstallFailure::None) {
        gate->Rollback();
        worker.FinishPublication(*gate);
        if (failure) std::rethrow_exception(failure);
        Fail(::app::InboundInstallFailureName(prepared.failure));
    }
    gate->Commit();
    worker.FinishPublication(*gate);
    return gate->RetirementDeadline();
}

::net::awaitable<void> WorkerJob(
    ::net::io_context& io, ::app::Worker& worker, FixtureState& state,
    uint16_t inbound_port, uint16_t target_port, RuntimeMode mode,
    std::promise<std::future<ProcessEntered>>& entered_handoff,
    std::promise<void>& ready) {
    state.owner = std::this_thread::get_id();
    state.target_port = target_port;
    state.delayed_mode = mode == RuntimeMode::DelayedRetirement || mode == RuntimeMode::ShutdownDelayed;
    state.shutdown_worker = mode == RuntimeMode::ShutdownDns || mode == RuntimeMode::ShutdownDelayed;
    state.owner_io = &io;
    state.shutdown_signal = std::make_unique<::net::steady_timer>(io);
    if (state.delayed_mode) {
        state.cleanup_gate = std::make_unique<::net::steady_timer>(io);
        state.cleanup_gate->expires_at(::net::steady_timer::time_point::max());
        entered_handoff.set_value(state.process_entered.get_future());
    }
    g_state = &state;
    worker.StartRuntime();
    (void)PublishUdpListener(worker, inbound_port,
        state.delayed_mode ? MakeDelayedOutbound(state, "native-test") : MakeFreedomOutbound());
    state.shutdown_signal->expires_at(::net::steady_timer::time_point::max());
    ready.set_value();
    ::IoErrorCode ec;
    co_await state.shutdown_signal->async_wait(
        asio::redirect_error(asio::use_awaitable, ec));
    if (ec != ::net::error::operation_aborted)
        Fail("Worker shutdown signal ended without explicit cancellation");
    worker.RequestStop();
    co_await worker.AsyncJoin();
    if (state.handlers_created == 0 || state.handlers_created != state.handlers_destroyed ||
        state.created != state.destroyed || state.wrong_destructor_thread)
        Fail("Worker join returned before owner-thread object destruction");
}

struct WorkerExit {
    bool clean = false;
    std::string error;
    unsigned responses_created = 0;
    unsigned responses_destroyed = 0;
    bool wrong_destructor_thread = false;
};

template <typename Predicate>
::net::awaitable<void> WaitTestPredicate(
    ::net::io_context& io, Predicate predicate,
    std::chrono::milliseconds limit, std::string_view failure) {
    auto expired = std::make_shared<bool>(false);
    ::net::steady_timer deadline(io);
    deadline.expires_after(limit);
    deadline.async_wait([expired](const ::IoErrorCode& ec) {
        if (!ec) *expired = true;
    });
    while (!predicate()) {
        if (*expired) Fail(failure);
        co_await Pause(io, 2ms);
    }
    deadline.cancel();
}

bool UdpListeners(const ::app::WorkerRuntimeStatsSnapshot& stats, size_t expected) {
    return stats.resources && stats.resources->udp_listeners == expected &&
        stats.resources->udp_receive_loops == expected;
}

bool UdpDrained(const ::app::WorkerRuntimeStatsSnapshot& stats, size_t listeners) {
    return UdpListeners(stats, listeners) && stats.resources->udp_native_dispatches == 0 &&
        stats.resources->udp_associations == 0 && stats.resources->udp_closed_associations == 0 &&
        stats.resources->udp_reply_senders == 0;
}

::net::awaitable<ProcessEntered> RunDelayedRetirementOwner(
    ::app::Worker& worker, uint16_t replacement_port) {
    if (!g_state || !g_state->owner_io || !g_state->cleanup_gate)
        Fail("delayed fixture state is not initialized on Worker owner");
    FixtureState& state = *g_state;
    const auto process = state.entered_metadata;
    if (!process.first_payload_ok || process.inbound_tag != kTag ||
        process.outbound_tag != "native-test" || process.outbound_handler_tag != "native-test" ||
        process.user_id != 71 || process.user_email != "udp-owner@example.test")
        Fail("DefaultDispatcher did not preserve the initial payload and session metadata");

    const auto deadline =
        PublishUdpListener(worker, replacement_port, MakeFreedomOutbound(), kTag);
    const auto committed = worker.CollectRuntimeStats(true);
    if (!committed.resources || committed.resources->udp_listeners != 1 ||
        state.stop_observed || !state.gate_waiting)
        Fail("publication did not leave the old association running during its drain window");

    co_await WaitTestPredicate(*state.owner_io, [&] {
        return state.stop_observed && UdpListeners(worker.CollectRuntimeStats(true), 1);
    }, 4s, "old endpoint did not stop receiving and cancel its Link at the drain deadline");
    if (*state.stop_observed < deadline)
        Fail("old endpoint canceled its Link before the published drain deadline");
    if (state.created == 0 || state.destroyed != 0)
        Fail("the retired response owner did not survive cancellation of the held Link");

    if (state.shutdown_worker) {
        worker.RequestDrain();
        co_await WaitTestPredicate(*state.owner_io, [&] {
            return UdpListeners(worker.CollectRuntimeStats(true), 0);
        }, 3s, "Worker drain did not stop the replacement listener");
        if (state.destroyed != 0)
            Fail("Worker drain destroyed the response owner before the held Link completed");
    }

    state.cleanup_gate->cancel();
    const size_t listeners = state.shutdown_worker ? 0 : 1;
    co_await WaitTestPredicate(*state.owner_io, [&] {
        return state.created == state.destroyed &&
            UdpDrained(worker.CollectRuntimeStats(true), listeners);
    }, 3s, "retired Link resources did not drain after releasing the outbound");
    if (state.wrong_destructor_thread)
        Fail("retirement destroyed the response owner off its Worker");
    if (state.shutdown_worker) state.shutdown_signal->cancel();
    co_return process;
}

::net::awaitable<void> ReplaceAndDrainDns(::app::Worker& worker, uint16_t replacement_port) {
    if (!g_state || !g_state->owner_io)
        Fail("Worker-local fixture state is unavailable during retirement");
    FixtureState& state = *g_state;
    (void)PublishUdpListener(worker, replacement_port, MakeFreedomOutbound(), kTag);
    co_await WaitTestPredicate(*state.owner_io, [&] {
        return state.created != 0 && state.created == state.destroyed &&
            UdpDrained(worker.CollectRuntimeStats(true), 1);
    }, 4s, "DNS dispatch and old listener resources did not drain at replacement");
    if (state.wrong_destructor_thread)
        Fail("retirement destroyed the DNS request's response owner off its Worker");
}

void StopOwner() {
    if (!g_state || !g_state->shutdown_signal)
        Fail("Worker-local shutdown signal is unavailable");
    g_state->shutdown_signal->cancel();
}

void AbortOwner() {
    if (!g_state) Fail("Worker-local fixture state is unavailable during abort cleanup");
    if (g_state->cleanup_gate) g_state->cleanup_gate->cancel();
    StopOwner();
}

uint16_t BindUdp(::udp::socket& socket) {
    ::IoErrorCode ec;
    socket.open(::udp::v4(), ec);
    if (ec) Fail("opening loopback UDP socket failed");
    socket.bind({::net::ip::address_v4::loopback(), 0}, ec);
    if (ec) Fail("binding loopback UDP socket failed");
    const auto endpoint = socket.local_endpoint(ec);
    if (ec) Fail("querying bound UDP endpoint failed");
    return endpoint.port();
}

::net::awaitable<void> ProbeReplacement(
    ::net::io_context& io, ::udp::socket& observer, uint16_t replacement_port) {
    const std::array<uint8_t, 1> marker{kReplacementMarker};
    ::udp::socket client(io, ::udp::v4());
    ::IoErrorCode ec;
    client.send_to(asio::buffer(marker),
        {::net::ip::address_v4::loopback(), replacement_port}, 0, ec);
    if (ec) Fail("sending through the replacement UDP listener failed");

    observer.non_blocking(true, ec);
    if (ec) Fail("could not make the loopback observer nonblocking");
    std::array<uint8_t, 32> received{};
    ::udp::endpoint peer;
    size_t size = 0;
    co_await WaitTestPredicate(io, [&] {
        size = observer.receive_from(asio::buffer(received), peer, 0, ec);
        if (ec == ::net::error::would_block || ec == ::net::error::try_again) return false;
        if (ec) Fail("receiving replacement UDP output failed");
        return true;
    }, 3s, "committed replacement UDP listener did not forward a datagram");
    if (size != 2 || received[0] != 0x51 || received[1] != 0x53)
        Fail("replacement listener did not forward the replacement payload");
}

::net::awaitable<ProcessEntered> RunDelayedControl(
    ::net::io_context& io, ::app::Worker& worker, ::udp::socket& observer,
    uint16_t replacement_port, bool shutdown_worker) {
    auto process = co_await worker.PostTask(RunDelayedRetirementOwner(worker, replacement_port));
    if (!shutdown_worker) {
        co_await ProbeReplacement(io, observer, replacement_port);
        co_await worker.PostCall([] { StopOwner(); });
    }
    co_return process;
}

::net::awaitable<void> RunControl(
    ::net::io_context& control_io, ::app::DNSWorker& dns,
    ::app::Worker& worker, ::udp::socket& dns_peer, DnsPacket& held_query,
    uint16_t inbound_port, uint16_t replacement_port, ::udp::socket& echo_observer,
    bool shutdown_worker) {
    // Send one valid datagram through the real listener; its owned first Link
    // payload enters DefaultDispatcher and the frozen Freedom outbound.
    const std::array<uint8_t, 1> marker{kMarker};
    ::udp::socket client(control_io, ::udp::v4());
    ::IoErrorCode ec;
    client.send_to(asio::buffer(marker),
        {::net::ip::address_v4::loopback(), inbound_port}, 0, ec);
    if (ec) Fail("sending native UDP datagram failed");
    held_query = co_await ReceiveQuery(dns_peer);
    if (shutdown_worker) {
        co_await worker.PostCall([] { StopOwner(); });
        dns.RequestStop();
        co_await dns.AsyncJoin();
        SendLateDnsReply(dns_peer, held_query);
        co_return;
    }

    // The first DNS query proves dispatch is blocked in the resolver when its
    // old endpoint starts draining. The new endpoint stays published.
    co_await worker.PostTask(ReplaceAndDrainDns(worker, replacement_port));
    SendLateDnsReply(dns_peer, held_query);
    co_await Pause(control_io, 200ms);
    std::array<uint8_t, 32> received{};
    ::udp::endpoint sender;
    echo_observer.non_blocking(true, ec);
    if (ec) Fail("could not make the loopback echo observer nonblocking");
    const auto received_size = echo_observer.receive_from(asio::buffer(received), sender, 0, ec);
    if (!ec || received_size != 0)
        Fail("a late DNS response launched an outbound UDP request after cancellation");
    if (ec != ::net::error::would_block && ec != ::net::error::try_again)
        Fail("echo observer failed for a reason other than no late UDP request");
    co_await ProbeReplacement(control_io, echo_observer, replacement_port);
    co_await worker.PostCall([] { StopOwner(); });

}

struct SharedWorker {
    // The Worker remains constructed, used and destroyed on the data thread.
    // Cross-thread callers only use its public bounded mailbox entrypoints.
    ::app::Worker* worker = nullptr;
    std::promise<std::future<ProcessEntered>> entered_handoff;
    std::future<std::future<ProcessEntered>> entered_handoff_future =
        entered_handoff.get_future();
    std::promise<void> ready;
    std::future<void> ready_future = ready.get_future();
    std::promise<WorkerExit> done;
    std::future<WorkerExit> done_future = done.get_future();
    std::promise<void> release_shell;
    std::future<void> release_shell_future = release_shell.get_future();
};

// Drives the caller side of a mailbox completion until it is ready or the
// watchdog expires. The posted body itself runs on the data Worker thread.
template <typename T>
[[nodiscard]] bool PollUntilReady(::net::io_context& io, std::future<T>& future,
                                  std::chrono::milliseconds limit) {
    const auto deadline = std::chrono::steady_clock::now() + limit;
    while (future.wait_for(0ms) != std::future_status::ready) {
        if (std::chrono::steady_clock::now() >= deadline) return false;
        // The delayed scenario has no pending DNS receive to keep control
        // alive before the data Worker posts its first admission request.
        if (io.stopped()) io.restart();
        io.poll_one();
        std::this_thread::sleep_for(1ms);
    }
    return true;
}

} // namespace

class WorkerUdpRetirementRuntime : public ::testing::TestWithParam<RuntimeMode> {};

TEST_P(WorkerUdpRetirementRuntime, Lifecycle) {
    const RuntimeMode mode = GetParam();
    try {
        RegisterProtocol();
        ::net::io_context control_io;
        WorkerCoordinatorFixture coordinator(control_io);
        ::udp::socket dns_peer(control_io);
        const auto dns_port = BindUdp(dns_peer);
        ::app::DnsConfig dns_config{
            .servers = {{::net::ip::address_v4::loopback(), dns_port}},
            .timeout_sec = 15};
        ::app::DNSWorker dns(control_io, dns_config, 8);

        ::udp::socket echo_observer(control_io);
        const auto echo_port = BindUdp(echo_observer);
        ::udp::socket reservation(control_io);
        const auto inbound_port = BindUdp(reservation);
        ::udp::socket replacement_reservation(control_io);
        const auto replacement_port = BindUdp(replacement_reservation);
        replacement_reservation.close();
        reservation.close();

        ::app::WorkerRuntimeConfig runtime;
        runtime.timeouts.idle = 0;
        SharedWorker shared;
        std::thread data_thread([&] {
            try {
                ::net::io_context data_io;
                ::app::StatsShard stats;
                FixtureState fixture;
                auto worker = std::make_unique<::app::Worker>(
                    1, data_io, runtime, stats, dns, coordinator.Get());
                shared.worker = worker.get();
                std::string runtime_error;
                ::net::co_spawn(data_io, WorkerJob(data_io, *worker, fixture,
                    inbound_port, echo_port, mode, shared.entered_handoff, shared.ready),
                    [&shared, &runtime_error](std::exception_ptr error) {
                        if (!error) return;
                        try { std::rethrow_exception(error); }
                        catch (const std::exception& e) { runtime_error = e.what(); }
                        catch (...) { runtime_error = "unknown Worker coroutine exception"; }
                        try { shared.ready.set_exception(error); } catch (...) {}
                    });
                data_io.run();
                WorkerExit result;
                result.clean = runtime_error.empty();
                result.error = std::move(runtime_error);
                result.responses_created = fixture.created;
                result.responses_destroyed = fixture.destroyed;
                result.wrong_destructor_thread = fixture.wrong_destructor_thread;
                shared.done.set_value(std::move(result));
                // Keep the closed shell address valid until every coordinator
                // continuation has observed completion, just as bootstrap does.
                shared.release_shell_future.wait();
                worker.reset();
                data_io.restart();
                while (data_io.poll() != 0) {}
            } catch (const std::exception& e) {
                auto failure = std::make_exception_ptr(std::runtime_error(e.what()));
                try { shared.ready.set_exception(failure); } catch (...) {}
                try { shared.done.set_value(WorkerExit{.error = e.what()}); } catch (...) {}
            } catch (...) {
                auto failure = std::current_exception();
                try { shared.ready.set_exception(failure); } catch (...) {}
                try { shared.done.set_value(WorkerExit{.error = "unknown data Worker thread failure"}); } catch (...) {}
            }
        });

        try {
            shared.ready_future.get();
        } catch (...) {
            shared.release_shell.set_value();
            if (data_thread.joinable()) data_thread.join();
            throw;
        }

        if (mode == RuntimeMode::DelayedRetirement || mode == RuntimeMode::ShutdownDelayed) {
            std::exception_ptr failure;
            std::future<ProcessEntered> entered;
            try { entered = shared.entered_handoff_future.get(); }
            catch (...) { failure = std::current_exception(); }

            if (!failure) {
                ::udp::socket client(control_io, ::udp::v4());
                const std::array<uint8_t, 1> marker{kMarker};
                ::IoErrorCode ec;
                client.send_to(asio::buffer(marker),
                    {::net::ip::address_v4::loopback(), inbound_port}, 0, ec);
                if (ec) failure = std::make_exception_ptr(
                    std::runtime_error("sending delayed native UDP request failed"));
            }
            if (!failure && !PollUntilReady(control_io, entered, 7s))
                failure = std::make_exception_ptr(std::runtime_error(
                    "test outbound did not receive the real first Link payload before watchdog"));
            if (!failure) {
                try {
                    const auto process = entered.get();
                    auto retirement = asio::co_spawn(control_io,
                        RunDelayedControl(control_io, *shared.worker, echo_observer,
                            replacement_port, mode == RuntimeMode::ShutdownDelayed),
                        asio::use_future);
                    if (!PollUntilReady(control_io, retirement, 10s))
                        Fail("delayed retirement scenario exceeded test watchdog");
                    const auto delayed = retirement.get();
                    if (delayed.first_payload_ok != process.first_payload_ok ||
                        delayed.outbound_tag != process.outbound_tag ||
                        delayed.outbound_handler_tag != process.outbound_handler_tag ||
                        delayed.user_id != process.user_id)
                        Fail("owner DTO differed from actual outbound entry metadata");
                } catch (...) { failure = std::current_exception(); }
            }
            if (failure) {
                control_io.restart();
                auto cleanup = asio::co_spawn(control_io,
                    shared.worker->PostCall([] { AbortOwner(); }), asio::use_future);
                (void)PollUntilReady(control_io, cleanup, std::chrono::hours(1));
                try { cleanup.get(); } catch (...) {}
            }
            auto worker_exit = shared.done_future.get();
            shared.release_shell.set_value();
            data_thread.join();
            if (failure) std::rethrow_exception(failure);
            if (!worker_exit.clean || worker_exit.responses_created == 0 ||
                worker_exit.wrong_destructor_thread ||
                worker_exit.responses_created != worker_exit.responses_destroyed)
                Fail("delayed retirement completion/gate/cancellation contract failed");
            control_io.restart();
            auto cache_future = asio::co_spawn(control_io, dns.GetCacheStats(), asio::use_future);
            while (cache_future.wait_for(0ms) != std::future_status::ready) {
                control_io.poll_one();
                std::this_thread::sleep_for(1ms);
            }
            if (cache_future.get().entries != 0)
                Fail("delayed test unexpectedly entered DNS cache");
            std::cout << "worker UDP retirement delayed completion passed\n";
            return;
        }

        // On main/control thread, drive DNSWorker and its real UDP peer while
        // polling the bounded worker mailbox task. Do not stop either executor.
        DnsPacket held;
        bool control_complete = false;
        std::exception_ptr control_error;
        ::net::co_spawn(control_io,
            RunControl(control_io, dns, *shared.worker, dns_peer, held,
                       inbound_port, replacement_port, echo_observer, mode == RuntimeMode::ShutdownDns),
            [&control_complete, &control_error](std::exception_ptr error) {
                control_error = error;
                control_complete = true;
            });
        // The 15s DNS timeout is deliberately longer than this test watchdog;
        // a missing real query is reported, then owner-thread cleanup cancels it.
        for (unsigned i = 0; i != 10000 && !control_complete; ++i) {
            control_io.poll_one();
            std::this_thread::sleep_for(1ms);
        }
        if (!control_complete) {
            control_error = std::make_exception_ptr(
                std::runtime_error("control-side retirement orchestration timed out"));
            ::IoErrorCode ignored;
            dns_peer.cancel(ignored);
        }
        std::exception_ptr cleanup_error;
        if (control_error) {
            control_io.restart();
            auto cleanup = asio::co_spawn(control_io,
                shared.worker->PostCall([] { AbortOwner(); }), asio::use_future);
            (void)PollUntilReady(control_io, cleanup, std::chrono::hours(1));
            try { cleanup.get(); }
            catch (...) { cleanup_error = std::current_exception(); }
        }
        auto worker_exit = shared.done_future.get();
        shared.release_shell.set_value();
        data_thread.join();
        if (control_error) std::rethrow_exception(control_error);
        if (cleanup_error) std::rethrow_exception(cleanup_error);
        if (!worker_exit.clean) Fail(worker_exit.error.empty() ? "data Worker failed" : worker_exit.error);
        if (worker_exit.wrong_destructor_thread ||
            worker_exit.responses_created == 0 ||
            worker_exit.responses_created != worker_exit.responses_destroyed)
            Fail("response ownership did not close on the data Worker thread");
        if (mode == RuntimeMode::ShutdownDns) return;
        // DNS state observation is made only by its owning executor through
        // the public bounded API. No Worker/private state is inspected here.
        control_io.restart();
        auto cache_future = asio::co_spawn(control_io, dns.GetCacheStats(), asio::use_future);
        while (cache_future.wait_for(0ms) != std::future_status::ready) {
            control_io.poll_one();
            std::this_thread::sleep_for(1ms);
        }
        const auto cache = cache_future.get();
        if (cache.entries != 0) Fail("held, canceled DNS query unexpectedly entered cache");
        std::cout << "worker UDP retirement native DNS cancellation passed\n";
        return;
    } catch (const std::exception& e) {
        std::cerr << "worker UDP retirement runtime test: " << e.what() << '\n';
        FAIL() << e.what();
    }
}

INSTANTIATE_TEST_SUITE_P(Scenarios, WorkerUdpRetirementRuntime,
    ::testing::Values(RuntimeMode::Dns, RuntimeMode::DelayedRetirement,
                      RuntimeMode::ShutdownDns, RuntimeMode::ShutdownDelayed),
    [](const ::testing::TestParamInfo<RuntimeMode>& info) -> std::string {
        switch (info.param) {
        case RuntimeMode::Dns: return "Dns";
        case RuntimeMode::DelayedRetirement: return "DelayedRetirement";
        case RuntimeMode::ShutdownDns: return "ShutdownDns";
        case RuntimeMode::ShutdownDelayed: return "ShutdownDelayed";
        }
        return "Unknown";
    });
