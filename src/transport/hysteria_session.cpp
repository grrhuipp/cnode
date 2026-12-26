#include "hysteria_ingress.hpp"
#include "hysteria_connection.hpp"
#include "common/allocator.hpp"
#include "common/ip_address.hpp"
#include "common/multi_buffer.hpp"
#include "common/scoped_cleanse.hpp"
#include "transport/link.hpp"
#include "transport/stream_settings.hpp"
#include "transport/transport_security.hpp"
#include "transport/transport_stack.hpp"

#include <asio/as_tuple.hpp>
#include <asio/this_coro.hpp>
#include <asio/use_awaitable.hpp>
#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace transport {

namespace {
constexpr size_t UdpBufferBlocks(size_t total_bytes) noexcept {
    return total_bytes == 0 ? 1 : 1 + (total_bytes - 1) / common::Buffer::kSize;
}
}  // namespace

net::awaitable<HysteriaConnection::AdmitResult> HysteriaConnection::AdmitConnection(
    std::string_view credential) {
    auto auth_hash = HashCredential(credential);
    common::ScopedCleanse cleanse_auth_hash{auth_hash};
    while (physical_ == PhysicalAdmission::Pending && !closed_) {
        if (!physical_ready_) {
            physical_ready_ = std::make_unique<common::SignalChannel>(Reactor().get_executor(), 1);
        }
        auto [error] = co_await physical_ready_->async_receive(
            net::as_tuple(net::use_awaitable));
        if (error) {
            physical_ready_.reset();
            co_return AdmitResult::Limited;
        }
    }
    physical_ready_.reset();
    if (closed_ || physical_ != PhysicalAdmission::Admitted || !carrier_lease_)
        co_return AdmitResult::Limited;
    auto admitted = co_await host_->AuthenticateCarrier(
        Reactor(), base_context_, auth_hash, *carrier_lease_);
    if (closed_) co_return AdmitResult::Limited;
    switch (admitted.status) {
        case QuicAuthStatus::Admitted:
            session_lease_ = std::move(admitted.session_lease);
            stream_sink_ = std::move(admitted.stream_sink);
            authenticated_ = true;
            co_return AdmitResult::Admitted;
        case QuicAuthStatus::AuthFailed:
            co_return AdmitResult::AuthFailed;
        case QuicAuthStatus::DeviceLimited:
            co_return AdmitResult::DeviceLimited;
        case QuicAuthStatus::Limited:
            co_return AdmitResult::Limited;
    }
    co_return AdmitResult::Limited;
}

void HysteriaConnection::OnStreamData(
    uint32_t flags, int64_t stream_id, std::span<const uint8_t> data) {
    const bool fin = (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0;
    auto it = core_->streams.find(stream_id);
    if (host_->Settings().version == HysteriaVersion::V2 &&
        (it == core_->streams.end() || !it->second.raw)) {
        http_write_pending_ = true;
        const auto consumed = nghttp3_conn_read_stream2(
            core_->http, stream_id, data.data(), data.size(), fin, SyncTimestamp(HysteriaTimestamp()));
        if (consumed < 0) {
            Close();
            return;
        }
        // nghttp3 counts only consumed bytes: QPACK-blocked input stays
        // uncredited until deferred_consume, and DATA payload is credited by
        // recv_data. Crediting data.size() would let a peer grow nghttp3's
        // buffer of a blocked stream without bound.
        ConsumeStream(stream_id, static_cast<size_t>(consumed));
        return;
    }
    if (it == core_->streams.end()) return;
    auto& stream = it->second;
    if (!stream.state->PushInput(data, fin)) {
        // ngtcp2 has already delivered these bytes; its stream teardown only
        // credits bytes not delivered to the application.
        ConsumeStream(stream_id, data.size());
        CancelStream(stream_id);
        return;
    }
    if (stream.raw && authenticated_ && !stream.delivered)
        StartRawStream(stream_id, stream);
}

// v2 request streams go to the inbound handler as soon as they open. A v1
// stream is classified by its first byte: zero is a TCP request, read by the
// inbound handler; otherwise it opens a UDP session, a transport concern.
void HysteriaConnection::StartRawStream(int64_t stream_id, StreamRecord& stream) {
    if (stream.delivered) return;
    if (host_->Settings().version == HysteriaVersion::V1) {
        const auto& input = stream.state->PendingInput();
        const auto front = input.FrontSpan();
        if (front.empty()) return;
        if (front[0] != 0) {
            const size_t inspect_bytes =
                std::min(input.byte_size(), kHysteriaMaxStreamHeaderBytes);
            auto request = ParseV1Request(input.PrefixSpan(inspect_bytes));
            if (!request) {
                if (request.error() != ProtocolError::Incomplete ||
                    input.byte_size() >= kHysteriaMaxStreamHeaderBytes)
                    CancelStream(stream_id);
                return;
            }
            OpenV1UdpSession(stream_id, stream, request->header_bytes);
            return;
        }
    }
    stream.delivered = true;
    SpawnOwned(DeliverStream(std::make_unique<QuicStream>(stream.state), {}));
}

void HysteriaConnection::OpenV1UdpSession(
    int64_t stream_id, StreamRecord& stream, size_t header_bytes) {
    const uint32_t session_id = next_udp_session_id_++;
    if (session_id == 0 || core_->udp_sessions.size() >= kHysteriaMaxUdpSessions) {
        CancelStream(stream_id);
        return;
    }
    stream.delivered = true;
    stream.v1_udp_session_id = session_id;
    stream.state->DiscardInput(header_bytes);
    std::array<uint8_t, 7> response;
    const size_t response_size = EncodeV1ResponseTo(response, true, session_id, "");
    stream.output.push_back(CopyHysteriaPacket({response.data(), response_size}));
    stream.queued_bytes += response_size;
    stream.unsent_stream_bytes += response_size;
    core_->unsent_stream_bytes += response_size;
    core_->total_queued_output_bytes += response_size;
    ScheduleStreamOutput(stream);
    FlushOrClose(HysteriaTimestamp());
}

net::awaitable<void> HysteriaConnection::DeliverStream(
    std::unique_ptr<AsyncStream> stream, InboundTransportMetadata metadata) {
    auto sink = stream_sink_;
    if (!sink) co_return;
    co_await sink->OnInboundTransportStream(std::move(stream), std::move(metadata));
}

net::awaitable<void> HysteriaConnection::DeliverMessageChannel(
    std::unique_ptr<InboundMessageChannel> channel, InboundTransportMetadata metadata) {
    auto sink = stream_sink_;
    if (!sink) co_return;
    co_await sink->OnInboundMessageChannel(std::move(channel), std::move(metadata));
}

net::awaitable<void> HysteriaConnection::RunV1Control(int64_t stream_id) {
    auto it = core_->streams.find(stream_id);
    if (it == core_->streams.end()) co_return;
    auto state = it->second.state;
    constexpr size_t kMaxHelloBytes = kMaxAuthLength + 32;
    common::MultiBuffer hello_bytes;
    tl::expected<V1ClientHello, ProtocolError> hello =
        tl::unexpected(ProtocolError::Incomplete);
    while (!hello) {
        auto chunk = co_await state->ReadMultiBuffer();
        const size_t bytes = chunk.byte_size();
        if (bytes == 0 || bytes > kMaxHelloBytes - hello_bytes.byte_size()) co_return;
        chunk.MoveTo(hello_bytes, true);
        hello = ParseV1ClientHello(hello_bytes.FrontSpan());
        if (!hello && hello.error() != ProtocolError::Incomplete) co_return;
    }
    const auto result = co_await AdmitConnection(hello->auth);
    hello_bytes.clear();
    if (result == AdmitResult::AuthFailed) {
        std::array<uint8_t, 64> response;
        const size_t size = EncodeV1ServerHelloTo(
            response, false, 0, 0, "authentication failed");
        co_await state->WriteMultiBuffer(CopyHysteriaPacket({response.data(), size}));
        co_return;
    }
    if (result != AdmitResult::Admitted) co_return;
    {
        const auto& settings = host_->Settings();
        std::array<uint8_t, 32> response;
        const size_t size = EncodeV1ServerHelloTo(
            response, true, settings.download_bytes_per_second,
            settings.upload_bytes_per_second, "");
        co_await state->WriteMultiBuffer(CopyHysteriaPacket({response.data(), size}));
    }
    if (closed_) co_return;
    std::vector<int64_t> waiting;
    for (const auto& [id, candidate] : core_->streams) {
        if (candidate.raw && !candidate.delivered) waiting.push_back(id);
    }
    for (const auto id : waiting) {
        if (closed_) co_return;
        if (auto found = core_->streams.find(id); found != core_->streams.end())
            StartRawStream(id, found->second);
    }
}

bool HysteriaConnection::SetupHttp3() {
    if (core_->http) return true;
    nghttp3_callbacks callbacks{};
    callbacks.begin_headers = [](nghttp3_conn*, int64_t stream_id,
        void* user_data, void*) {
        auto& self = *static_cast<HysteriaConnection*>(user_data);
        self.core_->h3_requests.insert_or_assign(stream_id, H3Request{});
        return 0;
    };
    callbacks.recv_header = [](nghttp3_conn*, int64_t stream_id, int32_t token,
        nghttp3_rcbuf* name, nghttp3_rcbuf* value, uint8_t,
        void* user_data, void*) {
        static_cast<HysteriaConnection*>(user_data)->OnHttpHeader(
            stream_id, token, name, value);
        return 0;
    };
    // The server reads no request body: DATA payload is consumed on arrival.
    callbacks.recv_data = [](nghttp3_conn*, int64_t stream_id, const uint8_t*,
        size_t length, void* user_data, void*) {
        static_cast<HysteriaConnection*>(user_data)->ConsumeStream(stream_id, length);
        return 0;
    };
    callbacks.deferred_consume = [](nghttp3_conn*, int64_t stream_id,
        size_t consumed, void* user_data, void*) {
        static_cast<HysteriaConnection*>(user_data)->ConsumeStream(stream_id, consumed);
        return 0;
    };
    callbacks.end_headers = [](nghttp3_conn*, int64_t stream_id, int,
        void* user_data, void*) {
        auto& self = *static_cast<HysteriaConnection*>(user_data);
        self.SpawnOwned(self.AuthenticateV2(stream_id));
        return 0;
    };
    callbacks.stop_sending = [](nghttp3_conn*, int64_t stream_id,
        uint64_t code, void* user_data, void*) {
        return ngtcp2_conn_shutdown_stream_read(
            static_cast<HysteriaConnection*>(user_data)->core_->quic,
            0, stream_id, code);
    };
    callbacks.reset_stream = [](nghttp3_conn*, int64_t stream_id,
        uint64_t code, void* user_data, void*) {
        return ngtcp2_conn_shutdown_stream_write(
            static_cast<HysteriaConnection*>(user_data)->core_->quic,
            0, stream_id, code);
    };
    callbacks.rand = [](uint8_t* data, size_t length) {
        if (RAND_bytes(data, length) != 1) std::terminate();
    };
    nghttp3_settings http_settings;
    nghttp3_settings_default(&http_settings);
    http_settings.qpack_encoder_max_dtable_capacity = 0;
    http_settings.qpack_max_dtable_capacity = 4096;
    http_settings.qpack_blocked_streams = 32;
    if (nghttp3_conn_server_new(&core_->http, &callbacks, &http_settings,
            nullptr, this) != 0) return false;
    nghttp3_conn_set_max_client_streams_bidi(core_->http, kHysteriaMaxStreams);
    int64_t control = -1, encoder = -1, decoder = -1;
    const bool bound = ngtcp2_conn_open_uni_stream(core_->quic, &control, nullptr) == 0 &&
           nghttp3_conn_bind_control_stream(core_->http, control) == 0 &&
           ngtcp2_conn_open_uni_stream(core_->quic, &encoder, nullptr) == 0 &&
           ngtcp2_conn_open_uni_stream(core_->quic, &decoder, nullptr) == 0 &&
           nghttp3_conn_bind_qpack_streams(core_->http, encoder, decoder) == 0;
    if (bound) http_write_pending_ = true;
    return bound;
}

void HysteriaConnection::OnHttpHeader(int64_t stream_id, int32_t token,
    nghttp3_rcbuf* name, nghttp3_rcbuf* value) {
    auto it = core_->h3_requests.find(stream_id);
    if (it == core_->h3_requests.end()) return;
    const auto name_buffer = nghttp3_rcbuf_get_buf(name);
    const auto value_buffer = nghttp3_rcbuf_get_buf(value);
    const std::string_view header_name{
        reinterpret_cast<const char*>(name_buffer.base), name_buffer.len};
    const std::string_view header_value{
        reinterpret_cast<const char*>(value_buffer.base), value_buffer.len};
    if (token == NGHTTP3_QPACK_TOKEN__METHOD) it->second.method.assign(header_value);
    else if (token == NGHTTP3_QPACK_TOKEN__PATH) it->second.path.assign(header_value);
    else if (token == NGHTTP3_QPACK_TOKEN__AUTHORITY)
        it->second.authority.assign(header_value);
    else if (header_name == "hysteria-auth") it->second.auth.assign(header_value);
}

void HysteriaConnection::SubmitHttpStatus(
    int64_t stream_id, std::string_view status, bool accepted) {
    if (closed_ || !core_->http) return;
    static constexpr std::string_view kStatus = ":status";
    static constexpr std::string_view kUdp = "hysteria-udp";
    static constexpr std::string_view kTrue = "true";
    std::array<nghttp3_nv, 2> headers{{
        {reinterpret_cast<uint8_t*>(const_cast<char*>(kStatus.data())),
         reinterpret_cast<uint8_t*>(const_cast<char*>(status.data())),
         kStatus.size(), status.size(), NGHTTP3_NV_FLAG_NONE},
        {reinterpret_cast<uint8_t*>(const_cast<char*>(kUdp.data())),
         reinterpret_cast<uint8_t*>(const_cast<char*>(kTrue.data())),
         kUdp.size(), kTrue.size(), NGHTTP3_NV_FLAG_NONE},
    }};
    const size_t count = accepted ? headers.size() : 1;
    if (nghttp3_conn_submit_response(
            core_->http, stream_id, headers.data(), count, nullptr) != 0) {
        Close();
        return;
    }
    http_write_pending_ = true;
    FlushOrClose(HysteriaTimestamp());
}

net::awaitable<void> HysteriaConnection::AuthenticateV2(int64_t stream_id) {
    auto it = core_->h3_requests.find(stream_id);
    if (it == core_->h3_requests.end()) co_return;
    const auto request = std::move(it->second);
    if (authenticated_ || admitting_ || request.method != "POST" ||
        request.path != "/auth" || request.authority != "hysteria" ||
        request.auth.empty()) {
        SubmitHttpStatus(stream_id, "404", false);
        co_return;
    }
    admitting_ = true;
    const auto result = co_await AdmitConnection(request.auth);
    admitting_ = false;
    if (result == AdmitResult::AuthFailed) {
        SubmitHttpStatus(stream_id, "404", false);
        co_return;
    }
    if (result != AdmitResult::Admitted) {
        SubmitHttpStatus(stream_id, "429", false);
        co_return;
    }
    SubmitHttpStatus(stream_id, "233", true);
}

void HysteriaConnection::ExpireUdpFragments(ngtcp2_tstamp now) noexcept {
    if (!fragments_.empty() && fragment_expiry_ > now) return;
    fragment_expiry_ = std::numeric_limits<ngtcp2_tstamp>::max();
    for (auto it = fragments_.begin(); it != fragments_.end();) {
        if (it->second.expires_at <= now) {
            it = fragments_.erase(it);
        } else {
            fragment_expiry_ = std::min(fragment_expiry_, it->second.expires_at);
            ++it;
        }
    }
    if (fragments_.empty()) {
        std::unordered_map<uint64_t, PendingFragments>{}.swap(fragments_);
    }
}

bool UdpSessionStream::CanAcceptBytes(size_t total_bytes) const noexcept {
    if (closed_ || cancelled_) return false;
    // Datagrams cannot share a block. Count rounded capacity before allocating,
    // without subtracting an externally sized payload from the byte budget.
    return UdpBufferBlocks(total_bytes) <=
           kMaxQueuedBytes / common::Buffer::kSize - queued_buffer_count_;
}

bool UdpSessionStream::PushMultiBuffer(
    const common::TargetAddress& target, common::MultiBuffer packet) {
    const size_t total_bytes = packet.byte_size();
    if (!CanAcceptBytes(total_bytes)) return false;
    if (!common::SetUdpTarget(packet, target)) return false;
    input_.push_back(std::move(packet));
    queued_buffer_count_ += UdpBufferBlocks(total_bytes);
    timeouts_.TouchActivity();
    WakeReader();
    return true;
}

void HysteriaConnection::DeliverUdpMultiBuffer(
    uint32_t session_id, const common::TargetAddress& target,
    common::MultiBuffer packet) {
    if (auto it = core_->udp_sessions.find(session_id);
        it != core_->udp_sessions.end()) {
        (void)it->second->PushMultiBuffer(target, std::move(packet));
        return;
    }
    if (core_->udp_sessions.size() >= kHysteriaMaxUdpSessions) return;
    auto session = std::make_unique<UdpSessionStream>(
        Reactor(), session_id, weak_from_this());
    if (!session->PushMultiBuffer(target, std::move(packet))) return;
    core_->udp_sessions.emplace(session_id, session.get());
    SpawnOwned(DeliverMessageChannel(std::move(session),
        InboundTransportMetadata{.real_ip = {}, .udp_session_target = target}));
}

void HysteriaConnection::ProcessUdpMessage(const HysteriaUdpMessage& message) {
    if (message.fragment_count == 1) {
        if (message.target.IsValid())
            DeliverUdpPacket(message.session_id, message.target, message.payload);
        return;
    }
    const auto now = HysteriaTimestamp();
    if (fragment_expiry_ <= now) ExpireUdpFragments(now);
    const uint64_t key =
        (static_cast<uint64_t>(message.session_id) << 16) | message.packet_id;
    auto it = fragments_.find(key);
    if (it == fragments_.end()) {
        if (message.fragment_id == 0 && !message.target.IsValid()) return;
        if (fragments_.size() >= kHysteriaMaxPendingFragments) {
            // Evict the packet started first (earliest overall deadline): a
            // newer packet is likelier to complete, as Hysteria's defragger
            // keeps the latest packet. Hash order would pick arbitrarily.
            fragments_.erase(std::min_element(fragments_.begin(), fragments_.end(),
                [](const auto& left, const auto& right) {
                    return left.second.deadline < right.second.deadline;
                }));
        }
        it = fragments_.try_emplace(key).first;
        it->second.count = message.fragment_count;
        it->second.deadline = HysteriaUdpFragmentDeadline(now, kHysteriaUdpFragmentLifetime);
        it->second.expires_at = std::min(it->second.deadline,
            HysteriaUdpFragmentDeadline(now, kHysteriaUdpFragmentIdleTimeout));
        fragment_expiry_ = std::min(fragment_expiry_, it->second.expires_at);
    }
    auto& pending = it->second;
    if ((message.fragment_id == 0 && !message.target.IsValid()) ||
        pending.count != message.fragment_count ||
        message.fragment_id >= pending.count ||
        pending.received_fragments.test(message.fragment_id) ||
        pending.bytes > kMaxUdpPayloadLength - message.payload.size()) {
        fragments_.erase(it);
        ExpireUdpFragments(now);
        return;
    }
    if (message.fragment_id == 0) pending.target = message.target;
    pending.received_fragments.set(message.fragment_id);
    if (message.fragment_id == pending.next_in_order) {
        if (!message.payload.empty() &&
            !pending.in_order.AppendSpan(message.payload)) {
            fragments_.erase(it);
            ExpireUdpFragments(now);
            return;
        }
        ++pending.next_in_order;
        while (pending.next_in_order < pending.count &&
               pending.received_fragments.test(pending.next_in_order)) {
            const uint8_t want = static_cast<uint8_t>(pending.next_in_order);
            auto staged = std::find_if(
                pending.out_of_order.begin(), pending.out_of_order.end(),
                [want](const StagedFragment& entry) { return entry.id == want; });
            if (staged != pending.out_of_order.end()) {
                if (!pending.in_order.AppendSpan(staged->payload)) {
                    fragments_.erase(it);
                    ExpireUdpFragments(now);
                    return;
                }
                *staged = std::move(pending.out_of_order.back());
                pending.out_of_order.pop_back();
            }
            ++pending.next_in_order;
        }
    } else if (!message.payload.empty()) {
        pending.out_of_order.push_back(StagedFragment{
            .id = message.fragment_id,
            .payload = {message.payload.begin(), message.payload.end()},
        });
    }
    pending.bytes += message.payload.size();
    ++pending.received;
    pending.expires_at = std::min(pending.deadline,
        HysteriaUdpFragmentDeadline(now, kHysteriaUdpFragmentIdleTimeout));
    if (pending.received != pending.count) return;
    if (!pending.target.IsValid()) {
        fragments_.erase(it);
        ExpireUdpFragments(now);
        return;
    }
    common::TargetAddress target = std::move(pending.target);
    common::MultiBuffer assembled = std::move(pending.in_order);
    fragments_.erase(it);
    ExpireUdpFragments(now);
    DeliverUdpMultiBuffer(message.session_id, target, std::move(assembled));
}

void HysteriaConnection::DeliverUdpPacket(
    uint32_t session_id, const common::TargetAddress& target,
    std::span<const uint8_t> payload) {
    if (auto it = core_->udp_sessions.find(session_id);
        it != core_->udp_sessions.end()) {
        (void)it->second->Push(target, payload);
        return;
    }
    if (core_->udp_sessions.size() >= kHysteriaMaxUdpSessions) return;
    common::MultiBuffer packet;
    if (!packet.AppendSpan(payload)) return;
    DeliverUdpMultiBuffer(session_id, target, std::move(packet));
}

HysteriaUdpSend HysteriaConnection::SendUdpMessage(
    uint32_t session_id, const common::TargetAddress& target,
    std::span<const uint8_t> payload) {
    constexpr auto kDropped = HysteriaUdpSend::Dropped;
    if (closed_ || !target.IsValid() ||
        payload.size() > kMaxUdpPayloadLength) return kDropped;
    if (!core_ || !core_->quic) return kDropped;
    const auto* parameters = ngtcp2_conn_get_remote_transport_params2(core_->quic);
    if (!parameters) return kDropped;
    const auto frame_budget = std::min<uint64_t>(
        parameters->max_datagram_frame_size, kHysteriaUdpFrameBudget);
    if (frame_budget < 2) return kDropped;
    // 消息至多 1100B；LEN 在 63B 边界由一字节增为两字节。
    const auto message_budget = static_cast<size_t>(
        frame_budget <= 65 ? frame_budget - 2 : frame_budget - kHysteriaUdpDatagramFrameOverhead);
    const auto version = host_->Settings().version;
    std::optional<common::AddressText> address_storage;
    const auto text = PrepareUdpTargetText(version, target, address_storage);
    if (!text) return kDropped;
    const auto header_size = UdpTargetHeaderSize(version, *text);
    if (!header_size || *header_size > message_budget) return kDropped;
    const size_t fragment_payload = message_budget - *header_size;
    if (!payload.empty() && fragment_payload == 0) return kDropped;
    const size_t fragments = payload.empty()
        ? 1 : 1 + (payload.size() - 1) / fragment_payload;
    if (fragments > std::numeric_limits<uint8_t>::max()) return kDropped;
    // The queue drains as congestion control lets datagrams out; a sender
    // waits for it, as quic-go's SendDatagram blocks on a full queue.
    if (core_->datagrams.size() >= kHysteriaMaxQueuedDatagrams ||
        fragments > kHysteriaMaxQueuedDatagrams - core_->datagrams.size()) return HysteriaUdpSend::Full;
    const size_t initial_datagrams = core_->datagrams.size();
    HysteriaUdpMessage message{
        .session_id = session_id,
        .packet_id = next_udp_packet_id_++,
        .fragment_count = static_cast<uint8_t>(fragments),
        .target = {},
        .payload = {},
    };
    // The first fragment always carries the target.
    if (text->host.empty()) return kDropped;
    if (fragments == 1 && core_->datagrams.empty()) {
        message.fragment_id = 0;
        message.payload = payload;
        // Valid TargetAddress host <= 254B, so V1 header <= 268B and V2 <= 272B.
        constexpr size_t kMaxUdpTargetHeaderBufSize = 280;
        std::array<uint8_t, kMaxUdpTargetHeaderBufSize> header_buf;
        if (*header_size > header_buf.size()) return kDropped;
        const auto hdr_len = EncodeUdpFragmentHeader(
            version, message, *text,
            std::span<uint8_t>(header_buf.data(), *header_size));
        if (!hdr_len) return kDropped;
        const std::span<const uint8_t> header_span(header_buf.data(), *hdr_len);
        if (TrySendImmediateDatagram(header_span, payload)) {
            if (!closed_ &&
                (http_write_pending_ || core_->next_output_stream != nullptr ||
                 !core_->datagrams.empty())) {
                FlushOrClose(HysteriaTimestamp());
            }
            return closed_ ? kDropped : HysteriaUdpSend::Sent;
        }
        if (closed_) return kDropped;
        std::vector<uint8_t> queued(*hdr_len + payload.size());
        std::memcpy(queued.data(), header_span.data(), header_span.size());
        if (!payload.empty()) {
            std::memcpy(queued.data() + *hdr_len, payload.data(), payload.size());
        }
        core_->datagrams.push_back(std::move(queued));
        FlushOrClose(HysteriaTimestamp());
        return closed_ ? kDropped : HysteriaUdpSend::Sent;
    }
    try {
        for (size_t index = 0; index < fragments; ++index) {
            const size_t offset = index * fragment_payload;
            message.fragment_id = static_cast<uint8_t>(index);
            message.payload = payload.subspan(
                offset, std::min(fragment_payload, payload.size() - offset));
            auto encoded = EncodeUdpFragment(version, message, *text, *header_size);
            if (!encoded) {
                while (core_->datagrams.size() > initial_datagrams)
                    core_->datagrams.pop_back();
                return kDropped;
            }
            core_->datagrams.push_back(std::move(*encoded));
        }
    } catch (...) {
        while (core_->datagrams.size() > initial_datagrams)
            core_->datagrams.pop_back();
        throw;
    }
    FlushOrClose(HysteriaTimestamp());
    return closed_ ? kDropped : HysteriaUdpSend::Sent;
}

void HysteriaConnection::AwaitDatagramRoom(UdpSessionStream& session) {
    if (std::find(datagram_waiters_.begin(), datagram_waiters_.end(), &session) ==
        datagram_waiters_.end()) {
        datagram_waiters_.push_back(&session);
    }
}

void HysteriaConnection::ForgetDatagramWaiter(UdpSessionStream& session) noexcept {
    std::erase(datagram_waiters_, &session);
    if (datagram_waiters_.empty() && datagram_waiters_.capacity() > 32) {
        std::vector<UdpSessionStream*>{}.swap(datagram_waiters_);
    }
}

void HysteriaConnection::CloseUdpSession(uint32_t session_id) noexcept {
    if (!core_) return;
    const auto it = core_->udp_sessions.find(session_id);
    if (it == core_->udp_sessions.end()) return;
    auto* session = it->second;
    ForgetDatagramWaiter(*session);
    core_->udp_sessions.erase(it);
    common::MaybeShrinkHashContainer(core_->udp_sessions, 8);
    session->Detach();
}

void PrepareHysteriaServerSecurity(HysteriaVersion version, StreamSettings& stream_settings) {
    const auto configured_alpn = stream_settings.ConfiguredAlpn();
    if (version == HysteriaVersion::V1 && !configured_alpn.empty()) {
        TransportSecurity::PrepareQuicServer(stream_settings, configured_alpn);
    } else {
        const std::array alpn{std::string(version == HysteriaVersion::V2 ? "h3" : "hysteria")};
        TransportSecurity::PrepareQuicServer(stream_settings, alpn);
    }
}

QuicStreamState::QuicStreamState(
    net::io_context& io_context,
    int64_t stream_id,
    std::weak_ptr<HysteriaConnection> owner)
    : io_context_(io_context)
    , stream_id_(stream_id)
    , owner_(std::move(owner))
    , input_signal_(io_context.get_executor(), 1) {}

bool QuicStreamState::PushInput(std::span<const uint8_t> data, bool fin) {
    if (cancelled_ || input_done_ ||
        data.size() > kMaxQueuedInputBytes -
            std::min(input_bytes_, kMaxQueuedInputBytes)) {
        return false;
    }
    if (!data.empty()) {
        auto* back_buf = input_chunks_.empty() ? nullptr : input_chunks_.back().FrontBuffer();
        const size_t avail = back_buf ? back_buf->Available() : 0;
        if (avail >= data.size()) {
            std::memcpy(back_buf->Tail().data(), data.data(), data.size());
            back_buf->Produce(data.size());
        } else {
            const size_t rem = data.size() - avail;
            const size_t min_cap = input_chunks_.empty()
                ? static_cast<size_t>(common::Buffer::kSize)
                : static_cast<size_t>(common::Buffer::kLargeSize);
            common::BufferGuard next{common::Buffer::New(std::max(min_cap, rem))};
            if (!next) return false;
            std::memcpy(next->Tail().data(), data.data() + avail, rem);
            next->Produce(rem);
            try {
                input_chunks_.push_back(common::MultiBuffer{std::move(next)});
            } catch (const std::bad_alloc&) {
                return false;
            }
            if (avail > 0) {
                std::memcpy(back_buf->Tail().data(), data.data(), avail);
                back_buf->Produce(avail);
            }
        }
        input_bytes_ += data.size();
    }
    input_done_ = fin;
    WakeReader();
    return true;
}

const common::MultiBuffer& QuicStreamState::PendingInput() noexcept {
    static const common::MultiBuffer kEmpty;
    if (input_chunks_.empty()) return kEmpty;
    if (input_chunks_.size() > 1 && input_chunks_.front().byte_size() < common::Buffer::kSize) {
        common::MultiBuffer merged = std::move(input_chunks_.front());
        while (input_chunks_.size() > 1 && merged.byte_size() < common::Buffer::kSize) {
            input_chunks_.pop_front();
            auto& next = input_chunks_.front();
            const size_t want = std::min(
                static_cast<size_t>(common::Buffer::kSize) - merged.byte_size(),
                next.byte_size());
            if (!next.MovePrefixTo(merged, want)) break;
            if (next.empty()) {
                if (input_chunks_.size() == 1) {
                    next = std::move(merged);
                    return next;
                }
                continue;
            }
            // Partially consumed |next|; keep |merged| ahead of it in an
            // already-allocated head slot.
            input_chunks_.push_front(std::move(merged));
            return input_chunks_.front();
        }
        // Exhausted the 8192 budget or hit OOM while an empty front slot may remain.
        if (input_chunks_.front().empty()) {
            input_chunks_.front() = std::move(merged);
        } else {
            input_chunks_.push_front(std::move(merged));
        }
    }
    return input_chunks_.front();
}

void QuicStreamState::DiscardInput(size_t bytes) noexcept {
    size_t dropped = 0;
    while (dropped < bytes && !input_chunks_.empty()) {
        const size_t n = input_chunks_.front().DropPrefixBytes(bytes - dropped);
        dropped += n;
        if (input_chunks_.front().empty()) input_chunks_.pop_front();
        else break;
    }
    input_bytes_ -= dropped;
    AcknowledgeInput(dropped);
}

void QuicStreamState::AcknowledgeInput(size_t bytes) noexcept {
    if (bytes == 0) return;
    if (auto owner = owner_.lock()) owner->ConsumeStream(stream_id_, bytes);
}

void QuicStreamState::OnStreamClosed() noexcept {
    auto owner = std::exchange(owner_, {}).lock();
    const auto stream_id = stream_id_;
    const size_t unread = input_bytes_;
    input_done_ = true;
    write_done_ = true;
    WakeReader();
    NotifyWritable();
    // The buffered tail may still be drained, but must not retain connection
    // credit or acknowledge it twice after the transport stream is gone.
    if (owner && unread != 0) owner->ConsumeStream(stream_id, unread);
}

void QuicStreamState::RemoteReset() noexcept {
    Abort(false);
}

void QuicStreamState::Cancel() noexcept {
    Abort(true);
}

void QuicStreamState::Abort(bool cancel_transport) noexcept {
    if (cancelled_) return;
    auto owner = std::exchange(owner_, {}).lock();
    const auto stream_id = stream_id_;
    const size_t unread = input_bytes_;
    cancelled_ = true;
    input_done_ = true;
    write_done_ = true;
    input_chunks_.clear();
    input_bytes_ = 0;
    WakeReader();
    NotifyWritable();
    cancellation_.Stop();
    if (owner) {
        if (cancel_transport) owner->CancelStream(stream_id);
        if (unread != 0) owner->ConsumeStream(stream_id, unread);
    }
}

net::awaitable<size_t> QuicStreamState::Read(net::mutable_buffer buffer) {
    for (;;) {
        if (!input_chunks_.empty()) {
            size_t total = 0;
            while (total < buffer.size() && !input_chunks_.empty()) {
                auto& front = input_chunks_.front();
                const size_t bytes = front.ConsumePrefixTo(
                    {static_cast<uint8_t*>(buffer.data()) + total, buffer.size() - total});
                total += bytes;
                if (front.empty()) input_chunks_.pop_front();
                else break;
            }
            input_bytes_ -= total;
            AcknowledgeInput(total);
            co_return total;
        }
        if (cancelled_)
            throw transport::LinkError(common::ErrorCode::CANCELLED);
        if (input_done_) co_return 0;
        auto [error] = co_await input_signal_.async_receive(
            net::as_tuple(net::use_awaitable));
        if (error == net::experimental::error::channel_cancelled)
            error = net::error::operation_aborted;
        if (error)
            throw IoSystemError(error, "QUIC stream input cancelled");
    }
}

bool QuicStreamState::TryReadMultiBuffer(common::MultiBuffer& out) noexcept {
    if (cancelled_ || input_chunks_.empty()) return false;
    out = std::move(input_chunks_.front());
    input_chunks_.pop_front();
    const size_t bytes = out.byte_size();
    input_bytes_ -= bytes;
    AcknowledgeInput(bytes);
    return true;
}

net::awaitable<common::MultiBuffer> QuicStreamState::ReadMultiBuffer() {
    for (;;) {
        if (cancelled_)
            throw transport::LinkError(common::ErrorCode::CANCELLED);
        if (!input_chunks_.empty()) {
            auto result = std::move(input_chunks_.front());
            input_chunks_.pop_front();
            const size_t bytes = result.byte_size();
            input_bytes_ -= bytes;
            AcknowledgeInput(bytes);
            co_return result;
        }
        if (input_done_) co_return common::MultiBuffer{};
        auto [error] = co_await input_signal_.async_receive(
            net::as_tuple(net::use_awaitable));
        if (error == net::experimental::error::channel_cancelled)
            error = net::error::operation_aborted;
        if (error)
            throw IoSystemError(error, "QUIC stream input cancelled");
    }
}

bool QuicStreamState::TryWriteMultiBuffer(common::MultiBuffer& payload) noexcept {
    if (cancelled_ || write_done_) return false;
    auto owner = owner_.lock();
    if (!owner) return false;
    try {
        if (!owner->QueueStreamOutput(stream_id_, payload)) {
            payload.clear();
            return true;
        }
    } catch (...) {
        return false;
    }
    return false;
}

net::awaitable<void> QuicStreamState::WriteMultiBuffer(common::MultiBuffer payload) {
    CheckWriteOpen();
    auto owner = owner_.lock();
    if (!owner) {
        payload.clear();
        throw transport::LinkError(common::ErrorCode::CONNECTION_CLOSED);
    }
    // Only the stable state survives suspension, never a map iterator or
    // this object. ACKs release retained buffers; packet transmission alone
    // does not.
    const int64_t stream_id = stream_id_;
    while (auto state = owner->QueueStreamOutput(stream_id, payload)) {
        try {
            co_await state->WaitWritable();
        } catch (...) {
            owner->WakeConnectionOutputWaiters();
            throw;
        }
    }
}

void QuicStreamState::ShutdownWrite() noexcept {
    if (write_done_) return;
    write_done_ = true;
    NotifyWritable();
    if (auto owner = owner_.lock()) owner->ShutdownStreamWrite(stream_id_);
}

void QuicStreamState::CheckWriteOpen() const {
    if (cancelled_) throw transport::LinkError(common::ErrorCode::CANCELLED);
    if (write_done_) throw transport::WriteClosed();
}

net::awaitable<void> QuicStreamState::WaitWritable() {
    CheckWriteOpen();
    if (!output_wait_)
        output_wait_ = std::make_unique<OutputWait>(io_context_.get_executor());
    struct PendingWriteWait {
        QuicStreamState& owner;
        OutputWait& wait;
        ~PendingWriteWait() {
            if (--wait.waiters == 0) owner.output_wait_.reset();
        }
    } pending{*this, *output_wait_};
    ++pending.wait.waiters;
    const auto cancellation = co_await net::this_coro::cancellation_state;
    auto [error] = co_await pending.wait.ready.async_receive(
        net::as_tuple(net::use_awaitable));
    CheckWriteOpen();
    if (cancellation.cancelled() != net::cancellation_type::none)
        throw IoSystemError(net::error::operation_aborted, "QUIC stream output cancelled");
    // channel.cancel() is the broadcast event, not stream cancellation.
    if (error && error != net::experimental::error::channel_cancelled)
        throw IoSystemError(error, "QUIC stream output cancelled");
}

void QuicStreamState::NotifyWritable() noexcept {
    if (output_wait_) output_wait_->ready.cancel();
}

void QuicStreamState::WakeReader() noexcept {
    (void)input_signal_.try_send(IoErrorCode{});
}

QuicStream::QuicStream(std::shared_ptr<QuicStreamState> state)
    : state_(std::move(state))
    , deadline_(state_->IoContext(), *this) {}

QuicStream::~QuicStream() noexcept {
    Close();
}

net::awaitable<size_t> QuicStream::AsyncRead(net::mutable_buffer buffer) {
    if (closed_) co_return 0;
    const size_t n = co_await state_->Read(buffer);
    if (n != 0) deadline_.TouchActivity();
    co_return n;
}

net::awaitable<common::MultiBuffer> QuicStream::ReadMultiBuffer() {
    if (closed_) co_return common::MultiBuffer{};
    auto mb = co_await state_->ReadMultiBuffer();
    if (!mb.empty()) deadline_.TouchActivity();
    co_return mb;
}

bool QuicStream::TryReadMultiBuffer(common::MultiBuffer& out) noexcept {
    if (closed_) return false;
    if (!state_->TryReadMultiBuffer(out)) return false;
    if (!out.empty()) deadline_.TouchActivity();
    return true;
}

net::awaitable<void> QuicStream::WriteMultiBuffer(common::MultiBuffer payload) {
    if (closed_) {
        payload.clear();
        throw transport::LinkError(common::ErrorCode::CONNECTION_CLOSED);
    }
    LogicalWriteTimeoutScope write_scope(deadline_);
    co_await state_->WriteMultiBuffer(std::move(payload));
    deadline_.TouchActivity();
}

bool QuicStream::TryWriteMultiBuffer(common::MultiBuffer& payload) noexcept {
    if (closed_) return false;
    if (!state_->TryWriteMultiBuffer(payload)) return false;
    deadline_.TouchActivity();
    return true;
}

net::awaitable<void> QuicStream::WriteBuffers(
    std::span<const net::const_buffer> buffers) {
    if (closed_) {
        co_await WriteMultiBuffer({});
        co_return;
    }
    size_t total_bytes = 0;
    for (const auto& buffer : buffers) {
        if (buffer.size() > std::numeric_limits<size_t>::max() - total_bytes) {
            throw std::bad_alloc();
        }
        total_bytes += buffer.size();
    }
    common::MultiBuffer payload;
    if (total_bytes != 0) {
        uint8_t* dst = payload.PrepareAppend(total_bytes);
        size_t written = 0;
        for (const auto& buffer : buffers) {
            if (buffer.size() == 0) continue;
            std::memcpy(dst + written, buffer.data(), buffer.size());
            written += buffer.size();
        }
        payload.CommitAppend(written);
    }
    LogicalWriteTimeoutScope write_scope(deadline_);
    co_await state_->WriteMultiBuffer(std::move(payload));
    deadline_.TouchActivity();
}

void QuicStream::ShutdownWrite() {
    if (!closed_) state_->ShutdownWrite();
}

void QuicStream::Cancel() noexcept {
    if (!closed_) state_->Cancel();
}

void QuicStream::Close() {
    deadline_.Clear();
    if (std::exchange(closed_, true)) return;
    if (!state_->DuplexFinished()) state_->Cancel();
}

void QuicStream::CloseAbortive() {
    deadline_.Clear();
    if (std::exchange(closed_, true)) return;
    state_->Cancel();
}

bool QuicStream::IsOpen() const {
    return !closed_ && state_->Open();
}

UdpSessionStream::UdpSessionStream(
    net::io_context& io_context, uint32_t session_id,
    std::weak_ptr<HysteriaConnection> owner)
    : session_id_(session_id)
    , owner_(std::move(owner))
    , timeouts_(io_context, *this)
    , signal_(io_context.get_executor(), 1)
    , room_signal_(io_context.get_executor(), 1) {}

UdpSessionStream::~UdpSessionStream() noexcept {
    Close();
}

bool UdpSessionStream::Push(
    const common::TargetAddress& target, std::span<const uint8_t> payload) {
    if (!CanAcceptBytes(payload.size())) return false;
    common::MultiBuffer packet;
    if (!packet.AppendSpan(payload)) return false;
    return PushMultiBuffer(target, std::move(packet));
}

void UdpSessionStream::Detach() noexcept {
    owner_.reset();
    Close();
}

net::awaitable<void> UdpSessionStream::WriteBuffers(std::span<const net::const_buffer>) {
    throw transport::LinkError(common::ErrorCode::NOT_SUPPORTED);
}

bool UdpSessionStream::TryReadMultiBuffer(common::MultiBuffer& out) noexcept {
    if (cancelled_ || input_.empty()) return false;
    out = std::move(input_.front());
    input_.pop_front();
    queued_buffer_count_ -= UdpBufferBlocks(out.byte_size());
    timeouts_.TouchActivity();
    return true;
}

net::awaitable<common::MultiBuffer> UdpSessionStream::ReadMultiBuffer() {
    for (;;) {
        if (cancelled_) throw transport::LinkError(common::ErrorCode::CANCELLED);
        if (!input_.empty()) {
            auto packet = std::move(input_.front());
            input_.pop_front();
            queued_buffer_count_ -= UdpBufferBlocks(packet.byte_size());
            timeouts_.TouchActivity();
            co_return packet;
        }
        if (closed_) co_return common::MultiBuffer{};
        auto [error] = co_await signal_.async_receive(
            net::as_tuple(net::use_awaitable));
        if (error == net::experimental::error::channel_cancelled)
            error = net::error::operation_aborted;
        if (error)
            throw IoSystemError(error, "Hysteria UDP session input cancelled");
    }
}

bool UdpSessionStream::TryWriteMultiBuffer(common::MultiBuffer& packet) noexcept {
    const auto datagram = common::InspectUdpDatagram(packet);
    if (datagram.status == common::UdpDatagramStatus::Empty) {
        packet.clear();
        return true;
    }
    if (!datagram.Valid() || datagram.payload_size > kMaxUdpPayloadLength) {
        return false;
    }
    auto owner = owner_.lock();
    if (closed_ || cancelled_ || !owner) return false;
    try {
        if (owner->SendUdpMessage(session_id_, *datagram.target,
                                  datagram.single_buffer->Bytes()) != HysteriaUdpSend::Full) {
            if (closed_ || cancelled_) return false;
            packet.clear();
            timeouts_.TouchActivity();
            return true;
        }
    } catch (...) {
        return false;
    }
    return false;
}

net::awaitable<void> UdpSessionStream::WriteMultiBuffer(common::MultiBuffer packet) {
    const auto datagram = common::InspectUdpDatagram(packet);
    if (datagram.status == common::UdpDatagramStatus::Empty) co_return;
    if (!datagram.Valid() || datagram.payload_size > kMaxUdpPayloadLength) {
        packet.clear();
        throw transport::LinkError(common::ErrorCode::PROTOCOL_INVALID_ADDRESS);
    }
    std::optional<OperationTimeoutScope<ConnectionTimeouts<UdpSessionStream>, false>> write_timeout;
    // A reply waits for room in the connection's datagram queue, as with
    // quic-go's SendDatagram, instead of being lost; meanwhile the outbound
    // socket's kernel buffer holds the burst.
    for (;;) {
        auto owner = owner_.lock();
        if (closed_ || cancelled_ || !owner) {
            packet.clear();
            throw transport::LinkError(
                cancelled_ ? common::ErrorCode::CANCELLED : common::ErrorCode::CONNECTION_CLOSED);
        }
        if (owner->SendUdpMessage(session_id_, *datagram.target,
                                  datagram.single_buffer->Bytes()) != HysteriaUdpSend::Full) {
            if (closed_ || cancelled_) {
                packet.clear();
                throw transport::LinkError(
                    cancelled_ ? common::ErrorCode::CANCELLED : common::ErrorCode::CONNECTION_CLOSED);
            }
            break;
        }
        if (!write_timeout && !timeouts_.Stopped()) {
            write_timeout.emplace(timeouts_, true);
        }
        owner->AwaitDatagramRoom(*this);
        owner.reset();
        auto [error] = co_await room_signal_.async_receive(net::as_tuple(net::use_awaitable));
        if (error) {
            if (auto current = owner_.lock()) current->ForgetDatagramWaiter(*this);
            packet.clear();
            throw IoSystemError(net::error::operation_aborted, "Hysteria UDP reply cancelled");
        }
    }
    packet.clear();
    timeouts_.TouchActivity();
}

void UdpSessionStream::WakeWriter() noexcept {
    (void)room_signal_.try_send(IoErrorCode{});
}

void UdpSessionStream::SetIdleTimeout(std::chrono::seconds timeout) noexcept {
    if (closed_ || cancelled_) return;
    try {
        timeouts_.SetIdleTimeout(timeout);
    } catch (const std::bad_alloc&) {
        OnTimeout(common::ErrorCode::RESOURCE_EXHAUSTED);
    } catch (...) {
        OnTimeout(common::ErrorCode::INTERNAL);
    }
}

void UdpSessionStream::SetWriteTimeout(std::chrono::seconds timeout) noexcept {
    if (closed_ || cancelled_) return;
    try {
        timeouts_.SetWriteTimeout(timeout);
    } catch (const std::bad_alloc&) {
        OnTimeout(common::ErrorCode::RESOURCE_EXHAUSTED);
    } catch (...) {
        OnTimeout(common::ErrorCode::INTERNAL);
    }
}

PhaseDeadlineToken UdpSessionStream::StartPhaseDeadline(std::chrono::seconds timeout) {
    if (closed_ || cancelled_) return {};
    return timeouts_.StartPhaseDeadline(timeout);
}

void UdpSessionStream::ClearPhaseDeadline() noexcept {
    timeouts_.ClearPhaseDeadline();
}

bool UdpSessionStream::ConsumeTimeout() noexcept {
    bool expired = timeouts_.ConsumeWriteTimeout();
    expired = timeouts_.ConsumeIdleTimeout() || expired;
    expired = timeouts_.ConsumePhaseDeadline() || expired;
    return expired;
}

void UdpSessionStream::OnTimeout(common::ErrorCode reason) noexcept {
    timeouts_.Stop();
    if (closed_) return;
    cancelled_ = true;
    closed_ = true;
    input_.clear();
    queued_buffer_count_ = 0;
    WakeReader();
    WakeWriter();
    if (auto owner = std::exchange(owner_, {}).lock()) {
        owner->ForgetDatagramWaiter(*this);
        owner->CloseUdpSession(session_id_);
    }
    cancellation_.Stop(reason);
}

void UdpSessionStream::Cancel() noexcept {
    timeouts_.Stop();
    cancelled_ = true;
    // No later read can consume this input; release it before callbacks can
    // retain or destroy the cancelled host.
    input_.clear();
    queued_buffer_count_ = 0;
    WakeReader();
    WakeWriter();
    cancellation_.CancelPending(common::ErrorCode::CANCELLED);
}

void UdpSessionStream::Close() noexcept {
    timeouts_.Stop();
    if (closed_) return;
    closed_ = true;
    input_.clear();
    queued_buffer_count_ = 0;
    WakeReader();
    WakeWriter();
    if (auto owner = std::exchange(owner_, {}).lock()) {
        owner->ForgetDatagramWaiter(*this);
        owner->CloseUdpSession(session_id_);
    }
    cancellation_.Stop(common::ErrorCode::CONNECTION_CLOSED);
}

void UdpSessionStream::WakeReader() noexcept {
    (void)signal_.try_send(IoErrorCode{});
}

}  // namespace transport
