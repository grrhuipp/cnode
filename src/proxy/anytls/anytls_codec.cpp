#include "anytls_codec.hpp"
#include "../handshake_errors.hpp"
#include "proxy/anytls_padding.hpp"
#include "common/byte_reader.hpp"
#include "common/binary_text_codec.hpp"
#include "common/const_buffer_span.hpp"
#include "transport/async_stream.hpp"

#include <openssl/evp.h>
#include <openssl/sha.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <random>
#include <utility>
#include <string>
#include <vector>

namespace proxy {

std::array<uint8_t, 32> HashAnyTlsPassword(std::string_view password) noexcept {
    std::array<uint8_t, 32> out{};
    SHA256(reinterpret_cast<const uint8_t*>(password.data()), password.size(), out.data());
    return out;
}

namespace {

std::array<uint8_t, kFrameHeaderSize> BuildFrameHeaderBytes(
    uint8_t cmd,
    uint32_t sid,
    size_t payload_size) noexcept {
    std::array<uint8_t, kFrameHeaderSize> header{};
    header[0] = cmd;
    common::StoreU32BE(header.data() + 1, sid);
    common::StoreU16BE(header.data() + 5, static_cast<uint16_t>(payload_size));
    return header;
}


template<class Integer>
std::optional<Integer> ParseInteger(std::string_view text) {
    if (text.empty()) return std::nullopt;
    Integer value = 0;
    const auto [ptr, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || ptr != text.data() + text.size()) return std::nullopt;
    return value;
}

std::string_view Trim(std::string_view text) {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\r'))
        text.remove_suffix(1);
    return text;
}

std::optional<std::string_view> NextToken(std::string_view& text, char delimiter) {
    while (!text.empty()) {
        const auto end = text.find(delimiter);
        const auto item = Trim(text.substr(0, end));
        text = end == std::string_view::npos ? std::string_view{} : text.substr(end + 1);
        if (!item.empty()) return item;
    }
    return std::nullopt;
}

struct SizeRange {
    int min;
    int max;

    int LargestSize() const noexcept { return min == max ? max : max - 1; }
};

std::optional<SizeRange> ParseRange(std::string_view text) {
    text = Trim(text);
    const auto dash = text.find('-');
    if (dash == std::string_view::npos) return std::nullopt;
    auto lo = ParseInteger<int>(text.substr(0, dash));
    auto hi = ParseInteger<int>(text.substr(dash + 1));
    if (!lo || !hi) return std::nullopt;
    if (*lo > *hi) std::swap(lo, hi);
    return SizeRange{*lo, *hi};
}

int SampleRange(int lo, int hi) {
    if (lo == hi) return lo;
    static thread_local std::mt19937 rng{std::random_device{}()};
    return std::uniform_int_distribution<int>(lo, hi - 1)(rng);
}

std::optional<std::vector<PaddingRecord>> ParseRanges(std::string_view text) {
    std::vector<PaddingRecord> ranges;
    while (const auto token = NextToken(text, ',')) {
        if (*token == "c") {
            ranges.push_back(PaddingRecord{.copy_payload = true});
            continue;
        }
        const auto range = ParseRange(*token);
        if (!range || range->min <= 0) continue;
        // Any record may become a pure Waste with one uint16 payload length.
        if (range->LargestSize() > UINT16_MAX) return std::nullopt;
        ranges.push_back(PaddingRecord{false, range->min, range->max});
    }
    return ranges;
}
}  // namespace

void FrameBatch::Begin(size_t frames) {
    count_ = 0;
    spill_headers_.clear();
    spill_buffers_.clear();
    spilled_ = frames > kInlineFrames;
    if (spilled_) {
        spill_headers_.reserve(frames);
        spill_buffers_.reserve(frames * 2);
    }
}

bool FrameBatch::Append(uint8_t cmd, uint32_t sid, std::span<const uint8_t> bytes) {
    if (bytes.size() > kMaxFramePayload) {
        count_ = 0;
        spill_buffers_.clear();
        return false;
    }
    if (spilled_) {
        auto& header = spill_headers_.emplace_back(
            BuildFrameHeaderBytes(cmd, sid, bytes.size()));
        spill_buffers_.emplace_back(header.data(), header.size());
        spill_buffers_.emplace_back(bytes.data(), bytes.size());
    } else {
        auto& header = headers_[count_ / 2];
        header = BuildFrameHeaderBytes(cmd, sid, bytes.size());
        buffers_[count_++] = net::const_buffer(header.data(), header.size());
        buffers_[count_++] = net::const_buffer(bytes.data(), bytes.size());
    }
    return true;
}

tl::expected<void, common::ErrorCode> FrameBatch::Encode(
    uint8_t cmd, uint32_t sid, const common::MultiBuffer& payload) {
    const auto bytes = payload.FrontSpan();
    const net::const_buffer single(bytes.data(), bytes.size());
    return Encode(cmd, sid, {&single, bytes.empty() ? size_t{0} : size_t{1}});
}

tl::expected<void, common::ErrorCode> FrameBatch::Encode(
    uint8_t cmd, uint32_t sid, std::span<const net::const_buffer> input) {
    size_t frame_count = 0;
    for (const net::const_buffer& buffer : input) {
        if (buffer.data() && buffer.size() > 0) {
            frame_count += 1 + (buffer.size() - 1) / kMaxFramePayload;
        }
    }
    Begin(frame_count);
    for (const net::const_buffer& buffer : input) {
        const auto* data = static_cast<const uint8_t*>(buffer.data());
        if (!data || buffer.size() == 0) continue;
        std::span<const uint8_t> remaining(data, buffer.size());
        while (!remaining.empty()) {
            const size_t chunk_size = std::min(remaining.size(), kMaxFramePayload);
            if (!Append(cmd, sid, remaining.first(chunk_size))) {
                return tl::unexpected(common::ErrorCode::PROTOCOL_ENCODE_FAILED);
            }
            remaining = remaining.subspan(chunk_size);
        }
    }
    return {};
}

namespace {

net::awaitable<tl::expected<void, common::ErrorCode>>
WriteSlicesWithPadding(transport::AsyncStream& stream,
                       std::span<const PaddingRecord> record_rules,
                       std::span<const net::const_buffer> buffers);

template <typename Payload>
net::awaitable<tl::expected<void, common::ErrorCode>>
WriteEncodedFrameBatch(transport::AsyncStream& stream,
                       std::span<const PaddingRecord> records,
                       uint8_t cmd,
                       uint32_t sid,
                       Payload payload) {
    constexpr bool kOwnsMultiBuffer = std::is_same_v<Payload, common::MultiBuffer>;
    struct ClearGuard {
        Payload& p;
        ~ClearGuard() noexcept {
            if constexpr (kOwnsMultiBuffer) {
                p.clear();
            }
        }
    } clear_guard{payload};

    FrameBatch batch;
    auto encoded = batch.Encode(cmd, sid, payload);
    if (!encoded) {
        co_return encoded;
    }
    const auto framed = batch.Buffers();
    if (framed.empty()) {
        co_return tl::expected<void, common::ErrorCode>{};
    }
    // Unpadded writes are the steady state: write here instead of entering the padding coroutine.
    if (records.empty()) {
        try {
            co_await stream.WriteBuffers(framed);
        } catch (const IoSystemError& e) {
            co_return tl::unexpected(common::MapAsioError(e.code()));
        }
        co_return tl::expected<void, common::ErrorCode>{};
    }
    co_return co_await WriteSlicesWithPadding(stream, records, framed);
}

}  // namespace

tl::expected<PeerSettings, common::ErrorCode> ParsePeerSettings(std::string_view text) {
    PeerSettings result;
    bool has_version = false;
    bool has_padding_md5 = false;
    while (!text.empty()) {
        const auto end = text.find('\n');
        auto line = text.substr(0, end);
        text = end == std::string_view::npos ? std::string_view{} : text.substr(end + 1);
        if (line.ends_with('\r')) line.remove_suffix(1);
        if (line.empty()) continue;
        const auto separator = line.find('=');
        if (separator == std::string_view::npos || separator == 0)
            return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
        const auto key = line.substr(0, separator);
        const auto value = line.substr(separator + 1);
        if (key == "v") {
            if (std::exchange(has_version, true) || value.empty())
                return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
            uint32_t peer_version = 0;
            const auto [ptr, error] = std::from_chars(value.data(), value.data() + value.size(), peer_version);
            if (error != std::errc{} || ptr != value.data() + value.size() || peer_version == 0)
                return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
            result.version = std::min(peer_version, kProtocolVersion) >= 2
                ? SessionVersion::V2 : SessionVersion::V1;
        } else if (key == "padding-md5") {
            if (std::exchange(has_padding_md5, true))
                return tl::unexpected(common::ErrorCode::PROTOCOL_DECODE_FAILED);
            result.padding_md5 = value;
        }
        // Unknown well-formed keys belong to extensions, never feature gates.
    }
    return result;
}

tl::expected<void, common::ErrorCode> OpenPacketBuffer::AppendFrame(
    uint8_t cmd,
    uint32_t sid,
    std::span<const uint8_t> payload) {
    if (payload.size() > kMaxFramePayload) {
        return tl::unexpected(common::ErrorCode::PROTOCOL_ENCODE_FAILED);
    }
    const auto header = BuildFrameHeaderBytes(cmd, sid, payload.size());
    const size_t total_frame = header.size() + payload.size();
    if (!spilled_ && total_frame <= kInlineCapacity - inline_size_) {
        std::memcpy(inline_.data() + inline_size_, header.data(), header.size());
        if (!payload.empty()) {
            std::memcpy(
                inline_.data() + inline_size_ + header.size(),
                payload.data(),
                payload.size());
        }
        inline_size_ += total_frame;
        return tl::expected<void, common::ErrorCode>{};
    }
    if (!spilled_) {
        heap_.reserve(std::max(inline_size_ + total_frame, kInlineCapacity * 2));
        heap_.assign(inline_.data(), inline_.data() + inline_size_);
        spilled_ = true;
    }
    const size_t offset = heap_.size();
    heap_.resize(offset + total_frame);
    std::memcpy(heap_.data() + offset, header.data(), header.size());
    if (!payload.empty()) {
        std::memcpy(heap_.data() + offset + header.size(), payload.data(), payload.size());
    }
    return tl::expected<void, common::ErrorCode>{};
}

net::awaitable<tl::expected<void, common::ErrorCode>>
WriteAll(transport::AsyncStream& stream, std::span<const uint8_t> data) {
    if (data.empty()) {
        co_return tl::expected<void, common::ErrorCode>{};
    }
    const net::const_buffer buffer(data.data(), data.size());
    try {
        co_await stream.WriteBuffers(std::span<const net::const_buffer>(&buffer, 1));
    } catch (const IoSystemError& e) {
        co_return tl::unexpected(common::MapAsioError(e.code()));
    }
    co_return tl::expected<void, common::ErrorCode>{};
}

net::awaitable<tl::expected<void, common::ErrorCode>>
WriteFrame(transport::AsyncStream& stream, uint8_t cmd, uint32_t sid, std::span<const uint8_t> payload) {
    if (payload.size() > kMaxFramePayload) {
        co_return tl::unexpected(common::ErrorCode::PROTOCOL_ENCODE_FAILED);
    }

    auto header = BuildFrameHeaderBytes(cmd, sid, payload.size());
    const std::array<net::const_buffer, 2> buffers{
        net::const_buffer(header.data(), header.size()),
        net::const_buffer(payload.data(), payload.size())};
    try {
        co_await stream.WriteBuffers(
            std::span<const net::const_buffer>(buffers.data(), payload.empty() ? 1 : 2));
    } catch (const IoSystemError& e) {
        co_return tl::unexpected(common::MapAsioError(e.code()));
    }
    co_return tl::expected<void, common::ErrorCode>{};
}

namespace {

net::awaitable<tl::expected<void, common::ErrorCode>>
WriteSlicesWithPadding(transport::AsyncStream& stream,
                       std::span<const PaddingRecord> record_rules,
                       std::span<const net::const_buffer> buffers) {
    size_t remaining = 0;
    for (const net::const_buffer& buf : buffers) {
        remaining += buf.size();
    }
    if (remaining == 0) {
        co_return tl::expected<void, common::ErrorCode>{};
    }
    if (record_rules.empty()) {
        try {
            co_await stream.WriteBuffers(buffers);
        } catch (const IoSystemError& e) {
            co_return tl::unexpected(common::MapAsioError(e.code()));
        }
        co_return tl::expected<void, common::ErrorCode>{};
    }

    static constexpr std::array<uint8_t, 16384> kZeroWaste{};
    size_t buf_idx = 0;
    size_t buf_off = 0;
    auto append_data = [&](auto& out, size_t count) {
        remaining -= count;
        while (count > 0) {
            while (buf_idx < buffers.size() && buffers[buf_idx].size() <= buf_off) {
                ++buf_idx;
                buf_off = 0;
            }
            const auto* ptr = static_cast<const uint8_t*>(buffers[buf_idx].data()) + buf_off;
            const size_t avail = buffers[buf_idx].size() - buf_off;
            const size_t take = std::min(count, avail);
            out.Append(net::const_buffer(ptr, take));
            buf_off += take;
            count -= take;
        }
    };
    auto append_waste = [](auto& out,
                           std::array<uint8_t, kFrameHeaderSize>& header_buf,
                           uint16_t payload_size) {
        header_buf = BuildFrameHeaderBytes(kCmdWaste, 0, payload_size);
        out.Append(net::const_buffer(header_buf.data(), header_buf.size()));
        size_t zeros = payload_size;
        while (zeros > 0) {
            const size_t chunk = std::min(zeros, kZeroWaste.size());
            out.Append(net::const_buffer(kZeroWaste.data(), chunk));
            zeros -= chunk;
        }
    };

    for (const PaddingRecord& rule : record_rules) {
        const int sampled_size = rule.SampleSize();
        if (sampled_size == -1) {
            if (remaining == 0) {
                break;
            }
            continue;
        }
        // Compiled records are positive and every possible Waste fits uint16.
        const size_t size = static_cast<size_t>(sampled_size);
        common::ConstBufferSpanBuilder<8> out;
        std::array<uint8_t, kFrameHeaderSize> waste_header{};
        if (remaining >= size) {
            append_data(out, size);
        } else if (remaining > 0) {
            const size_t tail = remaining;
            append_data(out, tail);
            if (size - tail > kFrameHeaderSize) {
                append_waste(out, waste_header,
                             static_cast<uint16_t>(size - tail - kFrameHeaderSize));
            }
        } else {
            append_waste(out, waste_header, static_cast<uint16_t>(size));
        }
        const auto span = out.Span();
        if (!span.empty()) {
            try {
                co_await stream.WriteBuffers(span);
            } catch (const IoSystemError& e) {
                co_return tl::unexpected(common::MapAsioError(e.code()));
            }
        }
    }
    if (remaining > 0) {
        common::ConstBufferSpanBuilder<8> tail_out;
        append_data(tail_out, remaining);
        const auto span = tail_out.Span();
        if (!span.empty()) {
            try {
                co_await stream.WriteBuffers(span);
            } catch (const IoSystemError& e) {
                co_return tl::unexpected(common::MapAsioError(e.code()));
            }
        }
    }
    co_return tl::expected<void, common::ErrorCode>{};
}

}  // namespace

net::awaitable<tl::expected<void, common::ErrorCode>>
WriteAnyTlsPacketWithPadding(transport::AsyncStream& stream,
                             std::span<const PaddingRecord> record_rules,
                             std::span<const uint8_t> packet) {
    if (packet.empty()) {
        co_return tl::expected<void, common::ErrorCode>{};
    }
    const net::const_buffer single(packet.data(), packet.size());
    if (record_rules.empty()) {
        try {
            co_await stream.WriteBuffers(std::span<const net::const_buffer>(&single, 1));
        } catch (const IoSystemError& e) {
            co_return tl::unexpected(common::MapAsioError(e.code()));
        }
        co_return tl::expected<void, common::ErrorCode>{};
    }
    co_return co_await WriteSlicesWithPadding(
        stream, record_rules, std::span<const net::const_buffer>(&single, 1));
}

net::awaitable<tl::expected<void, common::ErrorCode>>
WriteAnyTlsMultiBufferAsFramesWithPadding(transport::AsyncStream& stream,
                                    const AnyTlsPaddingScheme& scheme,
                                    uint32_t packet_index,
                                    uint8_t cmd,
                                    uint32_t sid,
                                    common::MultiBuffer mb) {
    return WriteEncodedFrameBatch(
        stream, scheme.RecordFor(packet_index), cmd, sid, std::move(mb));
}

net::awaitable<tl::expected<void, common::ErrorCode>>
WriteAnyTlsBuffersAsFramesWithPadding(transport::AsyncStream& stream,
                                const AnyTlsPaddingScheme& scheme,
                                uint32_t packet_index,
                                uint8_t cmd,
                                uint32_t sid,
                                std::span<const net::const_buffer> buffers) {
    return WriteEncodedFrameBatch(
        stream, scheme.RecordFor(packet_index), cmd, sid, buffers);
}

namespace {

bool TryPullChunk(transport::AsyncStream& stream, common::MultiBuffer& out) noexcept {
    while (stream.TryReadMultiBuffer(out)) {
        if (!out.empty()) return true;
    }
    return false;
}

AnyTlsFrameHeader DecodeBufferedHeader(common::MultiBuffer& pending) noexcept {
    const auto header = pending.PrefixSpan(kFrameHeaderSize);
    const AnyTlsFrameHeader out{
        .cmd = header[0],
        .sid = common::LoadU32BE(header.data() + 1),
        .length = common::LoadU16BE(header.data() + 5),
    };
    pending.DropPrefixBytes(kFrameHeaderSize);
    return out;
}

}  // namespace

std::optional<AnyTlsFrameHeader> AnyTlsFrameReader::TryReadHeader() noexcept {
    while (pending_.byte_size() < kFrameHeaderSize) {
        common::MultiBuffer chunk;
        if (!TryPullChunk(stream_, chunk)) return std::nullopt;
        try {
            chunk.MoveTo(pending_, true);
        } catch (...) {
            return std::nullopt;
        }
    }
    return DecodeBufferedHeader(pending_);
}

bool AnyTlsFrameReader::TryReadPayload(
    uint16_t length,
    tl::expected<common::MultiBuffer, common::ErrorCode>& out) noexcept {
    if (length == 0) {
        out = common::MultiBuffer{};
        return true;
    }
    while (pending_.byte_size() < length) {
        common::MultiBuffer chunk;
        if (!TryPullChunk(stream_, chunk)) return false;
        try {
            chunk.MoveTo(pending_, true);
        } catch (const std::bad_alloc&) {
            pending_.clear();
            out = tl::unexpected(common::ErrorCode::RESOURCE_EXHAUSTED);
            return true;
        }
    }
    common::MultiBuffer payload;
    if (!pending_.MovePrefixTo(payload, length)) {
        pending_.clear();
        out = tl::unexpected(common::ErrorCode::RESOURCE_EXHAUSTED);
        return true;
    }
    out = std::move(payload);
    return true;
}

bool AnyTlsFrameReader::TryDiscardPayload(uint16_t& remaining) noexcept {
    remaining = static_cast<uint16_t>(remaining - pending_.DropPrefixBytes(remaining));
    while (remaining > 0) {
        common::MultiBuffer chunk;
        if (!TryPullChunk(stream_, chunk)) return false;
        const size_t drop = std::min<size_t>(remaining, chunk.byte_size());
        chunk.DropPrefixBytes(drop);
        remaining = static_cast<uint16_t>(remaining - drop);
        if (!chunk.empty()) {
            try {
                chunk.MoveTo(pending_, true);
            } catch (...) {
                pending_.clear();
                return false;
            }
        }
    }
    return true;
}

net::awaitable<tl::expected<void, common::ErrorCode>>
AnyTlsFrameReader::ReadNextChunk(common::MultiBuffer& out, bool started) {
    if (TryPullChunk(stream_, out)) co_return tl::expected<void, common::ErrorCode>{};
    pending_.ReleaseIfIdle();
    try {
        out = co_await stream_.ReadMultiBuffer();
    } catch (const IoSystemError& error) {
        pending_.clear();
        co_return tl::unexpected(proxy::ClassifyExactReadException(stream_, error, started));
    } catch (const std::bad_alloc&) {
        pending_.clear();
        co_return tl::unexpected(common::ErrorCode::RESOURCE_EXHAUSTED);
    } catch (...) {
        pending_.clear();
        throw;
    }
    if (out.empty()) {
        pending_.clear();
        co_return tl::unexpected(proxy::ClassifyExactReadEof(stream_, started));
    }
    co_return tl::expected<void, common::ErrorCode>{};
}

net::awaitable<tl::expected<void, common::ErrorCode>>
AnyTlsFrameReader::EnsureBuffered(size_t required, bool mid_frame) {
    while (pending_.byte_size() < required) {
        common::MultiBuffer incoming;
        if (auto ok = co_await ReadNextChunk(incoming, mid_frame || !pending_.empty()); !ok) {
            co_return ok;
        }
        try {
            incoming.MoveTo(pending_, true);
        } catch (const std::bad_alloc&) {
            pending_.clear();
            co_return tl::unexpected(common::ErrorCode::RESOURCE_EXHAUSTED);
        }
    }
    co_return tl::expected<void, common::ErrorCode>{};
}

net::awaitable<tl::expected<AnyTlsFrameHeader, common::ErrorCode>>
AnyTlsFrameReader::ReadHeader() {
    if (auto fast = TryReadHeader()) co_return *fast;
    if (auto ok = co_await EnsureBuffered(kFrameHeaderSize, false); !ok) {
        co_return tl::unexpected(ok.error());
    }
    co_return DecodeBufferedHeader(pending_);
}

net::awaitable<tl::expected<std::string, common::ErrorCode>>
AnyTlsFrameReader::ReadText(uint16_t length) {
    if (length == 0) co_return std::string{};
    if (auto ok = co_await EnsureBuffered(length, true); !ok) {
        co_return tl::unexpected(ok.error());
    }
    const auto bytes = pending_.PrefixSpan(length);
    std::string text;
    try {
        text.assign(reinterpret_cast<const char*>(bytes.data()), length);
    } catch (const std::bad_alloc&) {
        pending_.clear();
        co_return tl::unexpected(common::ErrorCode::RESOURCE_EXHAUSTED);
    }
    pending_.DropPrefixBytes(length);
    co_return text;
}

net::awaitable<tl::expected<void, common::ErrorCode>>
AnyTlsFrameReader::DiscardPayload(uint16_t length) {
    uint16_t remaining = length;
    if (TryDiscardPayload(remaining)) co_return tl::expected<void, common::ErrorCode>{};
    while (remaining > 0) {
        common::MultiBuffer incoming;
        if (auto ok = co_await ReadNextChunk(incoming, true); !ok) co_return ok;
        const size_t drop = std::min<size_t>(remaining, incoming.byte_size());
        incoming.DropPrefixBytes(drop);
        remaining = static_cast<uint16_t>(remaining - drop);
        if (!incoming.empty()) {
            try {
                incoming.MoveTo(pending_, true);
            } catch (const std::bad_alloc&) {
                pending_.clear();
                co_return tl::unexpected(common::ErrorCode::RESOURCE_EXHAUSTED);
            }
        }
    }
    co_return tl::expected<void, common::ErrorCode>{};
}

net::awaitable<tl::expected<common::MultiBuffer, common::ErrorCode>>
AnyTlsFrameReader::ReadPayload(uint16_t length) {
    tl::expected<common::MultiBuffer, common::ErrorCode> fast;
    if (TryReadPayload(length, fast)) co_return std::move(fast);
    if (auto ok = co_await EnsureBuffered(length, true); !ok) {
        co_return tl::unexpected(ok.error());
    }
    common::MultiBuffer out;
    if (!pending_.MovePrefixTo(out, length)) {
        pending_.clear();
        co_return tl::unexpected(common::ErrorCode::RESOURCE_EXHAUSTED);
    }
    co_return out;
}


int PaddingRecord::SampleSize() const {
    if (copy_payload) return -1;
    if (min_size <= 0 || max_size_exclusive <= 0) return 0;
    return SampleRange(min_size, max_size_exclusive);
}

std::span<const PaddingRecord> AnyTlsPaddingScheme::RecordFor(uint32_t index) const noexcept {
    if (index >= stop_) return {};
    const auto found = std::lower_bound(records_.begin(), records_.end(), index,
        [](const PacketPadding& record, uint32_t value) { return record.index < value; });
    return found != records_.end() && found->index == index
        ? std::span<const PaddingRecord>(found->ranges) : std::span<const PaddingRecord>{};
}

uint16_t AnyTlsPaddingScheme::SampleAuthPaddingSize() const {
    return static_cast<uint16_t>(SampleRange(auth_padding_.min_size,
        static_cast<int>(auth_padding_.max_size_exclusive)));
}

std::optional<AnyTlsPaddingScheme> ParseAnyTlsPaddingScheme(std::string_view raw) {
    if (raw.empty()) return std::nullopt;
    AnyTlsPaddingScheme scheme;
    auto text = raw;
    while (const auto line = NextToken(text, '\n')) {
        const auto separator = line->find('=');
        if (separator == std::string_view::npos) continue;
        const auto key = line->substr(0, separator);
        const auto value = line->substr(separator + 1);
        if (key == "stop") {
            const auto stop = ParseInteger<uint32_t>(value);
            if (!stop || *stop == 0) return std::nullopt;
            scheme.stop_ = *stop;
        } else if (const auto index = ParseInteger<uint32_t>(key)) {
            if (*index == 0) {
                // Authentication carries one uint16 length, never frame splitting or 'c'.
                const auto range = ParseRange(value);
                if (!range || range->min < 0 || (range->min == 0 && range->max != 0))
                    return std::nullopt;
                if (range->LargestSize() > UINT16_MAX) return std::nullopt;
                scheme.auth_padding_ = {static_cast<uint16_t>(range->min),
                    static_cast<uint32_t>(range->max)};
                continue;
            }
            auto ranges = ParseRanges(value);
            if (!ranges) return std::nullopt;
            // Preserve the last valid entry, including when a later duplicate is invalid.
            if (!ranges->empty()) {
                auto existing = std::find_if(
                    scheme.records_.begin(),
                    scheme.records_.end(),
                    [idx = *index](const AnyTlsPaddingScheme::PacketPadding& entry) {
                        return entry.index == idx;
                    });
                if (existing != scheme.records_.end()) {
                    existing->ranges = std::move(*ranges);
                } else {
                    scheme.records_.push_back({*index, std::move(*ranges)});
                }
            }
        }
    }
    if (scheme.stop_ == 0) return std::nullopt;
    scheme.raw_.assign(raw);
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int size = 0;
    if (EVP_Digest(raw.data(), raw.size(), digest.data(), &size, EVP_md5(), nullptr) != 1)
        return std::nullopt;
    scheme.md5_ = common::EncodeHexLower(
        std::span<const uint8_t>(digest.data(), size));
    scheme.client_settings_.reserve(28 + scheme.md5_.size());
    scheme.client_settings_.append("v=2\nclient=cnode\npadding-md5=");
    scheme.client_settings_.append(scheme.md5_);
    std::sort(scheme.records_.begin(), scheme.records_.end(),
        [](const AnyTlsPaddingScheme::PacketPadding& lhs, const AnyTlsPaddingScheme::PacketPadding& rhs) {
            return lhs.index < rhs.index;
        });
    return scheme;
}

const std::shared_ptr<const AnyTlsPaddingScheme>& DefaultAnyTlsPaddingScheme() {
    static const auto scheme = std::make_shared<const AnyTlsPaddingScheme>(ParseAnyTlsPaddingScheme(
        "stop=8\n"
        "0=30-30\n"
        "1=100-400\n"
        "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n"
        "3=9-9,500-1000\n"
        "4=500-1000\n"
        "5=500-1000\n"
        "6=500-1000\n"
        "7=500-1000").value());
    return scheme;
}
}  // namespace proxy
