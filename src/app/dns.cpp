#include "dns_internal.hpp"
#include "app/worker_mailbox.hpp"
#include "common/byte_reader.hpp"
#include "common/domain_name.hpp"
#include "common/hash.hpp"
#include "common/ip_address.hpp"
#include "infra/log.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <format>
#include <stdexcept>
#include <span>

namespace app {

namespace {

constexpr uint16_t FLAG_TC    = 0x0200;
constexpr uint16_t FLAG_RCODE = 0x000F;

constexpr uint16_t TYPE_A     = 1;
constexpr uint16_t TYPE_CNAME = 5;
constexpr uint16_t TYPE_SOA   = 6;
constexpr uint16_t TYPE_AAAA  = 28;
constexpr uint16_t TYPE_OPT   = 41;
constexpr uint8_t RCODE_OK         = 0;
constexpr uint8_t RCODE_NAME_ERROR = 3;

// Root owner, TYPE, CLASS, TTL and RDLENGTH of the RFC 6891 OPT record.
constexpr size_t kOptRecordSize = 11;
// Header, longest wire QNAME, QTYPE/QCLASS and the OPT record.
constexpr size_t kQueryCapacity = 12 + 255 + 4 + kOptRecordSize;
// Local budget, not a protocol limit: a TCP answer may hold thousands of
// addresses, which the dedupe, cache entries and per-hit copies must not carry.
constexpr size_t kMaxAnswerAddresses = 64;
// CNAME hops followed within one answer; matches the BIND and Unbound
// default of 11 query restarts.
constexpr size_t kMaxCnameChain = 11;

[[nodiscard]] DnsResult Failed(common::ErrorCode error, std::string message) {
    DnsResult result;
    result.error = error;
    result.error_msg = std::move(message);
    return result;
}

// True when zone equals name or is one of its label-aligned ancestors.
[[nodiscard]] bool IsSameOrAncestor(const WireName& zone, const WireName& name) noexcept {
    for (size_t offset = 0; offset < name.size; offset += static_cast<size_t>(name.bytes[offset]) + 1) {
        if (name.size - offset == zone.size &&
            std::equal(zone.bytes.begin(), zone.bytes.begin() + zone.size, name.bytes.begin() + offset)) {
            return true;
        }
        if (name.bytes[offset] == 0) break;
    }
    return false;
}

// RFC 2181 §8: a TTL with the most significant bit set is treated as zero.
[[nodiscard]] uint32_t WireTtl(const uint8_t* data) noexcept {
    const uint32_t ttl = common::LoadU32BE(data);
    return (ttl & 0x80000000u) != 0 ? 0 : ttl;
}

constexpr size_t kMaxDnsL1Entries = 256;

[[nodiscard]] std::string_view NormalizeHostnameToBuffer(
    std::string_view domain, std::span<char, 253> buffer) noexcept {
    domain = common::WithoutTrailingRootDot(domain);
    const size_t n = std::min(domain.size(), buffer.size());
    for (size_t i = 0; i < n; ++i) {
        buffer[i] = common::ToLowerAscii(static_cast<unsigned char>(domain[i]));
    }
    return std::string_view(buffer.data(), n);
}

struct SipDomainHash {
    using is_transparent = void;
    [[nodiscard]] size_t operator()(std::string_view domain) const noexcept {
        return static_cast<size_t>(common::ProcessSipHash24(domain));
    }
};

// Thread-local L1 read-only positive DNS cache: bounded per thread, keyed by
// SipHash-2-4, isolated per DNSWorker instance_id and epoch so tests or
// positive->negative transitions never serve stale cross-instance records.
// Negative answers (NXDOMAIN/NODATA) are never stored here so DnsCache negative
// hit accounting and recovery diagnostics remain 100% authoritative.
class ThreadLocalPositiveDnsCache final {
public:
    ThreadLocalPositiveDnsCache() = default;
    ThreadLocalPositiveDnsCache(const ThreadLocalPositiveDnsCache&) = delete;
    ThreadLocalPositiveDnsCache& operator=(const ThreadLocalPositiveDnsCache&) = delete;

    [[nodiscard]] std::optional<DnsResult> Lookup(
        uint64_t instance_id, uint64_t epoch, std::string_view domain) noexcept {
        if (epoch == 0 || bound_instance_id_ != instance_id || bound_epoch_ != epoch) {
            return std::nullopt;
        }
        const auto it = entries_.find(domain);
        if (it == entries_.end()) return std::nullopt;
        const auto now = std::chrono::steady_clock::now();
        if (now >= it->second.expire_time) {
            Erase(it);
            return std::nullopt;
        }
        Unlink(it->second);
        Append(it->second);
        DnsResult result;
        try {
            result.addresses = it->second.addresses;
        } catch (const std::bad_alloc&) {
            return std::nullopt;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::seconds>(
            it->second.expire_time - now);
        result.ttl = static_cast<uint32_t>(std::max<int64_t>(remaining.count(), 1));
        result.from_cache = true;
        return result;
    }

    void Store(uint64_t instance_id, uint64_t epoch, size_t capacity,
               std::string_view domain,
               const std::vector<net::ip::address>& addresses,
               std::chrono::steady_clock::time_point expire_time) noexcept {
        if (capacity == 0 || epoch == 0 || addresses.empty()) return;
        const auto now = std::chrono::steady_clock::now();
        if (now >= expire_time) return;
        try {
            if (bound_instance_id_ != instance_id || bound_epoch_ != epoch) {
                Clear();
                bound_instance_id_ = instance_id;
                bound_epoch_ = epoch;
            }
            if (auto existing = entries_.find(domain); existing != entries_.end()) {
                existing->second.addresses = addresses;
                existing->second.expire_time = expire_time;
                Unlink(existing->second);
                Append(existing->second);
                return;
            }
            while (entries_.size() >= capacity && first_) {
                Erase(entries_.find(*first_->key));
            }
            auto [it, inserted] = entries_.try_emplace(std::string(domain));
            if (!inserted) return;
            try {
                it->second.addresses = addresses;
            } catch (...) {
                entries_.erase(it);
                throw;
            }
            it->second.expire_time = expire_time;
            it->second.key = &it->first;
            Append(it->second);
        } catch (const std::bad_alloc&) {
            // Best-effort L1 fill; never discard an already obtained DNS answer.
        }
    }

    void ClearForInstance(uint64_t instance_id) noexcept {
        if (bound_instance_id_ == instance_id) {
            Clear();
        }
    }

private:
    struct Entry {
        std::vector<net::ip::address> addresses;
        std::chrono::steady_clock::time_point expire_time{};
        const std::string* key = nullptr;
        Entry* previous = nullptr;
        Entry* next = nullptr;
    };
    using Map = std::unordered_map<std::string, Entry, SipDomainHash, common::TransparentStringEq>;

    void Append(Entry& entry) noexcept {
        entry.previous = last_;
        entry.next = nullptr;
        if (last_) last_->next = &entry;
        else first_ = &entry;
        last_ = &entry;
    }

    void Unlink(Entry& entry) noexcept {
        if (entry.previous) entry.previous->next = entry.next;
        else first_ = entry.next;
        if (entry.next) entry.next->previous = entry.previous;
        else last_ = entry.previous;
        entry.previous = entry.next = nullptr;
    }

    void Erase(Map::iterator it) noexcept {
        if (it == entries_.end()) return;
        Unlink(it->second);
        entries_.erase(it);
        common::MaybeShrinkHashContainer(entries_);
    }

    void Clear() noexcept {
        first_ = last_ = nullptr;
        bound_instance_id_ = 0;
        bound_epoch_ = 0;
        Map{}.swap(entries_);
    }

    Map entries_;
    Entry* first_ = nullptr;
    Entry* last_ = nullptr;
    uint64_t bound_instance_id_ = 0;
    uint64_t bound_epoch_ = 0;
};

ThreadLocalPositiveDnsCache& LocalDnsL1Cache() noexcept {
    static thread_local ThreadLocalPositiveDnsCache cache;
    return cache;
}

uint64_t NextDnsWorkerInstanceId() noexcept {
    static std::atomic<uint64_t> next_id{1};
    return next_id.fetch_add(1, std::memory_order_relaxed);
}

}  // namespace

struct DNSWorker::Impl {
    struct OwnerResolved {
        DnsResult result;
        std::optional<std::chrono::steady_clock::time_point> positive_expiry;
        uint64_t epoch = 0;
    };

    Impl(net::io_context& io_context, const DnsConfig& config, size_t mailbox_capacity);
    ~Impl() noexcept {
        l1_epoch.store(0, std::memory_order_release);
        LocalDnsL1Cache().ClearForInstance(instance_id);
    }

    net::awaitable<OwnerResolved> ResolveNormalizedOwned(std::string normalized_domain);
    // Client side of the mailbox; runs on the caller's executor.
    net::awaitable<DnsResult> PostResolve(std::string normalized_domain);
    net::awaitable<DnsResult> ReadyResult(DnsResult result, bool count_fast_hit);

    net::awaitable<DnsResult> ResolveUncached(std::string_view domain);
    net::awaitable<DnsResult> DoResolve(std::string_view domain);
    net::awaitable<void> QueryServer(
        UpstreamExchange& server,
        std::string_view domain,
        bool query_aaaa,
        DnsResult& out);
    // Leaves the ID zero; UpstreamExchange writes an unpredictable ID before send.
    static size_t BuildQueryTo(std::span<uint8_t, kQueryCapacity> query,
                               std::string_view domain,
                               bool query_aaaa) noexcept;
    // Precondition: the exchange matched ID, QR, opcode and the question.
    static DnsResult ParseResponse(std::span<const uint8_t> response, bool query_aaaa);

    net::io_context& io_context;
    const DnsConfig config;
    const uint64_t instance_id;
    const size_t l1_capacity;
    // Atomic proof:
    // - l1_epoch: published on DNSWorker control thread (release) when positive
    //   answers are invalidated or service stops (0); read by Worker threads (acquire)
    //   before serving or populating thread-local L1 entries.
    // - fast_hits: relaxed monotonic counter of L1 positive cache hits across
    //   Workers, aggregated into DnsCacheStats::hits on GetCacheStats().
    std::atomic<uint64_t> l1_epoch{1};
    std::atomic<uint64_t> fast_hits{0};
    uint64_t observed_positive_invalidations = 0;
    DnsCache cache;
    InflightResolves inflight_resolves;
    std::vector<std::shared_ptr<UpstreamExchange>> upstreams;
    WorkerMailbox mailbox;
    bool stopping = false;
};

DNSWorker::Impl::Impl(net::io_context& io_context, const DnsConfig& config,
                      size_t mailbox_capacity)
    : io_context(io_context)
    , config(config)
    , instance_id(NextDnsWorkerInstanceId())
    , l1_capacity(std::min<size_t>(config.cache_size, kMaxDnsL1Entries))
    , cache(config.cache_size, config.min_ttl, config.max_ttl,
        [](std::string_view domain, std::string_view reason, uint64_t hits,
           std::string_view event) {
            LOG_INFO("DNS negative cache {} event={} hits={} suppressed={} > {}",
                     domain, event, hits, hits, reason);
        })
    , inflight_resolves(io_context, mailbox_capacity)
    , mailbox(io_context, mailbox_capacity) {
    if (config.servers.empty()) {
        throw std::invalid_argument("DNS requires at least one server endpoint");
    }
    for (const auto& server : config.servers) {
        if (server.port() == 0) throw std::invalid_argument("DNS server port must be positive");
    }
    upstreams.reserve(config.servers.size());
    for (const auto& server : config.servers) {
        upstreams.push_back(std::make_shared<UpstreamExchange>(io_context, server));
    }
}

net::awaitable<DNSWorker::Impl::OwnerResolved> DNSWorker::Impl::ResolveNormalizedOwned(
    std::string owned_domain) {
    // The only lookup entry owns input throughout cache/inflight/upstream I/O.
    std::string_view domain = owned_domain;
    if (stopping) {
        OwnerResolved cancelled;
        cancelled.result.error = common::ErrorCode::CANCELLED;
        co_return cancelled;
    }

    auto cached = cache.GetResult(domain);
    auto result = cached ? std::move(*cached) :
        co_await inflight_resolves.Run(domain, [this](std::string_view query_domain) {
            return ResolveUncached(query_domain);
        });
    const uint64_t invalidations = cache.PositiveInvalidations();
    if (invalidations != observed_positive_invalidations) {
        observed_positive_invalidations = invalidations;
        if (!stopping) {
            l1_epoch.fetch_add(1, std::memory_order_release);
        }
    }
    OwnerResolved out;
    out.result = std::move(result);
    if (!stopping && l1_capacity > 0 && out.result.Ok()) {
        out.positive_expiry = cache.PositiveExpiry(domain);
        out.epoch = l1_epoch.load(std::memory_order_relaxed);
    }
    co_return out;
}

net::awaitable<DnsResult> DNSWorker::Impl::ResolveUncached(std::string_view domain) {
    DnsResult result;
    try {
        result = co_await DoResolve(domain);
    } catch (const IoSystemError& error) {
        result.error = error.code() == io_error::operation_aborted
            ? common::ErrorCode::CANCELLED : common::ErrorCode::DNS_RESOLVE_FAILED;
        result.error_msg = error.code().message();
    } catch (const std::exception& e) {
        result.error = common::ErrorCode::DNS_RESOLVE_FAILED;
        result.error_msg = e.what();
    } catch (...) {
        result.error = common::ErrorCode::DNS_RESOLVE_FAILED;
        result.error_msg = "DNS resolve exception";
    }

    if (stopping) {
        result = {};
        result.error = common::ErrorCode::CANCELLED;
    }
    if (result.error == common::ErrorCode::CANCELLED) co_return result;
    // One upstream event per shared query; negative cache hits are counted and
    // summarized by the cache instead of warning once per connection.
    if (!result.Ok()) {
        LOG_WARN("failed to resolve {} (error={} source=upstream) > {}",
                 domain, common::ErrorCodeToString(result.error), result.error_msg);
    }

    try {
        cache.Store(domain, result);
    } catch (const std::bad_alloc&) {
        // Cache storage is optional; resolution completion is not.
    }
    co_return result;
}

net::awaitable<DnsResult> DNSWorker::Impl::DoResolve(
    std::string_view domain) {
    DnsResult last_result;
    last_result.error = common::ErrorCode::DNS_RESOLVE_FAILED;
    last_result.error_msg = "DNS server unavailable";

    for (size_t server_index = 0; server_index < upstreams.size(); ++server_index) {
        const auto& server = upstreams[server_index];
        if (stopping) {
            last_result.error = common::ErrorCode::CANCELLED;
            co_return last_result;
        }
        // One A and one AAAA query, concurrently. RFC 5452 §5: equivalent
        // queries outstanding at once let a single forged reply match any of
        // them, so each family is asked exactly once. Join both before
        // returning or moving to another upstream, including cancellation/OOM.
        std::array<DnsResult, 2> answers;  // A, AAAA
        co_await common::RunAwaitableTaskGroup(co_await net::this_coro::executor, [&](common::AwaitableTaskGroup& group) {
            for (size_t i = 0; i < answers.size(); ++i) {
                group.Spawn(QueryServer(*server, domain, i == 1, answers[i]));
            }
        });
        if (stopping || std::ranges::any_of(answers, [](const DnsResult& answer) {
                return answer.error == common::ErrorCode::CANCELLED;
            })) {
            DnsResult cancelled;
            cancelled.error = common::ErrorCode::CANCELLED;
            co_return cancelled;
        }
        auto& [a_result, aaaa_result] = answers;

        if (a_result.Ok() || aaaa_result.Ok()) {
            DnsResult result;
            result.ttl = UINT32_MAX;
            for (const DnsResult* family : {&a_result, &aaaa_result}) {
                if (!family->Ok()) continue;
                result.addresses.insert(result.addresses.end(),
                                        family->addresses.begin(), family->addresses.end());
                result.ttl = std::min(result.ttl, family->ttl);
            }
            co_return result;
        }

        const bool no_records = a_result.error == common::ErrorCode::DNS_NO_RECORD &&
                                aaaa_result.error == common::ErrorCode::DNS_NO_RECORD;
        const auto& endpoint = config.servers[server_index];
        auto reason = std::format(
            "server {} port {} > A: {} > {}; AAAA: {} > {}",
            common::AddressText(endpoint.address()).View(), endpoint.port(),
            common::ErrorCodeToString(a_result.error), a_result.error_msg,
            common::ErrorCodeToString(aaaa_result.error), aaaa_result.error_msg);
        // A name without either address family is cached for the shorter of
        // the two negative TTLs (0 when either lacked a SOA, RFC 2308 §5).
        const uint32_t negative_ttl = std::min(a_result.ttl, aaaa_result.ttl);
        last_result = a_result.error == common::ErrorCode::DNS_NO_RECORD && !no_records
            ? std::move(aaaa_result)
            : std::move(a_result);
        last_result.error_msg = std::move(reason);
        if (no_records) {
            last_result.ttl = negative_ttl;
            co_return last_result;
        }
    }

    co_return last_result;
}

net::awaitable<void> DNSWorker::Impl::QueryServer(
    UpstreamExchange& server,
    std::string_view domain,
    bool query_aaaa,
    DnsResult& out) {
    // BuildQueryTo and Exchange write every byte of [0, query_size).
    std::array<uint8_t, kQueryCapacity> query;
    size_t query_size = BuildQueryTo(query, domain, query_aaaa);
    // One deadline bounds the datagram, the plain retry and the TCP retry.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(config.timeout_sec);
    const auto remaining = [deadline] {
        return std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
    };
    auto response = co_await server.Exchange<udp::socket>(
        std::span<uint8_t>(query.data(), query_size), remaining());
    if (!response.error && UpstreamExchange::RejectsEdns(response.bytes)) {
        // Ask once more without the extension; the OPT record is last.
        common::StoreU16BE(query.data() + 10, 0);
        query_size -= kOptRecordSize;
        response = co_await server.Exchange<udp::socket>(
            std::span<uint8_t>(query.data(), query_size), remaining());
    }
    // A datagram longer than the advertised payload breaks RFC 6891 §6.2.5 and
    // was cut by the receive buffer; like TC, only TCP can deliver it whole.
    const bool truncated = !response.error && response.bytes.size() >= 4 &&
        ((common::LoadU16BE(response.bytes.data() + 2) & FLAG_TC) != 0 ||
         response.bytes.size() > kDnsUdpPayloadSize);
    if (truncated) {
        // RFC 7766 §5: a truncated UDP answer is retried over TCP.
        response = co_await server.Exchange<tcp::socket>(
            std::span<uint8_t>(query.data(), query_size), remaining());
    }
    if (response.error) {
        const auto error = response.error == io_error::timed_out ? common::ErrorCode::DNS_TIMEOUT :
            response.error == io_error::operation_aborted ? common::ErrorCode::CANCELLED :
            common::ErrorCode::DNS_RESOLVE_FAILED;
        out = Failed(error, truncated
            ? std::format("TCP retry of truncated answer: {}", response.error.message())
            : response.error.message());
        co_return;
    }
    out = ParseResponse(response.bytes, query_aaaa);
}

size_t DNSWorker::Impl::BuildQueryTo(
    std::span<uint8_t, kQueryCapacity> query,
    std::string_view domain,
    bool query_aaaa) noexcept {
    query[2] = 0x01;
    query[3] = 0x00;
    common::StoreU16BE(query.data() + 4, 1);   // QDCOUNT
    std::memset(query.data() + 6, 0, 4);       // ANCOUNT, NSCOUNT
    common::StoreU16BE(query.data() + 10, 1);  // ARCOUNT: OPT

    size_t out = 12;
    size_t pos = 0;
    while (pos < domain.size()) {
        size_t dot = domain.find('.', pos);
        if (dot == std::string_view::npos) {
            dot = domain.size();
        }
        const size_t len = dot - pos;
        query[out++] = static_cast<uint8_t>(len);
        std::memcpy(query.data() + out, domain.data() + pos, len);
        out += len;
        pos = dot + 1;
    }
    query[out++] = 0x00;

    const uint16_t qtype = query_aaaa ? TYPE_AAAA : TYPE_A;
    common::StoreU16BE(query.data() + out, qtype);
    common::StoreU16BE(query.data() + out + 2, 1);
    out += 4;

    // RFC 6891 §6.1.2: root owner, CLASS carries the UDP payload size, TTL
    // carries extended RCODE/version/flags (all zero), empty RDATA.
    query[out] = 0x00;
    common::StoreU16BE(query.data() + out + 1, TYPE_OPT);
    common::StoreU16BE(query.data() + out + 3, static_cast<uint16_t>(kDnsUdpPayloadSize));
    std::memset(query.data() + out + 5, 0, 6);
    return out + kOptRecordSize;
}

DnsResult DNSWorker::Impl::ParseResponse(std::span<const uint8_t> response, bool query_aaaa) {
    const uint16_t flags = common::LoadU16BE(response.data() + 2);
    if (flags & FLAG_TC) {
        // Only a TCP answer reaches here; UDP truncation was already retried.
        return Failed(common::ErrorCode::DNS_FORMAT_ERROR, "DNS response is truncated");
    }
    const uint8_t rcode = flags & FLAG_RCODE;
    switch (rcode) {
        case RCODE_OK:
        case RCODE_NAME_ERROR:
            break;
        case 2:
            return Failed(common::ErrorCode::DNS_SERVER_FAILED, "SERVFAIL");
        case 5:
            return Failed(common::ErrorCode::DNS_REFUSED, "REFUSED");
        default:
            return Failed(common::ErrorCode::DNS_FORMAT_ERROR,
                          std::format("DNS response error rcode={}", rcode));
    }

    // sname walks the CNAME chain from QNAME (RFC 1034 §5.3.3). The question
    // was already decoded and matched by the exchange, so this cannot fail.
    std::array<WireName, kMaxCnameChain + 1> chain;
    size_t chain_size = 1;
    size_t pos = 12;
    (void)ReadWireName(response, pos, chain[0]);
    pos += 4;  // QTYPE, QCLASS

    const uint16_t ancount = common::LoadU16BE(response.data() + 6);
    const uint16_t nscount = common::LoadU16BE(response.data() + 8);
    if (ancount > (response.size() - pos) / 11) {
        return Failed(common::ErrorCode::DNS_FORMAT_ERROR, "DNS answer count exceeds packet");
    }
    std::vector<net::ip::address> addresses;
    addresses.reserve(std::min<size_t>(ancount, kMaxAnswerAddresses));
    uint32_t chain_ttl = UINT32_MAX;
    uint32_t address_ttl = UINT32_MAX;
    WireName owner;
    WireName target;

    // RFC 1034 sets no order between RRsets: an address may precede the CNAME
    // that reaches its owner, and chain CNAMEs may appear out of order. Rescan
    // only when a pass extended the chain yet found no address at its end;
    // each rescan needs a new hop, so kMaxCnameChain bounds the passes and the
    // usual in-order answer stays a single pass.
    const size_t answers_begin = pos;
    for (;;) {
        pos = answers_begin;
        const size_t chain_before = chain_size;
        bool skipped_address = false;
        for (uint16_t i = 0; i < ancount; ++i) {
            if (!ReadWireName(response, pos, owner) || pos + 10 > response.size()) {
                return Failed(common::ErrorCode::DNS_FORMAT_ERROR, "DNS answer header truncated");
            }
            const uint16_t type = common::LoadU16BE(response.data() + pos);
            if (common::LoadU16BE(response.data() + pos + 2) != 1) {
                return Failed(common::ErrorCode::DNS_FORMAT_ERROR, "DNS answer class is not IN");
            }
            const uint32_t ttl = WireTtl(response.data() + pos + 4);
            const uint16_t rdlength = common::LoadU16BE(response.data() + pos + 8);
            pos += 10;
            if (pos + rdlength > response.size()) {
                return Failed(common::ErrorCode::DNS_FORMAT_ERROR, "DNS answer data truncated");
            }
            const size_t rdata_end = pos + rdlength;
            if ((type == TYPE_A && rdlength != 4) || (type == TYPE_AAAA && rdlength != 16)) {
                return Failed(common::ErrorCode::DNS_FORMAT_ERROR,
                              std::format("DNS {} record has invalid RDLENGTH {} (expected {})",
                                          type == TYPE_A ? "A" : "AAAA", rdlength,
                                          type == TYPE_A ? 4 : 16));
            }

            // RFC 2181 §5.4.1: only records on the chain from QNAME answer the
            // question; anything else in the section is ignored, not trusted.
            const WireName& sname = chain[chain_size - 1];
            if (owner == sname && type == TYPE_CNAME) {
                size_t target_pos = pos;
                if (!ReadWireName(response, target_pos, target) || target_pos != rdata_end) {
                    return Failed(common::ErrorCode::DNS_FORMAT_ERROR, "DNS CNAME target malformed");
                }
                const auto chain_end = chain.begin() + chain_size;
                if (std::find(chain.begin(), chain_end, target) != chain_end) {
                    return Failed(common::ErrorCode::DNS_SERVER_FAILED, "DNS CNAME chain loops");
                }
                if (chain_size == chain.size()) {
                    return Failed(common::ErrorCode::DNS_SERVER_FAILED, "DNS CNAME chain too long");
                }
                chain[chain_size++] = target;
                chain_ttl = std::min(chain_ttl, ttl);
                // An alias owns no other data (RFC 1034 §3.6.2); drop any
                // addresses that preceded its CNAME.
                addresses.clear();
                address_ttl = UINT32_MAX;
            } else if (type == (query_aaaa ? TYPE_AAAA : TYPE_A)) {
                if (owner != sname) {
                    skipped_address = true;
                } else {
                    // Records past the budget still bound the TTL.
                    address_ttl = std::min(address_ttl, ttl);
                    if (addresses.size() < kMaxAnswerAddresses) {
                        if (query_aaaa) {
                            net::ip::address_v6::bytes_type bytes;
                            std::memcpy(bytes.data(), &response[pos], 16);
                            addresses.emplace_back(
                                common::NormalizeAddress(net::ip::address_v6(bytes)));
                        } else {
                            net::ip::address_v4::bytes_type bytes;
                            std::memcpy(bytes.data(), &response[pos], 4);
                            addresses.emplace_back(net::ip::address_v4(bytes));
                        }
                    }
                }
            }
            pos = rdata_end;
        }
        if (chain_size == chain_before || (!addresses.empty() && !skipped_address)) break;
        addresses.clear();
        address_ttl = UINT32_MAX;
    }

    if (rcode != RCODE_NAME_ERROR && !addresses.empty()) {
        DnsResult result;
        result.addresses = std::move(addresses);
        result.ttl = std::min(chain_ttl, address_ttl);
        return result;
    }

    // Negative answer for the end of the chain (RFC 2308 §2). Its cache TTL is
    // min(SOA TTL, SOA MINIMUM) from the authority section (§5), also bounded
    // by the chain; without a SOA it is not cached (TTL 0).
    if (nscount > (response.size() - pos) / 11) {
        return Failed(common::ErrorCode::DNS_FORMAT_ERROR, "DNS authority count exceeds packet");
    }
    const WireName& sname = chain[chain_size - 1];
    std::optional<uint32_t> negative_ttl;
    for (uint16_t i = 0; i < nscount; ++i) {
        if (!ReadWireName(response, pos, owner) || pos + 10 > response.size()) {
            return Failed(common::ErrorCode::DNS_FORMAT_ERROR, "DNS authority header truncated");
        }
        const uint16_t type = common::LoadU16BE(response.data() + pos);
        const uint16_t rr_class = common::LoadU16BE(response.data() + pos + 2);
        const uint32_t ttl = WireTtl(response.data() + pos + 4);
        const uint16_t rdlength = common::LoadU16BE(response.data() + pos + 8);
        pos += 10;
        if (pos + rdlength > response.size()) {
            return Failed(common::ErrorCode::DNS_FORMAT_ERROR, "DNS authority data truncated");
        }
        const size_t rdata_end = pos + rdlength;
        // The SOA of the zone holding sname: its owner is sname or an ancestor.
        if (!negative_ttl && type == TYPE_SOA && rr_class == 1 && IsSameOrAncestor(owner, sname)) {
            // MNAME and RNAME, then five 32-bit fields ending with MINIMUM.
            size_t fields = pos;
            if (!ReadWireName(response, fields, target) || !ReadWireName(response, fields, target) ||
                fields + 20 != rdata_end) {
                return Failed(common::ErrorCode::DNS_FORMAT_ERROR, "DNS SOA record malformed");
            }
            negative_ttl = std::min({ttl, WireTtl(response.data() + rdata_end - 4), chain_ttl});
        }
        pos = rdata_end;
    }

    DnsResult result = Failed(common::ErrorCode::DNS_NO_RECORD,
                              rcode == RCODE_NAME_ERROR ? "NXDOMAIN" : "NODATA");
    result.ttl = negative_ttl.value_or(0);
    return result;
}

DNSWorker::DNSWorker(net::io_context& main_context,
                     const DnsConfig& config, size_t mailbox_capacity)
    : impl_(std::make_unique<Impl>(main_context, config, mailbox_capacity)) {}

DNSWorker::~DNSWorker() = default;

void DNSWorker::RequestStop() noexcept {
    impl_->l1_epoch.store(0, std::memory_order_release);
    LocalDnsL1Cache().ClearForInstance(impl_->instance_id);
    impl_->mailbox.CloseAdmission();
    impl_->stopping = true;
    impl_->inflight_resolves.RequestStop();
    for (const auto& upstream : impl_->upstreams) upstream->RequestStop();
}

net::awaitable<void> DNSWorker::AsyncJoin() {
    co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
    co_await net::this_coro::throw_if_cancelled(false);
    RequestStop();
    co_await impl_->mailbox.AsyncJoinAccepted();
    co_await impl_->inflight_resolves.AsyncJoin();
    // Every exchange frame must have closed its socket and unwound while the
    // DNS executor and its timeout scheduler still live.
    for (const auto& upstream : impl_->upstreams) co_await upstream->AsyncJoin();
}

std::optional<DnsResult> DNSWorker::TryResolveSync(std::string_view domain) {
    if (impl_->mailbox.IsClosed()) {
        DnsResult cancelled;
        cancelled.error = common::ErrorCode::CANCELLED;
        return cancelled;
    }
    if (const auto address = common::ParseLiteral(domain)) {
        DnsResult result;
        result.addresses.push_back(common::NormalizeAddress(*address));
        return result;
    }
    if (!common::IsValidDnsHostname(domain, common::TrailingDotPolicy::Allow)) {
        DnsResult result;
        result.error = common::ErrorCode::INVALID_ARGUMENT;
        return result;
    }
    if (impl_->l1_capacity > 0) {
        std::array<char, 253> normalized_buf;
        const std::string_view normalized = NormalizeHostnameToBuffer(domain, normalized_buf);
        const uint64_t epoch = impl_->l1_epoch.load(std::memory_order_acquire);
        if (auto cached = LocalDnsL1Cache().Lookup(impl_->instance_id, epoch, normalized)) {
            impl_->fast_hits.fetch_add(1, std::memory_order_relaxed);
            return cached;
        }
    }
    return std::nullopt;
}

net::awaitable<DnsResult> DNSWorker::Resolve(std::string_view domain) {
    if (impl_->mailbox.IsClosed()) {
        DnsResult cancelled;
        cancelled.error = common::ErrorCode::CANCELLED;
        return impl_->ReadyResult(std::move(cancelled), false);
    }
    if (const auto address = common::ParseLiteral(domain)) {
        DnsResult result;
        result.addresses.push_back(common::NormalizeAddress(*address));
        return impl_->ReadyResult(std::move(result), false);
    }
    if (!common::IsValidDnsHostname(domain, common::TrailingDotPolicy::Allow)) {
        DnsResult result;
        result.error = common::ErrorCode::INVALID_ARGUMENT;
        return impl_->ReadyResult(std::move(result), false);
    }
    std::array<char, 253> normalized_buf;
    const std::string_view normalized = NormalizeHostnameToBuffer(domain, normalized_buf);
    if (impl_->l1_capacity > 0) {
        const uint64_t epoch = impl_->l1_epoch.load(std::memory_order_acquire);
        if (auto cached = LocalDnsL1Cache().Lookup(impl_->instance_id, epoch, normalized)) {
            return impl_->ReadyResult(std::move(*cached), true);
        }
    }
    return impl_->PostResolve(std::string(normalized));
}

net::awaitable<DnsResult> DNSWorker::Impl::ReadyResult(
    DnsResult result, bool count_fast_hit) {
    if (mailbox.IsClosed()) {
        DnsResult cancelled;
        cancelled.error = common::ErrorCode::CANCELLED;
        co_return cancelled;
    }
    const auto cancellation = co_await net::this_coro::cancellation_state;
    if (cancellation.cancelled() != net::cancellation_type::none) {
        DnsResult cancelled;
        cancelled.error = common::ErrorCode::CANCELLED;
        co_return cancelled;
    }
    if (count_fast_hit) {
        fast_hits.fetch_add(1, std::memory_order_relaxed);
    }
    co_return result;
}

net::awaitable<DnsResult> DNSWorker::Impl::PostResolve(std::string normalized_domain) {
    try {
        auto resolved = co_await mailbox.Post(ResolveNormalizedOwned(normalized_domain));
        if (resolved.positive_expiry && l1_capacity > 0 && resolved.result.Ok()) {
            LocalDnsL1Cache().Store(
                instance_id, resolved.epoch, l1_capacity,
                normalized_domain, resolved.result.addresses, *resolved.positive_expiry);
        }
        co_return std::move(resolved.result);
    } catch (const WorkerMailboxFull&) {
        DnsResult rejected;
        rejected.error = common::ErrorCode::RESOURCE_EXHAUSTED;
        co_return rejected;
    } catch (const IoSystemError& error) {
        if (error.code() != io_error::operation_aborted) throw;
        DnsResult cancelled;
        cancelled.error = common::ErrorCode::CANCELLED;
        co_return cancelled;
    }
}

net::awaitable<DnsCacheStats> DNSWorker::GetCacheStats() {
    return impl_->mailbox.PostCall([impl = impl_.get()] {
        auto stats = impl->cache.GetStats();
        stats.hits += impl->fast_hits.load(std::memory_order_relaxed);
        return stats;
    });
}

}  // namespace app
