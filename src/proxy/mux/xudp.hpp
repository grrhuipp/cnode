#pragma once

#include "app/session_owner_directory.hpp"
#include "common/asio_types.hpp"
#include "common/awaitable_task_group.hpp"
#include "common/hash.hpp"
#include "common/multi_buffer.hpp"
#include "common/worker_mesh.hpp"
#include "transport/link.hpp"

#include <asio/steady_timer.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <unordered_map>
#include <utility>
#include <vector>

namespace app {
class InboundHandler;
struct AdmissionEnvironment;
struct StatsShard;
}  // namespace app
namespace common {
struct Context;
}  // namespace common
namespace infra {
struct TimeoutsConfig;
}  // namespace infra
namespace routing {
class Dispatcher;
class DispatchPolicy;
}  // namespace routing

namespace proxy {

// XUDP (Xray common/mux): a UDP Mux.Cool sub-session carrying a non-zero
// Global ID names one UDP flow that outlives its Mux connection. A later
// sub-session with the same Global ID, on any connection and any Worker,
// takes the flow over: same outbound, same dispatch. A flow left without a
// sub-session ends after kXudpExpiry.
inline constexpr auto kXudpExpiry = std::chrono::minutes(1);

using XudpGlobalId = std::array<uint8_t, 8>;

enum class XudpReplyOffer : uint8_t {
    Queued,
    // The Mux connection's UDP reply budget is full: the datagram stays
    // with the caller, who waits for room.
    Full,
    // The sub-session ended; the datagram is dropped.
    Gone,
};

// The Mux sub-session side of an XUDP attachment on this Worker. Implemented
// by the Mux server's UDP sub-session.
class XudpClient {
public:
    // Queues one reply datagram toward the client, dropping it when the
    // budget is full; false unless queued.
    bool PushReply(common::MultiBuffer datagram);
    XudpReplyOffer OfferReply(common::MultiBuffer& datagram);
    // `waker` is signalled once reply room may have opened or the
    // sub-session ended; ForgetReplyRoom withdraws it.
    void AwaitReplyRoom(common::SignalChannel& waker) noexcept;
    void ForgetReplyRoom() noexcept;
    // The flow left this sub-session (taken over or ended): it ends.
    void Release() noexcept;

protected:
    XudpClient() = default;
    ~XudpClient() = default;
};

class XudpSession;

enum class XudpRelayKind : uint8_t {
    // Client Worker -> flow Worker.
    Attach,
    Uplink,
    Detach,
    // Flow Worker -> client Worker.
    Attached,
    Reply,
    Detached,
};

// `payload` is an owned Buffer carrying its UDP endpoint while in flight.
struct XudpRelayMessage {
    XudpRelayKind kind = XudpRelayKind::Attach;
    uint32_t slot = 0;
    uint64_t generation = 0;
    uint64_t token = 0;
    common::Buffer* payload = nullptr;
};

inline void ReleaseWorkerMessage(XudpRelayMessage& message) noexcept {
    common::Buffer::Free(std::exchange(message.payload, nullptr));
}

// One Worker's end of the XUDP relay: attaches Mux sub-sessions of this
// Worker to flows of other Workers, and serves this Worker's flows to theirs.
// Every member runs on the owning io_context's thread.
class XudpRelay final {
    // The pair has two roles in each direction. Per client slot, at most the
    // current Attach/Detach and the preceding generation's trailing Detach
    // can be pending; at most Attached/Detached can be pending in the reverse
    // role. The single FIFO reserves all five without reducing data capacity
    // when control traffic is idle.
    static constexpr size_t kClientSlotsPerPeer = 1024;
    static constexpr size_t kDatagramWatermark = 1280;
    static constexpr size_t kRingSlots = 8192;
    static_assert(kRingSlots >= 5 * kClientSlotsPerPeer + kDatagramWatermark);

public:
    using Mesh = common::WorkerMesh<XudpRelayMessage, kRingSlots, true>;

    XudpRelay(net::io_context& io_context, std::shared_ptr<Mesh> mesh, size_t index);
    ~XudpRelay();
    XudpRelay(const XudpRelay&) = delete;
    XudpRelay& operator=(const XudpRelay&) = delete;

    void Stop() noexcept;
    void Shutdown() noexcept;
    [[nodiscard]] uint32_t Index() const noexcept;

    // ---- Flow Worker side --------------------------------------------------
    [[nodiscard]] uint64_t ReserveToken(XudpSession& session);
    void ReleaseToken(uint64_t token) noexcept;
    void BindAttachment(uint32_t from, uint32_t slot, uint64_t generation, XudpSession& session);
    void ForgetAttachment(uint32_t from, uint32_t slot, uint64_t generation) noexcept;
    void SendAttached(uint32_t to, uint32_t slot, uint64_t generation) noexcept;
    void SendReply(uint32_t to, uint32_t slot, uint64_t generation,
                   common::MultiBuffer datagram) noexcept;
    void SendDetached(uint32_t to, uint32_t slot, uint64_t generation) noexcept;

    // ---- Client Worker side ------------------------------------------------
    struct Attachment {
        uint32_t owner = 0;
        uint32_t slot = 0;
        uint64_t generation = 0;
    };
    // Asks flow `token` of `owner` to take `client`.
    [[nodiscard]] Attachment Open(uint32_t owner, uint64_t token, XudpClient& client);
    // True once the flow took the attachment; false when it refused it or
    // `cancellation` (the sub-session's) fired first.
    [[nodiscard]] net::awaitable<bool> AwaitAttached(
        const Attachment& attachment, common::CancellationSource& cancellation);
    void SendUplink(const Attachment& attachment, common::MultiBuffer datagram) noexcept;
    // The sub-session ends: tells the flow Worker unless it detached first.
    // The slot returns once the flow Worker acknowledges.
    void Close(const Attachment& attachment) noexcept;

    void Receive(size_t from, XudpRelayMessage& message) noexcept;
    void ReceivePeerClosed(size_t from) noexcept;

private:
    struct ClientSlot {
        uint64_t generation = 0;  // zero while on the free list
        uint32_t next_free = UINT32_MAX;
        bool attached = false;
        bool detached = false;
        // The sub-session ended; the slot waits for the flow Worker's
        // Detached before it is reused.
        bool closed = false;
        XudpClient* client = nullptr;
        // Frame-local timer whose cancellation posts an already allocated wait.
        net::steady_timer* wake = nullptr;
    };
    struct PeerSlots {
        std::vector<ClientSlot> slots;
        uint32_t free = UINT32_MAX;
        size_t live = 0;
    };
    struct AttachmentKey {
        uint32_t from;
        uint32_t slot;
        uint64_t generation;
        bool operator==(const AttachmentKey&) const = default;
    };
    struct AttachmentKeyHash {
        [[nodiscard]] size_t operator()(const AttachmentKey& key) const noexcept;
    };

    void ReceiveAttach(uint32_t from, const XudpRelayMessage& message) noexcept;
    void DetachClient(uint32_t owner, uint32_t slot, uint64_t generation) noexcept;
    void FreeSlot(uint32_t owner, uint32_t slot) noexcept;
    [[nodiscard]] ClientSlot* SlotFor(uint32_t owner, uint32_t slot, uint64_t generation) noexcept;
    [[nodiscard]] bool SendControl(uint32_t to, XudpRelayMessage message) noexcept;

    std::unordered_map<uint64_t, XudpSession*> tokens_;
    std::unordered_map<AttachmentKey, XudpSession*, AttachmentKeyHash> attachments_;
    std::vector<PeerSlots> peers_;
    size_t live_slots_ = 0;
    uint64_t next_token_ = 0;
    uint64_t next_generation_ = 0;
    // Last: destroyed first, before the maps its receiver touches.
    common::WorkerMeshEndpoint<XudpRelay, XudpRelayMessage, kRingSlots, false> endpoint_;

    friend class XudpSession;
};

// What a flow started by a sub-session dispatches with: the sub-session's
// Worker runtime, which outlives every flow it runs.
struct XudpDispatchEnvironment {
    net::io_context& io_context;
    routing::Dispatcher& dispatcher;
    const routing::DispatchPolicy& policy;
    const app::AdmissionEnvironment& admission;
    app::StatsShard& stats;
    const infra::TimeoutsConfig& timeouts;
    const app::InboundHandler* inbound_owner;
};

// Each row reserves one Worker slot, from the start of a claim until the
// candidate loses or the admitted flow closes. Pending rows cannot dispatch.
class XudpSessionTable final : public net::execution_context::service {
public:
    static net::execution_context::id id;
    explicit XudpSessionTable(net::execution_context& context, size_t capacity = 16 * 1024)
        : net::execution_context::service(context), capacity_(capacity) {}
    ~XudpSessionTable() override;

    [[nodiscard]] std::shared_ptr<XudpSession> Find(const app::SessionOwnerKey& key) const;
    [[nodiscard]] std::shared_ptr<XudpSession> Reserve(
        const XudpDispatchEnvironment& environment, const common::Context& sub_ctx,
        const app::SessionOwnerKey& key, XudpRelay* relay);
    void Erase(const app::SessionOwnerKey& key, const XudpSession* session) noexcept;
    void Spawn(net::any_io_executor executor, net::awaitable<void> task,
               common::CancellationSource& cancellation);

    [[nodiscard]] bool Full() const noexcept { return sessions_.size() >= capacity_; }
    [[nodiscard]] bool Stopping() const noexcept { return stopping_; }
    void RequestStop() noexcept;
    net::awaitable<void> Join();

private:
    void shutdown() override;

    const size_t capacity_;
    std::unordered_map<app::SessionOwnerKey, std::shared_ptr<XudpSession>,
                       common::ProcessSipHash> sessions_;
    std::optional<common::ResidentTaskGroup> tasks_;
    bool stopping_ = false;
};

// Only a missing flow at the local Worker limit permits ordinary Mux UDP.
// Neither a failed directory lookup nor a lost attachment has that meaning.
enum class XudpSubSessionResult : uint8_t { Served, PlainUdp, Rejected, Cancelled };

[[nodiscard]] net::awaitable<XudpSubSessionResult> RunXudpSubSession(
    const XudpDispatchEnvironment& environment, common::Context& sub_ctx,
    XudpGlobalId global_id, XudpClient& client, transport::MultiBufferReader& uplink);

// Worker shutdown: ends every flow of `io_context`, then joins them.
void StopXudpSessions(net::io_context& io_context) noexcept;
[[nodiscard]] net::awaitable<void> JoinXudpSessions(net::io_context& io_context);
void RegisterXudpWorkerExtension();

}  // namespace proxy
