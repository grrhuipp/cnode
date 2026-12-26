#include "app/group_coordinator.hpp"
#include "app/rate_limiter.hpp"
#include "common/error.hpp"

#include <asio/co_spawn.hpp>
#include <asio/this_coro.hpp>
#include <asio/use_awaitable.hpp>
#include <asio/posix/stream_descriptor.hpp>
#include <sys/eventfd.h>
#include <unistd.h>
#include <cerrno>
#include <atomic>
#include <stdexcept>
#include <system_error>


struct app::GroupCoordinator::ReservedState {
    explicit ReservedState(net::io_context& io)
        : event(io), stopped(io, 1) {
        const int descriptor = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (descriptor < 0) throw IoSystemError(IoErrorCode(errno, std::system_category()));
        IoErrorCode error;
        event.assign(descriptor, error);
        if (error) { ::close(descriptor); throw IoSystemError(error); }
    }
    net::posix::stream_descriptor event;
    common::SignalChannel stopped;
    std::atomic<ReservedOperation*> incoming{nullptr};
    std::atomic<bool> started{false};
    bool stopping = false;
    bool joined = false;
    std::atomic<uint32_t> worker_count{0};
};

namespace app {

struct GroupCoordinator::Services {
    Services(GroupCoordinator& owner, CoordinatorConfig&& config)
        : protocols(std::move(config.protocols)), limiter(config.limits, owner),
          sessions(config.session_capacity) {}

    proxy::CoordinatorServicesPtr protocols;
    ConnectionLimiter limiter;
    OnlineDeviceCounts devices;
    SessionOwnerDirectory sessions;
    transport::XHttpDirectoryPtr xhttp = transport::MakeXHttpSessionDirectory();
};

GroupCoordinator::GroupCoordinator(net::io_context& io, CoordinatorConfig config)
    : reactor_(io), mailbox_(io, config.capacity),
      reserved_(std::make_unique<ReservedState>(io)),
      services_(std::make_unique<Services>(*this, std::move(config))) {}

GroupCoordinator::~GroupCoordinator() {
    if (reserved_->started.load(std::memory_order_relaxed) && !reserved_->joined)
        common::FailRuntime("group-coordinator", "reserved controls were not joined");
    DrainReserved();
}

ConnectionLimiter& GroupCoordinator::Limiter() noexcept { return services_->limiter; }
OnlineDeviceCounts& GroupCoordinator::DeviceCounts() noexcept { return services_->devices; }
SessionOwnerDirectory& GroupCoordinator::SessionOwners() noexcept { return services_->sessions; }

proxy::CoordinatorServices& GroupCoordinator::Protocols() {
    if (!services_->protocols) throw std::logic_error("missing coordinator protocol services");
    return *services_->protocols;
}

transport::XHttpSessionDirectory* GroupCoordinator::XHttpDirectory() noexcept {
    return services_ ? services_->xhttp.get() : nullptr;
}

net::awaitable<void> GroupCoordinator::RunOnCoordinator(Operation& op) {
    return PostCall([&op] { op.Execute(); });
}

void GroupCoordinator::PostReservedCleanup(ReservedCleanup* node) noexcept {
    PostReservedNode(node);
}

void GroupCoordinator::EnsureStarted() {
    if (reserved_->started.load(std::memory_order_relaxed) || reserved_->joined) return;
    ArmReserved();
    reserved_->started.store(true, std::memory_order_release);
}

void GroupCoordinator::Start() {
    if (reserved_->started.load(std::memory_order_acquire)) return;
    net::post(reactor_, [self = shared_from_this()] { self->EnsureStarted(); });
}


void GroupCoordinator::RegisterWorker() noexcept {
    reserved_->worker_count.fetch_add(1, std::memory_order_release);
}

uint32_t GroupCoordinator::WorkerCount() const noexcept {
    return reserved_->worker_count.load(std::memory_order_acquire);
}


// Atomic invariant (Treiber stack + empty-to-non-empty eventfd doorbell):
// - Producers push with acq_rel CAS and write(eventfd, 1) ONLY when transitioning
//   incoming from nullptr to non-null (previous == nullptr).
// - ArmReserved drains eventfd BEFORE DrainReserved(), which exchanges incoming
//   with nullptr using acq_rel until empty.
// Therefore any push linearized after the final empty exchange observes
// previous == nullptr and writes eventfd AFTER the consumer's read(eventfd),
// guaranteeing zero lost wakeups while suppressing redundant syscalls under burst.
void GroupCoordinator::PostReservedNode(ReservedOperation* node) noexcept {
    auto* previous = reserved_->incoming.load(std::memory_order_relaxed);
    do { node->next = previous; }
    while (!reserved_->incoming.compare_exchange_weak(previous, node,
        std::memory_order_acq_rel, std::memory_order_relaxed));
    if (previous != nullptr) return;
    const uint64_t one = 1;
    ssize_t written;
    do { written = ::write(reserved_->event.native_handle(), &one, sizeof(one)); }
    while (written < 0 && errno == EINTR);
    if (written < 0 && errno != EAGAIN)
        common::FailRuntime("group-coordinator", "cannot notify reserved return");
}

void GroupCoordinator::DrainReserved() noexcept {
    for (;;) {
        auto* batch = reserved_->incoming.exchange(nullptr, std::memory_order_acq_rel);
        if (!batch) return;
        ReservedOperation* fifo = nullptr;
        while (batch) {
            auto* next = batch->next;
            batch->next = fifo;
            fifo = batch;
            batch = next;
        }
        while (fifo) {
            auto* current = fifo;
            fifo = fifo->next;
            current->complete(current);
        }
    }
}

void GroupCoordinator::ArmReserved() {
    try {
        reserved_->event.async_wait(net::posix::stream_descriptor::wait_read,
            [this](IoErrorCode error) {
                uint64_t count;
                while (::read(reserved_->event.native_handle(), &count, sizeof(count)) > 0) {}
                DrainReserved();
                if (reserved_->stopping) {
                    (void)reserved_->stopped.try_send(IoErrorCode{});
                    return;
                }
                if (error) common::FailRuntime("group-coordinator", "reserved return readiness failed");
                ArmReserved();
            });
    } catch (...) {
        reserved_->started.store(false, std::memory_order_release);
        throw;
    }
}

net::awaitable<void> GroupCoordinator::AsyncJoin() {
    co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
    if ((co_await net::this_coro::executor) != reactor_.get_executor()) {
        co_await net::co_spawn(reactor_, [this]() -> net::awaitable<void> {
            co_await mailbox_.AsyncJoinAccepted();
            DrainReserved();
        }, net::use_awaitable);
        co_return;
    }
    co_await mailbox_.AsyncJoinAccepted();
    DrainReserved();
}

net::awaitable<void> GroupCoordinator::Finalize() {
    co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
    auto finalize_on_owner = [this]() -> net::awaitable<void> {
        co_await net::this_coro::reset_cancellation_state(net::disable_cancellation());
        if (reserved_->joined) co_return;
        if (!mailbox_.IsClosed() || mailbox_.Outstanding() != 0)
            throw std::logic_error("finalizing coordinator before admission drained");
        reserved_->stopping = true;
        IoErrorCode error;
        if (reserved_->started.load(std::memory_order_relaxed)) {
            reserved_->event.cancel(error);
            co_await reserved_->stopped.async_receive(net::use_awaitable);
        }
        DrainReserved();
        reserved_->joined = true;
        services_.reset();
    };
    if ((co_await net::this_coro::executor) != reactor_.get_executor()) {
        co_await net::co_spawn(reactor_, finalize_on_owner(), net::use_awaitable);
        co_return;
    }
    co_await finalize_on_owner();
}

}  // namespace app
