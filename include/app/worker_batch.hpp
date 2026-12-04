#pragma once

#include "common/asio_types.hpp"
#include "common/error.hpp"

#include <asio/async_result.hpp>
#include <asio/bind_cancellation_slot.hpp>
#include <asio/cancellation_signal.hpp>
#include <asio/co_spawn.hpp>
#include <asio/this_coro.hpp>
#include <asio/use_awaitable.hpp>

#include <cstddef>
#include <exception>
#include <memory>
#include <type_traits>
#include <utility>
#include <vector>

// 控制面逐 Worker 批量投递的唯一入口。`stopping` 由控制面执行器独占写入，
// 调用方保证它的寿命覆盖整个批量操作；停机请求之后不再开始新的 Worker 变更。

namespace app {

template <typename Handler>
struct BatchState {
    BatchState(Handler handler, size_t task_count)
        : completion(std::move(handler)), remaining(task_count + 1) {}

    void RecordFailure(std::exception_ptr error) {
        if (!error) return;
        const bool cancelled = common::IsOperationCancelled(error);
        if (!failure || (failure_is_cancellation && !cancelled)) {
            failure = std::move(error);
            failure_is_cancellation = cancelled;
        }
    }

    void Finish(std::exception_ptr error = {}) {
        RecordFailure(std::move(error));
        if (--remaining == 0) std::move(completion)(failure);
    }

    Handler completion;
    size_t remaining;
    std::exception_ptr failure;
    bool failure_is_cancellation = false;
};

// The initiation and every completion callback run on `executor`, the one this
// awaitable is spawned on. Acquire the join continuation before launching any
// child, so completion never depends on allocating a separate wait operation
// after children have started.
inline net::awaitable<void> RunBatchOnExecutor(
    net::any_io_executor executor, std::vector<net::awaitable<void>> tasks) {
    auto token = net::use_awaitable;
    return net::async_initiate<decltype(token), void(std::exception_ptr)>(
        [executor = std::move(executor), tasks = std::move(tasks)](auto handler) mutable {
            static_assert(std::is_nothrow_move_constructible_v<decltype(handler)>);
            std::shared_ptr<BatchState<decltype(handler)>> state;
            try {
                state = std::make_shared<BatchState<decltype(handler)>>(
                    std::move(handler), tasks.size());
            } catch (...) {
                tasks.clear();
                std::move(handler)(std::current_exception());
                return;
            }
            size_t launched = 0;
            try {
                for (auto& task : tasks) {
                    net::co_spawn(executor, std::move(task),
                        [state](std::exception_ptr error) { state->Finish(std::move(error)); });
                    ++launched;
                }
            } catch (...) {
                state->RecordFailure(std::current_exception());
                state->remaining -= tasks.size() - launched;
            }
            // Destroy unstarted frames before releasing the launch sentinel.
            // Even immediate child completion cannot resume the caller sooner.
            tasks.clear();
            state->Finish();
        }, token);
}

// Starts every task on the supplied single-threaded executor and resumes only
// after all tasks finish. The first non-cancellation failure takes precedence
// over child cancellation. Caller cancellation is deferred until all started
// tasks finish; it cannot detach tasks that borrow the caller's state.
inline net::awaitable<void> RunAwaitableBatch(
    net::any_io_executor executor,
    std::vector<net::awaitable<void>> tasks) {
    if (tasks.empty()) co_return;

    // Cancellation must not detach children from a caller whose state they may
    // borrow. Join on an independent coroutine, then report deferred cancellation.
    co_await net::co_spawn(executor, RunBatchOnExecutor(executor, std::move(tasks)),
        net::bind_cancellation_slot(net::cancellation_slot{}, net::use_awaitable));
    const auto cancellation = co_await net::this_coro::cancellation_state;
    if (cancellation.cancelled() != net::cancellation_type::none) {
        throw IoSystemError(net::error::operation_aborted);
    }
}

inline void ThrowIfStopping(const bool& stopping) {
    if (stopping) throw IoSystemError(net::error::operation_aborted);
}

template <typename Operation>
struct AwaitableValue;

template <typename T>
struct AwaitableValue<net::awaitable<T>> {
    using type = T;
};

// 每个 Worker 一次投递：工厂返回的 awaitable（PostCall / PostTask）惰性启动，
// 先检查 stopping 再进入 Worker 邮箱；未启动的投递随帧丢弃，不占用邮箱槽位。
template <typename WorkerRange, typename OperationFactory>
using OperationValue = typename AwaitableValue<std::invoke_result_t<
    OperationFactory&, decltype(*std::declval<WorkerRange&>()[size_t{}]), size_t>>::type;

template <typename T>
using BatchResult = std::conditional_t<std::is_void_v<T>, void, std::vector<T>>;

inline net::awaitable<void> AwaitUnlessStopping(
    const bool* stopping, net::awaitable<void> operation) {
    ThrowIfStopping(*stopping);
    co_await std::move(operation);
}

template <typename T>
net::awaitable<void> AwaitUnlessStopping(
    const bool* stopping, net::awaitable<T> operation, T* result) {
    ThrowIfStopping(*stopping);
    *result = co_await std::move(operation);
}

// 对每个 Worker 并发投递 `make_operation(worker, index)`，并在全部已启动的子任务
// 结束后才返回（首个非取消失败优先上报）。非 void 结果按 Worker 下标收集，
// 结果在 `executor` 上写入，不跨线程共享。
template <typename WorkerRange, typename OperationFactory,
          typename T = OperationValue<WorkerRange, OperationFactory>>
[[nodiscard]] net::awaitable<BatchResult<T>> PostToEachWorker(
    net::any_io_executor executor,
    WorkerRange& workers,
    const bool& stopping,
    OperationFactory make_operation) {
    ThrowIfStopping(stopping);
    std::vector<net::awaitable<void>> tasks;
    tasks.reserve(workers.size());
    if constexpr (std::is_void_v<T>) {
        for (size_t i = 0; i < workers.size(); ++i) {
            tasks.push_back(AwaitUnlessStopping(
                &stopping, make_operation(*workers[i], i)));
        }
        co_await RunAwaitableBatch(std::move(executor), std::move(tasks));
    } else {
        std::vector<T> results(workers.size());
        for (size_t i = 0; i < workers.size(); ++i) {
            tasks.push_back(AwaitUnlessStopping(
                &stopping, make_operation(*workers[i], i), &results[i]));
        }
        co_await RunAwaitableBatch(std::move(executor), std::move(tasks));
        co_return results;
    }
}

}  // namespace app
