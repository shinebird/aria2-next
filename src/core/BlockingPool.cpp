#include "core/BlockingPool.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <deque>
#include <exception>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/thread_pool.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>

namespace aria2_next::core
{
    namespace
    {
        using SyncClock = std::chrono::steady_clock;
        using Completion = boost::cobalt::completion_handler<std::exception_ptr>;

        constexpr std::size_t min_pool_threads = 2U;
        constexpr std::size_t max_pool_threads = 8U;
        constexpr long long sync_guard_us = 500LL;
        constexpr long long sync_slow_us = 16000LL;
        constexpr long long sync_quick_us = 8000LL;
        constexpr long long sync_period_us = 100000LL;
        constexpr std::size_t sync_recover_count = 8U;

        auto nowMicros() -> long long
        {
            return std::chrono::duration_cast<std::chrono::microseconds>(
                       SyncClock::now().time_since_epoch())
                .count();
        }

        struct Demand
        {
                std::atomic_size_t waiting_{0U};
        };

        struct Ticket
        {
                BlockingTask task_;
                Demand* demand_ = nullptr;

                Ticket(BlockingTask task, Demand* demand) noexcept
                    : task_(std::move(task)), demand_(demand)
                {
                    if (demand_)
                    {
                        demand_->waiting_.fetch_add(1U, std::memory_order_relaxed);
                    }
                }

                auto release() noexcept -> void
                {
                    if (auto* demand = std::exchange(demand_, nullptr))
                    {
                        demand->waiting_.fetch_sub(1U, std::memory_order_relaxed);
                    }
                }

                ~Ticket() { release(); }
        };

        struct SyncJob
        {
                BlockingTask task_;
                boost::cobalt::executor resume_;
                Completion complete_;
                std::atomic_llong running_{0LL};
                std::size_t slot_ = 0U;

                SyncJob(BlockingTask task, boost::cobalt::executor resume,
                        Completion complete) noexcept
                    : task_(std::move(task)), resume_(resume), complete_(std::move(complete))
                {
                }
        };

        // Each queued job borrows an open file. Cancellation must not detach the
        // awaiting coroutine, even while the job is waiting for a worker slot.
        class SyncQueue
        {
                using Job = std::shared_ptr<SyncJob>;
                using Executor = boost::asio::thread_pool::executor_type;

                Executor workers_;
                const std::size_t n_;
                Demand& demand_;
                std::mutex mutex_;
                std::deque<Job> pending_;
                std::vector<SyncJob*> slots_;
                std::size_t active_ = 0U;
                std::size_t fast_ = 0U;
                bool closing_ = false;
                long long until_ = 0LL;

                [[nodiscard]] auto capacity() const noexcept -> std::size_t
                {
                    const std::size_t safe = n_ - ((n_ + 3U) / 4U);
                    if (closing_ || active_ < safe)
                    {
                        return safe;
                    }
                    const auto now = nowMicros();
                    if (until_ > now)
                    {
                        return safe;
                    }
                    if (demand_.waiting_.load(std::memory_order_relaxed) != 0U || active_ + 1U < n_)
                    {
                        return n_ - 1U;
                    }
                    for (const auto* job : slots_)
                    {
                        if (!job)
                        {
                            continue;
                        }
                        const auto started = job->running_.load(std::memory_order_relaxed);
                        if (started != 0LL && now - started >= sync_guard_us)
                        {
                            return n_ - 1U;
                        }
                    }
                    return n_;
                }

                auto take() -> Job
                {
                    if (pending_.empty() || active_ >= n_ || active_ >= capacity())
                    {
                        return {};
                    }
                    auto job = std::move(pending_.front());
                    pending_.pop_front();
                    const auto slot = std::ranges::find(slots_, nullptr);
                    job->slot_ = static_cast<std::size_t>(slot - slots_.begin());
                    *slot = job.get();
                    ++active_;
                    return job;
                }

                static auto deliver(Job job, std::exception_ptr error) -> void
                {
                    auto resume = job->resume_;
                    boost::asio::post(
                        resume, [job = std::move(job), error = std::move(error)]() mutable -> void
                        { job->complete_(std::move(error)); });
                }

                auto handoff(SyncJob& job) -> Job
                {
                    const auto started = job.running_.load(std::memory_order_relaxed);
                    const auto now = nowMicros();
                    std::lock_guard lock(mutex_);
                    slots_[job.slot_] = nullptr;
                    --active_;
                    if (started != 0LL && now - started >= sync_slow_us)
                    {
                        until_ = now + sync_period_us;
                        fast_ = 0U;
                    }
                    else if (started != 0LL && now - started <= sync_quick_us)
                    {
                        if (++fast_ >= sync_recover_count)
                        {
                            until_ = 0LL;
                        }
                    }
                    else
                    {
                        fast_ = 0U;
                    }
                    return take();
                }

                auto dispatch(Job job) -> void
                {
                    while (job)
                    {
                        try
                        {
                            boost::asio::post(workers_,
                                              [this, job]() mutable -> void
                                              {
                                                  std::exception_ptr error;
                                                  job->running_.store(nowMicros(),
                                                                      std::memory_order_relaxed);
                                                  try
                                                  {
                                                      if (auto task = std::move(job->task_))
                                                      {
                                                          task();
                                                      }
                                                  }
                                                  catch (...)
                                                  {
                                                      error = std::current_exception();
                                                  }
                                                  // Re-post at the tail so ordinary work can run
                                                  // between syncs.
                                                  dispatch(handoff(*job));
                                                  deliver(std::move(job), std::move(error));
                                              });
                        }
                        catch (...)
                        {
                            auto next = handoff(*job);
                            deliver(std::move(job), std::current_exception());
                            job = std::move(next);
                            continue;
                        }
                        std::lock_guard lock(mutex_);
                        job = take();
                    }
                }

            public:
                SyncQueue(const Executor& workers, std::size_t worker_count, Demand& demand)
                    : workers_(workers), n_(worker_count), demand_(demand), slots_(worker_count)
                {
                }

                auto submit(Job job) -> void
                {
                    // Cover the gap between admission and the first post if stop races us.
                    auto guard = boost::asio::make_work_guard(workers_);
                    {
                        std::lock_guard lock(mutex_);
                        if (closing_)
                        {
                            throw std::runtime_error("File sync queue closed");
                        }
                        pending_.push_back(std::move(job));
                        job = take();
                    }
                    dispatch(std::move(job));
                }

                auto close() -> void
                {
                    std::lock_guard lock(mutex_);
                    closing_ = true;
                }
        };

        struct SyncDispatchOp final : boost::cobalt::op<std::exception_ptr>
        {
                SyncQueue* queue_;
                BlockingTask task_;

                SyncDispatchOp(SyncQueue& queue, BlockingTask task) noexcept
                    : queue_(&queue), task_(std::move(task))
                {
                }

                auto initiate(Completion complete) -> void override
                {
                    queue_->submit(std::make_shared<SyncJob>(
                        std::move(task_), boost::cobalt::this_thread::get_executor(),
                        std::move(complete)));
                }
        };

        struct PoolDispatchOp final : boost::cobalt::op<std::exception_ptr>
        {
                boost::asio::any_io_executor target_exec_;
                boost::cobalt::executor resume_exec_;
                BlockingTask task_;
                Demand* demand_;

                PoolDispatchOp(boost::asio::any_io_executor target_exec,
                               boost::cobalt::executor resume_exec, BlockingTask task,
                               Demand* demand) noexcept
                    : target_exec_(std::move(target_exec)), resume_exec_(resume_exec),
                      task_(std::move(task)), demand_(demand)
                {
                }

                auto initiate(Completion complete) -> void override
                {
                    auto shared_complete = std::make_shared<Completion>(std::move(complete));
                    auto shared_task = std::make_shared<Ticket>(std::move(task_), demand_);
                    const auto resume_exec = resume_exec_;

                    boost::asio::post(target_exec_,
                                      [shared_task = std::move(shared_task),
                                       shared_complete = std::move(shared_complete),
                                       resume_exec]() mutable -> void
                                      {
                                          std::exception_ptr captured;
                                          shared_task->release();
                                          try
                                          {
                                              if (shared_task->task_)
                                              {
                                                  shared_task->task_();
                                              }
                                          }
                                          catch (...)
                                          {
                                              captured = std::current_exception();
                                          }
                                          boost::asio::post(
                                              resume_exec,
                                              [shared_complete = std::move(shared_complete),
                                               captured = std::move(captured)]() mutable -> void
                                              { (*shared_complete)(std::move(captured)); });
                                      });
                }
        };
    } // namespace

    class SerialQueue
    {
        public:
            explicit SerialQueue(boost::asio::thread_pool::executor_type exec)
                : strand_(boost::asio::make_strand(exec))
            {
            }

            [[nodiscard]] auto executor() noexcept -> boost::asio::any_io_executor
            {
                return strand_;
            }

        private:
            boost::asio::strand<boost::asio::thread_pool::executor_type> strand_;
    };

    auto SerialQueueDeleter::operator()(SerialQueue* queue) const noexcept -> void { delete queue; }

    struct BlockingPool::Impl
    {
            explicit Impl(std::size_t threads) : pool_(threads)
            {
                if (threads > 1U)
                {
                    pressure_ = &demand_;
                    sync_ = std::make_unique<SyncQueue>(pool_.get_executor(), threads, demand_);
                }
            }

            Demand demand_;
            Demand* pressure_ = nullptr;
            boost::asio::thread_pool pool_;
            std::unique_ptr<SyncQueue> sync_;
    };

    BlockingPool::BlockingPool(std::size_t worker_count)
    {
        if (worker_count == 0U)
        {
            const auto hw = static_cast<std::size_t>(std::thread::hardware_concurrency());
            worker_count =
                std::clamp(hw == 0U ? min_pool_threads : hw, min_pool_threads, max_pool_threads);
        }
        impl_ = std::make_unique<Impl>(worker_count);
    }

    BlockingPool::~BlockingPool() { stop(); }

    auto BlockingPool::createSerialQueue() -> SerialQueuePtr
    {
        return SerialQueuePtr(new SerialQueue(impl_->pool_.get_executor()));
    }

    auto BlockingPool::asyncRun(BlockingTask task) -> boost::cobalt::task<void>
    {
        const auto resume_exec = boost::cobalt::this_thread::get_executor();
        co_await PoolDispatchOp{boost::asio::any_io_executor(impl_->pool_.get_executor()),
                                resume_exec, std::move(task), impl_->pressure_};
    }

    auto BlockingPool::asyncRunFileSync(BlockingTask task) -> boost::cobalt::task<void>
    {
        if (impl_->sync_)
        {
            co_await SyncDispatchOp{*impl_->sync_, std::move(task)};
        }
        else
        {
            co_await asyncRun(std::move(task));
        }
    }

    auto BlockingPool::asyncRunSerial(SerialQueue& queue, BlockingTask task)
        -> boost::cobalt::task<void>
    {
        const auto resume_exec = boost::cobalt::this_thread::get_executor();
        co_await PoolDispatchOp{queue.executor(), resume_exec, std::move(task), impl_->pressure_};
    }

    auto BlockingPool::asyncRunEager(BlockingTask task) -> boost::cobalt::promise<void>
    {
        const auto resume_exec = boost::cobalt::this_thread::get_executor();
        co_await PoolDispatchOp{boost::asio::any_io_executor(impl_->pool_.get_executor()),
                                resume_exec, std::move(task), impl_->pressure_};
    }

    auto BlockingPool::stop() noexcept -> void
    {
        if (impl_)
        {
            if (impl_->sync_)
            {
                impl_->sync_->close();
            }
            impl_->pool_.join();
        }
    }
} // namespace aria2_next::core
