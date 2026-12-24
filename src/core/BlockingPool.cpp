#include "core/BlockingPool.hpp"

#include <algorithm>
#include <cstddef>
#include <exception>
#include <memory>
#include <thread>
#include <utility>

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
        constexpr std::size_t min_pool_threads = 2U;
        constexpr std::size_t max_pool_threads = 8U;

        struct PoolDispatchOp final : boost::cobalt::op<std::exception_ptr>
        {
                boost::asio::any_io_executor target_exec_;
                boost::cobalt::executor resume_exec_;
                BlockingTask task_;

                PoolDispatchOp(boost::asio::any_io_executor target_exec,
                               boost::cobalt::executor resume_exec, BlockingTask task) noexcept
                    : target_exec_(std::move(target_exec)), resume_exec_(resume_exec),
                      task_(std::move(task))
                {
                }

                auto initiate(boost::cobalt::completion_handler<std::exception_ptr> complete)
                    -> void override
                {
                    auto shared_complete =
                        std::make_shared<boost::cobalt::completion_handler<std::exception_ptr>>(
                            std::move(complete));
                    auto shared_task = std::make_shared<BlockingTask>(std::move(task_));
                    const auto resume_exec = resume_exec_;

                    boost::asio::post(target_exec_,
                                      [shared_task = std::move(shared_task),
                                       shared_complete = std::move(shared_complete),
                                       resume_exec]() mutable -> void
                                      {
                                          std::exception_ptr captured;
                                          try
                                          {
                                              if (*shared_task)
                                              {
                                                  (*shared_task)();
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
            explicit Impl(std::size_t threads) : pool_(threads) {}

            boost::asio::thread_pool pool_;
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
                                resume_exec, std::move(task)};
    }

    auto BlockingPool::asyncRunSerial(SerialQueue& queue, BlockingTask task)
        -> boost::cobalt::task<void>
    {
        const auto resume_exec = boost::cobalt::this_thread::get_executor();
        co_await PoolDispatchOp{queue.executor(), resume_exec, std::move(task)};
    }

    auto BlockingPool::asyncRunEager(BlockingTask task) -> boost::cobalt::promise<void>
    {
        const auto resume_exec = boost::cobalt::this_thread::get_executor();
        co_await PoolDispatchOp{boost::asio::any_io_executor(impl_->pool_.get_executor()),
                                resume_exec, std::move(task)};
    }

    auto BlockingPool::stop() noexcept -> void
    {
        if (impl_)
        {
            impl_->pool_.join();
        }
    }
} // namespace aria2_next::core
