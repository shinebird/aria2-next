#pragma once

#include <cstddef>
#include <memory>

#include <boost/asio/any_completion_handler.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/task.hpp>

namespace aria2_next::core
{
    class SerialQueue;

    struct SerialQueueDeleter
    {
            auto operator()(SerialQueue* queue) const noexcept -> void;
    };

    using SerialQueuePtr = std::unique_ptr<SerialQueue, SerialQueueDeleter>;
    using BlockingTask = boost::asio::any_completion_handler<void()>;

    class BlockingPool
    {
        public:
            explicit BlockingPool(std::size_t worker_count = 0U);
            ~BlockingPool();

            BlockingPool(const BlockingPool&) = delete;
            auto operator=(const BlockingPool&) -> BlockingPool& = delete;

            [[nodiscard]] auto createSerialQueue() -> SerialQueuePtr;

            auto asyncRun(BlockingTask task) -> boost::cobalt::task<void>;
            // Keeps slow file syncs from occupying every blocking worker.
            auto asyncRunFileSync(BlockingTask task) -> boost::cobalt::task<void>;
            auto asyncRunSerial(SerialQueue& queue, BlockingTask task) -> boost::cobalt::task<void>;
            auto asyncRunEager(BlockingTask task) -> boost::cobalt::promise<void>;

            auto stop() noexcept -> void;

        private:
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::core
