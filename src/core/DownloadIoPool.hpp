#pragma once
#include <cstddef>
#include <memory>
#include <vector>

#include <boost/cobalt/config.hpp>

namespace aria2_next::core
{
    class DownloadIoPool
    {
        public:
            DownloadIoPool(std::size_t requested, std::size_t task_limit);
            ~DownloadIoPool();
            std::size_t acquire();
            void release(std::size_t index);
            boost::cobalt::executor executor(std::size_t index) const;

        private:
            struct Worker;
            void addWorker();
            std::vector<std::unique_ptr<Worker>> workers_;
            std::vector<std::size_t> active_{0};
            std::size_t limit_;
            int previous_omp_threads_ = 0;
    };
} // namespace aria2_next::core
