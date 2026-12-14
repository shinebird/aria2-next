#include "core/DownloadIoPool.hpp"
#include "pal/Platform.hpp"

#include <algorithm>
#include <thread>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/cobalt/this_thread.hpp>

#ifdef _OPENMP
    #include <omp.h>
#endif

namespace aria2_next::core
{
    namespace
    {
        // Auto-parallelized dependencies (e.g. OpenSSL ML-KEM) can otherwise start
        // a full OpenMP team per I/O thread. Only change the calling thread's default.
        auto configureIoThread() -> int
        {
#ifdef _OPENMP
            if (!pal::getEnvUtf8("OMP_NUM_THREADS"))
            {
                const int previous = omp_get_max_threads();
                omp_set_num_threads(1);
                return previous;
            }
#endif
            return 0;
        }
    } // namespace

    struct DownloadIoPool::Worker
    {
            boost::asio::io_context context_{1};
            boost::asio::executor_work_guard<boost::asio::io_context::executor_type> guard_{
                context_.get_executor()};
            std::jthread thread_{
                [this]
                {
                    configureIoThread();
                    boost::cobalt::this_thread::set_executor(context_.get_executor());
                    context_.run();
                }};
            ~Worker() { guard_.reset(); }
    };
    DownloadIoPool::DownloadIoPool(std::size_t requested, std::size_t task_limit)
        : limit_(requested ? requested
                           : std::min<std::size_t>(
                                 task_limit, std::max(1U, std::thread::hardware_concurrency())))
    {
        while (requested > active_.size())
        {
            addWorker();
        }
        previous_omp_threads_ = configureIoThread();
    }
    DownloadIoPool::~DownloadIoPool()
    {
#ifdef _OPENMP
        if (previous_omp_threads_ > 0)
        {
            omp_set_num_threads(previous_omp_threads_);
        }
#endif
    }
    void DownloadIoPool::addWorker()
    {
        workers_.push_back(std::make_unique<Worker>());
        active_.push_back(0);
    }
    std::size_t DownloadIoPool::acquire()
    {
        auto index = static_cast<std::size_t>(std::min_element(active_.begin(), active_.end()) -
                                              active_.begin());
        if (active_[index] && active_.size() < limit_)
        {
            index = active_.size();
            addWorker();
        }
        ++active_[index];
        return index;
    }
    void DownloadIoPool::release(std::size_t index) { --active_[index]; }
    boost::cobalt::executor DownloadIoPool::executor(std::size_t index) const
    {
        if (index == 0)
            return boost::cobalt::this_thread::get_executor();
        return workers_[index - 1]->context_.get_executor();
    }
} // namespace aria2_next::core
