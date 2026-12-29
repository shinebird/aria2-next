#pragma once

#include "core/RateLimiter.hpp"
#include "segment/RangeSourceFacade.hpp"
#include "segment/SegmentScheduler.hpp"
#include "storage/WriteDiskCache.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>

#include <boost/cobalt/promise.hpp>

#include <proxy/proxy.h>

namespace aria2_next::segment
{
    class HttpSegmentGate;

    struct WorkerOptions
    {
            std::uint32_t max_tries_ = 5U;
            std::uint32_t retry_wait_sec_ = 0U;
            std::uint64_t lowest_speed_limit_ = 0U;
            core::ProtocolBucket protocol_bucket_ = core::ProtocolBucket::http;
    };

    struct WorkerContext
    {
            SegmentScheduler* scheduler_ = nullptr;
            storage::WriteDiskCache* disk_cache_ = nullptr;
            core::RateLimiter* rate_limiter_ = nullptr;
            std::shared_ptr<core::TokenBucket> task_download_bucket_;
            std::atomic<bool>* stop_flag_ = nullptr;
            std::atomic<std::uint64_t>* live_bytes_counter_ = nullptr;
            const bool* task_stopping_ = nullptr;
            WorkerOptions options_;
            HttpSegmentGate* gate_ = nullptr;
            std::size_t slot_ = 0;
            // Set by openRange for this worker, including on retries.
            const bool* direct_read_ = nullptr;
            bool allow_large_direct_read_ = false;
            bool allow_lane_borrow_ = false;
    };

    // Shared non-template coroutine worker loop driven by any Proxy RangeSourceFacade.
    auto runSegmentWorker(pro::proxy<RangeSourceFacade> source, WorkerContext ctx)
        -> boost::cobalt::promise<void>;
} // namespace aria2_next::segment
