#include "segment/SegmentWorker.hpp"
#include "segment/HttpSegmentGate.hpp"
#include "segment/UriSelector.hpp"
#include "util/Compiler.hpp"
#include "util/Log.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <format>
#include <span>
#include <stdexcept>
#include <vector>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/scope/scope_exit.hpp>

namespace aria2_next::segment
{
    namespace
    {
        constexpr std::size_t io_buffer_size = 256U * 1024U;
        constexpr std::chrono::seconds lowest_speed_window{5};
    } // namespace

    auto runSegmentWorker(pro::proxy<RangeSourceFacade> source, WorkerContext ctx)
        -> boost::cobalt::promise<void>
    {
        auto* gate = ctx.gate_;
        if (gate && !(co_await gate->enter(ctx.slot_)))
            co_return;
        const boost::scope::scope_exit leave(
            [gate, slot = ctx.slot_]() noexcept
            {
                if (gate)
                    gate->leave(slot);
            });
        std::vector<std::byte> io_buf;
        std::uint32_t consecutive_errors = 0U;

        auto stopping = [&]
        {
            return (ctx.task_stopping_ && *ctx.task_stopping_) ||
                   ctx.stop_flag_->load(std::memory_order_relaxed);
        };
        while (!stopping())
        {
            const auto seg_opt = ctx.scheduler_->claimSegment();
            if (!seg_opt.has_value())
            {
                co_return;
            }

            const std::uint64_t seg_id = seg_opt->id_;
            std::uint64_t cursor = seg_opt->start_;
            std::uint64_t seg_end = seg_opt->end_;
            storage::WriteDiskCache::Lane lane;
            bool succeeded = false;
            bool need_retry_wait = false;

            try
            {
                const std::uint64_t end_inclusive = seg_end - 1U;
                const bool partial_ok = co_await source->openRange(cursor, end_inclusive);
                if (!partial_ok && cursor > 0U)
                {
                    throw std::runtime_error(
                        "Server did not honor HTTP Range request (expected 206)");
                }

                const bool direct = ctx.direct_read_ && *ctx.direct_read_;
                if (gate)
                {
                    if (!direct)
                        gate->bypass();
                    gate->begin();
                }
                const bool borrowed = direct && lane.borrow(*ctx.disk_cache_, cursor);
                if (!borrowed && io_buf.empty())
                    io_buf.resize(io_buffer_size);
                const auto cap = borrowed ? 256UZ * 1024 : io_buffer_size;
                auto speed_window_start = std::chrono::steady_clock::now();
                std::uint64_t speed_window_bytes = 0U;

                while (cursor < seg_end && !stopping())
                {
                    const std::size_t want =
                        static_cast<std::size_t>(std::min<std::uint64_t>(cap, seg_end - cursor));
                    auto dest = borrowed ? lane.writable(want) : std::span(io_buf).first(want);
                    const bool measure = gate && gate->measuring();
                    const auto before = measure ? HttpSegmentGate::Clock::now()
                                                : HttpSegmentGate::Clock::time_point{};
                    const std::size_t got = co_await source->readChunk(dest);
                    if (measure && got)
                        gate->recordRead(ctx.slot_, HttpSegmentGate::Clock::now() - before, got);
                    if (got == 0U)
                    {
                        break;
                    }

                    const std::size_t write_len =
                        static_cast<std::size_t>(std::min<std::uint64_t>(got, seg_end - cursor));
                    if (write_len > 0U)
                    {
                        if (ctx.rate_limiter_ != nullptr)
                        {
                            co_await ctx.rate_limiter_->acquireDownload(
                                source->protocolBucket(), ctx.task_download_bucket_, write_len);
                        }

                        if (borrowed)
                            co_await lane.commit(cursor, write_len);
                        else
                            co_await ctx.disk_cache_->write(cursor, dest.first(write_len));

                        cursor += write_len;
                        seg_end = ctx.scheduler_->reportProgress(seg_id, write_len);
                        if (measure)
                            gate->progress(ctx.scheduler_->completedBytes());
                        if (ctx.live_bytes_counter_ != nullptr)
                        {
                            ctx.live_bytes_counter_->store(ctx.scheduler_->completedBytes(),
                                                           std::memory_order_relaxed);
                        }
                    }

                    if (ctx.options_.lowest_speed_limit_ > 0U)
                    {
                        speed_window_bytes += write_len;
                        const auto elapsed = std::chrono::steady_clock::now() - speed_window_start;
                        if (elapsed >= lowest_speed_window)
                        {
                            const double secs = std::chrono::duration<double>(elapsed).count();
                            const auto bps = static_cast<std::uint64_t>(
                                static_cast<double>(speed_window_bytes) / secs);
                            if (bps < ctx.options_.lowest_speed_limit_)
                            {
                                auto msg = [&]() NO_INLINE
                                {
                                    return std::format(
                                        "Speed {} B/s fell below lowest-speed-limit {} B/s", bps,
                                        ctx.options_.lowest_speed_limit_);
                                }();
                                throw std::runtime_error(msg);
                            }
                            speed_window_start = std::chrono::steady_clock::now();
                            speed_window_bytes = 0U;
                        }
                    }
                }

                lane.release();
                source->close();
                if (cursor >= seg_end)
                {
                    ctx.scheduler_->finishSegment(seg_id);
                    consecutive_errors = 0U;
                    succeeded = true;
                }
            }
            catch (const NoAvailableUriError&)
            {
                lane.release();
                source->close();
                ctx.scheduler_->releaseSegment(seg_id);
                throw;
            }
            catch (const std::exception& ex)
            {
                lane.release();
                source->close();
                ctx.scheduler_->releaseSegment(seg_id);
                ++consecutive_errors;
                A2_LOG_WARN("Segment {} attempt {} failed: {}", seg_id, consecutive_errors,
                            ex.what());

                if (stopping())
                {
                    co_return;
                }
                if (ctx.options_.max_tries_ > 0U && consecutive_errors >= ctx.options_.max_tries_)
                {
                    throw;
                }
                need_retry_wait = true;
            }

            if (need_retry_wait)
            {
                if (ctx.options_.retry_wait_sec_ > 0U)
                {
                    boost::asio::steady_timer timer(
                        boost::cobalt::this_thread::get_executor(),
                        std::chrono::seconds(ctx.options_.retry_wait_sec_));
                    co_await timer.async_wait(boost::cobalt::use_op);
                }
                continue;
            }

            if (!succeeded)
            {
                ctx.scheduler_->releaseSegment(seg_id);
                if (stopping())
                {
                    co_return;
                }
                ++consecutive_errors;
                if (ctx.options_.max_tries_ > 0U && consecutive_errors >= ctx.options_.max_tries_)
                {
                    throw std::runtime_error("Segment ended prematurely after max retries");
                }
            }
        }
    }
} // namespace aria2_next::segment
