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
#include <optional>
#include <span>
#include <stdexcept>
#include <vector>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/scope/scope_exit.hpp>
#include <boost/system/error_code.hpp>

namespace aria2_next::segment
{
    namespace
    {
        constexpr std::size_t io_buffer_size = 256U * 1024U;
        constexpr std::chrono::seconds lowest_speed_window{5};

        struct DirectReadOp final : boost::cobalt::op<boost::system::error_code, std::size_t>
        {
                pro::proxy<RangeSourceFacade>* source_ = nullptr;
                std::span<std::byte> dest_;

                DirectReadOp(pro::proxy<RangeSourceFacade>& source,
                             std::span<std::byte> dest) noexcept
                    : source_(&source), dest_(dest)
                {
                }

                auto
                initiate(boost::cobalt::completion_handler<boost::system::error_code, std::size_t>
                             complete) -> void override
                {
                    (*source_)->startDirectRead(dest_,
                                                net::IoCompletionHandler(std::move(complete)));
                }
        };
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
        std::optional<boost::asio::steady_timer> rate_timer;
        const bool check_low_speed = ctx.options_.lowest_speed_limit_ > 0U;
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
                const bool can_borrow = direct || ctx.allow_lane_borrow_;
                const bool borrowed = can_borrow && lane.borrow(*ctx.disk_cache_, cursor);
                if (!borrowed && io_buf.empty())
                    io_buf.resize(io_buffer_size);
                const auto protocol_bucket = source->protocolBucket();
                auto speed_window_start = check_low_speed ? std::chrono::steady_clock::now()
                                                          : std::chrono::steady_clock::time_point{};
                std::uint64_t speed_window_bytes = 0U;

                while (cursor < seg_end && !stopping())
                {
                    constexpr std::uint64_t large_chunk_min_rate = 32ULL * 1024ULL * 1024ULL;
                    const bool measure = gate && gate->measuring();
                    const bool need_eta_now = ctx.scheduler_->etaTailSplitEnabled();
                    const auto eff_limit = ctx.rate_limiter_ == nullptr
                                               ? 0ULL
                                               : ctx.rate_limiter_->effectiveDownloadLimit(
                                                     protocol_bucket, ctx.task_download_bucket_);
                    const bool unlimited = (eff_limit == 0ULL);
                    const bool sample_after_read =
                        measure || (unlimited && (need_eta_now || check_low_speed));
                    const bool bulk_eligible = borrowed &&
                                               (unlimited || eff_limit >= large_chunk_min_rate) &&
                                               !check_low_speed && !measure;
                    // Keep HTTP/1.1 conns=1 at 256 KiB (direct_n > 0); let H2/H3 (direct_n == 0)
                    // use 1 MiB direct_out_ so large bursts stay inside the borrowed cache lane.
                    const bool h1_direct_cap = bulk_eligible && !ctx.allow_large_direct_read_ &&
                                               source->clampDirectRead(1U) > 0U;
                    const auto cap =
                        (bulk_eligible && !h1_direct_cap) ? 1024UZ * 1024UZ : io_buffer_size;
                    const std::size_t want =
                        static_cast<std::size_t>(std::min<std::uint64_t>(cap, seg_end - cursor));
                    auto dest = borrowed ? lane.writable(want) : std::span(io_buf).first(want);
                    const auto before = measure ? HttpSegmentGate::Clock::now()
                                                : HttpSegmentGate::Clock::time_point{};
                    std::size_t got = 0U;
                    const std::size_t direct_n = source->clampDirectRead(dest.size());
                    if (direct_n > 0U)
                    {
                        const auto [ec, n] = co_await boost::cobalt::as_tuple(
                            DirectReadOp{source, dest.first(direct_n)});
                        got = source->finishDirectRead(ec, n, direct_n);
                    }
                    else
                    {
                        got = co_await source->readChunk(dest);
                    }
                    std::chrono::steady_clock::time_point now{};
                    if (got > 0U && sample_after_read)
                        now = std::chrono::steady_clock::now();
                    if (measure && got)
                        gate->recordRead(ctx.slot_, now - before, got);
                    if (got == 0U)
                    {
                        break;
                    }

                    const std::size_t write_len =
                        static_cast<std::size_t>(std::min<std::uint64_t>(got, seg_end - cursor));
                    if (write_len > 0U)
                    {
                        if (!unlimited)
                        {
                            const auto wait_ns = ctx.rate_limiter_->reserveDownload(
                                protocol_bucket, ctx.task_download_bucket_, write_len);
                            if (wait_ns > std::chrono::nanoseconds::zero())
                            {
                                if (!rate_timer)
                                    rate_timer.emplace(boost::cobalt::this_thread::get_executor());
                                rate_timer->expires_after(wait_ns);
                                co_await rate_timer->async_wait(boost::cobalt::use_op);
                            }
                            if (need_eta_now || check_low_speed)
                                now = std::chrono::steady_clock::now();
                        }

                        if (borrowed)
                        {
                            if (!lane.tryCommit(cursor, write_len))
                                co_await lane.commit(cursor, write_len);
                        }
                        else
                        {
                            co_await ctx.disk_cache_->write(cursor, dest.first(write_len));
                        }

                        cursor += write_len;
                        seg_end = ctx.scheduler_->reportProgress(seg_id, write_len, now);
                        if (measure || ctx.live_bytes_counter_ != nullptr)
                        {
                            const auto completed = ctx.scheduler_->completedBytes();
                            if (measure)
                                gate->progress(completed);
                            if (ctx.live_bytes_counter_ != nullptr)
                                ctx.live_bytes_counter_->store(completed,
                                                               std::memory_order_relaxed);
                        }
                    }

                    if (check_low_speed)
                    {
                        speed_window_bytes += write_len;
                        const auto elapsed = now - speed_window_start;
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
                            speed_window_start = now;
                            speed_window_bytes = 0U;
                        }
                    }
                }

                lane.release();
                if (cursor >= seg_end)
                {
                    if (!stopping())
                    {
                        try
                        {
                            co_await source->finishClean();
                        }
                        catch (...)
                        {
                        }
                    }
                    source->close();
                    ctx.scheduler_->finishSegment(seg_id);
                    consecutive_errors = 0U;
                    succeeded = true;
                }
                else
                {
                    source->close();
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
