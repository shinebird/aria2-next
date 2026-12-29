#include "core/RateLimiter.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/this_thread.hpp>

namespace aria2_next::core
{
    namespace
    {
        constexpr double burst_window_seconds = 0.25;
        constexpr double min_burst_bytes = 16384.0;
    } // namespace

    TokenBucket::TokenBucket(std::uint64_t bytes_per_sec) noexcept
        : last_refill_(std::chrono::steady_clock::now())
    {
        setRate(bytes_per_sec);
    }

    auto TokenBucket::setRate(std::uint64_t bytes_per_sec) noexcept -> void
    {
        const auto previous = rate();
        if (previous == bytes_per_sec)
            return;
        const auto now = std::chrono::steady_clock::now();
        const auto elapsed = std::chrono::duration<double>(now - last_refill_).count();
        const auto balance =
            std::min(burst_cap_, tokens_ + elapsed * static_cast<double>(previous));
        const auto rate_d = static_cast<double>(bytes_per_sec);
        burst_cap_ =
            bytes_per_sec == 0U ? 0.0 : std::max(min_burst_bytes, rate_d * burst_window_seconds);
        // Changing the split must neither mint a fresh burst nor forgive outstanding debt.
        tokens_ = previous && bytes_per_sec ? std::min(balance, burst_cap_) : burst_cap_;
        last_refill_ = now;
        bytes_per_sec_.store(bytes_per_sec, std::memory_order_relaxed);
    }

    auto TokenBucket::rate() const noexcept -> std::uint64_t
    {
        return bytes_per_sec_.load(std::memory_order_relaxed);
    }

    auto TokenBucket::unlimited() const noexcept -> bool
    {
        return bytes_per_sec_.load(std::memory_order_relaxed) == 0U;
    }

    auto TokenBucket::availableIn(std::size_t bytes) const noexcept -> std::chrono::nanoseconds
    {
        if (unlimited())
            return {};
        const auto rate_d = static_cast<double>(rate());
        const auto elapsed =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - last_refill_).count();
        const auto missing = static_cast<double>(bytes) - (tokens_ + elapsed * rate_d);
        return std::chrono::ceil<std::chrono::nanoseconds>(
            std::chrono::duration<double>(std::max(0.0, missing) / rate_d));
    }

    auto TokenBucket::reserve(std::size_t bytes) noexcept -> std::chrono::nanoseconds
    {
        if (rate() == 0U || bytes == 0U)
        {
            return std::chrono::nanoseconds::zero();
        }
        return reserve(bytes, std::chrono::steady_clock::now());
    }

    auto TokenBucket::reserve(std::size_t bytes, std::chrono::steady_clock::time_point now) noexcept
        -> std::chrono::nanoseconds
    {
        const auto bps = rate();
        if (bps == 0U || bytes == 0U)
        {
            return std::chrono::nanoseconds::zero();
        }

        const double elapsed_sec = std::chrono::duration<double>(now - last_refill_).count();
        last_refill_ = now;

        const auto rate_d = static_cast<double>(bps);
        tokens_ = std::min(burst_cap_, tokens_ + (elapsed_sec * rate_d));
        tokens_ -= static_cast<double>(bytes);

        if (tokens_ >= 0.0)
        {
            return std::chrono::nanoseconds::zero();
        }

        const double deficit_sec = (-tokens_) / rate_d;
        return std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::duration<double>(deficit_sec));
    }

    auto RateLimiter::setGlobalDownloadLimit(std::uint64_t bytes_per_sec) noexcept -> void
    {
        std::lock_guard lock(reservation_mutex_);
        global_download_.setRate(bytes_per_sec);
    }

    auto RateLimiter::setGlobalUploadLimit(std::uint64_t bytes_per_sec) noexcept -> void
    {
        std::lock_guard lock(reservation_mutex_);
        global_upload_.setRate(bytes_per_sec);
    }

    auto RateLimiter::setProtocolDownloadLimit(ProtocolBucket proto,
                                               std::uint64_t bytes_per_sec) noexcept -> void
    {
        std::lock_guard lock(reservation_mutex_);
        protocolDownloadBucket(proto).setRate(bytes_per_sec);
    }

    auto RateLimiter::setProtocolUploadLimit(ProtocolBucket proto,
                                             std::uint64_t bytes_per_sec) noexcept -> void
    {
        std::lock_guard lock(reservation_mutex_);
        protocolUploadBucket(proto).setRate(bytes_per_sec);
    }

    auto RateLimiter::createTaskDownloadBucket(std::uint64_t bytes_per_sec)
        -> std::shared_ptr<TokenBucket>
    {
        return std::make_shared<TokenBucket>(bytes_per_sec);
    }

    auto RateLimiter::createTaskUploadBucket(std::uint64_t bytes_per_sec)
        -> std::shared_ptr<TokenBucket>
    {
        return std::make_shared<TokenBucket>(bytes_per_sec);
    }

    auto RateLimiter::effectiveDownloadLimit(
        ProtocolBucket proto, const std::shared_ptr<TokenBucket>& task_bucket) const noexcept
        -> std::uint64_t
    {
        std::uint64_t lim = global_download_.rate();
        const auto fold = [&](std::uint64_t v) noexcept
        {
            if (v > 0U && (lim == 0U || v < lim))
            {
                lim = v;
            }
        };
        fold(const_cast<RateLimiter*>(this)->protocolDownloadBucket(proto).rate());
        if (task_bucket)
        {
            fold(task_bucket->rate());
        }
        return lim;
    }

    auto
    RateLimiter::isDownloadUnlimited(ProtocolBucket proto,
                                     const std::shared_ptr<TokenBucket>& task_bucket) const noexcept
        -> bool
    {
        return effectiveDownloadLimit(proto, task_bucket) == 0U;
    }

    auto RateLimiter::reserveDownload(ProtocolBucket proto,
                                      const std::shared_ptr<TokenBucket>& task_bucket,
                                      std::size_t bytes) noexcept -> std::chrono::nanoseconds
    {
        auto& proto_bucket = protocolDownloadBucket(proto);
        const bool global_unlimited = global_download_.unlimited();
        const bool proto_unlimited = proto_bucket.unlimited();
        const bool task_unlimited = !task_bucket || task_bucket->unlimited();
        if (bytes == 0U || (global_unlimited && proto_unlimited && task_unlimited))
        {
            return std::chrono::nanoseconds::zero();
        }

        const auto now = std::chrono::steady_clock::now();
        auto wait_ns = std::chrono::nanoseconds::zero();
        if (!global_unlimited || !proto_unlimited)
        {
            std::lock_guard lock(reservation_mutex_);
            wait_ns =
                std::max(global_download_.reserve(bytes, now), proto_bucket.reserve(bytes, now));
        }
        if (!task_unlimited)
        {
            wait_ns = std::max(wait_ns, task_bucket->reserve(bytes, now));
        }
        return wait_ns;
    }

    auto RateLimiter::reserveUpload(ProtocolBucket proto,
                                    const std::shared_ptr<TokenBucket>& task_bucket,
                                    std::size_t bytes) noexcept -> std::chrono::nanoseconds
    {
        auto& proto_bucket = protocolUploadBucket(proto);
        const bool global_unlimited = global_upload_.unlimited();
        const bool proto_unlimited = proto_bucket.unlimited();
        const bool task_unlimited = !task_bucket || task_bucket->unlimited();
        if (bytes == 0U || (global_unlimited && proto_unlimited && task_unlimited))
        {
            return std::chrono::nanoseconds::zero();
        }

        const auto now = std::chrono::steady_clock::now();
        auto wait_ns = std::chrono::nanoseconds::zero();
        if (!global_unlimited || !proto_unlimited)
        {
            std::lock_guard lock(reservation_mutex_);
            wait_ns =
                std::max(global_upload_.reserve(bytes, now), proto_bucket.reserve(bytes, now));
        }
        if (!task_unlimited)
        {
            wait_ns = std::max(wait_ns, task_bucket->reserve(bytes, now));
        }
        return wait_ns;
    }

    auto RateLimiter::acquireDownload(ProtocolBucket proto,
                                      const std::shared_ptr<TokenBucket>& task_bucket,
                                      std::size_t bytes) -> boost::cobalt::promise<void>
    {
        const auto wait_ns = reserveDownload(proto, task_bucket, bytes);
        if (wait_ns <= std::chrono::nanoseconds::zero())
        {
            co_return;
        }
        boost::asio::steady_timer timer(boost::cobalt::this_thread::get_executor(), wait_ns);
        co_await timer.async_wait(boost::cobalt::use_op);
    }

    auto RateLimiter::acquireUpload(ProtocolBucket proto,
                                    const std::shared_ptr<TokenBucket>& task_bucket,
                                    std::size_t bytes) -> boost::cobalt::promise<void>
    {
        const auto wait_ns = reserveUpload(proto, task_bucket, bytes);
        if (wait_ns <= std::chrono::nanoseconds::zero())
        {
            co_return;
        }
        boost::asio::steady_timer timer(boost::cobalt::this_thread::get_executor(), wait_ns);
        co_await timer.async_wait(boost::cobalt::use_op);
    }

    auto RateLimiter::protocolDownloadBucket(ProtocolBucket proto) noexcept -> TokenBucket&
    {
        switch (proto)
        {
        case ProtocolBucket::http:
            return http_download_;
        case ProtocolBucket::ftp:
            return ftp_download_;
        case ProtocolBucket::bt:
            return bt_download_;
        }
        return http_download_;
    }

    auto RateLimiter::protocolUploadBucket(ProtocolBucket proto) noexcept -> TokenBucket&
    {
        switch (proto)
        {
        case ProtocolBucket::http:
            return http_upload_;
        case ProtocolBucket::ftp:
            return ftp_upload_;
        case ProtocolBucket::bt:
            return bt_upload_;
        }
        return http_upload_;
    }
} // namespace aria2_next::core
