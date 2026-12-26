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

        auto waitFor(std::chrono::nanoseconds delay) -> boost::cobalt::promise<void>
        {
            if (delay <= std::chrono::nanoseconds::zero())
            {
                co_return;
            }
            boost::asio::steady_timer timer(boost::cobalt::this_thread::get_executor(), delay);
            co_await timer.async_wait(boost::cobalt::use_op);
        }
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
        bytes_per_sec_ = bytes_per_sec;
    }

    auto TokenBucket::rate() const noexcept -> std::uint64_t { return bytes_per_sec_; }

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
        if (bytes_per_sec_ == 0U || bytes == 0U)
        {
            return std::chrono::nanoseconds::zero();
        }

        const auto now = std::chrono::steady_clock::now();
        const double elapsed_sec = std::chrono::duration<double>(now - last_refill_).count();
        last_refill_ = now;

        const auto rate_d = static_cast<double>(bytes_per_sec_);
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

    auto
    RateLimiter::isDownloadUnlimited(ProtocolBucket proto,
                                     const std::shared_ptr<TokenBucket>& task_bucket) const noexcept
        -> bool
    {
        const auto& proto_bucket = const_cast<RateLimiter*>(this)->protocolDownloadBucket(proto);
        return global_download_.unlimited() && proto_bucket.unlimited() &&
               (!task_bucket || task_bucket->unlimited());
    }

    auto RateLimiter::acquireDownload(ProtocolBucket proto,
                                      const std::shared_ptr<TokenBucket>& task_bucket,
                                      std::size_t bytes) -> boost::cobalt::promise<void>
    {
        auto& proto_bucket = protocolDownloadBucket(proto);
        const bool task_unlimited = !task_bucket || task_bucket->unlimited();
        if (bytes == 0U ||
            (global_download_.unlimited() && proto_bucket.unlimited() && task_unlimited))
        {
            co_return;
        }

        const auto shared_delay = [&]
        {
            std::lock_guard lock(reservation_mutex_);
            return std::max(global_download_.reserve(bytes), proto_bucket.reserve(bytes));
        }();
        const auto d_task =
            task_bucket ? task_bucket->reserve(bytes) : std::chrono::nanoseconds::zero();
        const auto wait_ns = std::max(shared_delay, d_task);
        co_await waitFor(wait_ns);
    }

    auto RateLimiter::acquireUpload(ProtocolBucket proto,
                                    const std::shared_ptr<TokenBucket>& task_bucket,
                                    std::size_t bytes) -> boost::cobalt::promise<void>
    {
        auto& proto_bucket = protocolUploadBucket(proto);
        const bool task_unlimited = !task_bucket || task_bucket->unlimited();
        if (bytes == 0U ||
            (global_upload_.unlimited() && proto_bucket.unlimited() && task_unlimited))
        {
            co_return;
        }

        const auto shared_delay = [&]
        {
            std::lock_guard lock(reservation_mutex_);
            return std::max(global_upload_.reserve(bytes), proto_bucket.reserve(bytes));
        }();
        const auto d_task =
            task_bucket ? task_bucket->reserve(bytes) : std::chrono::nanoseconds::zero();
        const auto wait_ns = std::max(shared_delay, d_task);
        co_await waitFor(wait_ns);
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
