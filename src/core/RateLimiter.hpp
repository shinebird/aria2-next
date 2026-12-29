#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::core
{
    enum class ProtocolBucket : std::uint8_t
    {
        http = 0,
        ftp = 1,
        bt = 2,
    };

    class TokenBucket
    {
        public:
            explicit TokenBucket(std::uint64_t bytes_per_sec = 0U) noexcept;

            auto setRate(std::uint64_t bytes_per_sec) noexcept -> void;
            [[nodiscard]] auto rate() const noexcept -> std::uint64_t;
            [[nodiscard]] auto unlimited() const noexcept -> bool;

            // Check the delay without borrowing future tokens. Like reserve(), this
            // must run on the owning executor or under the reservation lock.
            [[nodiscard]] auto availableIn(std::size_t bytes) const noexcept
                -> std::chrono::nanoseconds;
            [[nodiscard]] auto reserve(std::size_t bytes) noexcept -> std::chrono::nanoseconds;
            [[nodiscard]] auto reserve(std::size_t bytes,
                                       std::chrono::steady_clock::time_point now) noexcept
                -> std::chrono::nanoseconds;

        private:
            std::atomic<std::uint64_t> bytes_per_sec_{0};
            double tokens_ = 0.0;
            double burst_cap_ = 0.0;
            std::chrono::steady_clock::time_point last_refill_;
    };

    class RateLimiter
    {
        public:
            RateLimiter() = default;

            auto setGlobalDownloadLimit(std::uint64_t bytes_per_sec) noexcept -> void;
            auto setGlobalUploadLimit(std::uint64_t bytes_per_sec) noexcept -> void;
            auto setProtocolDownloadLimit(ProtocolBucket proto,
                                          std::uint64_t bytes_per_sec) noexcept -> void;
            auto setProtocolUploadLimit(ProtocolBucket proto, std::uint64_t bytes_per_sec) noexcept
                -> void;

            [[nodiscard]] auto createTaskDownloadBucket(std::uint64_t bytes_per_sec)
                -> std::shared_ptr<TokenBucket>;
            [[nodiscard]] auto createTaskUploadBucket(std::uint64_t bytes_per_sec)
                -> std::shared_ptr<TokenBucket>;

            [[nodiscard]] auto
            effectiveDownloadLimit(ProtocolBucket proto,
                                   const std::shared_ptr<TokenBucket>& task_bucket) const noexcept
                -> std::uint64_t;

            [[nodiscard]] auto
            isDownloadUnlimited(ProtocolBucket proto,
                                const std::shared_ptr<TokenBucket>& task_bucket) const noexcept
                -> bool;

            [[nodiscard]] auto reserveDownload(ProtocolBucket proto,
                                               const std::shared_ptr<TokenBucket>& task_bucket,
                                               std::size_t bytes) noexcept
                -> std::chrono::nanoseconds;

            [[nodiscard]] auto reserveUpload(ProtocolBucket proto,
                                             const std::shared_ptr<TokenBucket>& task_bucket,
                                             std::size_t bytes) noexcept
                -> std::chrono::nanoseconds;

            auto acquireDownload(ProtocolBucket proto,
                                 const std::shared_ptr<TokenBucket>& task_bucket, std::size_t bytes)
                -> boost::cobalt::promise<void>;

            auto acquireUpload(ProtocolBucket proto,
                               const std::shared_ptr<TokenBucket>& task_bucket, std::size_t bytes)
                -> boost::cobalt::promise<void>;

        private:
            [[nodiscard]] auto protocolDownloadBucket(ProtocolBucket proto) noexcept
                -> TokenBucket&;
            [[nodiscard]] auto protocolUploadBucket(ProtocolBucket proto) noexcept -> TokenBucket&;

            std::mutex reservation_mutex_;
            TokenBucket global_download_;
            TokenBucket global_upload_;
            TokenBucket http_download_;
            TokenBucket http_upload_;
            TokenBucket ftp_download_;
            TokenBucket ftp_upload_;
            TokenBucket bt_download_;
            TokenBucket bt_upload_;
    };
} // namespace aria2_next::core
