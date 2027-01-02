#pragma once

#include "core/BlockingPool.hpp"
#include "core/ExitCode.hpp"
#include "core/RateLimiter.hpp"
#include "net/DnsResolver.hpp"
#include "net/TlsContextFactory.hpp"
#include "option/OptionStore.hpp"
#include "protocol/http/CookieStore.hpp"
#include "protocol/http/HttpClient.hpp"
#include "segment/UriSelector.hpp"
#include "storage/ResumeDatabase.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <memory_resource>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/task.hpp>

namespace aria2_next::core
{
    class OutputReservations
    {
        public:
            bool acquire(const std::filesystem::path& path) { return reserve({path}, {}, {}); }
            auto reserve(const std::vector<std::filesystem::path>& paths,
                         const std::vector<std::string>& hashes, const std::string& gid) -> bool;
            void releaseGroup(const std::string& gid);
            void release(const std::filesystem::path& path)
            {
                std::lock_guard lock(mutex_);
                paths_.erase(path);
            }

        private:
            std::mutex mutex_;
            std::map<std::filesystem::path, std::string> paths_;
            std::map<std::string, std::string> hashes_;
    };
    struct ActiveServer
    {
            std::string uri_;
            std::string current_uri_;
            std::chrono::steady_clock::time_point started_{};
            std::atomic<std::uint64_t> bytes_{0U};
    };
    struct ReplacementState;
    struct DownloadRuntime
    {
            std::shared_ptr<bool> stopping_ =
                std::make_shared<bool>(false); // Accessed on the task executor.
            std::atomic<bool>* stop_ = nullptr;
            segment::ServerStat* stats_ = nullptr;
            OutputReservations* active_paths_ = nullptr;
            protocol::http::CookieStore* cookies_ = nullptr;
            std::shared_ptr<protocol::http::HttpConnectionPool> http_pool_;
            std::shared_ptr<net::TlsSessionCacheRegistry> tls_sessions_;
            std::shared_ptr<net::DnsChannelPool> dns_pool_;
            mutable std::mutex metadata_mutex_;
            std::vector<std::shared_ptr<ActiveServer>> servers_;
            std::atomic<std::uint64_t> received_ = 0;
            std::atomic<std::uint64_t> bytes_{0};
            std::atomic<bool> eta_tail_split_{true};
            bool explicit_gid_ = false;
            std::string replacement_origin_;
            bool replacement_checkpoint_ = false;
            ReplacementState* validation_ = nullptr;
            std::optional<std::uint64_t> total_;
            std::string output_path_;
    };
    auto generateGid() -> std::string;

    struct StreamDownloadResult
    {
            std::string manifest_uri_;
            std::string manifest_body_;
            bool torrent_manifest_ = false;
            ExitCode exit_code_ = ExitCode::finished;
            std::string output_path_;
            std::uint64_t total_bytes_ = 0U;
            std::uint64_t downloaded_bytes_ = 0U;
            std::string error_message_;
    };

    class StreamDownloadTask
    {
        public:
            StreamDownloadTask(std::vector<std::string> uris, const option::OptionStore& options,
                               BlockingPool& blocking_pool, storage::ResumeDatabase& resume_db,
                               RateLimiter& rate_limiter, std::atomic<bool>& stop_flag,
                               DownloadRuntime* runtime = nullptr);

            // The engine creates this frame on the scheduler and may destroy it on an I/O worker.
            [[nodiscard]] auto
                asyncRun(std::allocator_arg_t = std::allocator_arg,
                         std::pmr::polymorphic_allocator<> = std::pmr::new_delete_resource())
                    -> boost::cobalt::task<StreamDownloadResult>;

        private:
            DownloadRuntime* runtime_;
            std::vector<std::string> uris_;
            const option::OptionStore* options_ = nullptr;
            BlockingPool* blocking_pool_ = nullptr;
            storage::ResumeDatabase* resume_db_ = nullptr;
            RateLimiter* rate_limiter_ = nullptr;
            std::shared_ptr<bool> stopping_ =
                std::make_shared<bool>(false); // Accessed on the task executor.
            std::atomic<bool>* stop_flag_ = nullptr;
    };
} // namespace aria2_next::core
