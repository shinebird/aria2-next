#pragma once

#include "core/BlockingPool.hpp"
#include "core/ExitCode.hpp"
#include "core/RateLimiter.hpp"
#include "option/OptionStore.hpp"
#include "storage/ResumeDatabase.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::core
{
    struct StreamDownloadResult
    {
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
                               RateLimiter& rate_limiter, std::atomic<bool>& stop_flag);

            [[nodiscard]] auto asyncRun() -> boost::cobalt::promise<StreamDownloadResult>;

        private:
            std::vector<std::string> uris_;
            const option::OptionStore* options_ = nullptr;
            BlockingPool* blocking_pool_ = nullptr;
            storage::ResumeDatabase* resume_db_ = nullptr;
            RateLimiter* rate_limiter_ = nullptr;
            std::atomic<bool>* stop_flag_ = nullptr;
    };
} // namespace aria2_next::core
