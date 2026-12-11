#pragma once
#include "core/StreamDownloadTask.hpp"
#include "option/InputFileReader.hpp"

namespace aria2_next::core
{
    enum class DownloadState
    {
        waiting,
        active,
        paused,
        finished
    };
    struct DownloadSnapshot
    {
            std::string gid_;
            DownloadState state_;
            std::optional<std::uint64_t> total_;
            std::uint64_t downloaded_;
            double bytes_per_second_;
            std::string output_path_;
            ExitCode exit_code_;
    };
    class DownloadEngine
    {
        public:
            DownloadEngine(const option::OptionStore& options, BlockingPool& pool,
                           storage::ResumeDatabase& db, RateLimiter& limiter,
                           std::atomic<bool>& stop);
            ~DownloadEngine();
            auto enqueue(option::DownloadRequest request) -> std::string;
            auto asyncRun(std::vector<std::string> positional_uris = {})
                -> boost::cobalt::promise<ExitCode>;
            auto snapshot() const -> std::vector<DownloadSnapshot>;
            void requestStop() noexcept;

        private:
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::core
