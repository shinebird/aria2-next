#pragma once

#include "core/RateLimiter.hpp"
#include "option/OptionStore.hpp"
#include "storage/ResumeDatabase.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::protocol::http
{
    class HttpClient;
    struct HttpClientConfig;
} // namespace aria2_next::protocol::http
namespace aria2_next::core
{
    struct ReplacementRequest
    {
            std::string request_id_;
            std::vector<std::string> uris_;
            bool full_ = false;
    };
    struct ReplacementReport
    {
            std::string ticket_;
            std::string status_ = "checking";
            std::uint64_t total_ = 0;
            std::uint64_t completed_ = 0;
            std::uint64_t checked_ = 0;
            bool range_ = false;
            bool matched_ = false;
            bool confirm_ = false;
            bool downgrade_ = false;
    };
    struct ReplacementCommit
    {
            std::string ticket_;
            bool resume_;
            bool confirm_sampled_;
            bool confirm_downgrade_;
    };
    struct FileStamp
    {
            std::uintmax_t size_;
            std::filesystem::file_time_type modified_;
            bool operator==(const FileStamp&) const = default;
    };
    struct ReplacementState
    {
            ReplacementRequest request_;
            ReplacementReport report_;
            std::string gid_;
            std::string origin_;
            std::optional<storage::ResumeRecord> record_;
            std::optional<FileStamp> stamp_;
            std::vector<storage::ResumeSourceEntry> sources_;
            std::chrono::steady_clock::time_point expires_;
            std::weak_ptr<boost::cobalt::promise<void>> checking_;
            std::unique_ptr<boost::asio::steady_timer> expiry_;
            bool cancelled_ = false;
            bool committing_ = false;
    };

    // A v1 guard is persisted with the original credential scope. The validated
    // URIs and their validators are kept in task_sources, in source order.
    inline constexpr auto replacement_ns = "http-replacement";
    auto validationRanges(const segment::ByteRangeSet& completed, bool full)
        -> std::vector<segment::ByteRange>;
    auto replacementOrigin(std::string_view uri) -> std::string;
    auto replacementGuard(const ReplacementState& state) -> storage::ProtocolExtensionBlob;
    void updatePausedStamp(storage::ResumeRecord& record);
    auto guardOrigin(const storage::ResumeRecord& record) -> std::optional<std::string>;
    auto validateSource(std::shared_ptr<ReplacementState> state, option::OptionStore options,
                        BlockingPool& pool, RateLimiter& limiter, storage::ResumeDatabase& db,
                        std::uint64_t downloaded) -> boost::cobalt::promise<void>;
    auto checkLocalStamp(BlockingPool& pool, const ReplacementState& state)
        -> boost::cobalt::promise<void>;
    auto compareSources(protocol::http::HttpClient& client, BlockingPool& pool,
                        RateLimiter& limiter, const option::OptionStore& options,
                        ReplacementState& state, bool resuming) -> boost::cobalt::promise<void>;
    void protectReplacement(protocol::http::HttpClientConfig& config, std::string_view origin,
                            const std::vector<std::string>& uris);
} // namespace aria2_next::core
