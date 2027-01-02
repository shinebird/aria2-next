#pragma once

#include "core/BlockingPool.hpp"
#include "core/DownloadSourceValidator.hpp"
#include "core/ExitCode.hpp"
#include "core/RateLimiter.hpp"
#include "option/InputFileReader.hpp"
#include "protocol/bt/native/TorrentCreator.hpp"
#include "storage/ResumeDatabase.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt
{
    class Session;
    namespace upnp
    {
        class Service;
    }
} // namespace aria2_next::bt
namespace aria2_next::core
{
    enum class DownloadState
    {
        waiting,
        active,
        paused,
        finished
    };
    enum class TaskAction
    {
        pause,
        resume,
        remove
    };
    struct DownloadSources
    {
            std::span<const std::string> uris_;
            bool waiting_;
    };
    struct ServerInfo
    {
            std::string uri_;
            std::string current_uri_;
            std::uint64_t download_speed_ = 0U;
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
            std::vector<std::string> followed_by_;
            std::string following_;
            std::shared_ptr<const bt::Task> torrent_;
            std::string error_;
    };
    struct SeedPressureStatus
    {
            bool enabled_{false};
            bool sampled_{false};
            std::string_view level_{"normal"};
            std::string_view reason_{"none"};
            std::uint64_t time_wait_count_{};
            std::uint64_t nonpaged_used_bytes_{};
            std::uint64_t nonpaged_limit_bytes_{};
            std::uint64_t avail_phys_bytes_{};
            std::uint64_t total_phys_bytes_{};
    };
    class DownloadEngine
    {
        public:
            DownloadEngine(const option::OptionStore& options, BlockingPool& pool,
                           storage::ResumeDatabase& db, RateLimiter& limiter,
                           std::atomic<bool>& stop);
            ~DownloadEngine();
            auto enqueue(option::DownloadRequest request) -> std::string;
            auto addTorrent(std::string bytes, option::OptionStore options,
                            std::vector<std::string> web_seeds = {}, std::string origin = {},
                            std::string parent = {}) -> boost::cobalt::promise<std::string>;
            void queryTorrent(std::string_view gid, bool peers) const;
            auto addMetalink(std::string document, option::OptionStore opts,
                             std::string parent = {})
                -> boost::cobalt::promise<std::vector<std::string>>;
            auto asyncRun(std::vector<std::string> positional_uris = {})
                -> boost::cobalt::promise<ExitCode>;
            auto snapshot() const -> std::vector<DownloadSnapshot>;
            std::size_t finishedCount() const noexcept;
            using Listener = std::function<void(std::string_view, std::string_view)>;
            void setListener(Listener listener);
            std::string control(std::string_view gid, TaskAction action);
            const option::OptionStore& options() const;
            const option::OptionStore& options(std::string_view gid) const;
            auto rpcDefaults() -> std::shared_ptr<const option::OptionStore>;
            // Borrowed for synchronous serialization on the engine executor.
            DownloadSources sources(std::string_view gid) const;
            auto servers(std::string_view gid) const -> std::vector<ServerInfo>;
            auto changeUris(std::string_view gid, std::span<const std::string_view> drop,
                            std::vector<std::string> add, std::int64_t position)
                -> std::pair<std::size_t, std::size_t>;
            auto asyncChangeUris(std::string_view gid, std::span<const std::string_view> drop,
                                 std::vector<std::string> add, std::int64_t position)
                -> boost::cobalt::promise<std::pair<std::size_t, std::size_t>>;
            auto asyncCheckReplacement(std::string gid, ReplacementRequest request)
                -> boost::cobalt::promise<ReplacementReport>;
            auto replacementProgress(std::string_view gid, std::string_view request_id) const
                -> ReplacementReport;
            void cancelReplacement(std::string_view gid, std::string_view id);
            auto asyncReplaceUri(std::string gid, ReplacementCommit commit)
                -> boost::cobalt::promise<std::uint64_t>;
            auto asyncRelocate(std::string_view gid, std::optional<std::string> new_dir,
                               std::optional<std::string> new_out) -> boost::cobalt::promise<void>;
            auto addTracker(std::string_view gid, std::string_view url, int tier = 0) -> bool;
            auto removeTracker(std::string_view gid, std::string_view url) -> bool;
            auto asyncCreateTorrent(bt::native::CreateTorrentOptions opts)
                -> boost::cobalt::promise<bt::native::CreateTorrentResult>;
            void setOptions(std::string_view gid, option::OptionStore options);
            auto asyncPersistGlobalOptions(std::vector<std::pair<std::string, std::string>> updates)
                -> boost::cobalt::promise<void>;
            std::size_t move(std::string_view gid, std::int64_t position, std::string_view how);
            void clearResults(std::string_view gid = {});
            boost::cobalt::promise<void> persist();
            auto upnp() const noexcept -> const bt::upnp::Service*;
            auto seedPressureStatus() const noexcept -> SeedPressureStatus;
            void requestStop() noexcept;

        private:
            std::size_t validations_ = 0;
            struct Impl;
            std::unique_ptr<Impl> impl_;
            std::shared_ptr<bt::Session> bt_session_;
            std::shared_ptr<const option::OptionStore> rpc_defaults_;
    };
} // namespace aria2_next::core
