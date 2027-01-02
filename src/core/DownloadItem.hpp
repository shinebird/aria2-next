#pragma once

#include "core/DownloadEngine.hpp"
#include "core/StreamDownloadTask.hpp"
#include "protocol/bt/BtSession.hpp"

#include <cstddef>
#include <filesystem>

namespace aria2_next::core
{
    auto torrentPath(const bt::Status&, const bt::File&, int attempt) -> std::filesystem::path;
    auto reserveTorrent(const bt::Status&, const option::OptionStore&, OutputReservations&,
                        bool resume) -> std::vector<std::string>;
    struct ReplacementState;
    struct DownloadItem
    {
            option::DownloadRequest request_;
            std::string gid_;
            std::vector<std::string> followed_by_;
            std::string following_;
            DownloadRuntime runtime_;
            DownloadState state_ = DownloadState::waiting;
            StreamDownloadResult result_;
            std::uint64_t previous_wire_ = 0;
            std::size_t error_order_ = 0;
            std::optional<TaskAction> pending_;
            std::shared_ptr<ReplacementState> replacement_;
            bool editing_sources_ = false;
            bool requeue_ = false;
            bool finishing_ = false;
            bool hidden_ = false;
            bool archived_ = false; // Its GID remains reserved for the saved session.
            std::optional<boost::cobalt::executor> executor_;
            double rate_ = 0;
            std::optional<boost::cobalt::promise<void>> job_;
    };
} // namespace aria2_next::core
