#pragma once

#include "core/DownloadEngine.hpp"

#include <list>

namespace aria2_next::core
{
    struct DownloadItem
    {
            option::DownloadRequest request_;
            std::string gid_;
            DownloadRuntime runtime_;
            DownloadState state_ = DownloadState::waiting;
            StreamDownloadResult result_;
            std::uint64_t previous_wire_ = 0;
            double rate_ = 0;
            std::list<DownloadItem>::iterator self_;
            std::optional<boost::cobalt::promise<void>> job_;
    };
} // namespace aria2_next::core
