#pragma once

#include "core/DownloadItem.hpp"

#include <deque>
#include <list>
#include <string>

namespace aria2_next::core
{
    bool appendSessionItem(std::string& text, const DownloadItem& item);
    auto saveSession(const std::list<DownloadItem>& items, const std::deque<DownloadItem*>& order,
                     const std::string& archive, BlockingPool& pool, std::string path)
        -> boost::cobalt::promise<void>;
} // namespace aria2_next::core
