#pragma once

#include "core/DownloadItem.hpp"

namespace aria2_next::core
{
    auto saveSession(const std::list<DownloadItem>& items, BlockingPool& pool, std::string path)
        -> boost::cobalt::promise<void>;
}
