#pragma once

#include "core/DownloadEngine.hpp"

#include <span>

namespace aria2_next::app
{
    void renderProgress(const option::OptionStore& opts,
                        std::span<const core::DownloadSnapshot> items, std::size_t active,
                        std::size_t waiting, double speed, bool summary);
}
