#pragma once

#include "core/DownloadItem.hpp"
#include "protocol/bt/native/SwarmDownload.hpp"

#include <atomic>

#include <boost/cobalt/task.hpp>

namespace aria2_next::core
{
    struct NativeResources
    {
            bt::native::SessionBudget budget_{};
            TokenBucket shared_rate_{};
    };

    auto nativePolicy(const option::OptionStore&) -> bool;
    void prepareNative(bt::Task&, const option::OptionStore&);
    auto runNative(DownloadItem&, const option::OptionStore&, NativeResources&, BlockingPool&,
                   storage::ResumeDatabase&, const std::atomic<bool>& stop, bool resume)
        -> boost::cobalt::task<void>;
} // namespace aria2_next::core
