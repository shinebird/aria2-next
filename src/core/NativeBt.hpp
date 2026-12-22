#pragma once

#include "core/DownloadItem.hpp"
#include "protocol/bt/native/SeedListener.hpp"
#include "protocol/bt/native/SwarmDownload.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>

#include <boost/cobalt/task.hpp>

namespace aria2_next::core
{
    struct NativeResources
    {
            bt::native::SessionBudget budget_{};
            TokenBucket shared_rate_{};
            bt::native::SeedListener listener_;
    };

    // The task executor owns both the sampler and the RPC snapshot. A connection
    // publishes its counter at handshake and detaches before its slot is reused.
    class NativePeerStats
    {
        public:
            using Time = std::chrono::steady_clock::time_point;
            explicit NativePeerStats(bt::Status& status);
            void change(std::uint8_t index, const bt::native::SwarmPeer* peer, Time now);
            void sample(Time now);

        private:
            struct Slot
            {
                    const bt::native::SwarmPeer* peer_{};
                    Time since_{};
                    std::uint64_t previous_{};
            };
            std::array<Slot, 4> slots_{};
            bt::Status& status_;
    };

    // A verified prefix only touches newly covered files as it advances.
    class NativeProgress
    {
        public:
            explicit NativeProgress(bt::Status& status) : status_(status) {}
            void set(std::uint64_t bytes);

        private:
            bt::Status& status_;
            std::size_t index_{};
            std::int64_t begin_{};
    };

    struct SeedPolicy
    {
            explicit SeedPolicy(const option::OptionStore& opts);
            auto reached(const bt::Task& task) const -> bool;
            auto deadline(const bt::Task& task) const -> std::chrono::steady_clock::time_point;
            double limit_, ratio_;
            bool seed_local_;
    };

    struct NativeEvents
    {
            std::function<boost::cobalt::promise<void>()> complete_;
            std::function<void()> detach_;
    };

    auto openNativePort(const option::OptionStore&, NativeResources&, bool legacy) -> bool;

    auto nativePolicy(const option::OptionStore&) -> bool;
    void prepareNative(bt::Task&, const option::OptionStore&);
    auto runNative(DownloadItem&, const option::OptionStore&, NativeResources&, BlockingPool&,
                   storage::ResumeDatabase&, const std::atomic<bool>& stop, bool resume,
                   const NativeEvents& events) -> boost::cobalt::task<void>;
} // namespace aria2_next::core
