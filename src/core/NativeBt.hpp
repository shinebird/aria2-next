#pragma once

#include "core/DownloadItem.hpp"
#include "net/SamClient.hpp"
#include "protocol/bt/native/IpFilter.hpp"
#include "protocol/bt/native/NativeDht.hpp"
#include "protocol/bt/native/NativeLpd.hpp"
#include "protocol/bt/native/SeedListener.hpp"
#include "protocol/bt/native/SwarmDownload.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include <boost/cobalt/task.hpp>

namespace aria2_next::core
{
    struct NativeResources
    {
            bt::native::SessionBudget budget_{};
            TokenBucket shared_rate_{};
            bt::native::SeedListener listener_;
            bt::native::NativeDht dht_;
            bt::native::NativeLpd lpd_;
            std::unique_ptr<net::SamClient> sam_;
            std::string sam_endpoint_;
            bt::native::IpFilter ip_filter_;
            std::string ip_filter_spec_;
    };

    // The task executor owns both the sampler and the RPC snapshot. A connection
    // publishes its counter at handshake and detaches before its slot is reused.
    class NativePeerStats
    {
        public:
            using Time = std::chrono::steady_clock::time_point;
            explicit NativePeerStats(bt::Status& status, std::size_t max_peers = 4);
            void change(std::uint8_t index, const bt::native::SwarmPeer* peer, Time now);
            void sample(Time now);

        private:
            struct Slot
            {
                    const bt::native::SwarmPeer* peer_{};
                    Time since_{};
                    std::uint64_t previous_{}, uploaded_{};
            };
            std::vector<Slot> slots_;
            bt::Status& status_;
            Time since_;
            std::int64_t uploaded_{};
    };

    // Local scan and new writes each visit verified ranges in ascending order.
    class NativeProgress
    {
        public:
            explicit NativeProgress(bt::Status& status, std::span<const std::uint64_t> offsets = {})
                : status_(status), offsets_(offsets)
            {
            }
            void set(std::uint64_t bytes);
            void restore(const bt::native::VerifiedPieces& verified);
            void addPiece(std::uint32_t index);

        private:
            bt::Status& status_;
            std::span<const std::uint64_t> offsets_;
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
            bool listening_{};
    };

    auto openNativePort(const option::OptionStore&, NativeResources&, bool legacy) -> bool;

    void checkDiscoveryPolicy(const option::OptionStore& opts, const option::OptionStore& global);
    void checkDiscoveryBinding(const bt::Task& task, const option::OptionStore& opts);
    auto nativePolicy(const option::OptionStore&, const bt::Task&) -> bool;
    auto magnetPortConflict(const bt::Task&, const option::OptionStore&, bool legacy) -> bool;
    void prepareNative(bt::Task&, const option::OptionStore&);
    auto runNativeMetadata(DownloadItem&, const option::OptionStore&, NativeResources&,
                           BlockingPool&, storage::ResumeDatabase&, const std::atomic<bool>& stop)
        -> boost::cobalt::task<void>;
    auto runNative(DownloadItem&, const option::OptionStore&, NativeResources&, BlockingPool&,
                   storage::ResumeDatabase&, const std::atomic<bool>& stop, bool resume,
                   const NativeEvents& events) -> boost::cobalt::task<void>;
} // namespace aria2_next::core
