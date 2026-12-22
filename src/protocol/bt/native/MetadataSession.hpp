#pragma once

#include "protocol/bt/native/MetadataDownload.hpp"
#include "protocol/bt/native/SwarmDownload.hpp"

#include <chrono>
#include <string>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    // One magnet parent on the engine executor. No file writer, listen socket or
    // seed handoff. The content child gets its own registration and Peer ID.
    class MetadataSession
    {
        public:
            MetadataSession(SessionBudget&, core::BlockingPool&, InfoHash, const SwarmOptions&);
            MetadataSession(const MetadataSession&) = delete;
            auto operator=(const MetadataSession&) -> MetadataSession& = delete;
            auto run(std::chrono::seconds stall) -> boost::cobalt::promise<std::string>;
            void cancel() noexcept;
            [[nodiscard]] auto timedOut() const -> bool { return timed_out_; }

        private:
            auto discover(const MetadataFlow&) -> boost::cobalt::promise<std::string>;
            auto watch() -> boost::cobalt::promise<void>;
            void check() const;
            SessionBudget& budget_;
            core::BlockingPool& pool_;
            InfoHash hash_;
            const SwarmOptions& options_;
            TrackerSession trackers_;
            MetadataDownload* active_{};
            boost::asio::steady_timer retry_, timer_;
            TrackerSession::Clock::time_point deadline_{};
            bool cancelled_{}, timed_out_{}, done_{};
    };
} // namespace aria2_next::bt::native
