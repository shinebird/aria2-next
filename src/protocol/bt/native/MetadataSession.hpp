#pragma once

#include "protocol/bt/native/MetadataDownload.hpp"
#include "protocol/bt/native/SwarmDownload.hpp"

#include <chrono>
#include <cstddef>
#include <exception>
#include <optional>
#include <string>
#include <vector>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    class DhtAnnounce;

    // One magnet parent on the engine executor. No file writer, listen socket or
    // seed handoff. The content child gets its own registration and Peer ID.
    class MetadataSession
    {
        public:
            MetadataSession(SessionBudget&, core::BlockingPool&, InfoHash, const SwarmOptions&,
                            V2Transfer* v2 = nullptr);
            MetadataSession(const MetadataSession&) = delete;
            auto operator=(const MetadataSession&) -> MetadataSession& = delete;
            auto run(std::chrono::seconds stall, DhtAnnounce* lookup)
                -> boost::cobalt::promise<std::string>;
            void cancel() noexcept;
            [[nodiscard]] auto timedOut() const -> bool { return timed_out_; }

        private:
            void stop() noexcept;
            void receive(TrackerReply reply, bool fresh, std::size_t budget);
            auto queryTrackers() -> boost::cobalt::promise<void>;
            auto queryDht(DhtAnnounce&) -> boost::cobalt::promise<void>;
            auto discover(const MetadataFlow&) -> boost::cobalt::promise<std::string>;
            auto watch() -> boost::cobalt::promise<void>;
            void check() const;
            SessionBudget& budget_;
            core::BlockingPool& pool_;
            InfoHash hash_;
            const SwarmOptions& options_;
            V2Transfer* v2_;
            std::optional<TrackerSession> trackers_;
            std::optional<boost::cobalt::promise<void>> tracking_, dht_;
            std::vector<boost::asio::ip::tcp::endpoint> candidates_;
            std::size_t cursor_{};
            std::exception_ptr failure_;
            MetadataDownload* active_{};
            boost::asio::steady_timer retry_, event_, timer_;
            TrackerSession::Clock::time_point deadline_{};
            bool cancelled_{}, timed_out_{}, done_{}, draining_{};
    };
} // namespace aria2_next::bt::native
