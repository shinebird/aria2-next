#pragma once

#include "protocol/bt/native/MetadataDownload.hpp"
#include "protocol/bt/native/NativeDht.hpp"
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
    // One magnet parent on the engine executor. No file writer, listen socket or
    // seed handoff. The content child gets its own registration and Peer ID.
    class MetadataSession
    {
        public:
            MetadataSession(SessionBudget&, core::BlockingPool&, InfoHash, const SwarmOptions&,
                            V2Transfer& transfer);
            MetadataSession(const MetadataSession&) = delete;
            auto operator=(const MetadataSession&) -> MetadataSession& = delete;
            auto run(std::chrono::seconds stall, NativeDht* dht, const DhtNodes& nodes)
                -> boost::cobalt::promise<std::string>;
            void cancel() noexcept;
            [[nodiscard]] auto timedOut() const -> bool { return timed_out_; }

        private:
            // Tracker and DHT results deduplicate within one handshake mode.
            // The same endpoint may offer only metadata on v1 and proofs on v2.
            struct Search
            {
                    Search(InfoHash, V2Mode, const SwarmOptions&);
                    InfoHash hash_;
                    V2Mode mode_;
                    std::optional<TrackerSession> trackers_;
                    std::optional<boost::cobalt::promise<void>> tracking_, dht_;
                    std::vector<boost::asio::ip::tcp::endpoint> candidates_;
                    std::size_t cursor_{};
                    boost::asio::steady_timer retry_;
                    bool draining_{};
                    [[nodiscard]] auto empty() const -> bool
                    {
                        return cursor_ == candidates_.size();
                    }
            };
            void stop() noexcept;
            void receive(Search&, TrackerReply reply, bool fresh, std::size_t budget);
            auto queryTrackers(Search&) -> boost::cobalt::promise<void>;
            auto queryDht(Search&, NativeDht&, const DhtNodes&) -> boost::cobalt::promise<void>;
            void start(Search&, NativeDht*, const DhtNodes&);
            auto discover(const MetadataFlow&, NativeDht*, const DhtNodes&)
                -> boost::cobalt::promise<std::string>;
            auto watch() -> boost::cobalt::promise<void>;
            void check() const;
            SessionBudget& budget_;
            core::BlockingPool& pool_;
            const SwarmOptions& options_;
            V2Transfer& transfer_;
            std::vector<Search> searches_;
            std::exception_ptr failure_;
            MetadataDownload* active_{};
            boost::asio::steady_timer event_, timer_;
            TrackerSession::Clock::time_point deadline_{};
            bool cancelled_{}, timed_out_{}, done_{};
    };
} // namespace aria2_next::bt::native
