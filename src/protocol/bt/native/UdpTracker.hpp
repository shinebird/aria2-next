#pragma once

#include "protocol/bt/native/PeerProtocol.hpp"
#include "protocol/bt/native/TrackerReply.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    struct AnnounceStats;
    struct BtNetworkOptions;

    // One connected UDP socket per tracker session, shared by all tiers.
    class UdpTracker
    {
        public:
            struct Target
            {
                    std::string host_, service_;
                    std::vector<unsigned char> options_;
            };
            [[nodiscard]] static auto parse(std::string_view url) -> Target;
            UdpTracker(const InfoHash& hash, const PeerId& id, std::uint16_t port,
                       std::shared_ptr<const BtNetworkOptions> network = {});
            ~UdpTracker();
            auto announce(const Target& target, std::string_view event, AnnounceStats stats,
                          std::chrono::milliseconds timeout)
                -> boost::cobalt::promise<TrackerReply>;
            auto scrape(const Target& target, std::chrono::milliseconds timeout)
                -> boost::cobalt::promise<ScrapeResult>;
            void cancel() noexcept;

        private:
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::bt::native
