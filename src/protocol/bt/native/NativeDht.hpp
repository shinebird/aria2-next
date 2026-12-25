#pragma once

#include "protocol/bt/native/DhtSession.hpp"
#include "protocol/bt/native/TrackerReply.hpp"
#include "protocol/bt/native/V2PeerProtocol.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::option
{
    class OptionStore;
}
namespace aria2_next::bt::native
{
    class SeedListener;
    struct V1Payload;
    using DhtNodes = std::vector<std::pair<std::string, std::uint16_t>>;

    // One per engine executor. Shared by magnet parents and public content tasks.
    class NativeDht
    {
        public:
            void observePort(std::function<void(std::uint16_t)> callback);
            NativeDht();
            ~NativeDht();
            void start(core::BlockingPool&, const option::OptionStore&);
            auto reserveLegacy(option::OptionStore&) -> boost::cobalt::promise<void>;
            auto shutdown() -> boost::cobalt::promise<void>;

        private:
            friend class DhtAnnounce;
            struct Impl;
            std::unique_ptr<Impl> impl_;
            std::function<void(std::uint16_t)> observer_;
            std::uint16_t reserved_{};
    };

    // A replacement peer search must not move the deadline for announcing the TCP port.
    struct DhtSchedule
    {
            using Clock = std::chrono::steady_clock;
            Clock::time_point announce_{}, lookup_{};
            [[nodiscard]] auto next(bool searching) const -> Clock::time_point;
            void completed(Clock::time_point now, bool announceDue, bool announced);
    };

    // The same content routes survive the transition from download to seed.
    // A magnet parent already owns one lookup-only search per identity.
    class DhtAnnounce
    {
        public:
            using Clock = std::chrono::steady_clock;
            using Receive = std::function<void(TrackerReply)>;
            using ContentReceive = std::function<void(TrackerReply, V2Mode, bool initialPending)>;
            DhtAnnounce(NativeDht& owner, const DhtNodes& nodes, const InfoHash& hash)
                : owner_(owner), nodes_(nodes), primary_{hash, V2Mode::direct}
            {
            }
            DhtAnnounce(NativeDht& owner, const DhtNodes& nodes, const V1Payload& file);
            auto run(SeedListener* listener, Receive receive) -> boost::cobalt::promise<void>;
            auto runContent(SeedListener* listener, ContentReceive receive = {})
                -> boost::cobalt::promise<void>;
            void releasePort() noexcept;
            void search(bool needed);
            void setScrapeCallback(std::function<void(std::uint32_t, std::uint32_t)> callback)
            {
                scrape_callback_ = std::move(callback);
            }

        private:
            struct Route
            {
                    InfoHash hash_;
                    V2Mode mode_;
                    DhtSchedule schedule_{};
                    boost::asio::steady_timer* timer_{};
                    boost::cobalt::promise<DhtLookupResult>* announcing_{};
            };
            auto runRoute(Route& route, SeedListener* listener, Receive receive)
                -> boost::cobalt::promise<void>;
            auto bootstrapNodes() -> boost::cobalt::promise<void>;

            NativeDht& owner_;
            const DhtNodes& nodes_;
            Route primary_;
            std::optional<Route> secondary_;
            bool searching_{};
            boost::asio::steady_timer* bootstrapping_{};
            std::function<void(std::uint32_t, std::uint32_t)> scrape_callback_;
    };
} // namespace aria2_next::bt::native
