#pragma once

#include "protocol/bt/native/DhtSession.hpp"
#include "protocol/bt/native/TrackerReply.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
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
    using DhtNodes = std::vector<std::pair<std::string, std::uint16_t>>;

    // One per engine executor. Shared by v1 magnet parents and public content tasks.
    class NativeDht
    {
        public:
            NativeDht();
            ~NativeDht();
            void start(core::BlockingPool&, const option::OptionStore&);
            auto reserveLegacy(option::OptionStore&) -> boost::cobalt::promise<void>;
            auto shutdown() -> boost::cobalt::promise<void>;

        private:
            friend class DhtAnnounce;
            struct Impl;
            std::unique_ptr<Impl> impl_;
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

    // Owned by one task. A magnet parent always passes a null listener for lookup only.
    class DhtAnnounce
    {
        public:
            using Clock = std::chrono::steady_clock;
            using Receive = std::function<void(TrackerReply)>;
            DhtAnnounce(NativeDht& owner, const DhtNodes& nodes, const InfoHash& hash)
                : owner_(owner), nodes_(nodes), hash_(hash)
            {
            }
            auto run(SeedListener* listener, Receive receive = {}) -> boost::cobalt::promise<void>;
            void releasePort() noexcept;
            void search(bool needed);

        private:
            NativeDht& owner_;
            const DhtNodes& nodes_;
            const InfoHash hash_;
            DhtSchedule schedule_;
            bool searching_{};
            boost::asio::steady_timer* timer_{};
            boost::cobalt::promise<DhtLookupResult>* announcing_{};
    };
} // namespace aria2_next::bt::native
