#pragma once

#include "protocol/bt/native/TrackerSession.hpp"
#include "protocol/bt/native/V2PeerProtocol.hpp"

#include <chrono>
#include <cstdint>
#include <exception>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    struct V1Payload;

    // One registration per swarm identity. Only the download owns the peer queue.
    // All requests are drained before handoff, preserving each URL's timers.
    class ContentTrackers
    {
        public:
            using Clock = TrackerSession::Clock;
            struct Route
            {
                    TrackerSession session_;
                    V2Mode mode_;
                    std::optional<boost::cobalt::promise<void>> pending_{};
                    Clock::time_point retry_{};
                    std::uint32_t rounds_{};
                    bool resume_{};
                    std::exception_ptr failure_{};
                    [[nodiscard]] auto busy() const -> bool
                    {
                        return pending_ && !pending_->ready();
                    }
            };

            ContentTrackers(const V1Payload& file, std::span<const TrackerUrl> urls,
                            const PeerId& id, std::uint16_t port, std::chrono::milliseconds timeout,
                            TrackerTls tls = {}, std::chrono::seconds interval_override = {});
            auto routes() -> std::span<Route> { return routes_; }
            [[nodiscard]] auto started() const -> bool;
            [[nodiscard]] auto nextUntried() const -> Clock::time_point;
            void cancel() noexcept;
            void interruptProbe() noexcept;
            auto drain() -> boost::cobalt::promise<void>;
            auto report(std::string_view event, AnnounceStats stats)
                -> boost::cobalt::promise<bool>;
            auto addTracker(std::string_view url, int tier = 0) -> bool;
            auto removeTracker(std::string_view url) -> bool;

        private:
            std::vector<Route> routes_;
    };
} // namespace aria2_next::bt::native
