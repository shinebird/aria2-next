#pragma once

#include "protocol/bt/native/HttpTracker.hpp"
#include "protocol/bt/native/UdpTracker.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    struct TrackerUrl
    {
            std::string url_;
            int tier_{};
    };

    struct AnnounceStats
    {
            std::uint64_t downloaded_, left_, uploaded_;
    };

    // Owned by the task executor. Discovery, periodic updates and final events
    // share one request slot and the same per-URL history across the seed handoff.
    class TrackerSession
    {
        public:
            using Clock = std::chrono::steady_clock;
            // Return skipped WebSocket indices in configuration order.
            static auto validate(std::span<const std::string> urls) -> std::vector<std::size_t>;
            TrackerSession(std::span<const TrackerUrl> urls, const InfoHash& hash, const PeerId& id,
                           std::uint16_t port, std::chrono::milliseconds timeout,
                           TrackerTls tls = {}, std::chrono::seconds interval_override = {});
            [[nodiscard]] auto started() const -> bool { return started_ != 0; }
            [[nodiscard]] auto next() const -> Clock::time_point { return next_; }
            [[nodiscard]] auto nextScrape() const -> Clock::time_point
            {
                return next_scrape_ == Clock::time_point{} ? Clock::time_point::max()
                                                           : next_scrape_;
            }
            [[nodiscard]] auto discovery() const -> Clock::time_point { return discovery_; }
            [[nodiscard]] auto nextUntried() const -> Clock::time_point;
            // A discovery round can yield several batches before a new round is due.
            enum class Mode
            {
                refresh,
                discover,
                resume
            };
            auto announce(AnnounceStats stats, Mode mode = Mode::refresh)
                -> boost::cobalt::promise<TrackerReply>;
            auto scrape() -> boost::cobalt::promise<ScrapeResult>;
            auto addTracker(std::string_view url, int tier = 0) -> bool;
            auto removeTracker(std::string_view url) -> bool;
            void interruptProbe() noexcept;
            auto report(std::string_view event, AnnounceStats stats)
                -> boost::cobalt::promise<bool>;
            void cancel() noexcept;

        private:
            using Target = std::variant<std::unique_ptr<HttpTracker>, UdpTracker::Target>;
            static auto parse(std::string_view url, const InfoHash& hash, const PeerId& id,
                              std::uint16_t port, TrackerTls tls) -> Target;
            struct Entry
            {
                    Target tracker_;
                    int tier_;
                    std::string url_;
                    Clock::time_point due_{};
                    bool started_{}, tried_{};
            };
            void stopRequest() noexcept;
            auto request(Entry& entry, std::string_view event, AnnounceStats stats,
                         std::chrono::milliseconds timeout) -> boost::cobalt::promise<TrackerReply>;
            InfoHash hash_{};
            PeerId id_{};
            std::uint16_t port_{};
            TrackerTls tls_{};
            std::vector<Entry> entries_;
            std::unique_ptr<UdpTracker> udp_;
            std::chrono::milliseconds timeout_;
            std::chrono::seconds interval_override_{};
            Clock::time_point next_{}, next_scrape_{}, discovery_{};
            std::chrono::seconds backoff_{1};
            std::size_t started_{};
            HttpTracker* active_{};
            bool cancelled_{}, interrupted_{}, probing_{};
    };
} // namespace aria2_next::bt::native
