#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace aria2_next::protocol::http
{
    struct AltSvcRoute
    {
            std::uint16_t port_;
            std::uint64_t route_id_;
            std::uint64_t revision_;
    };

    // One writer per engine. A zero port represents a deletion.
    struct AltSvcChange
    {
            std::string origin_;
            std::uint16_t port_;
            std::int64_t expires_unix_;
            std::uint64_t revision_;
    };

    class AltSvcCache
    {
        public:
            using Clock = std::chrono::steady_clock;
            using Time = Clock::time_point;
            void seed(const std::string& origin, std::uint16_t port, std::int64_t expires_unix);
            void record(const std::string& origin, std::uint16_t port, std::string_view header,
                        Time now = Clock::now());
            [[nodiscard]] auto lookup(const std::string& origin, Time now = Clock::now())
                -> std::optional<AltSvcRoute>;
            void markFailed(const std::string& origin, AltSvcRoute attempted,
                            Time now = Clock::now());

            void setWake(std::function<void()> wake);
            [[nodiscard]] auto pending() const -> std::size_t;
            [[nodiscard]] auto snapshot(std::size_t limit) const -> std::vector<AltSvcChange>;
            void acknowledge(std::span<const AltSvcChange> batch);

        private:
            struct Entry
            {
                    AltSvcRoute route_{};
                    Time expires_{};
                    Time failed_until_{};
                    std::int64_t expires_unix_{};
                    bool dirty_{};
            };
            mutable std::mutex mutex_;
            std::unordered_map<std::string, Entry> entries_;
            std::deque<std::string> dirty_;
            std::uint64_t revision_ = 0;
            std::function<void()> wake_;
    };
} // namespace aria2_next::protocol::http
