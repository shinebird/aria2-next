#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>

namespace aria2_next::bt::native
{
    // One task on one executor. Changing a target never revokes an outstanding request.
    class G2Scheduler
    {
        public:
            using Clock = std::chrono::steady_clock;
            static constexpr std::size_t max_peers = 4;
            explicit G2Scheduler(std::uint32_t window);
            void enable(std::size_t peer, bool ready);
            void reset(std::size_t peer);
            void begin(std::size_t peer, Clock::time_point now);
            void delivered(std::size_t peer, Clock::time_point now);
            [[nodiscard]] auto quota(std::size_t peer) const -> std::uint32_t;

        private:
            struct Source
            {
                    bool ready_{};
                    std::uint32_t target_{}, samples_{};
                    Clock::time_point start_{};
                    double cost_{};
            };
            void plan();
            std::array<Source, max_peers> sources_{};
            std::uint32_t window_, until_plan_{64};
    };
} // namespace aria2_next::bt::native
