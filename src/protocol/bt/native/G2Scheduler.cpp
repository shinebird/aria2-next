#include "protocol/bt/native/G2Scheduler.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace aria2_next::bt::native
{
    G2Scheduler::G2Scheduler(std::uint32_t window, std::size_t max_peers)
        : sources_(max_peers), window_(window)
    {
        if (!window || window > 512)
            throw std::invalid_argument("Invalid G2 window");
        if (!max_peers || max_peers > G2Scheduler::max_peers)
            throw std::invalid_argument("Invalid G2 peer limit");
    }
    void G2Scheduler::enable(std::size_t peer, bool ready)
    {
        auto& source = sources_.at(peer);
        if (source.ready_ == ready)
            return;
        source.ready_ = ready;
        source.samples_ = 0;
        plan();
    }
    void G2Scheduler::reset(std::size_t peer)
    {
        sources_.at(peer) = {};
        plan();
    }
    void G2Scheduler::begin(std::size_t peer, Clock::time_point now)
    {
        auto& source = sources_.at(peer);
        if (!source.samples_)
            source.start_ = now;
    }
    void G2Scheduler::delivered(std::size_t peer, Clock::time_point now)
    {
        auto& source = sources_.at(peer);
        bool first = false;
        if (++source.samples_ == 8)
        {
            const auto elapsed =
                std::chrono::duration<double, std::nano>(now - source.start_).count();
            const auto sample = std::max(8000., elapsed) / 8.;
            first = source.cost_ == 0;
            source.cost_ = first ? sample : source.cost_ * 0.625 + sample * 0.375;
            source.start_ = now;
            source.samples_ = 0;
        }
        if (!--until_plan_ || first)
            plan();
    }
    auto G2Scheduler::quota(std::size_t peer) const -> std::uint32_t
    {
        return sources_.at(peer).target_;
    }
    void G2Scheduler::plan()
    {
        until_plan_ = 64;
        auto active =
            static_cast<std::uint32_t>(std::ranges::count(sources_, true, &Source::ready_));
        if (!active)
        {
            for (auto& s : sources_)
                s.target_ = 0;
            return;
        }
        const auto share = window_ / active;
        auto left = window_;
        if (!share)
        {
            for (auto& s : sources_)
            {
                if (s.ready_ && left)
                {
                    s.target_ = 1;
                    --left;
                }
                else
                    s.target_ = 0;
            }
            return;
        }
        const auto cap = std::min(window_, share * 2);
        for (auto& s : sources_)
        {
            // Unmeasured peers start with eight blocks. Keep two probes for slow peers.
            s.target_ = s.ready_ ? std::min(share, s.cost_ ? 2U : 8U) : 0;
            left -= s.target_;
        }
        while (left)
        {
            auto earliest = std::numeric_limits<double>::max();
            Source* next = nullptr;
            for (auto& s : sources_)
            {
                if (!s.ready_ || !s.cost_ || s.target_ >= cap)
                    continue;
                const auto eta = (s.target_ + 1) * s.cost_;
                if (eta < earliest)
                {
                    earliest = eta;
                    next = &s;
                }
            }
            if (!next)
                break;
            ++next->target_;
            --left;
        }
    }
} // namespace aria2_next::bt::native
