#include "segment/HttpSegmentGate.hpp"

#include <algorithm>
#include <atomic>
#include <bit>
#include <chrono>
#include <stdexcept>

#include <boost/asio/error.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::segment
{
    namespace
    {
        constexpr std::size_t extra_limit = 14;
        constexpr std::uint64_t mib = 1024U * 1024U;
        constexpr auto short_window = mib / 4;
        constexpr double low_speed = 50.;
        constexpr double fast_speed = 145.;
        std::atomic_size_t candidates{0};
        std::atomic_size_t extras{0};

        auto fairShare() noexcept -> std::size_t
        {
            return 1 + extra_limit / std::max(1UZ, candidates.load(std::memory_order_relaxed));
        }
        auto reserveExtra() noexcept -> bool
        {
            auto used = extras.load(std::memory_order_relaxed);
            while (used < extra_limit)
            {
                if (extras.compare_exchange_weak(used, used + 1, std::memory_order_relaxed))
                    return true;
            }
            return false;
        }
    } // namespace

    HttpTransferTicket::HttpTransferTicket(bool eligible) noexcept
        : registered_(eligible),
          joined_existing_(eligible && candidates.fetch_add(1, std::memory_order_relaxed) > 0)
    {
    }
    HttpTransferTicket::~HttpTransferTicket() { release(); }
    auto HttpTransferTicket::concurrent() const noexcept -> bool
    {
        return registered_ && (joined_existing_ || candidates.load(std::memory_order_relaxed) > 1);
    }
    auto HttpTransferTicket::release() noexcept -> void
    {
        if (registered_)
        {
            registered_ = false;
            candidates.fetch_sub(1, std::memory_order_relaxed);
        }
    }
    HttpSegmentGate::HttpSegmentGate(std::size_t workers, std::uint64_t total,
                                     std::uint64_t minimum,
                                     const boost::asio::steady_timer::executor_type& executor)
        : limit_(workers), total_(total), minimum_(minimum), next_(short_window)
    {
        if (workers < 2 || workers > max_workers || !minimum)
            throw std::invalid_argument("Invalid HTTP segment gate limits");
        slots_.reserve(workers - 1);
        for (std::size_t i = 1; i < workers; ++i)
            slots_.emplace_back(executor, Clock::time_point::max());
        expand(2);
    }

    HttpSegmentGate::~HttpSegmentGate() { close(); }
    auto HttpSegmentGate::wake(std::size_t slot) noexcept -> void
    {
        try
        {
            slots_[slot - 1].cancel();
        }
        catch (const boost::system::system_error&)
        {
        }
    }
    auto HttpSegmentGate::expand(std::size_t target) noexcept -> void
    {
        const auto goal = std::min({limit_, target, fairShare()});
        while (granted_ < goal && reserveExtra())
        {
            const auto slot = granted_++;
            reserved_ |= 1UZ << slot;
            wake(slot);
        }
    }
    auto HttpSegmentGate::enter(std::size_t slot) -> boost::cobalt::promise<bool>
    {
        if (closed_ || slot >= limit_)
            co_return false;
        if (slot >= granted_)
        {
            try
            {
                co_await slots_[slot - 1].async_wait(boost::cobalt::use_op);
            }
            catch (const boost::system::system_error& ex)
            {
                if (ex.code() != boost::asio::error::operation_aborted)
                    throw;
            }
            if (closed_ || slot >= granted_)
                co_return false;
        }
        live_ |= 1UZ << slot;
        co_return true;
    }
    auto HttpSegmentGate::leave(std::size_t slot) noexcept -> void
    {
        const auto bit = 1UZ << slot;
        live_ &= ~bit;
        if (reserved_ & bit)
        {
            reserved_ &= ~bit;
            extras.fetch_sub(1, std::memory_order_relaxed);
        }
        if (!live_)
            close();
    }
    auto HttpSegmentGate::bypass() noexcept -> void
    {
        // A range response can change the framing advertised by the probe.
        const auto first = granted_;
        granted_ = limit_;
        for (auto i = first; i < limit_; ++i)
            wake(i);
    }
    auto HttpSegmentGate::close() noexcept -> void
    {
        if (closed_)
            return;
        closed_ = true;
        // Include granted slots whose wait completion has not run yet.
        if (reserved_)
            extras.fetch_sub(static_cast<std::size_t>(std::popcount(reserved_)),
                             std::memory_order_relaxed);
        reserved_ = 0;
        for (std::size_t i = 1; i < limit_; ++i)
            wake(i);
    }
    auto HttpSegmentGate::begin() noexcept -> void
    {
        if (tick_ == Clock::time_point{})
            tick_ = Clock::now();
    }
    auto HttpSegmentGate::recordRead(std::size_t slot, Clock::duration elapsed,
                                     std::size_t bytes) noexcept -> void
    {
        samples_[slot].bytes_ += bytes;
        samples_[slot].elapsed_ += elapsed;
    }
    auto HttpSegmentGate::progress(std::uint64_t done) noexcept -> void
    {
        if (!measuring() || done < next_ || !live_ || done >= total_)
            return;
        bool all_slow = true;
        for (std::size_t i = 0; i < granted_; ++i)
        {
            if (!(live_ & (1UZ << i)))
                continue;
            const auto& sample = samples_[i];
            if (sample.bytes_ < mib / 8 || sample.elapsed_ <= Clock::duration::zero())
            {
                next_ = done + short_window;
                return;
            }
            const double seconds = std::chrono::duration<double>(sample.elapsed_).count();
            all_slow &= static_cast<double>(sample.bytes_) < low_speed * mib * seconds;
        }
        const auto now = Clock::now();
        const auto elapsed = now - tick_;
        if (elapsed <= Clock::duration::zero())
            return;
        const double rate = static_cast<double>(done - last_) / mib /
                            std::chrono::duration<double>(elapsed).count();
        // An initial burst can consist entirely of data buffered while opening the other range.
        const bool burst = !measured_ && elapsed < std::chrono::milliseconds(2);
        measured_ = true;
        if (!burst)
        {
            low_windows_ = all_slow ? low_windows_ + 1 : 0;
            medium_windows_ = rate < fast_speed ? medium_windows_ + 1 : 0;
            if (low_windows_ >= 2 || (medium_windows_ >= 2 && granted_ == 1))
            {
                const auto target = low_windows_ >= 2 ? limit_ : 2UZ;
                expand(static_cast<std::size_t>(
                    std::min<std::uint64_t>(target, (total_ - done) / minimum_)));
            }
        }
        const bool dual = granted_ == 2 && live_ == 3;
        if (!burst && dual)
        {
            fast_windows_ = !low_windows_ && rate >= fast_speed ? fast_windows_ + 1 : 0;
            seen_fast_ |= fast_windows_ >= 2;
        }
        // Recheck a single slow window promptly. Never retract an in-flight segment.
        auto step = granted_ > 1 ? 2 * mib : mib;
        if (burst || (granted_ > 1 && low_windows_ == 1) || (granted_ == 1 && medium_windows_))
            step = short_window;
        else if (dual && seen_fast_ && !low_windows_)
            step = mib;
        tick_ = now;
        last_ = done;
        samples_.fill({});
        next_ = done + step;
    }
} // namespace aria2_next::segment
