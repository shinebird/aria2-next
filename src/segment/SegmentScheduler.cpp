#include "segment/SegmentScheduler.hpp"
#include "segment/ByteRange.hpp"
#include "segment/ByteRangeSet.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <random>
#include <string_view>
#include <utility>
#include <vector>

namespace aria2_next::segment
{
    namespace
    {
        constexpr std::uint64_t min_allowed_split_size = 1024U;
        constexpr double min_eta_split_threshold_sec = 1.0;
        constexpr auto speed_sample_window = std::chrono::milliseconds(50);
        constexpr double speed_ema_alpha = 0.3;
    } // namespace

    auto parsePieceSelectorMode(std::string_view value) noexcept -> PieceSelectorMode
    {
        if (util::iequalsAscii(value, "inorder"))
        {
            return PieceSelectorMode::inorder;
        }
        if (util::iequalsAscii(value, "random"))
        {
            return PieceSelectorMode::random;
        }
        if (util::iequalsAscii(value, "geom"))
        {
            return PieceSelectorMode::geom;
        }
        return PieceSelectorMode::default_largest;
    }

    SegmentScheduler::SegmentScheduler(std::uint64_t total_length, std::uint64_t min_split_size,
                                       ByteRangeSet completed_ranges, PieceSelectorMode mode,
                                       bool eta_tail_split)
        : total_length_(total_length),
          min_split_size_(std::max(min_split_size, min_allowed_split_size)), mode_(mode),
          eta_tail_split_(eta_tail_split), rng_(std::random_device{}()),
          completed_(std::move(completed_ranges))
    {
        pending_ = completed_.missingRanges(total_length_);
    }

    auto SegmentScheduler::setEtaTailSplit(bool enabled) noexcept -> void
    {
        eta_tail_split_ = enabled;
    }

    auto SegmentScheduler::setEtaTailSplitFlag(const std::atomic<bool>* flag) noexcept -> void
    {
        eta_tail_split_flag_ = flag;
    }

    auto SegmentScheduler::etaTailSplitEnabled() const noexcept -> bool
    {
        return eta_tail_split_flag_ != nullptr
                   ? eta_tail_split_flag_->load(std::memory_order_relaxed)
                   : eta_tail_split_;
    }

    auto SegmentScheduler::claimSegment() -> std::optional<ActiveSegment>
    {
        if (!pending_.empty())
        {
            auto best_it = pending_.begin();
            switch (mode_)
            {
            case PieceSelectorMode::default_largest:
                best_it = std::ranges::max_element(
                    pending_, [](const ByteRange& a, const ByteRange& b) -> bool
                    { return a.length_ < b.length_; });
                break;
            case PieceSelectorMode::inorder:
                best_it = std::ranges::min_element(
                    pending_, [](const ByteRange& a, const ByteRange& b) -> bool
                    { return a.offset_ < b.offset_; });
                break;
            case PieceSelectorMode::random:
            {
                std::uniform_int_distribution<std::size_t> dist(0U, pending_.size() - 1U);
                best_it = pending_.begin() + static_cast<std::ptrdiff_t>(dist(rng_));
                break;
            }
            case PieceSelectorMode::geom:
            {
                std::ranges::sort(pending_, [](const ByteRange& a, const ByteRange& b) noexcept
                                  { return a.offset_ < b.offset_; });
                const std::size_t count = pending_.size();
                if (count > 1U)
                {
                    const std::size_t capped = std::min<std::size_t>(count, 64U);
                    const double total_weight = 2.0 - std::ldexp(1.0, 1 - static_cast<int>(capped));
                    std::uniform_real_distribution<double> dist(0.0, total_weight);
                    const double pick = dist(rng_);
                    double accum = 0.0;
                    double weight = 1.0;
                    std::size_t chosen = 0U;
                    for (std::size_t i = 0U; i < capped; ++i)
                    {
                        accum += weight;
                        if (pick <= accum)
                        {
                            chosen = i;
                            break;
                        }
                        weight *= 0.5;
                    }
                    best_it = pending_.begin() + static_cast<std::ptrdiff_t>(chosen);
                }
                break;
            }
            }
            const ByteRange range = *best_it;
            pending_.erase(best_it);

            ActiveSegment seg;
            seg.id_ = next_segment_id_++;
            seg.start_ = range.offset_;
            seg.cursor_ = range.offset_;
            seg.end_ = range.endOffset();
            active_.push_back(seg);
            return seg;
        }

        // Dynamic tail-splitting: steal the second half of the selected active segment.
        const std::uint64_t min_splittable = min_split_size_ * 2U;
        const bool use_eta = etaTailSplitEnabled();
        ActiveSegment* best_active = nullptr;
        std::uint64_t best_remaining = 0U;

        if (use_eta)
        {
            ActiveSegment* best_eta_seg = nullptr;
            double best_eta_sec = 0.0;
            ActiveSegment* best_unsampled_seg = nullptr;
            std::uint64_t best_unsampled_rem = 0U;

            for (auto& seg : active_)
            {
                const std::uint64_t rem = seg.end_ > seg.cursor_ ? (seg.end_ - seg.cursor_) : 0U;
                if (rem < min_splittable)
                {
                    continue;
                }
                if (seg.smoothed_bps_ > 0.0)
                {
                    const double eta_sec = static_cast<double>(rem) / seg.smoothed_bps_;
                    if (eta_sec >= min_eta_split_threshold_sec && eta_sec > best_eta_sec)
                    {
                        best_eta_sec = eta_sec;
                        best_eta_seg = &seg;
                    }
                }
                else if (rem > best_unsampled_rem)
                {
                    best_unsampled_rem = rem;
                    best_unsampled_seg = &seg;
                }
            }

            if (best_eta_seg != nullptr)
            {
                best_active = best_eta_seg;
            }
            else if (best_unsampled_seg != nullptr)
            {
                best_active = best_unsampled_seg;
            }
            if (best_active != nullptr)
            {
                best_remaining = best_active->end_ - best_active->cursor_;
            }
        }
        else
        {
            for (auto& seg : active_)
            {
                const std::uint64_t rem = seg.end_ > seg.cursor_ ? (seg.end_ - seg.cursor_) : 0U;
                if (rem > best_remaining)
                {
                    best_remaining = rem;
                    best_active = &seg;
                }
            }
        }

        if (best_active == nullptr || best_remaining < min_splittable)
        {
            return std::nullopt;
        }

        const std::uint64_t half = best_remaining / 2U;
        const std::uint64_t split_point = best_active->end_ - half;

        ActiveSegment stolen;
        stolen.id_ = next_segment_id_++;
        stolen.start_ = split_point;
        stolen.cursor_ = split_point;
        stolen.end_ = best_active->end_;
        best_active->end_ = split_point;

        active_.push_back(stolen);
        return stolen;
    }

    auto SegmentScheduler::reportProgress(std::uint64_t segment_id, std::uint64_t bytes_written,
                                          std::chrono::steady_clock::time_point now)
        -> std::uint64_t
    {
        for (auto& seg : active_)
        {
            if (seg.id_ == segment_id)
            {
                const std::uint64_t prev_cursor = seg.cursor_;
                const std::uint64_t max_add =
                    seg.end_ > seg.cursor_ ? (seg.end_ - seg.cursor_) : 0U;
                const std::uint64_t actual = std::min(bytes_written, max_add);
                seg.cursor_ += actual;
                if (actual > 0U)
                {
                    completed_.add(prev_cursor, actual);
                    if (etaTailSplitEnabled())
                    {
                        if (now.time_since_epoch().count() == 0)
                        {
                            now = std::chrono::steady_clock::now();
                        }
                        if (seg.last_progress_.time_since_epoch().count() == 0)
                        {
                            seg.last_progress_ = now;
                            seg.sample_bytes_ = actual;
                        }
                        else
                        {
                            seg.sample_bytes_ += actual;
                            const auto elapsed = now - seg.last_progress_;
                            if (elapsed >= speed_sample_window)
                            {
                                const double secs = std::chrono::duration<double>(elapsed).count();
                                const double inst_bps =
                                    static_cast<double>(seg.sample_bytes_) / secs;
                                seg.smoothed_bps_ =
                                    seg.smoothed_bps_ <= 0.0
                                        ? inst_bps
                                        : (speed_ema_alpha * inst_bps +
                                           (1.0 - speed_ema_alpha) * seg.smoothed_bps_);
                                seg.last_progress_ = now;
                                seg.sample_bytes_ = 0U;
                            }
                        }
                    }
                }
                return seg.end_;
            }
        }
        return 0U;
    }

    auto SegmentScheduler::releaseSegment(std::uint64_t segment_id) -> void
    {
        for (auto it = active_.begin(); it != active_.end(); ++it)
        {
            if (it->id_ == segment_id)
            {
                if (it->cursor_ < it->end_)
                {
                    pending_.push_back({it->cursor_, it->end_ - it->cursor_});
                }
                active_.erase(it);
                return;
            }
        }
    }

    auto SegmentScheduler::finishSegment(std::uint64_t segment_id) -> void
    {
        for (auto it = active_.begin(); it != active_.end(); ++it)
        {
            if (it->id_ == segment_id)
            {
                active_.erase(it);
                return;
            }
        }
    }

    auto SegmentScheduler::isComplete() const noexcept -> bool
    {
        return completed_.completedBytes() >= total_length_ && pending_.empty() && active_.empty();
    }

    auto SegmentScheduler::completedBytes() const noexcept -> std::uint64_t
    {
        return completed_.completedBytes();
    }

    auto SegmentScheduler::totalLength() const noexcept -> std::uint64_t { return total_length_; }

    auto SegmentScheduler::completedRanges() const -> const ByteRangeSet& { return completed_; }
} // namespace aria2_next::segment
