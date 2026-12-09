#include "segment/SegmentScheduler.hpp"
#include "segment/ByteRange.hpp"
#include "segment/ByteRangeSet.hpp"

#include <algorithm>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace aria2_next::segment
{
    namespace
    {
        constexpr std::uint64_t min_allowed_split_size = 1024U;
    } // namespace

    SegmentScheduler::SegmentScheduler(std::uint64_t total_length, std::uint64_t min_split_size,
                                       ByteRangeSet completed_ranges)
        : total_length_(total_length),
          min_split_size_(std::max(min_split_size, min_allowed_split_size)),
          completed_(std::move(completed_ranges))
    {
        pending_ = completed_.missingRanges(total_length_);
    }

    auto SegmentScheduler::claimSegment() -> std::optional<ActiveSegment>
    {
        if (!pending_.empty())
        {
            // Pop the largest pending range so workers get substantial chunks first.
            auto best_it = std::ranges::max_element(
                pending_, [](const ByteRange& a, const ByteRange& b) -> bool
                { return a.length_ < b.length_; });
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

        // Dynamic tail-splitting: steal the second half of the largest active segment.
        ActiveSegment* best_active = nullptr;
        std::uint64_t best_remaining = 0U;
        for (auto& seg : active_)
        {
            const std::uint64_t rem = seg.end_ > seg.cursor_ ? (seg.end_ - seg.cursor_) : 0U;
            if (rem > best_remaining)
            {
                best_remaining = rem;
                best_active = &seg;
            }
        }

        if (best_active == nullptr || best_remaining < (min_split_size_ * 2U))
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

    auto SegmentScheduler::reportProgress(std::uint64_t segment_id, std::uint64_t bytes_written)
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
