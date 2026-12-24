#pragma once

#include "segment/ByteRange.hpp"
#include "segment/ByteRangeSet.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <optional>
#include <random>
#include <string_view>
#include <vector>

namespace aria2_next::segment
{
    enum class PieceSelectorMode : std::uint8_t
    {
        default_largest = 0,
        inorder = 1,
        random = 2,
        geom = 3,
    };

    [[nodiscard]] auto parsePieceSelectorMode(std::string_view value) noexcept -> PieceSelectorMode;

    struct ActiveSegment
    {
            std::uint64_t id_ = 0U;
            std::uint64_t start_ = 0U;
            std::uint64_t cursor_ = 0U;
            std::uint64_t end_ = 0U; // half-open [start_, end_)
            double smoothed_bps_ = 0.0;
            std::chrono::steady_clock::time_point last_progress_{};
            std::uint64_t sample_bytes_ = 0U;
    };

    class SegmentScheduler
    {
        public:
            SegmentScheduler(std::uint64_t total_length, std::uint64_t min_split_size,
                             ByteRangeSet completed_ranges,
                             PieceSelectorMode mode = PieceSelectorMode::default_largest,
                             bool eta_tail_split = true);

            auto setEtaTailSplit(bool enabled) noexcept -> void;
            auto setEtaTailSplitFlag(const std::atomic<bool>* flag) noexcept -> void;
            [[nodiscard]] auto etaTailSplitEnabled() const noexcept -> bool;

            // Claim next pending range, or dynamically tail-split an active range
            // (ETA-aware when enabled, otherwise largest remaining bytes).
            [[nodiscard]] auto claimSegment() -> std::optional<ActiveSegment>;

            // Advance active segment cursor and record completed bytes.
            // Returns the updated remaining end (may shrink if tail-stolen by another worker).
            [[nodiscard]] auto reportProgress(std::uint64_t segment_id, std::uint64_t bytes_written,
                                              std::chrono::steady_clock::time_point now = {})
                -> std::uint64_t;

            // Release unfinished portion back to pending pool (e.g. on worker failure/cancel).
            auto releaseSegment(std::uint64_t segment_id) -> void;

            // Mark segment completely done and remove from active list.
            auto finishSegment(std::uint64_t segment_id) -> void;

            [[nodiscard]] auto isComplete() const noexcept -> bool;
            [[nodiscard]] auto completedBytes() const noexcept -> std::uint64_t;
            [[nodiscard]] auto totalLength() const noexcept -> std::uint64_t;
            [[nodiscard]] auto completedRanges() const -> const ByteRangeSet&;

        private:
            std::uint64_t total_length_ = 0U;
            std::uint64_t min_split_size_ = 1048576U;
            std::uint64_t next_segment_id_ = 1U;
            PieceSelectorMode mode_ = PieceSelectorMode::default_largest;
            bool eta_tail_split_ = true;
            const std::atomic<bool>* eta_tail_split_flag_ = nullptr;
            std::mt19937_64 rng_;
            ByteRangeSet completed_;
            std::vector<ByteRange> pending_;
            std::vector<ActiveSegment> active_;
    };
} // namespace aria2_next::segment
