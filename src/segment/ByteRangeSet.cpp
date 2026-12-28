#include "segment/ByteRangeSet.hpp"
#include "segment/ByteRange.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace aria2_next::segment
{
    namespace
    {
        constexpr std::size_t bytes_per_u64 = 8U;
        constexpr std::size_t bytes_per_interval = 16U;
        constexpr std::size_t bits_per_byte = 8U;

        auto appendU64Le(std::vector<std::byte>& out, std::uint64_t val) -> void
        {
            for (std::size_t shift = 0U; shift < bytes_per_u64; ++shift)
            {
                out.push_back(static_cast<std::byte>((val >> (shift * bits_per_byte)) & 0xFFULL));
            }
        }

        auto readU64Le(std::span<const std::byte> src) noexcept -> std::uint64_t
        {
            std::uint64_t result = 0ULL;
            for (std::size_t shift = 0U; shift < bytes_per_u64; ++shift)
            {
                result |= static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(src[shift]))
                          << (shift * bits_per_byte);
            }
            return result;
        }
    } // namespace

    auto ByteRangeSet::add(ByteRange range) -> void { add(range.offset_, range.length_); }

    auto ByteRangeSet::add(std::uint64_t offset, std::uint64_t length) -> void
    {
        if (length == 0ULL)
        {
            return;
        }
        const std::uint64_t new_end = offset + length;
        auto first = std::lower_bound(intervals_.begin(), intervals_.end(), offset,
                                      [](const ByteRange& iv, std::uint64_t off)
                                      { return iv.endOffset() < off; });
        if (first == intervals_.end() || first->offset_ > new_end)
        {
            intervals_.insert(first, {.offset_ = offset, .length_ = length});
            completed_bytes_ += length;
            return;
        }

        std::uint64_t cur_start = std::min(first->offset_, offset);
        std::uint64_t cur_end = std::max(first->endOffset(), new_end);
        std::uint64_t removed_bytes = first->length_;
        auto last = std::next(first);
        while (last != intervals_.end() && last->offset_ <= cur_end)
        {
            cur_end = std::max(cur_end, last->endOffset());
            removed_bytes += last->length_;
            ++last;
        }

        const std::uint64_t merged_len = cur_end - cur_start;
        first->offset_ = cur_start;
        first->length_ = merged_len;
        completed_bytes_ = (completed_bytes_ - removed_bytes) + merged_len;
        if (last != std::next(first))
        {
            intervals_.erase(std::next(first), last);
        }
    }

    auto ByteRangeSet::subtract(std::uint64_t offset, std::uint64_t length) -> void
    {
        if (length == 0ULL || intervals_.empty())
        {
            return;
        }
        const std::uint64_t cut_end = offset + length;

        std::vector<ByteRange> updated;
        updated.reserve(intervals_.size() + 1U);
        std::uint64_t new_total = 0ULL;
        for (const auto& iv : intervals_)
        {
            const std::uint64_t iv_end = iv.endOffset();
            if (iv_end <= offset || iv.offset_ >= cut_end)
            {
                updated.push_back(iv);
                new_total += iv.length_;
                continue;
            }
            if (iv.offset_ < offset)
            {
                const std::uint64_t left_len = offset - iv.offset_;
                updated.push_back({.offset_ = iv.offset_, .length_ = left_len});
                new_total += left_len;
            }
            if (iv_end > cut_end)
            {
                const std::uint64_t right_len = iv_end - cut_end;
                updated.push_back({.offset_ = cut_end, .length_ = right_len});
                new_total += right_len;
            }
        }
        intervals_ = std::move(updated);
        completed_bytes_ = new_total;
    }

    auto ByteRangeSet::clear() noexcept -> void
    {
        intervals_.clear();
        completed_bytes_ = 0ULL;
    }

    auto ByteRangeSet::empty() const noexcept -> bool { return intervals_.empty(); }

    auto ByteRangeSet::intervals() const noexcept -> std::span<const ByteRange>
    {
        return intervals_;
    }

    auto ByteRangeSet::completedBytes() const noexcept -> std::uint64_t { return completed_bytes_; }

    auto ByteRangeSet::isComplete(std::uint64_t total_length) const noexcept -> bool
    {
        if (total_length == 0ULL)
        {
            return true;
        }
        return intervals_.size() == 1U && intervals_.front().offset_ == 0ULL &&
               intervals_.front().length_ >= total_length;
    }

    auto ByteRangeSet::contains(std::uint64_t offset, std::uint64_t length) const noexcept -> bool
    {
        if (length == 0ULL)
        {
            return true;
        }
        const std::uint64_t target_end = offset + length;
        for (const auto& iv : intervals_)
        {
            if (iv.offset_ <= offset && iv.endOffset() >= target_end)
            {
                return true;
            }
            if (iv.offset_ > offset)
            {
                break;
            }
        }
        return false;
    }

    auto ByteRangeSet::missingRanges(std::uint64_t total_length) const -> std::vector<ByteRange>
    {
        std::vector<ByteRange> missing;
        std::uint64_t cursor = 0ULL;
        for (const auto& iv : intervals_)
        {
            if (iv.offset_ >= total_length)
            {
                break;
            }
            if (iv.offset_ > cursor)
            {
                missing.push_back({.offset_ = cursor, .length_ = iv.offset_ - cursor});
            }
            cursor = std::max(cursor, std::min(iv.endOffset(), total_length));
        }
        if (cursor < total_length)
        {
            missing.push_back({.offset_ = cursor, .length_ = total_length - cursor});
        }
        return missing;
    }

    auto ByteRangeSet::serializePackedLe() const -> std::vector<std::byte>
    {
        std::vector<std::byte> out;
        out.reserve(intervals_.size() * bytes_per_interval);
        for (const auto& iv : intervals_)
        {
            appendU64Le(out, iv.offset_);
            appendU64Le(out, iv.length_);
        }
        return out;
    }

    auto ByteRangeSet::deserializePackedLe(std::span<const std::byte> data)
        -> std::optional<ByteRangeSet>
    {
        if ((data.size() % bytes_per_interval) != 0U)
        {
            return std::nullopt;
        }
        ByteRangeSet result;
        for (std::size_t pos = 0U; pos < data.size(); pos += bytes_per_interval)
        {
            const std::uint64_t off = readU64Le(data.subspan(pos, bytes_per_u64));
            const std::uint64_t len = readU64Le(data.subspan(pos + bytes_per_u64, bytes_per_u64));
            result.add(off, len);
        }
        return result;
    }

    auto ByteRangeSet::fromBitfield(std::span<const std::byte> bitfield, std::uint64_t piece_length,
                                    std::uint64_t total_length) -> ByteRangeSet
    {
        ByteRangeSet result;
        if (piece_length == 0ULL || total_length == 0ULL)
        {
            return result;
        }
        const std::uint64_t num_pieces = (total_length + piece_length - 1ULL) / piece_length;
        for (std::uint64_t idx = 0ULL; idx < num_pieces; ++idx)
        {
            const auto byte_idx = static_cast<std::size_t>(idx / bits_per_byte);
            if (byte_idx >= bitfield.size())
            {
                break;
            }
            const auto bit_mask = static_cast<std::uint8_t>(0x80U >> (idx % bits_per_byte));
            if ((std::to_integer<std::uint8_t>(bitfield[byte_idx]) & bit_mask) != 0U)
            {
                const std::uint64_t off = idx * piece_length;
                const std::uint64_t len = std::min(piece_length, total_length - off);
                result.add(off, len);
            }
        }
        return result;
    }
} // namespace aria2_next::segment
