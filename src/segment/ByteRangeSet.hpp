#pragma once

#include "segment/ByteRange.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace aria2_next::segment
{
    class ByteRangeSet
    {
        public:
            ByteRangeSet() = default;

            auto add(std::uint64_t offset, std::uint64_t length) -> void;
            auto add(ByteRange range) -> void;
            auto subtract(std::uint64_t offset, std::uint64_t length) -> void;
            auto clear() noexcept -> void;

            [[nodiscard]] auto empty() const noexcept -> bool;
            [[nodiscard]] auto intervals() const noexcept -> std::span<const ByteRange>;
            [[nodiscard]] auto completedBytes() const noexcept -> std::uint64_t;
            [[nodiscard]] auto isComplete(std::uint64_t total_length) const noexcept -> bool;
            [[nodiscard]] auto contains(std::uint64_t offset, std::uint64_t length) const noexcept
                -> bool;
            [[nodiscard]] auto missingRanges(std::uint64_t total_length) const
                -> std::vector<ByteRange>;

            [[nodiscard]] auto serializePackedLe() const -> std::vector<std::byte>;
            [[nodiscard]] static auto deserializePackedLe(std::span<const std::byte> data)
                -> std::optional<ByteRangeSet>;

            [[nodiscard]] static auto fromBitfield(std::span<const std::byte> bitfield,
                                                   std::uint64_t piece_length,
                                                   std::uint64_t total_length) -> ByteRangeSet;

        private:
            std::vector<ByteRange> intervals_;
            std::uint64_t completed_bytes_ = 0ULL;
    };
} // namespace aria2_next::segment
