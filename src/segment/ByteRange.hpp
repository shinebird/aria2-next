#pragma once

#include <cstdint>

namespace aria2_next::segment
{
    struct ByteRange
    {
            std::uint64_t offset_ = 0ULL;
            std::uint64_t length_ = 0ULL;

            [[nodiscard]] constexpr auto endOffset() const noexcept -> std::uint64_t
            {
                return offset_ + length_;
            }

            [[nodiscard]] constexpr auto empty() const noexcept -> bool { return length_ == 0ULL; }

            [[nodiscard]] constexpr auto operator==(const ByteRange&) const noexcept
                -> bool = default;
    };
} // namespace aria2_next::segment
