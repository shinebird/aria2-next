#pragma once

#include "protocol/bt/native/V1Payload.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace aria2_next::bt::native
{
    // MSB first, as on the wire. A saved map is a progress hint only.
    // Every transfer builds a fresh map from verified reads and completed writes.
    class VerifiedPieces
    {
        public:
            explicit VerifiedPieces(const V1Payload& file);
            auto count() const noexcept -> std::uint32_t { return count_; }
            auto bytes() const noexcept -> std::uint64_t { return bytes_; }
            auto prefixBytes() const noexcept -> std::uint64_t;
            auto bitmap() const noexcept -> std::span<const std::byte> { return bits_; }
            auto has(std::uint32_t index) const -> bool;
            // Minimum file size needed to cover verified bytes in [begin,end).
            auto requiredSize(std::uint64_t begin, std::uint64_t end) const -> std::uint64_t;
            void mark(std::uint32_t index);
            auto restore(std::span<const std::byte> bits) -> bool;

        private:
            std::uint64_t length_, bytes_{};
            std::uint32_t size_, count_, prefix_{};
            std::vector<std::byte> bits_;
    };
} // namespace aria2_next::bt::native
