#include "protocol/bt/native/VerifiedPieces.hpp"

#include <algorithm>
#include <stdexcept>

namespace aria2_next::bt::native
{
    namespace
    {
        auto mask(std::uint32_t i) -> std::byte { return std::byte(0x80U >> (i % 8)); }
    } // namespace
    VerifiedPieces::VerifiedPieces(const V1Payload& file)
        : length_(file.length_), size_(file.piece_size_),
          count_(static_cast<std::uint32_t>(file.piece_hashes_.size()))
    {
        if (!file.valid())
            throw std::invalid_argument("Invalid v1 piece layout");
        bits_.resize((count_ + 7) / 8);
    }
    auto VerifiedPieces::prefixBytes() const noexcept -> std::uint64_t
    {
        return std::min(length_, std::uint64_t(prefix_) * size_);
    }
    auto VerifiedPieces::has(std::uint32_t i) const -> bool
    {
        return i < count_ && (bits_[i / 8] & mask(i)) != std::byte{};
    }
    auto VerifiedPieces::requiredSize(std::uint64_t begin, std::uint64_t end) const -> std::uint64_t
    {
        while (end > begin)
        {
            const auto i = static_cast<std::uint32_t>((end - 1) / size_);
            if (has(i))
                return end - begin;
            end = std::uint64_t(i) * size_;
        }
        return 0;
    }
    void VerifiedPieces::mark(std::uint32_t i)
    {
        if (i >= count_)
            throw std::out_of_range("Invalid verified piece");
        if (has(i))
            return;
        bits_[i / 8] |= mask(i);
        bytes_ += std::min<std::uint64_t>(size_, length_ - std::uint64_t(i) * size_);
        if (i == prefix_)
            while (has(prefix_))
                ++prefix_;
    }
    auto VerifiedPieces::restore(std::span<const std::byte> bits) -> bool
    {
        if (bytes_ || bits.size() != bits_.size() ||
            (count_ % 8 && (std::to_integer<unsigned>(bits.back()) & (0xffU >> (count_ % 8)))))
            return false;
        for (std::uint32_t i = 0; i < count_; ++i)
            if ((bits[i / 8] & mask(i)) != std::byte{})
                mark(i);
        return true;
    }
} // namespace aria2_next::bt::native
