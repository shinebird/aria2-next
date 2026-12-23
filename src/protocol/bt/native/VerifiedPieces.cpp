#include "protocol/bt/native/VerifiedPieces.hpp"

#include "checksum/DigestEngine.hpp"

#include <algorithm>
#include <array>
#include <stdexcept>

namespace aria2_next::bt::native
{
    namespace
    {
        auto mask(std::uint32_t i) -> std::byte { return std::byte(0x80U >> (i % 8)); }
    } // namespace
    VerifiedPieces::VerifiedPieces(const V1Payload& file)
        : length_(file.length_), size_(file.piece_size_),
          count_(static_cast<std::uint32_t>(file.pieceHashes().size())), selection_(file.selection_)
    {
        if (!file.valid())
            throw std::invalid_argument("Invalid v1 piece layout");
        bits_.resize((count_ + 7) / 8);
        if (selection_)
            written_.resize(bits_.size());
    }
    auto VerifiedPieces::prefixBytes() const noexcept -> std::uint64_t
    {
        return std::min(length_, std::uint64_t(prefix_) * size_);
    }
    auto VerifiedPieces::has(std::uint32_t i) const -> bool
    {
        return i < count_ && (bits_[i / 8] & mask(i)) != std::byte{};
    }
    auto VerifiedPieces::completed(std::uint32_t i) const -> bool
    {
        return i < count_ && (progressMap()[i / 8] & mask(i)) != std::byte{};
    }
    auto VerifiedPieces::requiredSize(std::uint64_t begin, std::uint64_t end) const -> std::uint64_t
    {
        while (end > begin)
        {
            const auto i = static_cast<std::uint32_t>((end - 1) / size_);
            if (completed(i))
                return end - begin;
            end = std::uint64_t(i) * size_;
        }
        return 0;
    }
    void VerifiedPieces::verifyPadding(std::span<const InfoHash> hashes)
    {
        if (!selection_ || selection_->padding_.empty())
            return;
        if (hashes.size() != count_)
            throw std::invalid_argument("Invalid v1 hash count");
        // All full padding pieces share one digest. Only the tail can be shorter.
        static constexpr std::array<std::byte, block_size> zeros{};
        std::vector<std::byte> digest;
        for (std::uint32_t i = 0; i < count_; ++i)
        {
            const auto size = std::min<std::uint64_t>(size_, length_ - std::uint64_t(i) * size_);
            if (selection_->paddingBytes(i) != size)
                continue;
            if (digest.empty() || size != size_)
            {
                auto hash = checksum::DigestEngine::create("sha-1");
                if (!hash)
                    throw ProtocolError("Missing v1 piece digest");
                for (auto n = size; n;)
                {
                    const auto chunk = std::min<std::uint64_t>(n, zeros.size());
                    hash->update(std::span(zeros).first(chunk));
                    n -= chunk;
                }
                digest = hash->finalizeBytes();
            }
            if (!std::ranges::equal(digest, hashes[i]))
                throw ProtocolError("Invalid v1 padding piece");
            mark(i);
        }
    }
    void VerifiedPieces::mark(std::uint32_t i)
    {
        if (i >= count_)
            throw std::out_of_range("Invalid verified piece");
        if (completed(i))
            return;
        const auto size = std::min<std::uint64_t>(size_, length_ - std::uint64_t(i) * size_);
        const auto wanted = selection_ ? selection_->wanted_[i] : size;
        const auto padding = selection_ ? selection_->paddingBytes(i) : 0;
        if ((!wanted && padding != size) || wanted + padding > size)
            throw std::invalid_argument("Invalid selected piece");
        completed_ += wanted;
        if (selection_)
            written_[i / 8] |= mask(i);
        if (wanted + padding != size)
            return;
        bits_[i / 8] |= mask(i);
        bytes_ += size;
        if (wanted)
            uploadable_ = true;
        if (i == prefix_)
            while (has(prefix_))
                ++prefix_;
    }
    auto VerifiedPieces::restore(std::span<const std::byte> bits) -> bool
    {
        if (completed_ || bytes_ || bits.size() != bits_.size() ||
            (count_ % 8 && (std::to_integer<unsigned>(bits.back()) & (0xffU >> (count_ % 8)))))
            return false;
        for (std::uint32_t i = 0; i < count_; ++i)
            if ((bits[i / 8] & mask(i)) != std::byte{})
            {
                if (selection_ && !selection_->wanted_[i] &&
                    selection_->paddingBytes(i) !=
                        std::min<std::uint64_t>(size_, length_ - std::uint64_t(i) * size_))
                    return false;
                mark(i);
            }
        return true;
    }
} // namespace aria2_next::bt::native
