#pragma once

#include "protocol/bt/native/PeerProtocol.hpp"
#include "protocol/bt/native/V2Payload.hpp"
#include "protocol/bt/native/V2PeerProtocol.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace aria2_next::bt::native
{
    struct Padding
    {
            std::uint64_t begin_, end_;
    };

    // Partial and padded tasks project the aligned stream onto visible files.
    struct FileSelection
    {
            std::vector<std::uint32_t> wanted_;
            std::uint64_t total_{};
            bool partial_{true};
            // Padded torrents only. The last offset is the end of the wire stream.
            std::vector<std::uint64_t> offsets_{};
            std::vector<Padding> padding_{};
            std::vector<std::uint32_t> pad_bytes_{};

            auto paddingBytes(std::uint32_t i) const noexcept -> std::uint32_t
            {
                return pad_bytes_.empty() ? 0 : pad_bytes_[i];
            }
    };

    // Shared transfer layout. Only v1 pieces may span multiple real files.
    struct V1Payload
    {
            InfoHash info_hash_{};
            std::uint64_t length_{};
            std::uint32_t piece_size_{};
            std::vector<InfoHash> piece_hashes_;

            std::shared_ptr<const FileSelection> selection_{};

            // Alias the immutable, hash-checked info section owned by the parsed torrent.
            std::shared_ptr<const std::byte[]> info_{};
            std::uint32_t info_size_{};

            // Pure v2 has no v1 hash table. Hybrids keep it beside the v2 layers.
            std::shared_ptr<const V2Payload> v2_{};
            [[nodiscard]] auto pureV2() const noexcept -> bool { return v2_ && !v2_->v1Hash(); }
            [[nodiscard]] auto identity() const -> V2Identity
            {
                return {v2_->infoHash(), v2_->v1Hash()};
            }
            [[nodiscard]] auto pieceCount() const noexcept -> std::size_t
            {
                return v2_ ? v2_->pieceCount() : piece_hashes_.size();
            }
            [[nodiscard]] auto slotLength(std::uint32_t index) const noexcept -> std::uint32_t
            {
                const auto offset = std::uint64_t(index) * piece_size_;
                return static_cast<std::uint32_t>(
                    std::min<std::uint64_t>(piece_size_, length_ - offset));
            }
            [[nodiscard]] auto pieceHashes() const noexcept -> std::span<const InfoHash>
            {
                return v2_ ? v2_->v1Pieces() : std::span<const InfoHash>(piece_hashes_);
            }
            [[nodiscard]] auto verifyPiece(std::uint32_t index,
                                           std::span<const std::byte> data) const -> bool;

            [[nodiscard]] auto targetLength() const noexcept -> std::uint64_t
            {
                return selection_ ? selection_->total_ : length_;
            }

            [[nodiscard]] auto partial() const noexcept -> bool
            {
                return selection_ && selection_->partial_;
            }
            [[nodiscard]] auto offsets() const noexcept -> std::span<const std::uint64_t>
            {
                return selection_ ? std::span<const std::uint64_t>(selection_->offsets_)
                                  : std::span<const std::uint64_t>{};
            }
            [[nodiscard]] auto paddingFor(std::uint32_t index) const -> std::span<const Padding>
            {
                // Pure v2 never requests or hashes the alignment gap.
                if (pureV2() || !selection_ || !selection_->paddingBytes(index))
                    return {};
                const auto begin = std::uint64_t(index) * piece_size_;
                const auto& pads = selection_->padding_;
                const auto first = std::ranges::upper_bound(pads, begin, {}, &Padding::end_);
                const auto last = std::lower_bound(first, pads.end(), begin + piece_size_,
                                                   [](const Padding& p, std::uint64_t end)
                                                   { return p.begin_ < end; });
                return {first, last};
            }

            // Bound both the assembled piece and the owned hash table for one transfer.
            static constexpr std::uint32_t max_piece_size = 64U * 1024 * 1024;
            static constexpr std::size_t max_pieces = 4U * 1024 * 1024;
            static constexpr std::size_t max_torrent_bytes = 64U * 1000 * 1000;

            [[nodiscard]] auto valid() const noexcept -> bool
            {
                if (v2_ && (!piece_hashes_.empty() ||
                            (pureV2() ? !std::equal(info_hash_.begin(), info_hash_.end(),
                                                    v2_->infoHash().begin())
                                      : v2_->v1Hash() != info_hash_) ||
                            v2_->pieceSize() != piece_size_ || v2_->wireLength() != length_))
                    return false;
                const auto count = pieceCount();
                return (!selection_ || (selection_->wanted_.size() == count &&
                                        (selection_->pad_bytes_.empty() ||
                                         selection_->pad_bytes_.size() == count) &&
                                        selection_->total_ && selection_->total_ <= length_)) &&
                       length_ && piece_size_ && piece_size_ <= max_piece_size &&
                       count <= max_pieces && (length_ - 1) / piece_size_ + 1 == count;
            }
    };

    // BlockingPool or startup only. No file path from a torrent is used for output.
    [[nodiscard]] auto parseSingleFileV1(std::span<const std::byte> torrent) -> V1Payload;
} // namespace aria2_next::bt::native
