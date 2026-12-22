#pragma once

#include "protocol/bt/native/PeerProtocol.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace aria2_next::bt::native
{
    // Only partial tasks allocate this projection. Indices stay in torrent order.
    struct FileSelection
    {
            std::vector<std::uint32_t> wanted_;
            std::uint64_t total_{};
    };

    // The v1 piece stream is contiguous even when a piece spans several files.
    struct V1Payload
    {
            InfoHash info_hash_{};
            std::uint64_t length_{};
            std::uint32_t piece_size_{};
            std::vector<InfoHash> piece_hashes_;

            std::shared_ptr<const FileSelection> selection_{};

            [[nodiscard]] auto targetLength() const noexcept -> std::uint64_t
            {
                return selection_ ? selection_->total_ : length_;
            }

            // Bound both the assembled piece and the owned hash table for one transfer.
            static constexpr std::uint32_t max_piece_size = 16U * 1024 * 1024;
            static constexpr std::size_t max_pieces = 1024U * 1024;

            [[nodiscard]] auto valid() const noexcept -> bool
            {
                return (!selection_ || (selection_->wanted_.size() == piece_hashes_.size() &&
                                        selection_->total_ && selection_->total_ <= length_)) &&
                       length_ && piece_size_ && piece_size_ <= max_piece_size &&
                       piece_hashes_.size() <= max_pieces &&
                       (length_ - 1) / piece_size_ + 1 == piece_hashes_.size();
            }
    };

    // BlockingPool or startup only. No file path from a torrent is used for output.
    [[nodiscard]] auto parseSingleFileV1(std::span<const std::byte> torrent) -> V1Payload;
} // namespace aria2_next::bt::native
