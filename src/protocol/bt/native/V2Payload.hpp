#pragma once

#include "protocol/bt/native/PeerProtocol.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace aria2_next::bt::native
{
    using V2Hash = std::array<std::byte, 32>;

    struct V2Piece
    {
            std::uint32_t slot_;   // Original file slot, including empty and padding entries.
            std::uint64_t offset_; // Relative to the real file.
            std::uint32_t size_, wire_size_, tree_blocks_;
            V2Hash hash_;
    };

    // Immutable, path-independent check data. Parse and verify on a blocking worker.
    class V2Payload
    {
        public:
            explicit V2Payload(std::span<const std::byte> torrent);

            [[nodiscard]] auto infoHash() const noexcept -> const V2Hash& { return info_hash_; }
            [[nodiscard]] auto v1Hash() const noexcept -> const std::optional<InfoHash>&
            {
                return v1_hash_;
            }
            [[nodiscard]] auto pieceSize() const noexcept -> std::uint32_t { return piece_size_; }
            [[nodiscard]] auto pieceCount() const noexcept -> std::uint32_t { return count_; }
            [[nodiscard]] auto length() const noexcept -> std::uint64_t { return length_; }
            [[nodiscard]] auto piece(std::uint32_t index) const -> V2Piece;

            [[nodiscard]] auto wireLength() const noexcept -> std::uint64_t { return wire_length_; }
            [[nodiscard]] auto v1Pieces() const noexcept -> std::span<const InfoHash>
            {
                return v1_pieces_;
            }

            // A hybrid caller supplies the v1 piece, including any virtual trailing zeros.
            enum class Check
            {
                valid,
                corrupt,
                inconsistent
            };
            [[nodiscard]] auto checkPiece(std::uint32_t index,
                                          std::span<const std::byte> data) const -> Check;
            [[nodiscard]] auto verifyPiece(std::uint32_t index,
                                           std::span<const std::byte> data) const -> bool
            {
                return checkPiece(index, data) == Check::valid;
            }

        private:
            struct File
            {
                    std::uint64_t length_;
                    std::uint32_t slot_, first_, hashes_begin_;
            };

            V2Hash info_hash_{};
            std::optional<InfoHash> v1_hash_;
            std::uint32_t piece_size_{}, count_{};
            std::uint64_t length_{}, wire_length_{};
            std::vector<File> files_;
            std::vector<V2Hash> hashes_;
            std::vector<InfoHash> v1_pieces_;
    };
} // namespace aria2_next::bt::native
