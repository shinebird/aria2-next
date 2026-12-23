#pragma once

#include "protocol/bt/native/PeerProtocol.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace aria2_next::bt::native
{
    // Verify a cached layer before reusing it during magnet completion.
    [[nodiscard]] auto verifyPieceLayer(const V2Hash& root, std::uint32_t pieceSize,
                                        std::span<const std::byte> bytes) -> bool;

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
            // Optional scratch holds both parents and leaves. Only consume it on success.
            [[nodiscard]] auto checkPiece(std::uint32_t index, std::span<const std::byte> data,
                                          std::span<V2Hash> nodes = {}) const -> Check;
            [[nodiscard]] auto verifyPiece(std::uint32_t index,
                                           std::span<const std::byte> data) const -> bool
            {
                return checkPiece(index, data) == Check::valid;
            }

            struct File
            {
                    std::uint64_t length_;
                    std::uint32_t slot_, first_, hashes_begin_;
                    V2Hash root_;
            };
            [[nodiscard]] auto files() const noexcept -> std::span<const File> { return files_; }
            [[nodiscard]] auto pieceLayer(std::size_t file) const -> std::span<const V2Hash>;

            // Heap order: parents[1] is the root, parents[0] the missing base node.
            // The caller owns bit_ceil(leaves.size()) entries. Leaves stay in the metadata.
            static void buildParents(std::span<const V2Hash> leaves, unsigned base,
                                     std::span<V2Hash> parents);

        private:
            V2Hash info_hash_{};
            std::optional<InfoHash> v1_hash_;
            std::uint32_t piece_size_{}, count_{};
            std::uint64_t length_{}, wire_length_{};
            std::vector<File> files_;
            std::vector<V2Hash> hashes_;
            std::vector<InfoHash> v1_pieces_;
    };
} // namespace aria2_next::bt::native
