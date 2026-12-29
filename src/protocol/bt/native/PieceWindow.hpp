#pragma once

#include "protocol/bt/native/V1Payload.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace aria2_next::bt::native
{
    class VerifiedPieces;
    // Fixed storage for at most eight missing pieces. A slot is recycled only
    // after verification and the asynchronous write have both finished.
    class PieceWindow
    {
        public:
            explicit PieceWindow(const V1Payload& file, std::uint64_t budget);
            [[nodiscard]] auto bytes() const -> std::uint64_t;
            void allocate(const VerifiedPieces& verified,
                          std::span<const std::uint32_t> priority = {});
            void setRarestFirst(bool enabled) noexcept { rarest_first_ = enabled; }
            void setEndgameEnabled(bool enabled) noexcept { endgame_enabled_ = enabled; }
            void setPiecePriorities(std::span<const std::uint8_t> weights);
            void initAvailability(std::size_t piece_count);
            void updateAvailability(std::span<const std::uint16_t> counts);
            void incrementAvailability(std::uint32_t piece) noexcept;
            void decrementAvailability(std::uint32_t piece) noexcept;
            void decrementAvailabilityBits(std::span<const std::byte> bits) noexcept;
            [[nodiscard]] auto canSupply(std::span<const std::byte> available) const -> bool;
            auto pick(std::uint8_t peer, std::span<const std::byte> available,
                      std::span<const std::uint32_t> allowed_pieces = {},
                      std::span<const std::uint32_t> suggested_pieces = {})
                -> std::optional<BlockRequest>;
            [[nodiscard]] auto isEndgame() const noexcept -> bool;
            auto pickEndgame(std::uint8_t peer, std::span<const std::byte> available,
                             std::span<const BlockRequest> already_sent)
                -> std::optional<BlockRequest>;
            auto accept(std::uint8_t peer, const MessageView& message,
                        const BlockRequest* unsent = nullptr, std::uint64_t contributor = 0,
                        bool allow_endgame = false, std::uint8_t* prev_owner = nullptr)
                -> std::size_t;
            [[nodiscard]] auto reserveDirectTarget(std::uint8_t peer, std::uint32_t piece,
                                                   std::uint32_t offset, std::uint32_t length,
                                                   const BlockRequest* unsent, bool allow_endgame)
                -> std::span<std::byte>;
            void releaseDirectTarget(std::uint32_t piece) noexcept;
            [[nodiscard]] auto completeDirectTarget(std::uint8_t peer, std::uint32_t piece,
                                                    std::uint32_t offset, std::uint32_t length,
                                                    std::uint64_t contributor,
                                                    std::uint8_t* prev_owner = nullptr)
                -> std::size_t;
            // Rotates a completed slot into head_ when out-of-order rarest-first is active.
            auto promoteReady() noexcept -> bool;
            // Only the exact owner may release or hand off one outstanding block.
            [[nodiscard]] auto release(std::uint8_t peer, BlockRequest request,
                                       std::optional<std::uint8_t> next = {}) -> bool;
            auto reclaim(std::uint8_t peer) -> std::uint32_t;
            [[nodiscard]] auto index() const -> std::uint32_t;
            [[nodiscard]] auto front() -> std::span<std::byte>;
            [[nodiscard]] auto frontContributors() const -> std::span<const std::uint64_t>;
            // Only the collector may borrow this range, after all peer I/O has drained.
            struct Gap
            {
                    std::uint32_t offset_;
                    std::span<std::byte> bytes_;
            };
            [[nodiscard]] auto nextGap() -> Gap;
            void completeGap(Gap gap);
            void retry();
            void advance();

        private:
            struct Piece
            {
                    std::vector<std::byte> data_;
                    std::vector<std::uint8_t> owners_;
                    std::vector<std::uint64_t> contributors_;
                    std::uint32_t index_{}, next_{}, remaining_{}, direct_readers_{};
                    std::uint32_t missing_count_{}, inflight_count_{};
                    auto request(std::uint32_t index, std::uint32_t block) const -> BlockRequest;
            };
            void clearSlotCounts(Piece& slot) noexcept;
            void fill(Piece& slot);
            void reset(Piece& slot, std::uint32_t index);
            const V1Payload& file_;
            const VerifiedPieces* verified_{};
            std::uint32_t size_, count_, head_{}, next_{};
            std::uint32_t total_missing_blocks_{}, total_inflight_blocks_{};
            std::uint32_t remaining_unplaced_pieces_{};
            mutable std::size_t last_slot_{};
            std::size_t priority_pos_{};
            std::vector<std::uint32_t> priority_;
            std::vector<std::uint8_t> in_priority_;
            std::vector<std::uint8_t> piece_weights_;
            std::vector<std::uint16_t> availability_;
            std::vector<Piece> slots_;
            bool rarest_first_{false};
            bool endgame_enabled_{true};
            [[nodiscard]] auto activePiece(std::uint32_t piece) const noexcept -> bool;
    };

    // Parse "1=top,2=high,3=normal,4=low" or numeric "1=3,2=2,3=1,4=0" (1-based indices).
    [[nodiscard]] auto parseFilePriorities(std::string_view spec, std::size_t file_count)
        -> std::vector<std::uint8_t>;
} // namespace aria2_next::bt::native
