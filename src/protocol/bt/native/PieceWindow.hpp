#pragma once

#include "protocol/bt/native/SingleFileV1.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace aria2_next::bt::native
{
    // Fixed storage for at most eight adjacent pieces. A slot is recycled only
    // after verification and the asynchronous write have both finished.
    class PieceWindow
    {
        public:
            explicit PieceWindow(const SingleFileV1& file, std::uint64_t budget);
            [[nodiscard]] auto bytes() const -> std::uint64_t;
            void allocate(std::uint32_t first = 0);
            auto pick(std::uint8_t peer, std::span<const std::byte> available)
                -> std::optional<BlockRequest>;
            auto accept(std::uint8_t peer, const MessageView& message) -> std::size_t;
            auto reclaim(std::uint8_t peer) -> std::uint32_t;
            [[nodiscard]] auto index() const -> std::uint32_t;
            [[nodiscard]] auto front() const -> std::span<const std::byte>;
            void retry();
            void advance();

        private:
            struct Piece
            {
                    std::vector<std::byte> data_;
                    std::vector<std::uint8_t> owners_;
                    std::uint32_t next_{}, remaining_{};
                    auto request(std::uint32_t index, std::uint32_t block) const -> BlockRequest;
            };
            void reset(std::uint32_t index);
            const SingleFileV1& file_;
            std::uint32_t size_, count_, head_{};
            std::vector<Piece> slots_;
    };
} // namespace aria2_next::bt::native
