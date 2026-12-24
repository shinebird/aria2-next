#pragma once

#include "protocol/bt/native/PeerProtocol.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace aria2_next::bt::native
{
    enum class MetadataType : std::uint8_t
    {
        request = 0,
        data = 1,
        reject = 2
    };

    struct MetadataView
    {
            MetadataType type_;
            std::uint32_t piece_{}, total_{};
            std::span<const std::byte> block_;
    };

    // Even a data header with two ten-digit integers fits in 64 bytes.
    struct MetadataHeader
    {
            std::array<char, 64> buffer_;
            std::size_t length_;
            [[nodiscard]] auto bytes() const -> std::span<const std::byte>
            {
                return std::as_bytes(std::span(buffer_).first(length_));
            }
    };

    auto encodeMetadataHeader(MetadataType type, std::uint32_t piece, std::uint32_t total = 0)
        -> MetadataHeader;
    // The block borrows the frame. Unknown message types have no effect.
    auto decodeMetadata(std::span<const std::byte> body) -> std::optional<MetadataView>;
    auto metadataInteger(std::span<const char> encoded) -> std::uint32_t;
    // Return the second identity only for a verified hybrid info dictionary.
    auto validateMetadataTorrent(std::string_view torrent, const InfoHash& expected)
        -> std::optional<V2Hash>;
} // namespace aria2_next::bt::native
