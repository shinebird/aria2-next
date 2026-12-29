#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace aria2_next::net
{
    // Design referenced from BitTorrent/libutp (MIT) and BEP 29 v1.
    constexpr std::size_t utp_header_size = 20U;
    constexpr std::uint8_t utp_version = 1U;
    constexpr std::uint8_t utp_ext_none = 0U;
    constexpr std::uint8_t utp_ext_sack = 1U;

    enum class UtpPacketType : std::uint8_t
    {
        data = 0,
        fin = 1,
        state = 2,
        reset = 3,
        syn = 4,
    };

    struct UtpHeader
    {
            UtpPacketType type_ = UtpPacketType::data;
            std::uint8_t version_ = utp_version;
            std::uint8_t ext_ = utp_ext_none;
            std::uint16_t conn_id_ = 0U;
            std::uint32_t timestamp_us_ = 0U;
            std::uint32_t timestamp_diff_us_ = 0U;
            std::uint32_t wnd_size_ = 0U;
            std::uint16_t seq_nr_ = 0U;
            std::uint16_t ack_nr_ = 0U;
    };

    struct UtpDecodedPacket
    {
            UtpHeader header_;
            std::span<const std::byte> sack_bits_;
            std::span<const std::byte> payload_;
    };

    // Signed 16-bit modular difference in [-32768, 32767].
    [[nodiscard]] constexpr auto utpSeqDiff(std::uint16_t lhs, std::uint16_t rhs) noexcept
        -> std::int32_t
    {
        return static_cast<std::int16_t>(static_cast<std::uint16_t>(lhs - rhs));
    }

    [[nodiscard]] constexpr auto utpSeqLess(std::uint16_t lhs, std::uint16_t rhs) noexcept -> bool
    {
        return utpSeqDiff(lhs, rhs) < 0;
    }

    [[nodiscard]] constexpr auto utpSeqLessOrEqual(std::uint16_t lhs, std::uint16_t rhs) noexcept
        -> bool
    {
        return utpSeqDiff(lhs, rhs) <= 0;
    }

    // Signed 32-bit wrapping difference for microsecond timestamps.
    [[nodiscard]] constexpr auto utpTimeDiff(std::uint32_t lhs, std::uint32_t rhs) noexcept
        -> std::int32_t
    {
        return static_cast<std::int32_t>(lhs - rhs);
    }

    auto encodeUtpHeader(const UtpHeader& header, bool has_sack,
                         std::span<std::byte, utp_header_size> out) noexcept -> void;

    auto encodeUtpPacket(const UtpHeader& header, std::span<const std::byte> sack_bits,
                         std::span<const std::byte> payload, std::vector<std::byte>& out) -> void;

    [[nodiscard]] auto decodeUtpPacket(std::span<const std::byte> datagram)
        -> std::optional<UtpDecodedPacket>;
} // namespace aria2_next::net
