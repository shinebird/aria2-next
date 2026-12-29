#include "net/UtpPacket.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace aria2_next::net
{
    namespace
    {
        auto readBe16(const std::byte* p) noexcept -> std::uint16_t
        {
            return static_cast<std::uint16_t>(
                (static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(p[0])) << 8U) |
                static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(p[1])));
        }

        auto readBe32(const std::byte* p) noexcept -> std::uint32_t
        {
            return (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(p[0])) << 24U) |
                   (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(p[1])) << 16U) |
                   (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(p[2])) << 8U) |
                   static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(p[3]));
        }

        auto writeBe16(std::byte* p, std::uint16_t v) noexcept -> void
        {
            p[0] = static_cast<std::byte>((v >> 8U) & 0xFFU);
            p[1] = static_cast<std::byte>(v & 0xFFU);
        }

        auto writeBe32(std::byte* p, std::uint32_t v) noexcept -> void
        {
            p[0] = static_cast<std::byte>((v >> 24U) & 0xFFU);
            p[1] = static_cast<std::byte>((v >> 16U) & 0xFFU);
            p[2] = static_cast<std::byte>((v >> 8U) & 0xFFU);
            p[3] = static_cast<std::byte>(v & 0xFFU);
        }
    } // namespace

    auto encodeUtpHeader(const UtpHeader& header, bool has_sack,
                         std::span<std::byte, utp_header_size> out) noexcept -> void
    {
        std::byte* dst = out.data();
        const auto ver_type = static_cast<std::uint8_t>(
            (static_cast<std::uint8_t>(header.type_) << 4U) | (header.version_ & 0x0FU));
        dst[0] = static_cast<std::byte>(ver_type);
        dst[1] = static_cast<std::byte>(has_sack ? utp_ext_sack : utp_ext_none);
        writeBe16(dst + 2, header.conn_id_);
        writeBe32(dst + 4, header.timestamp_us_);
        writeBe32(dst + 8, header.timestamp_diff_us_);
        writeBe32(dst + 12, header.wnd_size_);
        writeBe16(dst + 16, header.seq_nr_);
        writeBe16(dst + 18, header.ack_nr_);
    }

    auto encodeUtpPacket(const UtpHeader& header, std::span<const std::byte> sack_bits,
                         std::span<const std::byte> payload, std::vector<std::byte>& out) -> void
    {
        const bool has_sack = !sack_bits.empty();
        // BEP 29 requires SACK extension length to be a non-zero multiple of 4 bytes.
        const std::size_t sack_padded_len =
            has_sack ? ((sack_bits.size() + 3U) & ~std::size_t{3U}) : 0U;
        const std::size_t ext_total = has_sack ? (2U + sack_padded_len) : 0U;
        out.resize(utp_header_size + ext_total + payload.size());

        encodeUtpHeader(header, has_sack,
                        std::span<std::byte, utp_header_size>(out.data(), utp_header_size));

        std::size_t offset = utp_header_size;
        if (has_sack)
        {
            out[offset] = static_cast<std::byte>(utp_ext_none);
            out[offset + 1U] = static_cast<std::byte>(sack_padded_len);
            offset += 2U;
            for (std::size_t i = 0U; i < sack_bits.size(); ++i)
            {
                out[offset + i] = sack_bits[i];
            }
            for (std::size_t i = sack_bits.size(); i < sack_padded_len; ++i)
            {
                out[offset + i] = std::byte{0};
            }
            offset += sack_padded_len;
        }
        if (!payload.empty())
        {
            for (std::size_t i = 0U; i < payload.size(); ++i)
            {
                out[offset + i] = payload[i];
            }
        }
    }

    auto decodeUtpPacket(std::span<const std::byte> datagram) -> std::optional<UtpDecodedPacket>
    {
        if (datagram.size() < utp_header_size)
        {
            return std::nullopt;
        }
        const std::byte* data = datagram.data();
        const auto ver_type = std::to_integer<std::uint8_t>(data[0]);
        const auto version = static_cast<std::uint8_t>(ver_type & 0x0FU);
        const auto raw_type = static_cast<std::uint8_t>(ver_type >> 4U);
        if (version != utp_version || raw_type > static_cast<std::uint8_t>(UtpPacketType::syn))
        {
            return std::nullopt;
        }

        UtpDecodedPacket decoded;
        decoded.header_.type_ = static_cast<UtpPacketType>(raw_type);
        decoded.header_.version_ = version;
        decoded.header_.ext_ = std::to_integer<std::uint8_t>(data[1]);
        decoded.header_.conn_id_ = readBe16(data + 2);
        decoded.header_.timestamp_us_ = readBe32(data + 4);
        decoded.header_.timestamp_diff_us_ = readBe32(data + 8);
        decoded.header_.wnd_size_ = readBe32(data + 12);
        decoded.header_.seq_nr_ = readBe16(data + 16);
        decoded.header_.ack_nr_ = readBe16(data + 18);

        std::size_t offset = utp_header_size;
        std::uint8_t ext = decoded.header_.ext_;
        while (ext != utp_ext_none)
        {
            if (offset + 2U > datagram.size())
            {
                return std::nullopt;
            }
            const auto next_ext = std::to_integer<std::uint8_t>(data[offset]);
            const auto ext_len =
                static_cast<std::size_t>(std::to_integer<std::uint8_t>(data[offset + 1U]));
            offset += 2U;
            if (offset + ext_len > datagram.size())
            {
                return std::nullopt;
            }
            if (ext == utp_ext_sack)
            {
                if (ext_len == 0U || (ext_len % 4U) != 0U)
                {
                    return std::nullopt;
                }
                if (decoded.sack_bits_.empty())
                {
                    decoded.sack_bits_ = datagram.subspan(offset, ext_len);
                }
            }
            offset += ext_len;
            ext = next_ext;
        }

        decoded.payload_ = datagram.subspan(offset);
        return decoded;
    }
} // namespace aria2_next::net
