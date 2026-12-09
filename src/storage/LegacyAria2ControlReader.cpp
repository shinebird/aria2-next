#include "storage/LegacyAria2ControlReader.hpp"
#include "segment/ByteRangeSet.hpp"

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <span>
#include <system_error>
#include <vector>

namespace aria2_next::storage
{
    namespace
    {
        constexpr std::size_t bits_per_byte = 8U;
        constexpr std::uint64_t inflight_chunk_bytes = 16ULL * 1024ULL;
        constexpr std::uint32_t max_info_hash_bytes = 32U;

        class ByteCursor
        {
            public:
                explicit ByteCursor(std::span<const std::byte> data) noexcept : data_(data) {}

                [[nodiscard]] auto remaining() const noexcept -> std::size_t
                {
                    return data_.size() - pos_;
                }

                [[nodiscard]] auto readSlice(std::size_t count) noexcept
                    -> std::optional<std::span<const std::byte>>
                {
                    if (count > remaining())
                    {
                        return std::nullopt;
                    }
                    auto slice = data_.subspan(pos_, count);
                    pos_ += count;
                    return slice;
                }

                [[nodiscard]] auto readU32(bool big_endian) noexcept -> std::optional<std::uint32_t>
                {
                    const auto slice = readSlice(sizeof(std::uint32_t));
                    if (!slice.has_value())
                    {
                        return std::nullopt;
                    }
                    const auto& bytes = *slice;
                    const auto b0 =
                        static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[0]));
                    const auto b1 =
                        static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[1]));
                    const auto b2 =
                        static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[2]));
                    const auto b3 =
                        static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[3]));
                    if (big_endian)
                    {
                        return (b0 << 24U) | (b1 << 16U) | (b2 << 8U) | b3;
                    }
                    if constexpr (std::endian::native == std::endian::big)
                    {
                        return (b0 << 24U) | (b1 << 16U) | (b2 << 8U) | b3;
                    }
                    return b0 | (b1 << 8U) | (b2 << 16U) | (b3 << 24U);
                }

                [[nodiscard]] auto readU64(bool big_endian) noexcept -> std::optional<std::uint64_t>
                {
                    const auto slice = readSlice(sizeof(std::uint64_t));
                    if (!slice.has_value())
                    {
                        return std::nullopt;
                    }
                    const auto& bytes = *slice;
                    std::uint64_t val = 0ULL;
                    if (big_endian || std::endian::native == std::endian::big)
                    {
                        for (std::size_t idx = 0U; idx < sizeof(std::uint64_t); ++idx)
                        {
                            val = (val << bits_per_byte) |
                                  static_cast<std::uint64_t>(
                                      std::to_integer<std::uint8_t>(bytes[idx]));
                        }
                        return val;
                    }
                    for (std::size_t idx = 0U; idx < sizeof(std::uint64_t); ++idx)
                    {
                        val |= static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(bytes[idx]))
                               << (idx * bits_per_byte);
                    }
                    return val;
                }

            private:
                std::span<const std::byte> data_;
                std::size_t pos_ = 0U;
        };
    } // namespace

    auto parseLegacyAria2ControlBytes(std::span<const std::byte> data)
        -> std::optional<LegacyAria2Progress>
    {
        ByteCursor cursor(data);
        const auto ver_bytes = cursor.readSlice(2U);
        if (!ver_bytes.has_value())
        {
            return std::nullopt;
        }
        const auto v0 = std::to_integer<std::uint8_t>((*ver_bytes)[0]);
        const auto v1 = std::to_integer<std::uint8_t>((*ver_bytes)[1]);

        LegacyAria2Progress result;
        bool big_endian = false;
        if (v0 == 0x00U && v1 == 0x00U)
        {
            result.format_version_ = 0U;
            big_endian = false;
        }
        else if (v0 == 0x00U && v1 == 0x01U)
        {
            result.format_version_ = 1U;
            big_endian = true;
        }
        else
        {
            return std::nullopt;
        }

        const auto ext_bytes = cursor.readSlice(4U);
        if (!ext_bytes.has_value())
        {
            return std::nullopt;
        }
        result.is_bittorrent_ = (std::to_integer<std::uint8_t>((*ext_bytes)[3]) & 0x01U) != 0U;

        const auto info_hash_len = cursor.readU32(big_endian);
        if (!info_hash_len.has_value() || *info_hash_len > max_info_hash_bytes)
        {
            return std::nullopt;
        }
        if (*info_hash_len > 0U)
        {
            const auto ih_slice = cursor.readSlice(*info_hash_len);
            if (!ih_slice.has_value())
            {
                return std::nullopt;
            }
            result.info_hash_.assign(ih_slice->begin(), ih_slice->end());
        }

        const auto piece_len = cursor.readU32(big_endian);
        const auto total_len = cursor.readU64(big_endian);
        const auto upload_len = cursor.readU64(big_endian);
        const auto bitfield_len = cursor.readU32(big_endian);
        if (!piece_len.has_value() || *piece_len == 0U || !total_len.has_value() ||
            !upload_len.has_value() || !bitfield_len.has_value())
        {
            return std::nullopt;
        }

        result.piece_length_ = *piece_len;
        result.total_length_ = *total_len;
        result.upload_length_ = *upload_len;

        const std::uint64_t expected_pieces =
            (*total_len == 0ULL) ? 0ULL : ((*total_len + *piece_len - 1ULL) / *piece_len);
        const std::uint64_t expected_bf_len =
            (expected_pieces + bits_per_byte - 1ULL) / bits_per_byte;
        if (*bitfield_len != expected_bf_len)
        {
            return std::nullopt;
        }

        const auto bf_slice = cursor.readSlice(*bitfield_len);
        if (!bf_slice.has_value())
        {
            return std::nullopt;
        }
        result.piece_bitfield_.assign(bf_slice->begin(), bf_slice->end());
        result.completed_ranges_ =
            segment::ByteRangeSet::fromBitfield(*bf_slice, *piece_len, *total_len);

        const auto num_inflight = cursor.readU32(big_endian);
        if (!num_inflight.has_value())
        {
            return std::nullopt;
        }
        for (std::uint32_t idx = 0U; idx < *num_inflight; ++idx)
        {
            const auto piece_idx = cursor.readU32(big_endian);
            const auto piece_bytes = cursor.readU32(big_endian);
            const auto sub_bf_len = cursor.readU32(big_endian);
            if (!piece_idx.has_value() || !piece_bytes.has_value() || !sub_bf_len.has_value())
            {
                return std::nullopt;
            }
            if (static_cast<std::uint64_t>(*piece_idx) >= expected_pieces ||
                *piece_bytes > *piece_len)
            {
                return std::nullopt;
            }
            const auto sub_bf = cursor.readSlice(*sub_bf_len);
            if (!sub_bf.has_value())
            {
                return std::nullopt;
            }

            const std::uint64_t piece_base =
                static_cast<std::uint64_t>(*piece_idx) * static_cast<std::uint64_t>(*piece_len);
            const std::uint64_t num_chunks =
                (*piece_bytes + inflight_chunk_bytes - 1ULL) / inflight_chunk_bytes;
            for (std::uint64_t chunk_idx = 0ULL; chunk_idx < num_chunks; ++chunk_idx)
            {
                const auto b_idx = static_cast<std::size_t>(chunk_idx / bits_per_byte);
                if (b_idx >= sub_bf->size())
                {
                    break;
                }
                const auto mask = static_cast<std::uint8_t>(0x80U >> (chunk_idx % bits_per_byte));
                if ((std::to_integer<std::uint8_t>((*sub_bf)[b_idx]) & mask) != 0U)
                {
                    const std::uint64_t chunk_off = chunk_idx * inflight_chunk_bytes;
                    const std::uint64_t chunk_len =
                        std::min<std::uint64_t>(inflight_chunk_bytes, *piece_bytes - chunk_off);
                    result.completed_ranges_.add(piece_base + chunk_off, chunk_len);
                }
            }
        }
        return result;
    }

    auto loadLegacyAria2ControlFile(const std::filesystem::path& control_file_path)
        -> std::optional<LegacyAria2Progress>
    {
        std::error_code ec;
        if (!std::filesystem::is_regular_file(control_file_path, ec) || ec)
        {
            return std::nullopt;
        }
        std::ifstream input(control_file_path, std::ios::binary | std::ios::ate);
        if (!input)
        {
            return std::nullopt;
        }
        const auto file_size = static_cast<std::size_t>(input.tellg());
        input.seekg(0, std::ios::beg);
        std::vector<std::byte> raw(file_size);
        if (file_size > 0U)
        {
            input.read(reinterpret_cast<char*>(
                           raw.data()), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                       static_cast<std::streamsize>(file_size));
            if (!input)
            {
                return std::nullopt;
            }
        }
        return parseLegacyAria2ControlBytes(raw);
    }
} // namespace aria2_next::storage
