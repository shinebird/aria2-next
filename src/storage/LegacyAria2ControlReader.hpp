#pragma once

#include "core/BlockingPool.hpp"
#include "segment/ByteRangeSet.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <vector>

namespace aria2_next::storage
{
    struct LegacyAria2Progress
    {
            std::uint16_t format_version_ = 1U;
            bool is_bittorrent_ = false;
            std::vector<std::byte> info_hash_;
            std::uint32_t piece_length_ = 0U;
            std::uint64_t total_length_ = 0ULL;
            std::uint64_t upload_length_ = 0ULL;
            std::vector<std::byte> piece_bitfield_;
            segment::ByteRangeSet completed_ranges_;
    };

    // Read-only parser for legacy aria2 .aria2 control files (v0 host-endian & v1 network-endian).
    // aria2-next never writes .aria2 files; imported state is persisted into ResumeDatabase.
    [[nodiscard]] auto parseLegacyAria2ControlBytes(std::span<const std::byte> data)
        -> std::optional<LegacyAria2Progress>;

    [[nodiscard]] auto asyncLoadLegacyAria2ControlFile(core::BlockingPool& pool,
                                                       std::filesystem::path path)
        -> boost::cobalt::promise<std::optional<LegacyAria2Progress>>;
} // namespace aria2_next::storage
