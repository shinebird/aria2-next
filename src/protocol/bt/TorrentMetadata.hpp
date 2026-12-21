#pragma once

#include "core/ExitCode.hpp"

#include <cstdint>
#include <expected>
#include <string>
#include <vector>

namespace aria2_next::bt
{
    struct TorrentFile
    {
            std::string path_;
            std::int64_t length_;
    };

    struct TorrentMetadata
    {
            std::string name_;
            std::string hash_v1_;
            std::string hash_v2_;
            int piece_length_{};
            int piece_count_{};
            std::int64_t total_length_{};
            std::vector<TorrentFile> files_;
    };

    struct MetadataError
    {
            core::ExitCode code_;
            std::string message_;
    };

    using Inspection = std::expected<TorrentMetadata, MetadataError>;

    // Synchronous, for BlockingPool. Display paths are not validated output paths.
    [[nodiscard]] auto inspect(const std::string& path) -> Inspection;
} // namespace aria2_next::bt
