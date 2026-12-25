#pragma once

#include "core/BlockingPool.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    struct CreateTorrentOptions
    {
            std::filesystem::path source_;
            std::filesystem::path output_;
            std::uint32_t piece_length_{}; // 0 = auto power of 2 in [16 KiB, 16 MiB]
            std::vector<std::string> trackers_;
            std::vector<std::string> web_seeds_;
            std::string comment_;
            std::string created_by_{"aria2-next"};
            bool is_private_{false};
    };

    struct CreateTorrentResult
    {
            std::filesystem::path output_;
            InfoHash info_hash_{};
            std::string info_hash_hex_;
            std::uint32_t piece_length_{};
            std::uint32_t pieces_{};
            std::uint64_t total_length_{};
    };

    [[nodiscard]] auto chooseTorrentPieceLength(std::uint64_t total_bytes) noexcept
        -> std::uint32_t;

    // Streams source files on BlockingPool and writes a canonical v1 .torrent file.
    [[nodiscard]] auto asyncCreateTorrent(CreateTorrentOptions opts, core::BlockingPool& pool)
        -> boost::cobalt::promise<CreateTorrentResult>;
} // namespace aria2_next::bt::native
