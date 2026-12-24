#pragma once

#include "protocol/bt/native/TorrentInfo.hpp"

#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aria2_next::bt::native
{
    struct ParsedMagnet
    {
            std::optional<InfoHash> hash_v1_;
            std::optional<V2Hash> hash_v2_;
            std::string name_;
            std::vector<std::string> trackers_;
            std::vector<std::string> web_seeds_;
            std::vector<std::pair<std::string, std::uint16_t>> peers_;
            std::vector<std::uint32_t> selected_files_;
    };

    [[nodiscard]] auto parseMagnetUri(std::string_view uri)
        -> std::expected<ParsedMagnet, ParseError>;
} // namespace aria2_next::bt::native
