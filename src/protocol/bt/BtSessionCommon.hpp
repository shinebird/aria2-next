#pragma once

#include "option/OptionStore.hpp"
#include "protocol/bt/BtSession.hpp"
#include "protocol/bt/native/Bencode.hpp"
#include "protocol/bt/native/TorrentInfo.hpp"
#include "protocol/bt/native/V1Payload.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aria2_next::bt::detail
{
    inline constexpr std::size_t max_torrent_bytes = native::V1Payload::max_torrent_bytes;
    inline constexpr std::size_t max_path_bytes = 64UZ * 1024 * 1024;

    [[nodiscard]] auto hexEncode(std::span<const std::byte> bytes) -> std::string;
    [[nodiscard]] auto hexHash(const std::optional<native::InfoHash>& v1,
                               const std::optional<native::V2Hash>& v2) -> std::string;
    [[nodiscard]] auto directory(const option::OptionStore& opts) -> std::filesystem::path;
    [[nodiscard]] auto readTorrent(const std::filesystem::path& path) -> std::string;
    [[nodiscard]] auto split(std::string_view value) -> std::vector<std::string>;
    [[nodiscard]] auto webComponent(std::string_view part) -> bool;

    [[nodiscard]] auto missingLayers(const native::ParsedInfo& info, std::string_view torrent)
        -> bool;
    [[nodiscard]] auto hasAllPieceLayers(std::string_view torrent,
                                         std::span<const std::string_view> required_roots) -> bool;

    void applyFileSelectionAndOptions(Status& status, const option::OptionStore& opts);
    void selectFiles(Status& status, const native::ParsedInfo& info,
                     const option::OptionStore& opts);

    [[nodiscard]] auto v2WebPaths(const Task& task, const native::ParsedInfo& info,
                                  native::BencodeView tree) -> std::vector<std::string>;
    [[nodiscard]] auto webPaths(const Task& task, const native::ParsedInfo& info,
                                native::BencodeView files) -> std::vector<std::string>;

    void checkNetwork(const option::OptionStore& opts, bool loading = false);
    void applyTrackerFilters(Task& task, std::vector<std::string>& trackers,
                             const std::vector<int>& raw_tiers, bool magnet,
                             const option::OptionStore& opts);
    void copyDhtNodes(Task& task, const std::vector<std::pair<std::string, std::uint16_t>>& nodes,
                      bool metadata, bool private_flag, const option::OptionStore& opts);
    void exportNativeMetadata(Task& task);
} // namespace aria2_next::bt::detail
