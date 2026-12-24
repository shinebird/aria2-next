#pragma once

#include "core/ExitCode.hpp"
#include "protocol/bt/native/Bencode.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aria2_next::bt::native
{
    using V2Hash = std::array<std::byte, 32>;

    struct ParseError
    {
            core::ExitCode code_;
            std::string message_;
    };

    class Sha256Hasher
    {
        public:
            Sha256Hasher();
            ~Sha256Hasher();
            Sha256Hasher(const Sha256Hasher&) = delete;
            auto operator=(const Sha256Hasher&) -> Sha256Hasher& = delete;

            void reset();
            void update(std::span<const std::byte> data);
            [[nodiscard]] auto finalize() -> V2Hash;

        private:
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };

    [[nodiscard]] auto sha1Digest(std::span<const std::byte> data) -> InfoHash;
    [[nodiscard]] auto sha256Digest(std::span<const std::byte> data) -> V2Hash;

    struct ParsedFile
    {
            std::string path_;
            std::int64_t length_{};
            std::int64_t offset_{};
            bool pad_{};
            bool symlink_{};
            std::optional<V2Hash> pieces_root_;
    };

    struct ParsedInfo
    {
            std::string name_;
            std::optional<InfoHash> hash_v1_;
            std::optional<V2Hash> hash_v2_;
            std::int64_t piece_length_{};
            std::int64_t total_length_{};
            std::int32_t piece_count_{};
            std::string_view raw_info_;
            std::string_view v1_pieces_;
            std::vector<ParsedFile> files_;
            bool multi_{};
            bool private_{};
    };

    struct ParsedTorrent
    {
            ParsedInfo info_;
            std::vector<std::string> trackers_;
            std::vector<int> tracker_tiers_;
            std::vector<std::string> web_seeds_;
            std::vector<std::string> http_seeds_;
            std::vector<std::pair<std::string, std::uint16_t>> dht_nodes_;
            std::map<V2Hash, std::string_view> piece_layers_;
    };

    [[nodiscard]] auto parseInfoSection(BencodeView section, std::size_t max_pieces = 100'000)
        -> std::expected<ParsedInfo, ParseError>;

    [[nodiscard]] auto parseTorrent(std::string_view bytes, std::size_t max_bytes = 10'000'000,
                                    std::size_t max_pieces = 100'000)
        -> std::expected<ParsedTorrent, ParseError>;
} // namespace aria2_next::bt::native
