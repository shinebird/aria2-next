#include "protocol/bt/TorrentMetadata.hpp"

#include "protocol/bt/native/TorrentInfo.hpp"
#include "util/PathUtil.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace aria2_next::bt
{
    namespace
    {
        using core::ExitCode;

        auto displayText(std::string value) -> std::string
        {
            std::ranges::replace_if(value, [](unsigned char c) { return c < 32 || c == 127; }, '?');
            return value;
        }

        auto hexEncode(std::span<const std::byte> bytes) -> std::string
        {
            constexpr char digits[] = "0123456789abcdef";
            std::string out;
            out.reserve(bytes.size() * 2);
            for (const auto b : bytes)
            {
                const auto v = std::to_integer<unsigned>(b);
                out.push_back(digits[v >> 4]);
                out.push_back(digits[v & 15]);
            }
            return out;
        }
    } // namespace

    auto inspect(const std::string& path) -> Inspection
    {
        constexpr std::size_t max_torrent_bytes = 10'000'000;
        const auto file = util::pathFromUtf8(path);
        std::error_code io_error;
        const auto length = std::filesystem::file_size(file, io_error);
        if (io_error)
            return std::unexpected(MetadataError{ExitCode::file_open_error, io_error.message()});
        if (length > max_torrent_bytes)
            return std::unexpected(MetadataError{ExitCode::bittorrent_parse_error,
                                                 "Torrent exceeds the metadata size limit"});
        if (!length)
            return std::unexpected(
                MetadataError{ExitCode::bencode_parse_error, "Empty torrent file"});

        std::ifstream input(file, std::ios::binary);
        if (!input)
            return std::unexpected(
                MetadataError{ExitCode::file_open_error, "Cannot open torrent file"});
        std::string bytes(static_cast<std::size_t>(length), '\0');
        if (!input.read(bytes.data(), static_cast<std::streamsize>(length)))
            return std::unexpected(
                MetadataError{ExitCode::file_io_error, "Cannot read torrent file"});

        auto parsed = native::parseTorrent(bytes, max_torrent_bytes);
        if (!parsed)
            return std::unexpected(MetadataError{parsed.error().code_, parsed.error().message_});

        const auto& info = parsed->info_;
        TorrentMetadata result;
        result.name_ = displayText(info.name_);
        if (info.hash_v1_)
            result.hash_v1_ = hexEncode(*info.hash_v1_);
        if (info.hash_v2_)
            result.hash_v2_ = hexEncode(*info.hash_v2_);
        result.piece_length_ = static_cast<int>(info.piece_length_);
        result.piece_count_ = info.piece_count_;
        result.files_.reserve(info.files_.size());
        // Repeated directory prefixes can expand far beyond the encoded metadata.
        std::size_t remaining = 64UZ * 1024 * 1024;
        for (const auto& entry : info.files_)
        {
            if (entry.pad_)
                continue;
            auto name = entry.path_;
            if (name.size() > remaining)
                return std::unexpected(
                    MetadataError{ExitCode::bittorrent_parse_error, "Torrent file list too large"});
            remaining -= name.size();
#ifdef _WIN32
            std::ranges::replace(name, '\\', '/');
#endif
            result.total_length_ += entry.length_;
            result.files_.push_back({displayText(std::move(name)), entry.length_});
        }
        return result;
    }
} // namespace aria2_next::bt
