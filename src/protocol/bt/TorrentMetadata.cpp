#include "protocol/bt/TorrentMetadata.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <libtorrent/add_torrent_params.hpp>
#include <libtorrent/bdecode.hpp>
#include <libtorrent/file_storage.hpp>
#include <libtorrent/load_torrent.hpp>
#include <libtorrent/torrent_info.hpp>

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
    } // namespace

    auto inspect(const std::string& path) -> Inspection
    {
        const lt::load_torrent_limits limits;
        const auto file = std::filesystem::u8path(path);
        std::error_code io_error;
        const auto length = std::filesystem::file_size(file, io_error);
        if (io_error)
            return std::unexpected(MetadataError{ExitCode::file_open_error, io_error.message()});
        if (length > static_cast<std::uintmax_t>(limits.max_buffer_size))
            return std::unexpected(MetadataError{ExitCode::bittorrent_parse_error,
                                                 "Torrent exceeds the metadata size limit"});
        if (!length)
            return std::unexpected(
                MetadataError{ExitCode::bencode_parse_error, "Empty torrent file"});

        std::ifstream input(file, std::ios::binary);
        if (!input)
            return std::unexpected(
                MetadataError{ExitCode::file_open_error, "Cannot open torrent file"});
        std::vector<char> bytes(static_cast<std::size_t>(length));
        if (!input.read(bytes.data(), static_cast<std::streamsize>(length)))
            return std::unexpected(
                MetadataError{ExitCode::file_io_error, "Cannot read torrent file"});

        lt::error_code ec;
        const auto params = lt::load_torrent_buffer(bytes, ec, limits);
        if (ec || !params.ti)
        {
            const auto code = ec.category() == lt::bdecode_category()
                                  ? ExitCode::bencode_parse_error
                                  : ExitCode::bittorrent_parse_error;
            return std::unexpected(MetadataError{code, ec ? ec.message() : "Missing torrent info"});
        }

        const auto& info = *params.ti;
        const auto& layout = info.layout();
        TorrentMetadata result;
        result.name_ = displayText(info.name());
        const auto hashes = info.info_hashes();
        if (hashes.has_v1())
            result.hash_v1_ = (std::ostringstream{} << hashes.v1).str();
        if (hashes.has_v2())
            result.hash_v2_ = (std::ostringstream{} << hashes.v2).str();
        result.piece_length_ = info.piece_length();
        result.piece_count_ = info.num_pieces();
        result.files_.reserve(static_cast<std::size_t>(info.num_files()));
        // Repeated directory prefixes can expand far beyond the encoded metadata.
        std::size_t remaining = 64UZ * 1024 * 1024;
        for (auto index : layout.file_range())
        {
            if (layout.pad_file_at(index))
                continue;
            auto name = layout.file_path(index);
            if (name.size() > remaining)
                return std::unexpected(
                    MetadataError{ExitCode::bittorrent_parse_error, "Torrent file list too large"});
            remaining -= name.size();
#ifdef _WIN32
            std::ranges::replace(name, '\\', '/');
#endif
            const auto size = layout.file_size(index);
            result.total_length_ += size;
            result.files_.push_back({displayText(std::move(name)), size});
        }
        return result;
    }
} // namespace aria2_next::bt
