#include "protocol/bt/native/SingleFileV1.hpp"

#include <cstring>

#include <libtorrent/add_torrent_params.hpp>
#include <libtorrent/bdecode.hpp>
#include <libtorrent/load_torrent.hpp>
#include <libtorrent/torrent_info.hpp>

namespace aria2_next::bt::native
{
    auto parseSingleFileV1(std::span<const std::byte> torrent) -> SingleFileV1
    {
        const lt::load_torrent_limits limits;
        if (torrent.empty() || torrent.size() > static_cast<std::size_t>(limits.max_buffer_size))
            throw ProtocolError("Invalid torrent size");
        lt::error_code ec;
        const lt::span<const char> bytes{reinterpret_cast<const char*>(torrent.data()),
                                         static_cast<std::ptrdiff_t>(torrent.size())};
        const auto params = lt::load_torrent_buffer(bytes, ec, limits);
        if (ec || !params.ti)
            throw ProtocolError("Invalid torrent metadata");

        const auto& info = *params.ti;
        const auto hashes = info.info_hashes();
        if (!hashes.has_v1() || hashes.has_v2() || info.num_files() != 1 ||
            info.total_size() <= 0 || info.piece_length() <= 0 || info.num_pieces() <= 0 ||
            static_cast<std::size_t>(info.num_pieces()) > SingleFileV1::max_pieces)
            throw ProtocolError("Expected a non-empty single-file v1 torrent");

        // A multi-file torrent may contain just one directory entry.
        const auto dict = lt::bdecode(info.info_section(), ec);
        if (ec || dict.dict_find("files") ||
            dict.dict_find_int_value("length", -1) != info.total_size())
            throw ProtocolError("Expected a single-file layout");

        SingleFileV1 file;
        std::memcpy(file.info_hash_.data(), hashes.v1.data(), file.info_hash_.size());
        file.length_ = static_cast<std::uint64_t>(info.total_size());
        file.piece_size_ = static_cast<std::uint32_t>(info.piece_length());
        file.piece_hashes_.resize(static_cast<std::size_t>(info.num_pieces()));
        if (!file.valid())
            throw ProtocolError("Unsupported piece geometry");
        for (auto index : info.piece_range())
        {
            auto& hash = file.piece_hashes_[static_cast<std::size_t>(static_cast<int>(index))];
            std::memcpy(hash.data(), info.hash_for_piece_ptr(index), hash.size());
        }
        return file;
    }
} // namespace aria2_next::bt::native
