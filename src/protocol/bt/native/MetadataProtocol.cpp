#include "protocol/bt/native/MetadataProtocol.hpp"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <format>
#include <system_error>

#include <libtorrent/add_torrent_params.hpp>
#include <libtorrent/bdecode.hpp>
#include <libtorrent/load_torrent.hpp>
#include <libtorrent/torrent_info.hpp>

namespace aria2_next::bt::native
{
    auto metadataInteger(std::span<const char> encoded) -> std::uint32_t
    {
        // Check the original digits. Overflow must never turn into a valid ID or index.
        if (encoded.size() < 3 || encoded.front() != 'i' || encoded.back() != 'e')
            throw ProtocolError("Expected metadata integer");
        std::uint32_t value{};
        const auto* end = encoded.data() + encoded.size() - 1;
        const auto result = std::from_chars(encoded.data() + 1, end, value);
        if (result.ec != std::errc{} || result.ptr != end)
            throw ProtocolError("Invalid metadata integer");
        return value;
    }

    auto encodeMetadataHeader(MetadataType type, std::uint32_t piece, std::uint32_t total)
        -> MetadataHeader
    {
        MetadataHeader header;
        auto* start = header.buffer_.data();
        auto* end =
            std::format_to(start, "d8:msg_typei{}e5:piecei{}e", static_cast<unsigned>(type), piece);
        if (type == MetadataType::data)
            end = std::format_to(end, "10:total_sizei{}e", total);
        *end++ = 'e';
        header.length_ = static_cast<std::size_t>(end - start);
        return header;
    }

    auto decodeMetadata(std::span<const std::byte> body) -> std::optional<MetadataView>
    {
        lt::error_code ec;
        const auto dict =
            lt::bdecode(lt::span<const char>(reinterpret_cast<const char*>(body.data()),
                                             static_cast<std::ptrdiff_t>(body.size())),
                        ec, nullptr, 16, 1024);
        if (ec || dict.type() != lt::bdecode_node::dict_t)
            throw ProtocolError("Invalid metadata header");
        const auto type = dict.dict_find("msg_type");
        if (type.type() != lt::bdecode_node::int_t)
            throw ProtocolError("Missing metadata message type");
        if (type.int_value() < 0 || type.int_value() > 2)
            return std::nullopt;

        std::optional<std::uint32_t> piece, total;
        bool typed = false;
        for (const auto& [key, value] : dict.dict_items())
        {
            if (key == "msg_type")
            {
                if (typed)
                    throw ProtocolError("Duplicate metadata message type");
                typed = true;
            }
            if (key != "piece" && key != "total_size")
                continue;
            auto& field = key == "piece" ? piece : total;
            if (field)
                throw ProtocolError("Duplicate metadata field");
            field = metadataInteger(value.data_section());
        }
        if (!piece)
            throw ProtocolError("Missing metadata piece");
        const auto block = body.subspan(static_cast<std::size_t>(dict.data_section().size()));
        const auto kind = static_cast<MetadataType>(metadataInteger(type.data_section()));
        if (kind == MetadataType::data)
        {
            const auto offset = static_cast<std::uint64_t>(*piece) * block_size;
            if (!total || offset >= *total ||
                block.size() != std::min<std::uint64_t>(block_size, *total - offset))
                throw ProtocolError("Invalid metadata block");
        }
        else if (!block.empty())
            throw ProtocolError("Unexpected metadata payload");
        return MetadataView{kind, *piece, total.value_or(0), block};
    }

    auto validateMetadataTorrent(std::string_view torrent, const InfoHash& expected)
        -> std::optional<V2Hash>
    {
        lt::error_code ec;
        const auto params = lt::load_torrent_buffer(
            lt::span<const char>(torrent.data(), static_cast<std::ptrdiff_t>(torrent.size())), ec,
            {});
        if (ec || !params.ti)
            throw ProtocolError("Invalid metadata torrent");
        const auto hashes = params.ti->info_hashes();
        if (!hashes.has_v1() ||
            std::memcmp(hashes.v1.data(), expected.data(), expected.size()) != 0)
            throw ProtocolError("Expected v1 metadata");
        if (!hashes.has_v2())
            return std::nullopt;
        V2Hash full;
        std::memcpy(full.data(), hashes.v2.data(), full.size());
        return full;
    }
} // namespace aria2_next::bt::native
