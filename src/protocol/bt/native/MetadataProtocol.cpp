#include "protocol/bt/native/MetadataProtocol.hpp"

#include "protocol/bt/native/Bencode.hpp"
#include "protocol/bt/native/TorrentInfo.hpp"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <format>
#include <system_error>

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
        const std::string_view view(reinterpret_cast<const char*>(body.data()), body.size());
        const auto doc = bdecode(view, {16, 1024, false});
        if (!doc || doc->root().type() != BencodeView::Type::dict)
            throw ProtocolError("Invalid metadata header");
        const auto dict = doc->root();
        const auto type = dict.dictFind("msg_type");
        if (type.type() != BencodeView::Type::integer)
            throw ProtocolError("Missing metadata message type");
        if (type.intValue() < 0 || type.intValue() > 2)
            return std::nullopt;

        std::optional<std::uint32_t> piece, total;
        bool typed = false;
        for (std::size_t i = 0; i < dict.dictSize(); ++i)
        {
            const auto [key, value] = dict.dictAt(i);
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
            field = metadataInteger(value.raw());
        }
        if (!piece)
            throw ProtocolError("Missing metadata piece");
        const auto block = body.subspan(dict.raw().size());
        const auto kind = static_cast<MetadataType>(metadataInteger(type.raw()));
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
        const auto parsed = parseTorrent(torrent, 10'000'000, 100'000);
        if (!parsed)
            throw ProtocolError("Invalid metadata torrent");
        if (!parsed->info_.hash_v1_ || *parsed->info_.hash_v1_ != expected)
            throw ProtocolError("Expected v1 metadata");
        return parsed->info_.hash_v2_;
    }
} // namespace aria2_next::bt::native
