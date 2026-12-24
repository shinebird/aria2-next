#include "protocol/bt/native/V2Metadata.hpp"
#include "protocol/bt/native/Bencode.hpp"
#include "protocol/bt/native/TorrentInfo.hpp"
#include "protocol/bt/native/V1Payload.hpp"
#include "protocol/bt/native/V2Payload.hpp"

#include <algorithm>
#include <bit>
#include <cstring>
#include <map>
#include <utility>

namespace aria2_next::bt::native
{
    void V2Metadata::prepare(std::string_view torrent, std::size_t limit, bool cached)
    {
        const auto doc = bdecode(torrent, {100, 1'000'000, false});
        if (!doc || doc->root().type() != BencodeView::Type::dict ||
            doc->root().raw().size() != torrent.size())
            throw ProtocolError("Invalid v2 metadata");
        const auto top = doc->root();
        const auto section = top.dictFindDict("info");
        if (!section || (!cached && top.dictSize() != 1))
            throw ProtocolError("Invalid v2 info section");
        const auto raw = section.raw();
        const std::span<const std::byte> raw_bytes(reinterpret_cast<const std::byte*>(raw.data()),
                                                   raw.size());
        // Both magnet identities must describe these exact bytes before any root can
        // anchor a hash request, including when the handshake stayed on v1.
        if (sha256Digest(raw_bytes) != identity_.hash_ ||
            (identity_.v1_ && sha1Digest(raw_bytes) != *identity_.v1_))
            throw ProtocolError("Metadata info-hash mismatch");
        const auto parsed = parseInfoSection(section, V1Payload::max_pieces);
        if (!parsed || (identity_.v1_ && !parsed->hash_v1_) || !parsed->hash_v2_ ||
            parsed->piece_count_ <= 0 ||
            parsed->piece_count_ > static_cast<std::int32_t>(V1Payload::max_pieces) ||
            parsed->piece_length_ < static_cast<std::int64_t>(block_size) ||
            parsed->piece_length_ > static_cast<std::int64_t>(V1Payload::max_piece_size) ||
            !std::has_single_bit(static_cast<std::uint64_t>(parsed->piece_length_)))
            throw ProtocolError("Unexpected v2 metadata layout");

        const auto& info = *parsed;
        const auto size = static_cast<std::uint32_t>(info.piece_length_);
        std::map<V2Hash, std::uint64_t> roots;
        for (const auto& f : info.files_)
        {
            if (f.symlink_)
                throw ProtocolError("Unsupported v2 symlink");
            if (f.pad_ || f.length_ <= info.piece_length_ || !f.pieces_root_)
                continue;
            const auto length = static_cast<std::uint64_t>(f.length_);
            if (roots.try_emplace(*f.pieces_root_, length).first->second != length)
                throw ProtocolError("Inconsistent shared v2 root");
        }

        // The cache has already passed validation. Check each reused layer
        // independently before treating it as complete. Views expire before return.
        std::map<std::string_view, std::string_view> saved;
        if (const auto layers = top.dictFindDict("piece layers"))
            for (std::size_t i = 0; i < layers.dictSize(); ++i)
            {
                const auto [key, value] = layers.dictAt(i);
                if (value.type() != BencodeView::Type::string ||
                    !saved.emplace(key, value.stringValue()).second)
                    throw ProtocolError("Invalid cached v2 layer");
            }

        // Compute the complete encoded size before allocating or issuing any queries.
        // The sorted keys let replies go directly into their final byte ranges.
        const auto suffix = top.dictFind("url-list");
        // A direct torrent is also the checkpoint. Splice the new layer dictionary
        // into its original top level without re-encoding info, sources or extra keys.
        std::string_view before, after;
        if (preserve_outer_)
        {
            std::size_t insert = torrent.size() - 1, skip = 0;
            for (std::size_t i = 0; i < top.dictSize(); ++i)
            {
                const auto [key, value] = top.dictAtNodes(i);
                const auto pos = key.offset();
                if (key.stringValue() == "piece layers")
                {
                    insert = pos;
                    skip = value.offset() + value.raw().size() - pos;
                    break;
                }
                if (key.stringValue() > "piece layers")
                    insert = std::min(insert, pos);
            }
            before = torrent.substr(0, insert);
            after = torrent.substr(insert + skip);
        }
        constexpr std::string_view prefix = "d4:info", header = "12:piece layersd";
        auto total = prefix.size() + raw.size() + header.size() + 2;
        if (preserve_outer_)
            total = before.size() + header.size() + 1 + after.size();
        else if (suffix)
            total += 10 + suffix.raw().size();
        for (const auto& [root, length] : roots)
        {
            const auto n = ((length - 1) / size + 1) * sizeof(V2Hash);
            if (n > limit || total > limit)
                throw ProtocolError("V2 piece layers exceed metadata budget");
            total += 3 + root.size() + std::to_string(n).size() + 1 + n;
        }
        if (total > limit)
            throw ProtocolError("V2 metadata exceeds budget");

        std::string result;
        result.reserve(total);
        if (preserve_outer_)
            result += before;
        else
        {
            result += prefix;
            result.append(raw.data(), raw.size());
        }
        result += header;
        std::vector<Layer> missing;
        const auto base = std::bit_width(size / block_size) - 1U;
        for (const auto& [root, length] : roots)
        {
            const auto count = static_cast<std::uint32_t>((length - 1) / size + 1);
            const auto n = count * root.size();
            const std::string_view key(reinterpret_cast<const char*>(root.data()), root.size());
            result += "32:";
            result += key;
            result += std::to_string(n);
            result += ':';
            const auto it = saved.find(key);
            if (it != saved.end() && it->second.size() == n &&
                verifyPieceLayer(root, size, std::as_bytes(std::span(it->second))))
                result += it->second;
            else
            {
                missing.push_back({root, count, base + std::bit_width(count - 1U), result.size()});
                result.resize(result.size() + n);
            }
        }
        result += 'e';
        if (preserve_outer_)
            result += after;
        else if (suffix)
        {
            result += "8:url-list";
            result.append(suffix.raw().data(), suffix.raw().size());
        }
        if (!preserve_outer_)
            result += 'e';
        // A btmh-only URI may authenticate a hybrid. Publish its v1 identity
        // only after validating the exact info bytes and the layout above.
        if (info.hash_v1_ && !identity_.v1_)
            identity_.v1_ = *info.hash_v1_;
        private_ = info.private_;
        base_ = base;
        missing_ = std::move(missing);
        torrent_ = std::move(result);
    }

    auto V2Metadata::request() const -> HashRequest
    {
        const auto& layer = missing_[cursor_];
        const auto remaining = std::min(layer.count_ - first_, max_hash_request);
        const auto count = std::bit_ceil(std::max(2U, remaining));
        return {layer.root_, base_, first_, count, layer.height_ - base_ - 1};
    }

    void V2Metadata::accept(std::span<const std::byte> hashes)
    {
        // PeerWire has matched the request and verified the proof against the file root.
        const auto& layer = missing_[cursor_];
        const auto n = std::min(layer.count_ - first_, max_hash_request);
        std::memcpy(torrent_.data() + layer.offset_ + first_ * sizeof(V2Hash), hashes.data(),
                    n * sizeof(V2Hash));
        first_ += n;
        if (first_ == layer.count_)
        {
            first_ = 0;
            ++cursor_;
        }
    }

    auto V2Metadata::finish() -> std::string
    {
        if (!ready() || pending())
            throw ProtocolError("Incomplete v2 metadata");
        // A direct task constructs and validates its permanent V2Payload on
        // the worker before publishing the result. Avoid building it twice.
        if (preserve_outer_)
            return std::move(torrent_);
        // Recheck canonical padding, file coverage and the final serialized layers.
        const V2Payload payload(std::as_bytes(std::span(torrent_)));
        if (payload.infoHash() != identity_.hash_ || payload.v1Hash() != identity_.v1_)
            throw ProtocolError("Unexpected v2 metadata identity");
        return std::move(torrent_);
    }
} // namespace aria2_next::bt::native
