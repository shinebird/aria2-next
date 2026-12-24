#include "protocol/bt/native/V2Metadata.hpp"
#include "protocol/bt/native/V1Payload.hpp"
#include "protocol/bt/native/V2Payload.hpp"

#include <algorithm>
#include <bit>
#include <cstring>
#include <map>
#include <utility>

#include <libtorrent/bdecode.hpp>
#include <libtorrent/hasher.hpp>
#include <libtorrent/torrent_info.hpp>

namespace aria2_next::bt::native
{
    void V2Metadata::prepare(std::string_view torrent, std::size_t limit, bool cached)
    {
        lt::load_torrent_limits limits;
        limits.max_pieces = static_cast<int>(V1Payload::max_pieces);
        lt::error_code ec;
        const lt::span<const char> bytes(torrent.data(),
                                         static_cast<std::ptrdiff_t>(torrent.size()));
        const auto top =
            lt::bdecode(bytes, ec, nullptr, limits.max_decode_depth, limits.max_decode_tokens);
        if (ec || top.type() != lt::bdecode_node::dict_t ||
            top.data_section().size() != bytes.size())
            throw ProtocolError("Invalid v2 metadata");
        const auto section = top.dict_find_dict("info");
        if (!section || (!cached && top.dict_size() != 1))
            throw ProtocolError("Invalid v2 info section");
        const auto raw = section.data_section();
        // Both magnet identities must describe these exact bytes before any root can
        // anchor a hash request, including when the handshake stayed on v1.
        if (std::memcmp(lt::hasher256(raw).final().data(), identity_.hash_.data(),
                        sizeof(V2Hash)) ||
            (identity_.v1_ &&
             std::memcmp(lt::hasher(raw).final().data(), identity_.v1_->data(), sizeof(InfoHash))))
            throw ProtocolError("Metadata info-hash mismatch");
        const lt::torrent_info info(section, ec, limits, lt::from_info_section);
        if (ec || (identity_.v1_ && !info.info_hashes().has_v1()) || !info.info_hashes().has_v2() ||
            info.num_pieces() <= 0 || info.num_pieces() > limits.max_pieces ||
            info.piece_length() < static_cast<int>(block_size) ||
            info.piece_length() > static_cast<int>(V1Payload::max_piece_size) ||
            !std::has_single_bit(static_cast<unsigned>(info.piece_length())))
            throw ProtocolError("Unexpected v2 metadata layout");

        const auto size = static_cast<std::uint32_t>(info.piece_length());
        std::map<V2Hash, std::uint64_t> roots;
        const auto& layout = info.layout();
        for (auto slot : layout.file_range())
        {
            if (layout.file_flags(slot) & lt::file_storage::flag_symlink)
                throw ProtocolError("Unsupported v2 symlink");
            if (layout.pad_file_at(slot) || layout.file_size(slot) <= info.piece_length())
                continue;
            V2Hash root;
            std::memcpy(root.data(), layout.root(slot).data(), root.size());
            const auto length = static_cast<std::uint64_t>(layout.file_size(slot));
            if (roots.try_emplace(root, length).first->second != length)
                throw ProtocolError("Inconsistent shared v2 root");
        }

        // The cache has already passed load_torrent_buffer. Check each reused layer
        // independently before treating it as complete. Views expire before return.
        std::map<std::string_view, std::string_view> saved;
        if (const auto layers = top.dict_find_dict("piece layers"))
            for (const auto& [key, value] : layers.dict_items())
                if (value.type() != lt::bdecode_node::string_t ||
                    !saved.emplace(key, value.string_value()).second)
                    throw ProtocolError("Invalid cached v2 layer");

        // Compute the complete encoded size before allocating or issuing any queries.
        // The sorted keys let replies go directly into their final byte ranges.
        const auto suffix = top.dict_find("url-list");
        // A direct torrent is also the checkpoint. Splice the new layer dictionary
        // into its original top level without re-encoding info, sources or extra keys.
        std::string_view before, after;
        if (preserve_outer_)
        {
            std::size_t insert = torrent.size() - 1, skip = 0;
            for (int i = 0; i < top.dict_size(); ++i)
            {
                const auto [key, value] = top.dict_at_node(i);
                const auto pos = static_cast<std::size_t>(key.data_offset());
                if (key.string_value() == "piece layers")
                {
                    insert = pos;
                    skip = static_cast<std::size_t>(value.data_offset() +
                                                    value.data_section().size()) -
                           pos;
                    break;
                }
                if (key.string_value() > "piece layers")
                    insert = std::min(insert, pos);
            }
            before = torrent.substr(0, insert);
            after = torrent.substr(insert + skip);
        }
        constexpr std::string_view prefix = "d4:info", header = "12:piece layersd";
        auto total = prefix.size() + static_cast<std::size_t>(raw.size()) + header.size() + 2;
        if (preserve_outer_)
            total = before.size() + header.size() + 1 + after.size();
        else if (suffix)
            total += 10 + static_cast<std::size_t>(suffix.data_section().size());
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
            result.append(suffix.data_section().data(), suffix.data_section().size());
        }
        if (!preserve_outer_)
            result += 'e';
        // A btmh-only URI may authenticate a hybrid. Publish its v1 identity
        // only after validating the exact info bytes and the layout above.
        if (info.info_hashes().has_v1() && !identity_.v1_)
            std::memcpy(identity_.v1_.emplace().data(), info.info_hashes().v1.data(),
                        sizeof(InfoHash));
        private_ = info.priv();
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
