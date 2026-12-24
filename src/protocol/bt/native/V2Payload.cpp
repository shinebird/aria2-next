#include "protocol/bt/native/V2Payload.hpp"
#include "protocol/bt/native/Bencode.hpp"
#include "protocol/bt/native/TorrentInfo.hpp"
#include "protocol/bt/native/V1Payload.hpp"
#include "protocol/bt/native/V2PeerProtocol.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <iterator>
#include <map>
#include <string_view>

namespace aria2_next::bt::native
{
    namespace
    {
        auto asHash(const char* bytes) noexcept -> V2Hash
        {
            V2Hash result;
            std::memcpy(result.data(), bytes, result.size());
            return result;
        }

        // Carry a completed left subtree at each occupied level. The same fold
        // works for blocks within a piece and for piece hashes within a file.
        class Merkle
        {
            public:
                auto block(std::span<const std::byte> data) -> V2Hash
                {
                    hasher_.reset();
                    hasher_.update(data);
                    return hasher_.finalize();
                }

                void append(V2Hash node, unsigned level = 0)
                {
                    auto occupied = count_ >> level;
                    count_ += 1U << level;
                    while (occupied & 1U)
                    {
                        node = parent(stack_[level], node);
                        ++level;
                        occupied >>= 1;
                    }
                    stack_[level] = node;
                }

                // Missing leaves are zero hashes. A missing piece covers a whole
                // subtree of those leaves, even when the final real block is short.
                auto finish(std::uint32_t width, std::uint32_t blocksPerLeaf) -> V2Hash
                {
                    V2Hash empty{};
                    std::uint32_t blocks = 1;
                    while (count_ < width)
                    {
                        const auto level = std::countr_zero(count_);
                        while (blocks < (blocksPerLeaf << level))
                        {
                            empty = parent(empty, empty);
                            blocks *= 2;
                        }
                        append(empty, level);
                    }
                    return stack_[std::countr_zero(width)];
                }

                auto parent(const V2Hash& left, const V2Hash& right) -> V2Hash
                {
                    hasher_.reset();
                    hasher_.update(left);
                    hasher_.update(right);
                    return hasher_.finalize();
                }

            private:
                Sha256Hasher hasher_;
                std::uint32_t count_{};
                std::array<V2Hash, std::bit_width(V1Payload::max_pieces)> stack_;
        };

        struct Layer
        {
                std::string_view bytes_;
                std::optional<std::uint32_t> start_;
                std::uint64_t length_{};
        };

        auto readLayers(BencodeView layers) -> std::map<std::string_view, Layer>
        {
            std::map<std::string_view, Layer> result;
            if (!layers)
                return result;
            if (layers.type() != BencodeView::Type::dict)
                throw ProtocolError("Invalid v2 piece layers");
            for (std::size_t i = 0; i < layers.dictSize(); ++i)
            {
                const auto [key, value] = layers.dictAt(i);
                if (key.size() != V2Hash{}.size() || value.type() != BencodeView::Type::string ||
                    !result.try_emplace(key, Layer{value.stringValue(), {}}).second)
                    throw ProtocolError("Invalid or duplicate v2 piece layer");
            }
            return result;
        }
    } // namespace

    auto verifyPieceLayer(const V2Hash& root, std::uint32_t pieceSize,
                          std::span<const std::byte> bytes) -> bool
    {
        const auto count = bytes.size() / root.size();
        if (count < 2 || count > V1Payload::max_pieces || bytes.size() % root.size())
            return false;
        Merkle tree;
        for (; !bytes.empty(); bytes = bytes.subspan(root.size()))
            tree.append(asHash(reinterpret_cast<const char*>(bytes.data())));
        return tree.finish(std::bit_ceil(static_cast<std::uint32_t>(count)),
                           pieceSize / block_size) == root;
    }

    auto verifyHashProof(const HashRequest& request, const HashAnchor& anchor,
                         std::span<const std::byte> hashes) -> bool
    {
        if (!request.targets(anchor) || hashes.size() != request.responseCount() * sizeof(V2Hash))
            return false;
        const auto take = [&hashes]
        {
            V2Hash value;
            std::memcpy(value.data(), hashes.data(), value.size());
            hashes = hashes.subspan(value.size());
            return value;
        };
        Merkle tree;
        for (std::uint32_t i = 0; i < request.count_; ++i)
            tree.append(take());
        auto node = tree.finish(request.count_, 1);
        // The low bits inside the aligned subtree are already covered by the fold.
        auto position = request.index_ / request.count_;
        while (!hashes.empty())
        {
            const auto sibling = take();
            node = (position & 1U) ? tree.parent(sibling, node) : tree.parent(node, sibling);
            position >>= 1;
        }
        return node == anchor.hash_;
    }

    V2Payload::V2Payload(std::span<const std::byte> torrent)
    {
        constexpr std::size_t max_buffer_size = 10'000'000;
        if (torrent.empty() || torrent.size() > max_buffer_size)
            throw ProtocolError("Invalid v2 torrent size");
        const std::string_view bytes(reinterpret_cast<const char*>(torrent.data()), torrent.size());
        const auto doc = bdecode(bytes, {100, 1'000'000, false});
        if (!doc || doc->root().type() != BencodeView::Type::dict ||
            doc->root().raw().size() != bytes.size())
            throw ProtocolError("Invalid v2 metainfo");
        const auto top = doc->root();
        BencodeView section, encodedLayers;
        for (std::size_t i = 0; i < top.dictSize(); ++i)
        {
            const auto [key, value] = top.dictAt(i);
            if (key != "info" && key != "piece layers")
                continue;
            auto& field = key == "info" ? section : encodedLayers;
            if (field)
                throw ProtocolError("Duplicate v2 metainfo field");
            field = value;
        }
        if (section.type() != BencodeView::Type::dict)
            throw ProtocolError("Missing v2 info");
        const auto parsed = parseInfoSection(section, V1Payload::max_pieces);
        if (!parsed || !parsed->hash_v2_ || parsed->piece_count_ <= 0 ||
            parsed->piece_count_ > static_cast<std::int32_t>(V1Payload::max_pieces) ||
            parsed->piece_length_ < static_cast<std::int64_t>(block_size) ||
            parsed->piece_length_ > static_cast<std::int64_t>(V1Payload::max_piece_size) ||
            !std::has_single_bit(static_cast<std::uint64_t>(parsed->piece_length_)))
            throw ProtocolError("Unsupported v2 piece geometry");

        const auto& info = *parsed;
        info_hash_ = *info.hash_v2_;
        piece_size_ = static_cast<std::uint32_t>(info.piece_length_);
        count_ = static_cast<std::uint32_t>(info.piece_count_);
        wire_length_ = static_cast<std::uint64_t>(info.total_length_);
        if (info.hash_v1_)
        {
            v1_hash_ = *info.hash_v1_;
            v1_pieces_.reserve(count_);
            for (std::uint32_t i = 0; i < count_; ++i)
            {
                auto& piece = v1_pieces_.emplace_back();
                std::memcpy(piece.data(), info.v1_pieces_.data() + i * piece.size(), piece.size());
            }
        }

        auto layers = readLayers(encodedLayers);
        std::uint32_t next = 0;
        for (std::size_t slot = 0; slot < info.files_.size(); ++slot)
        {
            const auto& f = info.files_[slot];
            if (f.symlink_)
                throw ProtocolError("Unsupported v2 symlink");
            if (f.pad_ || !f.length_)
                continue;
            const auto length = static_cast<std::uint64_t>(f.length_);
            const auto pieces = (length - 1) / piece_size_ + 1;
            if (pieces > count_ - next ||
                static_cast<std::uint64_t>(f.offset_) != std::uint64_t(next) * piece_size_ ||
                !f.pieces_root_)
                throw ProtocolError("Inconsistent v2 file alignment");

            const auto root = *f.pieces_root_;
            auto start = static_cast<std::uint32_t>(hashes_.size());
            if (pieces == 1)
                hashes_.push_back(root);
            else
            {
                const auto it =
                    layers.find({reinterpret_cast<const char*>(root.data()), root.size()});
                if (it == layers.end() || it->second.bytes_.size() != pieces * V2Hash{}.size())
                    throw ProtocolError("Missing or incomplete v2 piece layer");
                auto& layer = it->second;
                if (layer.start_)
                {
                    if (layer.length_ != length)
                        throw ProtocolError("Inconsistent shared v2 root");
                    start = *layer.start_;
                }
                else
                {
                    Merkle tree;
                    for (auto remaining = layer.bytes_; !remaining.empty();
                         remaining.remove_prefix(V2Hash{}.size()))
                    {
                        hashes_.push_back(asHash(remaining.data()));
                        tree.append(hashes_.back());
                    }
                    if (tree.finish(std::bit_ceil(static_cast<std::uint32_t>(pieces)),
                                    piece_size_ / block_size) != root)
                        throw ProtocolError("Incorrect v2 piece layer");
                    layer.start_ = start;
                    layer.length_ = length;
                }
            }
            files_.push_back({length, static_cast<std::uint32_t>(slot), next, start, root});
            next += static_cast<std::uint32_t>(pieces);
            length_ += length;
        }
        if (next != count_ ||
            std::ranges::any_of(layers, [](const auto& item) { return !item.second.start_; }))
            throw ProtocolError("Inconsistent v2 piece coverage");
    }

    auto V2Payload::piece(std::uint32_t index) const -> V2Piece
    {
        if (index >= count_)
            throw ProtocolError("Invalid v2 piece index");
        const auto& file = *std::prev(std::ranges::upper_bound(files_, index, {}, &File::first_));
        const auto local = index - file.first_;
        const auto offset = std::uint64_t(local) * piece_size_;
        const auto size =
            static_cast<std::uint32_t>(std::min<std::uint64_t>(piece_size_, file.length_ - offset));
        const auto wire = v1_hash_
                              ? static_cast<std::uint32_t>(std::min<std::uint64_t>(
                                    piece_size_, wire_length_ - std::uint64_t(index) * piece_size_))
                              : size;
        // A one-piece file uses its own smallest enclosing tree. A piece layer
        // instead has a fixed height, including the last piece of each file.
        const auto blocks = file.length_ <= piece_size_
                                ? std::bit_ceil((size + block_size - 1) / block_size)
                                : piece_size_ / block_size;
        return {file.slot_, offset, size, wire, blocks, hashes_[file.hashes_begin_ + local]};
    }

    auto V2Payload::pieceLayer(std::size_t index) const -> std::span<const V2Hash>
    {
        const auto& file = files_.at(index);
        const auto count = (file.length_ - 1) / piece_size_ + 1;
        return std::span(hashes_).subspan(file.hashes_begin_, static_cast<std::size_t>(count));
    }

    void V2Payload::buildParents(std::span<const V2Hash> leaves, unsigned base,
                                 std::span<V2Hash> parents)
    {
        if (leaves.empty() || leaves.size() > V1Payload::max_pieces ||
            parents.size() != std::bit_ceil(leaves.size()) || base > max_tree_layers)
            throw ProtocolError("Invalid Merkle layer");
        Merkle tree;
        V2Hash pad{};
        for (unsigned i = 0; i < base; ++i)
            pad = tree.parent(pad, pad);
        parents[0] = pad;
        const auto leaf = [&](std::size_t i) -> const V2Hash&
        { return i < leaves.size() ? leaves[i] : pad; };
        const auto half = parents.size() / 2;
        for (std::size_t i = 0; i < half; ++i)
            parents[half + i] = tree.parent(leaf(2 * i), leaf(2 * i + 1));
        for (auto i = half; i > 1;)
        {
            --i;
            parents[i] = tree.parent(parents[2 * i], parents[2 * i + 1]);
        }
    }

    auto V2Payload::checkPiece(std::uint32_t index, std::span<const std::byte> data,
                               std::span<V2Hash> nodes) const -> Check
    {
        if (index >= count_)
            return Check::corrupt;
        const auto p = piece(index);
        if (data.size() != p.wire_size_ || data.size() < p.size_ ||
            std::ranges::any_of(data.subspan(p.size_),
                                [](std::byte b) { return b != std::byte{}; }))
            return Check::corrupt;
        Merkle tree;
        const auto width = p.tree_blocks_;
        if (!nodes.empty() && nodes.size() != 2 * width)
            throw ProtocolError("Incorrect v2 tree buffer");
        auto next = width;
        for (auto rest = data.first(p.size_); !rest.empty();)
        {
            const auto n = std::min<std::size_t>(block_size, rest.size());
            const auto leaf = tree.block(rest.first(n));
            if (nodes.empty())
                tree.append(leaf);
            else
                nodes[next++] = leaf;
            rest = rest.subspan(n);
        }
        if (!nodes.empty())
        {
            std::ranges::fill(nodes.subspan(next), V2Hash{});
            buildParents(nodes.subspan(width), 0, nodes.first(width));
        }
        const bool v2 = (nodes.empty() ? tree.finish(width, 1) : nodes[1]) == p.hash_;
        if (!v1_hash_)
            return v2 ? Check::valid : Check::corrupt;
        // A single matching digest identifies contradictory metainfo, not a
        // bad source. Evaluate v1 even when the file tree check failed.
        const auto digest = sha1Digest(data);
        const bool v1 = digest == v1_pieces_[index];
        if (v1 != v2)
            return Check::inconsistent;
        return v1 ? Check::valid : Check::corrupt;
    }
} // namespace aria2_next::bt::native
