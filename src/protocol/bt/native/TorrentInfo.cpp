#include "protocol/bt/native/TorrentInfo.hpp"

#include <algorithm>
#include <bit>
#include <cstring>
#include <limits>
#include <stdexcept>

#include <openssl/evp.h>

namespace aria2_next::bt::native
{
    namespace
    {
        using core::ExitCode;
        constexpr std::size_t max_path_bytes = 64UZ * 1024 * 1024;
        constexpr int max_tree_depth = 64;

        auto asBytes(std::string_view s) -> std::span<const std::byte>
        {
            return {reinterpret_cast<const std::byte*>(s.data()), s.size()};
        }

        auto sanitizeSegment(std::string_view seg) -> std::string_view
        {
            if (seg.empty() || seg == "." || seg == ".." || seg.contains('\0') ||
                seg.contains('/') || seg.contains('\\'))
                return {};
            return seg;
        }

        auto hasFlag(std::string_view attr, char flag) -> bool { return attr.contains(flag); }

        auto makeError(ExitCode code, std::string msg) -> std::unexpected<ParseError>
        {
            return std::unexpected(ParseError{code, std::move(msg)});
        }

        auto parseV2Tree(BencodeView node, std::string_view prefix, int depth,
                         std::size_t& remaining_bytes, std::vector<ParsedFile>& out)
            -> std::expected<void, ParseError>
        {
            if (depth > max_tree_depth)
                return makeError(ExitCode::bittorrent_parse_error, "v2 file tree too deep");
            if (node.type() != BencodeView::Type::dict)
                return makeError(ExitCode::bittorrent_parse_error, "Expected v2 file tree dict");
            const auto count = node.dictSize();
            for (std::size_t i = 0; i < count; ++i)
            {
                const auto [name, val] = node.dictAt(i);
                if (name.empty())
                {
                    if (val.type() != BencodeView::Type::dict || count != 1)
                        return makeError(ExitCode::bittorrent_parse_error,
                                         "Invalid v2 file leaf node");
                    if (prefix.empty())
                        return makeError(ExitCode::bittorrent_parse_error, "Empty v2 file path");
                    if (prefix.size() > remaining_bytes)
                        return makeError(ExitCode::bittorrent_parse_error,
                                         "Torrent file list too large");
                    remaining_bytes -= prefix.size();
                    const auto len_node = val.dictFind("length");
                    if (len_node.type() != BencodeView::Type::integer || len_node.intValue() < 0)
                        return makeError(ExitCode::bittorrent_parse_error,
                                         "Invalid v2 file length");
                    const auto attr = val.dictFindString("attr");
                    ParsedFile file;
                    file.path_ = std::string(prefix);
                    file.length_ = len_node.intValue();
                    file.pad_ = hasFlag(attr, 'p');
                    file.symlink_ = hasFlag(attr, 'l');
                    if (const auto root = val.dictFind("pieces root"))
                    {
                        if (root.type() != BencodeView::Type::string ||
                            root.stringValue().size() != V2Hash{}.size())
                            return makeError(ExitCode::bittorrent_parse_error,
                                             "Invalid v2 pieces root");
                        V2Hash h;
                        std::memcpy(h.data(), root.stringValue().data(), h.size());
                        file.pieces_root_ = h;
                    }
                    else if (!file.pad_ && !file.symlink_ && file.length_ > 0)
                    {
                        return makeError(ExitCode::bittorrent_parse_error,
                                         "Missing v2 pieces root for non-empty file");
                    }
                    out.push_back(std::move(file));
                    return {};
                }
                if (sanitizeSegment(name).empty())
                    return makeError(ExitCode::bittorrent_parse_error, "Invalid v2 path segment");
                std::string next_path;
                next_path.reserve(prefix.size() + (prefix.empty() ? 0 : 1) + name.size());
                if (!prefix.empty())
                {
                    next_path += prefix;
                    next_path.push_back('/');
                }
                next_path += name;
                if (auto ok = parseV2Tree(val, next_path, depth + 1, remaining_bytes, out); !ok)
                    return ok;
            }
            return {};
        }
    } // namespace

    struct Sha256Hasher::Impl
    {
            EVP_MD_CTX* ctx_{};
            Impl() : ctx_(EVP_MD_CTX_new())
            {
                if (!ctx_)
                    throw std::runtime_error("EVP_MD_CTX_new failed");
            }
            ~Impl() { EVP_MD_CTX_free(ctx_); }
    };

    Sha256Hasher::Sha256Hasher() : impl_(std::make_unique<Impl>()) {}
    Sha256Hasher::~Sha256Hasher() = default;

    void Sha256Hasher::reset()
    {
        if (EVP_DigestInit_ex(impl_->ctx_, EVP_sha256(), nullptr) != 1)
            throw std::runtime_error("SHA-256 init failed");
    }

    void Sha256Hasher::update(std::span<const std::byte> data)
    {
        if (!data.empty() && EVP_DigestUpdate(impl_->ctx_, data.data(), data.size()) != 1)
            throw std::runtime_error("SHA-256 update failed");
    }

    auto Sha256Hasher::finalize() -> V2Hash
    {
        V2Hash out{};
        unsigned int len = 0;
        if (EVP_DigestFinal_ex(impl_->ctx_, reinterpret_cast<unsigned char*>(out.data()), &len) !=
                1 ||
            len != out.size())
            throw std::runtime_error("SHA-256 final failed");
        return out;
    }

    auto sha1Digest(std::span<const std::byte> data) -> InfoHash
    {
        InfoHash out{};
        unsigned int len = 0;
        if (EVP_Digest(data.data(), data.size(), reinterpret_cast<unsigned char*>(out.data()), &len,
                       EVP_sha1(), nullptr) != 1 ||
            len != out.size())
            throw std::runtime_error("SHA-1 digest failed");
        return out;
    }

    auto sha256Digest(std::span<const std::byte> data) -> V2Hash
    {
        V2Hash out{};
        unsigned int len = 0;
        if (EVP_Digest(data.data(), data.size(), reinterpret_cast<unsigned char*>(out.data()), &len,
                       EVP_sha256(), nullptr) != 1 ||
            len != out.size())
            throw std::runtime_error("SHA-256 digest failed");
        return out;
    }

    auto parseInfoSection(BencodeView section, std::size_t max_pieces)
        -> std::expected<ParsedInfo, ParseError>
    {
        if (section.type() != BencodeView::Type::dict)
            return makeError(ExitCode::bittorrent_parse_error, "Missing or invalid info dict");

        ParsedInfo info;
        info.raw_info_ = section.raw();
        info.private_ = section.dictFindInt("private", 0) != 0;

        const auto pl_node = section.dictFind("piece length");
        if (pl_node.type() != BencodeView::Type::integer || pl_node.intValue() <= 0 ||
            pl_node.intValue() > std::numeric_limits<int>::max())
            return makeError(ExitCode::bittorrent_parse_error, "Invalid piece length");
        info.piece_length_ = pl_node.intValue();

        const auto name_node = section.dictFind("name");
        if (name_node.type() != BencodeView::Type::string || name_node.stringValue().empty())
            return makeError(ExitCode::bittorrent_parse_error, "Missing torrent name");
        info.name_ = std::string(name_node.stringValue());

        const auto meta_ver = section.dictFindInt("meta version", 1);
        const bool is_v2 = (meta_ver == 2);
        const auto tree_node = section.dictFind("file tree");
        const auto pieces_node = section.dictFind("pieces");
        const bool has_v1 = (pieces_node.type() == BencodeView::Type::string);
        if (!has_v1 && !is_v2)
            return makeError(ExitCode::bittorrent_parse_error, "Missing pieces or v2 file tree");
        if (is_v2 && !tree_node)
            return makeError(ExitCode::bittorrent_parse_error, "Missing v2 file tree");
        if (is_v2 && (info.piece_length_ < 16384 ||
                      !std::has_single_bit(static_cast<std::uint64_t>(info.piece_length_))))
            return makeError(ExitCode::bittorrent_parse_error,
                             "v2 piece length must be a power of 2 >= 16384");

        std::size_t remaining_path = max_path_bytes;

        if (has_v1)
        {
            info.v1_pieces_ = pieces_node.stringValue();
            if (info.v1_pieces_.size() % 20 != 0)
                return makeError(ExitCode::bittorrent_parse_error, "Invalid v1 pieces length");
            const auto v1_count = info.v1_pieces_.size() / 20;
            if (v1_count > max_pieces)
                return makeError(ExitCode::bittorrent_parse_error, "Too many pieces");
            info.piece_count_ = static_cast<std::int32_t>(v1_count);
            info.hash_v1_ = sha1Digest(asBytes(info.raw_info_));

            if (const auto files_node = section.dictFind("files"))
            {
                if (files_node.type() != BencodeView::Type::list)
                    return makeError(ExitCode::bittorrent_parse_error, "Invalid files list");
                info.multi_ = true;
                const auto count = files_node.listSize();
                info.files_.reserve(count);
                std::int64_t offset = 0;
                for (std::size_t i = 0; i < count; ++i)
                {
                    const auto entry = files_node.listAt(i);
                    if (entry.type() != BencodeView::Type::dict)
                        return makeError(ExitCode::bittorrent_parse_error, "Invalid file entry");
                    const auto len_node = entry.dictFind("length");
                    const auto path_list = entry.dictFind("path");
                    if (len_node.type() != BencodeView::Type::integer || len_node.intValue() < 0 ||
                        path_list.type() != BencodeView::Type::list || !path_list.listSize())
                        return makeError(ExitCode::bittorrent_parse_error,
                                         "Invalid file length or path");
                    const auto len = len_node.intValue();
                    if (len > std::numeric_limits<std::int64_t>::max() - offset)
                        return makeError(ExitCode::bittorrent_parse_error,
                                         "Torrent total size overflow");
                    std::string full_path = info.name_;
                    const auto seg_count = path_list.listSize();
                    for (std::size_t s = 0; s < seg_count; ++s)
                    {
                        const auto seg_node = path_list.listAt(s);
                        if (seg_node.type() != BencodeView::Type::string)
                            return makeError(ExitCode::bittorrent_parse_error,
                                             "Expected path segment string");
                        const auto seg = sanitizeSegment(seg_node.stringValue());
                        if (seg.empty())
                            return makeError(ExitCode::bittorrent_parse_error,
                                             "Invalid path segment");
                        full_path.push_back('/');
                        full_path += seg;
                    }
                    if (full_path.size() > remaining_path)
                        return makeError(ExitCode::bittorrent_parse_error,
                                         "Torrent file list too large");
                    remaining_path -= full_path.size();
                    const auto attr = entry.dictFindString("attr");
                    info.files_.push_back({std::move(full_path), len, offset, hasFlag(attr, 'p'),
                                           hasFlag(attr, 'l'), std::nullopt});
                    offset += len;
                }
                info.total_length_ = offset;
            }
            else
            {
                const auto len_node = section.dictFind("length");
                if (len_node.type() != BencodeView::Type::integer || len_node.intValue() < 0)
                    return makeError(ExitCode::bittorrent_parse_error,
                                     "Missing or invalid single-file length");
                info.multi_ = false;
                info.total_length_ = len_node.intValue();
                const auto attr = section.dictFindString("attr");
                info.files_.push_back({info.name_, info.total_length_, 0, hasFlag(attr, 'p'),
                                       hasFlag(attr, 'l'), std::nullopt});
            }

            const std::int64_t expected_pieces =
                info.total_length_ == 0 ? 0 : (info.total_length_ - 1) / info.piece_length_ + 1;
            if (expected_pieces != info.piece_count_)
                return makeError(ExitCode::bittorrent_parse_error,
                                 "v1 piece count does not match total length");
        }

        if (is_v2)
        {
            info.hash_v2_ = sha256Digest(asBytes(info.raw_info_));
            std::vector<ParsedFile> v2_files;
            std::size_t tree_remaining = max_path_bytes;
            if (auto ok = parseV2Tree(tree_node, {}, 0, tree_remaining, v2_files); !ok)
                return std::unexpected(ok.error());
            if (v2_files.empty())
                return makeError(ExitCode::bittorrent_parse_error, "Empty v2 file tree");

            if (has_v1)
            {
                // Attach v2 pieces roots to matching v1 non-pad file entries by relative path.
                const std::string_view prefix = info.multi_ ? info.name_ : std::string_view{};
                std::size_t v2_idx = 0;
                for (auto& f : info.files_)
                {
                    if (f.pad_)
                        continue;
                    std::string_view rel = f.path_;
                    if (info.multi_ && rel.size() > prefix.size() + 1 && rel.starts_with(prefix) &&
                        rel[prefix.size()] == '/')
                        rel.remove_prefix(prefix.size() + 1);
                    if (v2_idx >= v2_files.size() || v2_files[v2_idx].path_ != rel ||
                        v2_files[v2_idx].length_ != f.length_)
                        return makeError(ExitCode::bittorrent_parse_error,
                                         "Hybrid v1/v2 file tree mismatch");
                    f.pieces_root_ = v2_files[v2_idx].pieces_root_;
                    f.symlink_ = f.symlink_ || v2_files[v2_idx].symlink_;
                    ++v2_idx;
                }
                if (v2_idx != v2_files.size())
                    return makeError(ExitCode::bittorrent_parse_error,
                                     "Hybrid v1/v2 file count mismatch");
            }
            else
            {
                info.multi_ = v2_files.size() > 1 || v2_files.front().path_.contains('/');
                std::vector<ParsedFile> padded;
                padded.reserve(v2_files.size());
                std::int64_t next_piece = 0;
                for (auto& f : v2_files)
                {
                    if (info.multi_)
                        f.path_ = info.name_ + "/" + f.path_;
                    f.offset_ = next_piece * info.piece_length_;
                    if (f.pad_ || f.symlink_ || f.length_ == 0)
                    {
                        padded.push_back(std::move(f));
                        continue;
                    }
                    const auto file_pieces = (f.length_ - 1) / info.piece_length_ + 1;
                    if (static_cast<std::size_t>(file_pieces) >
                        max_pieces - static_cast<std::size_t>(next_piece))
                        return makeError(ExitCode::bittorrent_parse_error, "Too many v2 pieces");
                    const auto rem = f.length_ % info.piece_length_;
                    const auto end_offset = f.offset_ + f.length_;
                    padded.push_back(std::move(f));
                    // Match libtorrent/BEP 52 file_storage: pad every non-empty v2 file
                    // to a piece boundary so file slots and wire length stay aligned.
                    if (rem != 0)
                    {
                        const auto gap = info.piece_length_ - rem;
                        padded.push_back({".pad/" + std::to_string(gap), gap, end_offset, true,
                                          false, std::nullopt});
                    }
                    next_piece += file_pieces;
                }
                info.files_ = std::move(padded);
                info.piece_count_ = static_cast<std::int32_t>(next_piece);
                info.total_length_ = next_piece * info.piece_length_;
            }
        }
        return info;
    }

    auto parseTorrent(std::string_view bytes, std::size_t max_bytes, std::size_t max_pieces)
        -> std::expected<ParsedTorrent, ParseError>
    {
        if (bytes.empty())
            return makeError(ExitCode::bencode_parse_error, "Empty torrent file");
        if (bytes.size() > max_bytes)
            return makeError(ExitCode::bittorrent_parse_error,
                             "Torrent exceeds the metadata size limit");

        // Validate top-level with strict key ordering to match libtorrent/BEP integrity rules.
        auto doc = bdecode(bytes, {100, 1'000'000, true});
        if (!doc)
            return makeError(ExitCode::bencode_parse_error, doc.error());
        const auto root = doc->root();
        if (root.type() != BencodeView::Type::dict)
            return makeError(ExitCode::bittorrent_parse_error, "Torrent root is not a dictionary");
        const auto section = root.dictFindDict("info");
        if (!section)
            return makeError(ExitCode::bittorrent_parse_error, "Missing torrent info dictionary");

        auto info = parseInfoSection(section, max_pieces);
        if (!info)
            return std::unexpected(info.error());

        ParsedTorrent result;
        result.info_ = std::move(*info);

        if (const auto list = root.dictFind("announce-list");
            list.type() == BencodeView::Type::list)
        {
            const auto tiers = list.listSize();
            for (std::size_t t = 0; t < tiers; ++t)
            {
                const auto tier = list.listAt(t);
                if (tier.type() != BencodeView::Type::list)
                    continue;
                for (std::size_t i = 0; i < tier.listSize(); ++i)
                {
                    const auto u = tier.listAt(i);
                    if (u.type() == BencodeView::Type::string && !u.stringValue().empty())
                    {
                        result.trackers_.emplace_back(u.stringValue());
                        result.tracker_tiers_.push_back(static_cast<int>(t));
                    }
                }
            }
        }
        else if (const auto single = root.dictFindString("announce"); !single.empty())
        {
            result.trackers_.emplace_back(single);
            result.tracker_tiers_.push_back(0);
        }

        if (const auto urls = root.dictFind("url-list"))
        {
            if (urls.type() == BencodeView::Type::string && !urls.stringValue().empty())
                result.web_seeds_.emplace_back(urls.stringValue());
            else if (urls.type() == BencodeView::Type::list)
                for (std::size_t i = 0; i < urls.listSize(); ++i)
                    if (const auto u = urls.listAt(i);
                        u.type() == BencodeView::Type::string && !u.stringValue().empty())
                        result.web_seeds_.emplace_back(u.stringValue());
        }

        if (const auto seeds = root.dictFind("httpseeds"); seeds.type() == BencodeView::Type::list)
            for (std::size_t i = 0; i < seeds.listSize(); ++i)
                if (const auto u = seeds.listAt(i);
                    u.type() == BencodeView::Type::string && !u.stringValue().empty())
                    result.http_seeds_.emplace_back(u.stringValue());

        if (const auto nodes = root.dictFind("nodes"); nodes.type() == BencodeView::Type::list)
        {
            for (std::size_t i = 0; i < nodes.listSize(); ++i)
            {
                const auto entry = nodes.listAt(i);
                if (entry.type() != BencodeView::Type::list || entry.listSize() != 2)
                    continue;
                const auto host = entry.listAt(0);
                const auto port = entry.listAt(1);
                if (host.type() == BencodeView::Type::string &&
                    port.type() == BencodeView::Type::integer && port.intValue() > 0 &&
                    port.intValue() <= 65535)
                    result.dht_nodes_.emplace_back(std::string(host.stringValue()),
                                                   static_cast<std::uint16_t>(port.intValue()));
            }
        }

        if (const auto layers = root.dictFindDict("piece layers"))
        {
            for (std::size_t i = 0; i < layers.dictSize(); ++i)
            {
                const auto [k, v] = layers.dictAt(i);
                if (k.size() != V2Hash{}.size() || v.type() != BencodeView::Type::string)
                    return makeError(ExitCode::bittorrent_parse_error, "Invalid v2 piece layers");
                V2Hash key{};
                std::memcpy(key.data(), k.data(), key.size());
                result.piece_layers_.try_emplace(key, v.stringValue());
            }
        }
        return result;
    }
} // namespace aria2_next::bt::native
