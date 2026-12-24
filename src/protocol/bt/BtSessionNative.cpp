#include "protocol/bt/BtSession.hpp"
#include "protocol/bt/native/Bencode.hpp"
#include "protocol/bt/native/MagnetUri.hpp"
#include "protocol/bt/native/TorrentInfo.hpp"
#include "protocol/bt/native/V1Payload.hpp"
#include "protocol/bt/native/V2Payload.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

#include <boost/asio/ip/address.hpp>
#include <boost/system/error_code.hpp>

namespace aria2_next::bt
{
    using core::ExitCode;
    using option::OptionStore;
    using option::PrefId;
    namespace fs = std::filesystem;

    struct Resume
    {
    };

    struct Source
    {
            std::optional<native::ParsedTorrent> parsed_torrent_;
            std::optional<native::ParsedMagnet> native_magnet_;
            std::shared_ptr<const std::string> raw_owner_;
            std::vector<std::string> url_seeds_;
            std::vector<std::string> http_seeds_;
            std::vector<std::pair<std::string, std::uint16_t>> peers_;
            std::string repair_key_;
            bool has_info_{};
    };

    namespace
    {
        constexpr std::size_t max_torrent_bytes = 10'000'000;
        constexpr std::size_t max_path_bytes = 64UZ * 1024 * 1024;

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

        auto hexHash(const std::optional<native::InfoHash>& v1,
                     const std::optional<native::V2Hash>& v2) -> std::string
        {
            if (v1)
                return hexEncode(*v1);
            if (v2)
                return hexEncode(*v2);
            return {};
        }

        auto matches(const native::ParsedMagnet& expected, const native::ParsedInfo& actual) -> bool
        {
            return (!expected.hash_v1_ || expected.hash_v1_ == actual.hash_v1_) &&
                   (!expected.hash_v2_ || expected.hash_v2_ == actual.hash_v2_);
        }

        auto directory(const OptionStore& opts) -> fs::path
        {
            auto dir = opts.getView(PrefId::dir);
            return fs::absolute(fs::u8path(dir.empty() ? "." : dir)).lexically_normal();
        }

        auto readTorrent(const fs::path& path) -> std::string
        {
            std::error_code ec;
            const auto length = fs::file_size(path, ec);
            if (ec)
                throw Error(ExitCode::file_open_error, ec.message());
            if (length > max_torrent_bytes)
                throw Error(ExitCode::bittorrent_parse_error, "Torrent exceeds metadata limit");
            std::string bytes(static_cast<std::size_t>(length), '\0');
            std::ifstream input(path, std::ios::binary);
            if (!input.read(bytes.data(), static_cast<std::streamsize>(bytes.size())))
                throw Error(ExitCode::file_io_error, "Cannot read torrent");
            return bytes;
        }

        auto decodeTorrent(const std::shared_ptr<const std::string>& owner) -> native::ParsedTorrent
        {
            auto parsed =
                native::parseTorrent(*owner, max_torrent_bytes, native::V1Payload::max_pieces);
            if (!parsed)
                throw Error(parsed.error().code_, parsed.error().message_);
            return std::move(*parsed);
        }

        auto missingLayers(const native::ParsedInfo& info, std::string_view torrent) -> bool
        {
            const auto doc = native::bdecode(torrent, {100, 1'000'000, false});
            if (!doc || doc->root().type() != native::BencodeView::Type::dict)
                return true;
            std::unordered_set<std::string_view> roots;
            if (const auto layers = doc->root().dictFindDict("piece layers"))
                for (std::size_t i = 0; i < layers.dictSize(); ++i)
                {
                    const auto [key, value] = layers.dictAt(i);
                    if (value.type() == native::BencodeView::Type::string)
                        roots.insert(key);
                }
            for (const auto& f : info.files_)
                if (!f.pad_ && f.length_ > info.piece_length_ && f.pieces_root_ &&
                    !roots.contains(std::string_view(
                        reinterpret_cast<const char*>(f.pieces_root_->data()), 32)))
                    return true;
            return false;
        }

        void mergeMagnetSources(native::ParsedTorrent& content, Source& src,
                                const native::ParsedMagnet& link)
        {
            if (!link.trackers_.empty())
            {
                content.trackers_.reserve(content.trackers_.size() + link.trackers_.size());
                content.tracker_tiers_.resize(content.trackers_.size(), 0);
                std::unordered_set<std::string_view> seen(content.trackers_.begin(),
                                                          content.trackers_.end());
                int tier = content.tracker_tiers_.empty() ? 0 : content.tracker_tiers_.back() + 1;
                for (const auto& url : link.trackers_)
                {
                    if (seen.contains(url))
                        continue;
                    content.trackers_.push_back(url);
                    seen.insert(content.trackers_.back());
                    content.tracker_tiers_.push_back(tier++);
                }
            }
            for (const auto& url : link.web_seeds_)
                if (!std::ranges::contains(content.web_seeds_, url))
                    content.web_seeds_.push_back(url);
            src.peers_ = link.peers_;
        }

        auto split(std::string_view value) -> std::vector<std::string>
        {
            std::vector<std::string> result;
            while (!value.empty())
            {
                auto end = value.find_first_of(",\n");
                auto part = util::trim(value.substr(0, end));
                if (!part.empty())
                    result.emplace_back(part);
                if (end == value.npos)
                    break;
                value.remove_prefix(end + 1);
            }
            return result;
        }

        void selectFiles(Status& status, const native::ParsedInfo& info, const OptionStore& opts)
        {
            status.name_ = info.name_;
            status.piece_length_ = static_cast<int>(info.piece_length_);
            status.pieces_ = info.piece_count_;
            status.private_ = info.private_;
            std::size_t remaining = max_path_bytes;
            for (std::size_t idx = 0; idx < info.files_.size(); ++idx)
            {
                const auto& f = info.files_[idx];
                if (f.symlink_)
                    throw Error(ExitCode::option_error, "Torrent symlinks are not supported");
                if (f.pad_)
                    continue;
                auto name = f.path_;
                if (name.size() > remaining)
                    throw Error(ExitCode::bittorrent_parse_error, "Torrent file list too large");
                remaining -= name.size();
                std::ranges::replace(name, '\\', '/');
                status.multi_ |= name.contains('/');
                status.files_.push_back({static_cast<int>(idx), std::move(name), f.length_});
            }
            const auto count = static_cast<int>(status.files_.size());
            if (!count)
                throw Error(ExitCode::bittorrent_parse_error, "No content files");
            const auto filter = opts.getView(PrefId::select_file);
            auto ranges = util::parseIntSegments(filter, {1, count});
            if (!filter.empty() && (!ranges || ranges->empty()))
                throw Error(ExitCode::option_error, "Invalid file selection");
            if (filter.empty())
                for (auto& file : status.files_)
                    file.selected_ = true;
            else
                for (auto [first, last] : *ranges)
                {
                    if (first < 1 || first > last || last > count)
                        throw Error(ExitCode::option_error, "Invalid file selection");
                    for (int i = first; i <= last; ++i)
                        status.files_[i - 1].selected_ = true;
                }
            std::istringstream names{std::string(opts.getView(PrefId::index_out))};
            for (std::string line; std::getline(names, line);)
            {
                auto eq = line.find('=');
                auto idx = util::parseInt64(line.substr(0, eq)).value_or(0);
                if (idx < 1 || idx > count || eq == line.npos)
                    throw Error(ExitCode::option_error, "Invalid --index-out");
                status.files_[idx - 1].path_ = line.substr(eq + 1);
            }
            for (auto& file : status.files_)
                if (file.selected_)
                    status.total_ += file.length_;
        }

        auto webComponent(std::string_view part) -> bool
        {
            return !part.empty() && part != "." && part != ".." && !part.contains('/') &&
                   !part.contains('\\') && !part.contains(char{});
        }

        auto v2WebPaths(const Task& task, const native::ParsedInfo& info, native::BencodeView tree)
            -> std::vector<std::string>
        {
            const auto& st = task.status_;
            if (!webComponent(st.name_) || tree.type() != native::BencodeView::Type::dict)
                return {};

            std::vector<std::string> paths;
            paths.reserve(st.files_.size());
            std::string path = st.multi_ ? st.name_ : std::string{};
            const auto visit = [&](const auto& self, native::BencodeView dir) -> bool
            {
                std::string_view previous;
                const auto prefix = path.size();
                for (std::size_t i = 0; i < dir.dictSize(); ++i)
                {
                    const auto [part, child] = dir.dictAt(i);
                    if (!webComponent(part) || part <= previous ||
                        child.type() != native::BencodeView::Type::dict)
                        return false;
                    previous = part;
                    if (prefix)
                        path += '/';
                    path += part;
                    if (const auto leaf = child.dictFind(""); leaf)
                    {
                        if (child.dictSize() != 1 ||
                            leaf.type() != native::BencodeView::Type::dict ||
                            paths.size() >= st.files_.size())
                            return false;
                        const auto slot = static_cast<std::size_t>(st.files_[paths.size()].slot_);
                        if (slot >= info.files_.size() || path != info.files_[slot].path_ ||
                            leaf.dictFindInt("length", -1) != info.files_[slot].length_)
                            return false;
                        paths.push_back(path);
                    }
                    else if (!self(self, child))
                        return false;
                    path.resize(prefix);
                }
                return !previous.empty();
            };
            if (!visit(visit, tree) || paths.size() != st.files_.size())
                return {};
            return paths;
        }

        auto webPaths(const Task& task, const native::ParsedInfo& info, native::BencodeView files)
            -> std::vector<std::string>
        {
            const auto& st = task.status_;
            if (files.type() != native::BencodeView::Type::list ||
                files.listSize() != info.files_.size() || !webComponent(st.name_))
                return {};

            std::vector<std::string> paths;
            paths.reserve(st.files_.size());
            std::unordered_set<std::string_view> unique;
            for (std::size_t slot = 0; slot < info.files_.size(); ++slot)
            {
                const auto& f = info.files_[slot];
                const auto entry = files.listAt(slot);
                if (entry.type() != native::BencodeView::Type::dict ||
                    entry.dictFindInt("length", -1) != f.length_ ||
                    entry.dictFindString("attr").contains('p') != f.pad_)
                    return {};
                if (f.pad_)
                    continue;
                if (paths.size() >= st.files_.size() ||
                    st.files_[paths.size()].slot_ != static_cast<int>(slot))
                    return {};

                auto parts = entry.dictFind("path.utf-8");
                if (!parts)
                    parts = entry.dictFind("path");
                if (parts.type() != native::BencodeView::Type::list || !parts.listSize())
                    return {};
                std::string path = st.name_;
                for (std::size_t p = 0; p < parts.listSize(); ++p)
                {
                    const auto part = parts.listAt(p);
                    if (part.type() != native::BencodeView::Type::string ||
                        !webComponent(part.stringValue()))
                        return {};
                    path += '/';
                    path += part.stringValue();
                }
                if (f.path_ != path || !unique.insert(paths.emplace_back(std::move(path))).second)
                    return {};
            }
            if (paths.size() != st.files_.size())
                return {};
            return paths;
        }

        auto webSeeds(Task& task) -> std::vector<std::string>
        {
            const auto& src = *task.source_;
            const auto& st = task.status_;
            if (!src.has_info_ || !src.parsed_torrent_ || st.private_ || src.url_seeds_.empty() ||
                !src.http_seeds_.empty())
                return {};
            const auto& parsed = *src.parsed_torrent_;
            const auto& info = parsed.info_;

            const auto doc = native::bdecode(task.torrent_, {100, 1'000'000, false});
            if (!doc || doc->root().dictFind("httpseeds"))
                return {};

            std::unordered_set<std::string_view> seen;
            std::vector<std::string> urls;
            const auto addUrl = [&](std::string_view url)
            {
                if (url.empty())
                    return false;
                if (seen.insert(url).second)
                    urls.emplace_back(url);
                return true;
            };
            if (const auto seeds = doc->root().dictFind("url-list"))
            {
                if (seeds.type() == native::BencodeView::Type::list)
                {
                    for (std::size_t i = 0; i < seeds.listSize(); ++i)
                    {
                        const auto entry = seeds.listAt(i);
                        if (entry.type() != native::BencodeView::Type::string ||
                            !addUrl(entry.stringValue()))
                            return {};
                    }
                }
                else if (seeds.type() != native::BencodeView::Type::string ||
                         !addUrl(seeds.stringValue()))
                    return {};
            }
            for (const auto& extra : src.url_seeds_)
                if (!addUrl(extra))
                    return {};

            const auto info_dict = doc->root().dictFindDict("info");
            if (!info_dict)
                return {};
            const auto name =
                info_dict.dictFindString("name.utf-8", info_dict.dictFindString("name"));
            if (name != st.name_)
                return {};
            if (!info.hash_v1_)
            {
                task.native_web_paths_ = v2WebPaths(task, info, info_dict.dictFind("file tree"));
                if (task.native_web_paths_.empty())
                    return {};
            }
            else if (const auto files = info_dict.dictFind("files"))
            {
                task.native_web_paths_ = webPaths(task, info, files);
                if (task.native_web_paths_.empty())
                    return {};
            }
            else if (info.files_.size() != 1 || st.multi_ ||
                     info_dict.dictFindInt("length", -1) != st.total_)
                return {};
            return urls;
        }

        void checkNetwork(const OptionStore& opts)
        {
            for (auto key :
                 {PrefId::all_proxy, PrefId::http_proxy, PrefId::https_proxy,
                  PrefId::bt_udp_socks_proxy, PrefId::multiple_interface, PrefId::bt_lpd_interface,
                  PrefId::dht_listen_addr, PrefId::dht_listen_addr6})
            {
                if (opts.isBlank(key))
                    continue;
                if (opts.getView(PrefId::bt_backend) == "native" &&
                    (key == PrefId::all_proxy || key == PrefId::http_proxy ||
                     key == PrefId::https_proxy || key == PrefId::bt_udp_socks_proxy ||
                     key == PrefId::multiple_interface || key == PrefId::bt_lpd_interface))
                    continue;
                if (key == PrefId::dht_listen_addr6 &&
                    opts.getView(PrefId::bt_backend) == "native" &&
                    opts.getBool(PrefId::enable_dht6))
                {
                    boost::system::error_code ec;
                    const auto addr =
                        boost::asio::ip::make_address(std::string(opts.getView(key)), ec);
                    if (!ec && addr.is_v6() && !addr.is_multicast() && !addr.to_v6().is_v4_mapped())
                        continue;
                    throw Error(ExitCode::option_error, "Invalid IPv6 DHT listen address");
                }
                throw Error(ExitCode::option_error,
                            "Unsupported BitTorrent proxy or interface restriction");
            }
            if (opts.getBool(PrefId::disable_ipv6) && opts.getBool(PrefId::enable_dht6))
                throw Error(ExitCode::option_error, "IPv6 DHT conflicts with --disable-ipv6");
        }

        auto buildPieces(const Source& src, std::span<const std::byte> torrent) -> native::V1Payload
        {
            using native::ProtocolError;
            using native::V1Payload;
            if (!src.parsed_torrent_ || !src.raw_owner_)
                throw ProtocolError("Expected a non-empty torrent with complete metadata");
            const auto& info = src.parsed_torrent_->info_;
            if ((!info.hash_v1_ && !info.hash_v2_) || (info.hash_v2_ && torrent.empty()) ||
                info.total_length_ <= 0 || info.piece_length_ <= 0 || info.piece_count_ <= 0 ||
                static_cast<std::size_t>(info.piece_count_) > V1Payload::max_pieces)
                throw ProtocolError("Expected a non-empty torrent with complete metadata");

            V1Payload file;
            if (info.hash_v1_)
                file.info_hash_ = *info.hash_v1_;
            file.length_ = static_cast<std::uint64_t>(info.total_length_);
            file.piece_size_ = static_cast<std::uint32_t>(info.piece_length_);
            const auto count = static_cast<std::size_t>(info.piece_count_);
            const auto raw = info.raw_info_;
            if (raw.empty() || raw.size() > max_torrent_bytes - 8)
                throw ProtocolError("Invalid info section");
            if (info.hash_v2_)
            {
                file.v2_ = std::make_shared<const native::V2Payload>(torrent);
                if (file.v2_->v1Hash().has_value() != info.hash_v1_.has_value() ||
                    file.pieceCount() != count || file.v2_->infoHash() != *info.hash_v2_)
                    throw ProtocolError("Inconsistent v2 torrent");
                if (file.pureV2())
                    file.info_hash_ = file.identity().prefix();
            }
            else
            {
                file.piece_hashes_.resize(count);
                for (std::size_t i = 0; i < count; ++i)
                    std::memcpy(file.piece_hashes_[i].data(),
                                info.v1_pieces_.data() + i * native::InfoHash{}.size(),
                                native::InfoHash{}.size());
            }
            if (!file.valid())
                throw ProtocolError("Unsupported piece geometry");
            file.info_ = std::shared_ptr<const std::byte[]>(
                src.raw_owner_, reinterpret_cast<const std::byte*>(raw.data()));
            file.info_size_ = static_cast<std::uint32_t>(raw.size());
            return file;
        }
    } // namespace

    auto load(const OptionStore& opts, std::string location, const std::string& bytes,
              const std::vector<std::string>& web_seeds, bool restoreLayers)
        -> std::shared_ptr<Task>
    {
        checkNetwork(opts);
        auto task = std::make_shared<Task>();
        task->source_ = std::make_shared<Source>();
        auto& src = *task->source_;
        auto& st = task->status_;
        task->location_ = std::move(location);
        const bool magnet = task->location_.starts_with("magnet:");
        std::vector<std::string> trackers;
        std::vector<int> raw_tiers;

        if (magnet)
        {
            const auto link = native::parseMagnetUri(task->location_);
            if (!link)
                throw Error(ExitCode::magnet_parse_error, link.error().message_);
            src.native_magnet_ = *link;
            if (!bytes.empty())
            {
                auto owner = std::make_shared<std::string>(bytes);
                auto parsed = decodeTorrent(owner);
                if (!matches(*link, parsed.info_))
                    throw Error(ExitCode::bittorrent_parse_error, "Magnet info-hash mismatch");
                task->torrent_ = bytes;
                src.raw_owner_ = std::move(owner);
                src.parsed_torrent_ = std::move(parsed);
                src.has_info_ = true;
                task->repair_layers_ = restoreLayers;
            }
            else if (opts.getBool(PrefId::bt_load_saved_metadata))
            {
                auto saved =
                    directory(opts) / (hexHash(link->hash_v1_, link->hash_v2_) + ".torrent");
                if (fs::is_regular_file(saved) && !fs::is_symlink(saved))
                {
                    try
                    {
                        auto content = readTorrent(saved);
                        auto owner = std::make_shared<std::string>(std::move(content));
                        auto cached = decodeTorrent(owner);
                        if (matches(*link, cached.info_))
                        {
                            task->repair_layers_ = opts.getView(PrefId::bt_backend) == "native" &&
                                                   cached.info_.hash_v2_.has_value() &&
                                                   link->peers_.empty() &&
                                                   missingLayers(cached.info_, *owner);
                            if (opts.getBool(PrefId::bt_metadata_only) && !task->repair_layers_)
                            {
                                task->cached_metadata_ = true;
                                st.completed_ = st.total_ =
                                    static_cast<std::int64_t>(owner->size());
                            }
                            else
                            {
                                task->torrent_ = *owner;
                                src.raw_owner_ = std::move(owner);
                                src.parsed_torrent_ = std::move(cached);
                                src.has_info_ = true;
                            }
                        }
                    }
                    catch (const Error&)
                    {
                    }
                }
            }
            if (src.has_info_)
            {
                mergeMagnetSources(*src.parsed_torrent_, src, *link);
                if (task->repair_layers_)
                    src.repair_key_ = hexHash(link->hash_v1_, link->hash_v2_);
                if (task->repair_layers_ && opts.getBool(PrefId::bt_metadata_only))
                {
                    st.private_ = src.parsed_torrent_->info_.private_;
                    src.has_info_ = false;
                }
            }
            else
            {
                src.peers_ = link->peers_;
                src.url_seeds_ = link->web_seeds_;
                trackers = link->trackers_;
                raw_tiers.reserve(trackers.size());
                for (int tier = 0; tier < static_cast<int>(trackers.size()); ++tier)
                    raw_tiers.push_back(tier);
                st.name_ = link->name_;
            }
        }
        else
        {
            if (bytes.empty() && !task->location_.empty() && !task->location_.contains("://"))
                task->torrent_ = readTorrent(fs::u8path(task->location_));
            else
                task->torrent_ = bytes;
            auto owner = std::make_shared<std::string>(task->torrent_);
            auto parsed = decodeTorrent(owner);
            src.raw_owner_ = std::move(owner);
            src.parsed_torrent_ = std::move(parsed);
            src.has_info_ = true;
            task->pending_content_layers_ =
                opts.getView(PrefId::bt_backend) == "native" &&
                src.parsed_torrent_->info_.hash_v2_.has_value() &&
                missingLayers(src.parsed_torrent_->info_, task->torrent_);
        }

        if (src.parsed_torrent_)
        {
            const auto& parsed = *src.parsed_torrent_;
            st.hash_ = hexHash(parsed.info_.hash_v1_, parsed.info_.hash_v2_);
            if (parsed.info_.hash_v2_)
                st.hash_v2_ = hexEncode(*parsed.info_.hash_v2_);
            trackers = parsed.trackers_;
            raw_tiers = parsed.tracker_tiers_;
            src.url_seeds_ = parsed.web_seeds_;
            src.http_seeds_ = parsed.http_seeds_;
        }
        else if (src.native_magnet_)
        {
            st.hash_ = hexHash(src.native_magnet_->hash_v1_, src.native_magnet_->hash_v2_);
            if (src.native_magnet_->hash_v2_)
                st.hash_v2_ = hexEncode(*src.native_magnet_->hash_v2_);
        }

        st.metadata_ = !src.has_info_;
        if (src.has_info_)
            selectFiles(st, src.parsed_torrent_->info_, opts);

        auto excluded = split(opts.getView(PrefId::bt_exclude_tracker));
        const auto appended = split(opts.getView(PrefId::bt_tracker));
        auto& tiers = task->tracker_tiers_;
        tiers.reserve(trackers.size() + appended.size());
        const bool exclude_all = std::ranges::find(excluded, "*") != excluded.end();
        for (std::size_t i = 0; i < trackers.size(); ++i)
        {
            auto& url = trackers[i];
            if (exclude_all || std::ranges::find(excluded, url) != excluded.end())
                continue;
            if (tiers.size() != i)
                trackers[tiers.size()] = std::move(url);
            tiers.push_back(i < raw_tiers.size() ? raw_tiers[i] : 0);
        }
        trackers.resize(tiers.size());
        const int extra_tier = tiers.empty() ? 0 : tiers.back() + 1;
        for (const auto& url : appended)
        {
            if (magnet && std::ranges::contains(trackers, url))
                continue;
            trackers.push_back(url);
            tiers.push_back(extra_tier);
        }
        st.trackers_ = std::move(trackers);

        if (src.parsed_torrent_ && !st.metadata_ && !st.private_ &&
            opts.getView(PrefId::bt_backend) == "native" &&
            (opts.getBool(PrefId::enable_dht) || opts.getBool(PrefId::enable_dht6)))
        {
            for (const auto& [host, port] : src.parsed_torrent_->dht_nodes_)
            {
                if (task->dht_nodes_.size() == 16)
                    break;
                if (port > 0 && port <= 65535 && !host.empty() && host.size() <= 253 &&
                    host.find(char{}) == std::string::npos)
                    task->dht_nodes_.emplace_back(host, static_cast<std::uint16_t>(port));
            }
        }
        task->web_seeds_ = web_seeds;
        src.url_seeds_.insert(src.url_seeds_.end(), web_seeds.begin(), web_seeds.end());
        task->has_web_seeds_ = !src.url_seeds_.empty() || !src.http_seeds_.empty();
        if (task->has_web_seeds_ && opts.getView(PrefId::bt_backend) == "native")
            task->native_web_seeds_ = webSeeds(*task);
        return task;
    }

    void prepareMetadata(Task& task)
    {
        const auto& src = *task.source_;
        const auto has_v1 = src.parsed_torrent_
                                ? src.parsed_torrent_->info_.hash_v1_.has_value()
                                : (src.native_magnet_ && src.native_magnet_->hash_v1_.has_value());
        const auto has_v2 = src.parsed_torrent_
                                ? src.parsed_torrent_->info_.hash_v2_.has_value()
                                : (src.native_magnet_ && src.native_magnet_->hash_v2_.has_value());
        if (!src.peers_.empty() || (!has_v1 && !has_v2))
            throw native::ProtocolError("Expected a metadata identity without explicit peers");
        task.hybrid_metadata_ = has_v1 && has_v2;
        if (has_v2)
        {
            task.native_v2_hash_ = src.parsed_torrent_ ? *src.parsed_torrent_->info_.hash_v2_
                                                       : *src.native_magnet_->hash_v2_;
        }
        if (has_v1)
        {
            task.native_hash_ = src.parsed_torrent_ ? *src.parsed_torrent_->info_.hash_v1_
                                                    : *src.native_magnet_->hash_v1_;
        }
        else
        {
            std::copy_n(task.native_v2_hash_.begin(), task.native_hash_.size(),
                        task.native_hash_.begin());
        }
        if (task.repair_layers_)
        {
            auto& st = task.status_;
            st.hash_ = src.repair_key_;
            st.metadata_ = true;
            st.multi_ = false;
            st.files_.clear();
            st.piece_length_ = st.pieces_ = 0;
            st.total_ = st.completed_ = 0;
            task.native_web_seeds_.clear();
            task.native_web_paths_.clear();
        }
    }

    auto nativePayload(const Task& task, std::string_view torrent) -> native::V1Payload
    {
        const auto& src = *task.source_;
        if (!src.peers_.empty())
            throw native::ProtocolError("Explicit magnet peers require libtorrent");
        if (!src.parsed_torrent_)
            throw native::ProtocolError("Missing torrent metadata");
        const auto& info = src.parsed_torrent_->info_;
        const auto& st = task.status_;
        if (st.total_ <= 0)
            throw native::ProtocolError("Expected non-empty selection");
        if (torrent.empty())
            torrent = task.torrent_;
        auto payload = buildPieces(src, std::as_bytes(std::span(torrent)));
        const bool padded = st.files_.size() != info.files_.size();
        const bool partial = !std::ranges::all_of(st.files_, &File::selected_);
        std::shared_ptr<native::FileSelection> selection;
        if (partial || padded)
        {
            selection = std::make_shared<native::FileSelection>();
            selection->partial_ = partial;
            selection->wanted_.resize(payload.pieceCount());
            if (padded)
            {
                selection->pad_bytes_.resize(payload.pieceCount());
                selection->offsets_.reserve(st.files_.size() + 1);
            }
        }
        std::uint64_t offset = 0;
        std::size_t visible = 0;
        for (std::size_t idx = 0; idx < info.files_.size(); ++idx)
        {
            const auto& f = info.files_[idx];
            const auto length = static_cast<std::uint64_t>(f.length_);
            if (offset != static_cast<std::uint64_t>(f.offset_) ||
                length > payload.length_ - offset)
                throw native::ProtocolError("Inconsistent torrent file range");
            const auto end = offset + length;
            if (f.pad_)
            {
                if (!padded)
                    throw native::ProtocolError("Unexpected torrent padding");
                auto& ranges = selection->padding_;
                if (length && !ranges.empty() && ranges.back().end_ == offset)
                    ranges.back().end_ = end;
                else if (length)
                    ranges.push_back({offset, end});
            }
            else
            {
                if (visible >= st.files_.size())
                    throw native::ProtocolError("Missing torrent file");
                const auto& file = st.files_[visible++];
                if (file.slot_ != static_cast<int>(idx) || file.length_ != f.length_)
                    throw native::ProtocolError("Inconsistent torrent file order");
                if (payload.v2_ && length)
                {
                    const auto last = static_cast<std::uint32_t>((end - 1) / payload.piece_size_);
                    const auto piece = payload.v2_->piece(last);
                    if (offset % payload.piece_size_ ||
                        piece.slot_ != static_cast<std::uint32_t>(file.slot_) ||
                        piece.offset_ + piece.size_ != length)
                        throw native::ProtocolError("Inconsistent v2 member");
                }
                if (padded)
                    selection->offsets_.push_back(offset);
                if (!selection || !file.selected_)
                {
                    offset = end;
                    continue;
                }
                selection->total_ += length;
            }
            auto& counts = f.pad_ ? selection->pad_bytes_ : selection->wanted_;
            while (offset < end)
            {
                const auto piece = offset / payload.piece_size_;
                const auto next = std::min(end, (piece + 1) * payload.piece_size_);
                counts[piece] += static_cast<std::uint32_t>(next - offset);
                offset = next;
            }
        }
        if (padded)
            selection->offsets_.push_back(offset);
        payload.selection_ = std::move(selection);
        if (visible != st.files_.size() || offset != payload.length_ ||
            payload.targetLength() != static_cast<std::uint64_t>(st.total_))
            throw native::ProtocolError("Inconsistent torrent selection");
        return payload;
    }

    auto native::parseSingleFileV1(std::span<const std::byte> torrent) -> V1Payload
    {
        if (torrent.empty() || torrent.size() > max_torrent_bytes)
            throw ProtocolError("Invalid torrent size");
        const std::string_view view(reinterpret_cast<const char*>(torrent.data()), torrent.size());
        const auto parsed = parseTorrent(view, max_torrent_bytes, V1Payload::max_pieces);
        if (!parsed)
            throw ProtocolError(parsed.error().message_);
        const auto& info = parsed->info_;
        if (!info.hash_v1_ || info.multi_ || info.files_.size() != 1 || info.files_.front().pad_ ||
            info.files_.front().length_ != info.total_length_ || info.total_length_ <= 0 ||
            info.piece_length_ <= 0 || info.piece_count_ <= 0 ||
            static_cast<std::size_t>(info.piece_count_) > V1Payload::max_pieces ||
            static_cast<std::uint64_t>(info.piece_length_) > V1Payload::max_piece_size)
            throw ProtocolError("Expected a single-file layout");
        V1Payload payload;
        payload.info_hash_ = *info.hash_v1_;
        payload.length_ = static_cast<std::uint64_t>(info.total_length_);
        payload.piece_size_ = static_cast<std::uint32_t>(info.piece_length_);
        payload.piece_hashes_.resize(static_cast<std::size_t>(info.piece_count_));
        for (int i = 0; i < info.piece_count_; ++i)
            std::memcpy(payload.piece_hashes_[i].data(),
                        info.v1_pieces_.data() + static_cast<std::size_t>(i) * InfoHash{}.size(),
                        InfoHash{}.size());
        return payload;
    }

    auto encodeResume(const Resume&) -> std::vector<std::byte> { return {}; }
    auto restoreResume(Task&, const std::vector<std::byte>&) -> bool { return false; }

    void exportMetadata(Task& t)
    {
        if (!t.native_)
            throw Error(ExitCode::bittorrent_parse_error, "Missing magnet metadata");
        auto& raw = t.metadata_;
        if (!raw.starts_with("d4:info") || raw.size() > max_torrent_bytes)
            throw Error(ExitCode::bittorrent_parse_error, "Missing magnet metadata");
        if (t.status_.trackers_.empty())
            return;
        std::string list = "13:announce-listl";
        const auto& tiers = t.tracker_tiers_;
        const auto& urls = t.status_.trackers_;
        const auto room = max_torrent_bytes - raw.size();
        for (std::size_t i = 0; i < urls.size(); ++i)
        {
            if (i == 0 || tiers[i] != tiers[i - 1])
                list += i == 0 ? "l" : "el";
            list += std::to_string(urls[i].size());
            list += ':';
            if (list.size() + 2 > room || urls[i].size() > room - list.size() - 2)
                throw Error(ExitCode::bittorrent_parse_error, "Torrent exceeds metadata limit");
            list += urls[i];
        }
        list += "ee";
        raw.insert(1, list);
    }

    auto saveMetadata(const OptionStore& opts, const std::string& name, const std::string& bytes)
        -> std::string
    {
        auto path = directory(opts) / (name + ".torrent");
        fs::create_directories(path.parent_path());
        if (fs::exists(path) || fs::is_symlink(path))
        {
            if (fs::is_symlink(path) || readTorrent(path) != bytes)
                throw Error(ExitCode::file_already_exists, "Metadata path already occupied");
        }
        else
        {
            std::ofstream out(path, std::ios::binary | std::ios::noreplace);
            if (!out.write(bytes.data(), static_cast<std::streamsize>(bytes.size())) ||
                !out.flush())
                throw Error(ExitCode::file_io_error, "Cannot save torrent metadata");
        }
        auto value = path.generic_u8string();
        return {value.begin(), value.end()};
    }

    struct Session::Impl
    {
    };

    Session::Session(const OptionStore&)
    {
        throw Error(ExitCode::option_error, "libtorrent backend is disabled in this build");
    }
    Session::~Session() = default;
    void Session::observeListen(std::function<void(bool, std::uint16_t, std::string)>) {}
    void Session::notify(std::function<void()>) {}
    void Session::start(const std::shared_ptr<Task>&, const OptionStore&) {}
    void Session::stop(Task&, bool) {}
    void Session::checkpoint(Task&) {}
    void Session::setLimits(std::int64_t, std::int64_t) {}
    void Session::poll() {}
    void Session::update() {}
    void Session::query(const Task&, bool) {}
} // namespace aria2_next::bt
