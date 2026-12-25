#include "protocol/bt/BtSessionCommon.hpp"
#include "protocol/bt/native/V1Payload.hpp"
#include "util/PathUtil.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <sstream>
#include <unordered_set>

#include <boost/asio/ip/address.hpp>
#include <boost/system/error_code.hpp>

namespace aria2_next::bt
{
    using core::ExitCode;
    using option::OptionStore;
    using option::PrefId;
    namespace fs = std::filesystem;

    namespace detail
    {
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

        auto directory(const OptionStore& opts) -> fs::path
        {
            auto dir = opts.getView(PrefId::dir);
            return fs::absolute(util::pathFromUtf8(dir.empty() ? "." : dir)).lexically_normal();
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

        auto webComponent(std::string_view part) -> bool
        {
            return !part.empty() && part != "." && part != ".." && !part.contains('/') &&
                   !part.contains('\\') && !part.contains(char{});
        }

        auto hasAllPieceLayers(std::string_view torrent,
                               std::span<const std::string_view> required_roots) -> bool
        {
            const auto doc = native::bdecode(torrent, {100, 1'000'000, false});
            if (!doc || doc->root().type() != native::BencodeView::Type::dict)
                return false;
            std::unordered_set<std::string_view> roots;
            if (const auto layers = doc->root().dictFindDict("piece layers"))
                for (std::size_t i = 0; i < layers.dictSize(); ++i)
                {
                    const auto [key, value] = layers.dictAt(i);
                    if (value.type() == native::BencodeView::Type::string)
                        roots.insert(key);
                }
            return std::ranges::all_of(required_roots,
                                       [&](std::string_view r) { return roots.contains(r); });
        }

        auto missingLayers(const native::ParsedInfo& info, std::string_view torrent) -> bool
        {
            std::vector<std::string_view> required;
            for (const auto& f : info.files_)
                if (!f.pad_ && f.length_ > info.piece_length_ && f.pieces_root_)
                    required.emplace_back(reinterpret_cast<const char*>(f.pieces_root_->data()),
                                          32);
            return !hasAllPieceLayers(torrent, required);
        }

        void applyFileSelectionAndOptions(Status& status, const OptionStore& opts)
        {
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
            applyFileSelectionAndOptions(status, opts);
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

        void checkNetwork(const OptionStore& opts, bool loading)
        {
            for (auto key :
                 {PrefId::all_proxy, PrefId::http_proxy, PrefId::https_proxy,
                  PrefId::bt_udp_socks_proxy, PrefId::multiple_interface, PrefId::bt_lpd_interface,
                  PrefId::dht_listen_addr, PrefId::dht_listen_addr6})
            {
                if (opts.isBlank(key))
                    continue;
                if (loading && opts.getView(PrefId::bt_backend) == "native" &&
                    (key == PrefId::all_proxy || key == PrefId::http_proxy ||
                     key == PrefId::https_proxy || key == PrefId::bt_udp_socks_proxy ||
                     key == PrefId::multiple_interface || key == PrefId::bt_lpd_interface))
                    continue; // Check the selected backend again after fallback and restore.
                if (loading && key == PrefId::dht_listen_addr6 &&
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

        void applyTrackerFilters(Task& task, std::vector<std::string>& trackers,
                                 const std::vector<int>& raw_tiers, bool magnet,
                                 const OptionStore& opts)
        {
            auto excluded = split(opts.getView(PrefId::bt_exclude_tracker));
            // Keep tier indices aligned with the filtered URLs for native BT and RPC.
            const auto appended = split(opts.getView(PrefId::bt_tracker));
            auto& tiers = task.tracker_tiers_;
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
                // A metadata parent may already have exported an option-supplied tracker.
                if (magnet && std::ranges::contains(trackers, url))
                    continue;
                trackers.push_back(url);
                tiers.push_back(extra_tier);
            }
            task.status_.trackers_ = trackers;
        }

        void copyDhtNodes(Task& task,
                          const std::vector<std::pair<std::string, std::uint16_t>>& nodes,
                          bool metadata, bool private_flag, const OptionStore& opts)
        {
            if (metadata || private_flag || opts.getView(PrefId::bt_backend) != "native" ||
                (!opts.getBool(PrefId::enable_dht) && !opts.getBool(PrefId::enable_dht6)))
                return;
            for (const auto& [host, port] : nodes)
            {
                if (task.dht_nodes_.size() == 16)
                    break;
                if (port > 0 && port <= 65535 && !host.empty() && host.size() <= 253 &&
                    host.find(char{}) == std::string::npos)
                    task.dht_nodes_.emplace_back(host, port);
            }
        }

        void exportNativeMetadata(Task& t)
        {
            // The verified minimal torrent contains the original info bytes. Insert
            // only the outer announce list, in configuration order, not runtime order.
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
    } // namespace detail

    auto native::parseSingleFileV1(std::span<const std::byte> torrent) -> V1Payload
    {
        if (torrent.empty() || torrent.size() > detail::max_torrent_bytes)
            throw ProtocolError("Invalid torrent size");
        const std::string_view view(reinterpret_cast<const char*>(torrent.data()), torrent.size());
        const auto parsed = parseTorrent(view, detail::max_torrent_bytes, V1Payload::max_pieces);
        if (!parsed)
            throw ProtocolError(parsed.error().message_);
        const auto& info = parsed->info_;
        // A multi-file torrent may contain just one directory entry.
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

    auto saveMetadata(const OptionStore& opts, const std::string& name, const std::string& bytes)
        -> std::string
    {
        auto path = detail::directory(opts) / (name + ".torrent");
        fs::create_directories(path.parent_path());
        if (fs::exists(path) || fs::is_symlink(path))
        {
            if (fs::is_symlink(path) || detail::readTorrent(path) != bytes)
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
} // namespace aria2_next::bt
