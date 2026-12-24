#include "protocol/bt/BtSession.hpp"
#include "protocol/bt/native/MagnetUri.hpp"
#include "protocol/bt/native/TorrentInfo.hpp"
#include "protocol/bt/native/V1Payload.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <string_view>
#include <unordered_set>
#include <utility>

#include <libtorrent/alert_types.hpp>
#include <libtorrent/bdecode.hpp>
#include <libtorrent/hasher.hpp>
#include <libtorrent/ip_filter.hpp>
#include <libtorrent/load_torrent.hpp>
#include <libtorrent/magnet_uri.hpp>
#include <libtorrent/read_resume_data.hpp>
#include <libtorrent/session.hpp>
#include <libtorrent/torrent_info.hpp>
#include <libtorrent/write_resume_data.hpp>

namespace aria2_next::bt
{
    using core::ExitCode;
    using option::OptionStore;
    using option::PrefId;
    using Settings = lt::settings_pack;
    namespace fs = std::filesystem;
    struct Resume
    {
            lt::add_torrent_params params;
    };
    struct Source
    {
            lt::add_torrent_params params;
            std::optional<lt::add_torrent_params> metadata;
            std::optional<native::ParsedMagnet> native_magnet;
            std::string repair_key;
            bool peers_pending{}, files_pending{};
            bool saving{}, paused{}, final_save{}, checked{};
    };
    namespace
    {
        auto pieces(const std::shared_ptr<const lt::torrent_info>& owner,
                    std::span<const std::byte> torrent = {}) -> native::V1Payload
        {
            const auto& info = *owner;
            using native::ProtocolError;
            using native::V1Payload;
            const auto hashes = info.info_hashes();
            if ((!hashes.has_v1() && !hashes.has_v2()) || (hashes.has_v2() && torrent.empty()) ||
                info.total_size() <= 0 || info.piece_length() <= 0 || info.num_pieces() <= 0 ||
                static_cast<std::size_t>(info.num_pieces()) > V1Payload::max_pieces)
                throw ProtocolError("Expected a non-empty torrent with complete metadata");

            V1Payload file;
            if (hashes.has_v1())
                std::memcpy(file.info_hash_.data(), hashes.v1.data(), file.info_hash_.size());
            file.length_ = static_cast<std::uint64_t>(info.total_size());
            file.piece_size_ = static_cast<std::uint32_t>(info.piece_length());
            const auto count = static_cast<std::size_t>(info.num_pieces());
            // Keep the original bytes rather than serializing a renamed or selected layout.
            const auto raw = info.info_section();
            if (raw.empty() || raw.size() > 10000000 - 8)
                throw ProtocolError("Invalid info section");
            if (hashes.has_v2())
            {
                // Hybrids discover via v1. Pure v2 uses the 20-byte prefix on the wire.
                file.v2_ = std::make_shared<const native::V2Payload>(torrent);
                const auto& v2 = file.v2_->infoHash();
                if (file.v2_->v1Hash().has_value() != hashes.has_v1() ||
                    file.pieceCount() != count ||
                    std::memcmp(v2.data(), hashes.v2.data(), v2.size()) != 0)
                    throw ProtocolError("Inconsistent v2 torrent");
                if (file.pureV2())
                    file.info_hash_ = file.identity().prefix();
            }
            else
            {
                if (lt::hasher(raw).final() != hashes.v1)
                    throw ProtocolError("Invalid v1 info section");
                file.piece_hashes_.resize(count);
                for (auto index : info.piece_range())
                {
                    auto& hash =
                        file.piece_hashes_[static_cast<std::size_t>(static_cast<int>(index))];
                    std::memcpy(hash.data(), info.hash_for_piece_ptr(index), hash.size());
                }
            }
            if (!file.valid())
                throw ProtocolError("Unsupported piece geometry");
            file.info_ = std::shared_ptr<const std::byte[]>(
                owner, reinterpret_cast<const std::byte*>(raw.data()));
            file.info_size_ = static_cast<std::uint32_t>(raw.size());
            return file;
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
            if (length > 10000000)
                throw Error(ExitCode::bittorrent_parse_error, "Torrent exceeds metadata limit");
            std::string bytes(static_cast<std::size_t>(length), '\0');
            std::ifstream input(path, std::ios::binary);
            if (!input.read(bytes.data(), static_cast<std::streamsize>(bytes.size())))
                throw Error(ExitCode::file_io_error, "Cannot read torrent");
            return bytes;
        }
        auto decode(const std::string& bytes) -> lt::add_torrent_params
        {
            lt::error_code ec;
            auto params =
                lt::load_torrent_buffer(lt::span<char const>(bytes.data(), bytes.size()), ec, {});
            if (ec || !params.ti)
                throw Error(ec.category() == lt::bdecode_category()
                                ? ExitCode::bencode_parse_error
                                : ExitCode::bittorrent_parse_error,
                            ec ? ec.message() : "Missing torrent info");
            return params;
        }
        // An info-only export is a valid magnet cache entry, but is not yet a
        // complete v2 torrent. Check the on-disk dictionary, not synthesized hashes.
        auto missingLayers(const lt::torrent_info& info, std::string_view torrent) -> bool
        {
            lt::error_code ec;
            const auto top = lt::bdecode(
                lt::span<const char>(torrent.data(), static_cast<std::ptrdiff_t>(torrent.size())),
                ec);
            if (ec || top.type() != lt::bdecode_node::dict_t)
                return true;
            std::unordered_set<std::string_view> roots;
            if (const auto layers = top.dict_find_dict("piece layers"))
                for (const auto& [key, value] : layers.dict_items())
                    if (value.type() == lt::bdecode_node::string_t)
                        roots.insert(key);
            const auto& layout = info.layout();
            for (auto slot : layout.file_range())
                if (!layout.pad_file_at(slot) && layout.file_size(slot) > info.piece_length() &&
                    !roots.contains(std::string_view(layout.root(slot).data(), 32)))
                    return true;
            return false;
        }

        auto hexHash(const lt::info_hash_t& hashes) -> std::string
        {
            if (hashes.has_v1())
                return (std::ostringstream{} << hashes.v1).str();
            return (std::ostringstream{} << hashes.v2).str();
        }
        auto matches(const lt::info_hash_t& expected, const lt::info_hash_t& actual) -> bool
        {
            return (!expected.has_v1() || expected.v1 == actual.v1) &&
                   (!expected.has_v2() || expected.v2 == actual.v2);
        }
        // The cache and bt.torrent contain the original metainfo, which may
        // omit sources from the magnet URI. Rebuild the same list on restore.
        void mergeMagnetSources(lt::add_torrent_params& content, lt::add_torrent_params& link)
        {
            if (!link.trackers.empty())
            {
                // Freeze the vector capacity before taking views of its strings.
                content.trackers.reserve(content.trackers.size() + link.trackers.size());
                content.tracker_tiers.resize(content.trackers.size(), 0);
                std::unordered_set<std::string_view> seen(content.trackers.begin(),
                                                          content.trackers.end());
                int tier = content.tracker_tiers.empty() ? 0 : content.tracker_tiers.back() + 1;
                for (auto& url : link.trackers)
                {
                    if (seen.contains(url))
                        continue;
                    content.trackers.push_back(std::move(url));
                    seen.insert(content.trackers.back());
                    content.tracker_tiers.push_back(tier++);
                }
            }
            for (auto& url : link.url_seeds)
                if (!std::ranges::contains(content.url_seeds, url))
                    content.url_seeds.push_back(std::move(url));
            content.peers = std::move(link.peers);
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
        void selectFiles(Status& status, const lt::torrent_info& info, const OptionStore& opts)
        {
            status.name_ = info.name();
            status.piece_length_ = info.piece_length();
            status.pieces_ = info.num_pieces();
            status.private_ = info.priv();
            auto& layout = info.layout();
            std::size_t remaining = 64UZ * 1024 * 1024;
            for (auto idx : layout.file_range())
            {
                if (layout.file_flags(idx) & lt::file_storage::flag_symlink)
                    throw Error(ExitCode::option_error, "Torrent symlinks are not supported");
                if (layout.pad_file_at(idx))
                    continue;
                auto name = layout.file_path(idx);
                if (name.size() > remaining)
                    throw Error(ExitCode::bittorrent_parse_error, "Torrent file list too large");
                remaining -= name.size();
                std::ranges::replace(name, '\\', '/');
                status.multi_ |= name.contains('/');
                status.files_.push_back(
                    {static_cast<int>(idx), std::move(name), layout.file_size(idx)});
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

        // The v2 tree has no alignment entries. Walk it in file order and compare
        // each leaf with its original (possibly non-consecutive) libtorrent slot.
        auto v2WebPaths(const Task& task, const lt::bdecode_node& tree) -> std::vector<std::string>
        {
            const auto& st = task.status_;
            const auto& layout = task.source_->params.ti->layout();
            if (!webComponent(st.name_) || !tree || tree.type() != lt::bdecode_node::dict_t)
                return {};

            std::vector<std::string> paths;
            paths.reserve(st.files_.size());
            std::string path = st.multi_ ? st.name_ : std::string{};
            const auto visit = [&](const auto& self, const lt::bdecode_node& dir) -> bool
            {
                std::string_view previous;
                const auto prefix = path.size();
                for (const auto& [part, child] : dir.dict_items())
                {
                    if (!webComponent(part) || part <= previous ||
                        child.type() != lt::bdecode_node::dict_t)
                        return false;
                    previous = part;
                    if (prefix)
                        path += '/';
                    path += part;
                    if (const auto leaf = child.dict_find(""))
                    {
                        if (child.dict_size() != 1 || leaf.type() != lt::bdecode_node::dict_t ||
                            paths.size() >= st.files_.size())
                            return false;
                        const auto idx = lt::file_index_t(st.files_[paths.size()].slot_);
                        auto local = layout.file_path(idx);
                        std::ranges::replace(local, '\\', '/');
                        if (path != local ||
                            leaf.dict_find_int_value("length", -1) != layout.file_size(idx))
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

        auto webPaths(const Task& task, const lt::bdecode_node& files) -> std::vector<std::string>
        {
            const auto& st = task.status_;
            const auto& info = *task.source_->params.ti;
            const auto& layout = info.layout();
            if (files.type() != lt::bdecode_node::list_t || files.list_size() != info.num_files() ||
                !webComponent(st.name_))
                return {};

            std::vector<std::string> paths;
            paths.reserve(st.files_.size());
            std::unordered_set<std::string_view> unique;
            for (auto idx : layout.file_range())
            {
                const auto slot = static_cast<int>(idx);
                const auto entry = files.list_at(slot);
                if (entry.type() != lt::bdecode_node::dict_t ||
                    entry.dict_find_int_value("length", -1) != layout.file_size(idx) ||
                    entry.dict_find_string_value("attr").contains('p') != layout.pad_file_at(idx))
                    return {};
                if (layout.pad_file_at(idx))
                    continue;
                if (paths.size() >= st.files_.size() || st.files_[paths.size()].slot_ != slot)
                    return {};

                auto parts = entry.dict_find("path.utf-8");
                if (!parts)
                    parts = entry.dict_find("path");
                if (!parts || parts.type() != lt::bdecode_node::list_t || !parts.list_size())
                    return {};
                std::string path = st.name_;
                for (const auto part : parts.list_items())
                {
                    if (part.type() != lt::bdecode_node::string_t ||
                        !webComponent(part.string_value()))
                        return {};
                    path += '/';
                    path += part.string_value();
                }
                // Check the original layout, before --index-out and output reservations.
                auto local = layout.file_path(idx);
                std::ranges::replace(local, '\\', '/');
                if (local != path || !unique.insert(paths.emplace_back(std::move(path))).second)
                    return {};
            }
            if (paths.size() != st.files_.size())
                return {};
            return paths;
        }

        // load_torrent_buffer puts the distinct embedded URLs first, followed by
        // magnet and RPC additions. Keep the unmodified sources for fallback and resume.
        auto webSeeds(Task& task) -> std::vector<std::string>
        {
            const auto& params = task.source_->params;
            const auto& st = task.status_;
            if (!params.ti || st.private_ || params.url_seeds.empty() ||
                !params.http_seeds.empty() || !params.ti->web_seeds().empty())
                return {};

            lt::error_code ec;
            const auto root = lt::bdecode(lt::span<char const>(task.torrent_), ec);
            if (ec || root.dict_find("httpseeds"))
                return {};

            // Views refer to the original torrent or to the frozen add parameters.
            std::unordered_set<std::string_view> seen;
            std::vector<std::string> urls;
            std::size_t index = 0;
            const auto embedded = [&](const lt::bdecode_node& entry)
            {
                if (entry.type() != lt::bdecode_node::string_t || !entry.string_length())
                    return false;
                const auto url = entry.string_value();
                if (!seen.insert(url).second)
                    return true;
                if (index >= params.url_seeds.size())
                    return false;
                // libtorrent can append a slash even after a query. Reject other
                // changes, including an escaped fragment delimiter.
                std::string_view parsed = params.url_seeds[index++];
                if (params.ti->num_files() > 1 && !url.ends_with('/') && parsed.ends_with('/'))
                    parsed.remove_suffix(1);
                if (url != parsed)
                    return false;
                urls.emplace_back(url);
                return true;
            };
            if (const auto seeds = root.dict_find("url-list"))
            {
                if (seeds.type() == lt::bdecode_node::list_t)
                {
                    for (const auto entry : seeds.list_items())
                        if (!embedded(entry))
                            return {};
                }
                else if (!embedded(seeds))
                    return {};
            }
            for (; index < params.url_seeds.size(); ++index)
            {
                const auto& extra = params.url_seeds[index];
                if (extra.empty())
                    return {};
                if (seen.insert(extra).second)
                    urls.push_back(extra);
            }

            const auto info = root.dict_find_dict("info");
            if (!info || info.dict_find_string_value(
                             "name.utf-8", info.dict_find_string_value("name")) != st.name_)
                return {};
            if (!params.ti->info_hashes().has_v1())
            {
                task.native_web_paths_ = v2WebPaths(task, info.dict_find("file tree"));
                if (task.native_web_paths_.empty())
                    return {};
            }
            else if (const auto files = info.dict_find("files"))
            {
                task.native_web_paths_ = webPaths(task, files);
                if (task.native_web_paths_.empty())
                    return {};
            }
            else if (params.ti->num_files() != 1 || st.multi_ ||
                     info.dict_find_int_value("length", -1) != st.total_)
                return {};
            return urls;
        }

        void checkNetwork(const OptionStore& opts, bool loading = false)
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
                    lt::error_code ec;
                    auto addr = lt::make_address(std::string(opts.getView(key)), ec);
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
        auto settings(const OptionStore& opts) -> Settings
        {
            checkNetwork(opts);
            Settings s;
            auto range = util::parseIntSegments(opts.getView(PrefId::listen_port), {1, 65535});
            if (!range || range->size() != 1)
                throw Error(ExitCode::option_error, "BT requires one contiguous listen port range");
            auto [first, last] = range->front();
            const auto port = std::to_string(first);
            const auto iface = opts.getView(PrefId::interface_addr);
            std::string listen;
            if (!iface.empty())
            {
                lt::error_code ec;
                auto addr = lt::make_address(std::string(iface), ec);
                if (ec || (addr.is_v6() && opts.getBool(PrefId::disable_ipv6)))
                    throw Error(ExitCode::option_error, "Invalid BT interface address");
                listen =
                    (addr.is_v6() ? "[" + addr.to_string() + "]" : addr.to_string()) + ":" + port;
                s.set_str(Settings::outgoing_interfaces, addr.to_string());
            }
            else
            {
                listen = "0.0.0.0:" + port;
                if (!opts.getBool(PrefId::disable_ipv6))
                    listen += ",[::]:" + port;
            }
            s.set_str(Settings::listen_interfaces, listen);
            s.set_int(Settings::max_retry_port_bind, last - first);
            s.set_bool(Settings::listen_system_port_fallback, false);
            s.set_bool(Settings::enable_upnp, false);
            s.set_bool(Settings::enable_natpmp, false);
            s.set_bool(Settings::enable_lsd, opts.getBool(PrefId::bt_enable_lpd));
            s.set_bool(Settings::enable_dht,
                       opts.getBool(PrefId::enable_dht) || opts.getBool(PrefId::enable_dht6));
            s.set_int(Settings::peer_timeout, static_cast<int>(opts.getInt64(PrefId::bt_timeout)));
            s.set_int(Settings::request_timeout,
                      static_cast<int>(opts.getInt64(PrefId::bt_request_timeout)));
            s.set_int(Settings::peer_connect_timeout,
                      static_cast<int>(opts.getInt64(PrefId::peer_connection_timeout)));
            if (auto interval = opts.getInt64(PrefId::bt_tracker_interval); interval > 0)
                s.set_int(Settings::min_announce_interval, static_cast<int>(interval));
            s.set_int(Settings::tracker_completion_timeout,
                      static_cast<int>(opts.getInt64(PrefId::bt_tracker_timeout)));
            s.set_int(Settings::file_pool_size,
                      static_cast<int>(opts.getInt64(PrefId::bt_max_open_files)));
            const bool rc4 = opts.getBool(PrefId::bt_force_encryption) ||
                             opts.getView(PrefId::bt_min_crypto_level) == "arc4";
            if (rc4 || opts.getBool(PrefId::bt_require_crypto))
            {
                s.set_int(Settings::out_enc_policy, Settings::pe_forced);
                s.set_int(Settings::in_enc_policy, Settings::pe_forced);
                if (rc4)
                    s.set_int(Settings::allowed_enc_level, Settings::pe_rc4);
            }
            s.set_int(Settings::alert_mask,
                      static_cast<unsigned>(lt::alert_category::status | lt::alert_category::error |
                                            lt::alert_category::storage |
                                            lt::alert_category::file_progress));
            return s;
        }
    } // namespace
    auto load(const OptionStore& opts, std::string location, const std::string& bytes,
              const std::vector<std::string>& web_seeds, bool restoreLayers)
        -> std::shared_ptr<Task>
    {
        checkNetwork(opts, true);
        auto task = std::make_shared<Task>();
        task->source_ = std::make_shared<Source>();
        auto& p = task->source_->params;
        auto& st = task->status_;
        task->location_ = std::move(location);
        const bool magnet = task->location_.starts_with("magnet:");
        if (magnet)
        {
            const auto native_link = native::parseMagnetUri(task->location_);
            if (!native_link)
                throw Error(ExitCode::magnet_parse_error, native_link.error().message_);
            task->source_->native_magnet = *native_link;
            lt::error_code ec;
            auto link = lt::parse_magnet_uri(task->location_, ec);
            if (ec || (!link.info_hashes.has_v1() && !link.info_hashes.has_v2()))
                throw Error(ExitCode::magnet_parse_error, "Invalid magnet URI");
            if (!bytes.empty())
            {
                p = decode(bytes);
                if (!matches(link.info_hashes, p.ti->info_hashes()))
                    throw Error(ExitCode::bittorrent_parse_error, "Magnet info-hash mismatch");
                task->torrent_ = bytes;
                task->repair_layers_ = restoreLayers;
            }
            else if (opts.getBool(PrefId::bt_load_saved_metadata))
            {
                auto saved = directory(opts) / (hexHash(link.info_hashes) + ".torrent");
                if (fs::is_regular_file(saved) && !fs::is_symlink(saved))
                {
                    try
                    {
                        auto content = readTorrent(saved);
                        auto cached = decode(content);
                        if (matches(link.info_hashes, cached.ti->info_hashes()))
                        {
                            task->repair_layers_ = opts.getView(PrefId::bt_backend) == "native" &&
                                                   cached.ti->info_hashes().has_v2() &&
                                                   link.peers.empty() &&
                                                   missingLayers(*cached.ti, content);
                            if (opts.getBool(PrefId::bt_metadata_only) && !task->repair_layers_)
                            {
                                task->cached_metadata_ = true;
                                st.completed_ = st.total_ =
                                    static_cast<std::int64_t>(content.size());
                            }
                            else
                            {
                                task->torrent_ = std::move(content);
                                p = std::move(cached);
                            }
                        }
                    }
                    catch (const Error&)
                    { /* An invalid cache entry is a miss. */
                    }
                }
            }
            if (p.ti)
            {
                mergeMagnetSources(p, link);
                if (task->repair_layers_)
                    task->source_->repair_key = hexHash(link.info_hashes);
                if (task->repair_layers_ && opts.getBool(PrefId::bt_metadata_only))
                {
                    st.private_ = p.ti->priv();
                    p.info_hashes = p.ti->info_hashes();
                    p.ti.reset();
                }
            }
            else
                p = std::move(link);
        }
        else
        {
            if (bytes.empty() && !task->location_.empty() && !task->location_.contains("://"))
                task->torrent_ = readTorrent(fs::u8path(task->location_));
            else
                task->torrent_ = bytes;
            p = decode(task->torrent_);
            task->pending_content_layers_ = opts.getView(PrefId::bt_backend) == "native" &&
                                            p.ti->info_hashes().has_v2() &&
                                            missingLayers(*p.ti, task->torrent_);
        }
        const auto hashes = p.ti ? p.ti->info_hashes() : p.info_hashes;
        st.hash_ = hexHash(hashes);
        if (hashes.has_v2())
            st.hash_v2_ = (std::ostringstream{} << hashes.v2).str();
        st.metadata_ = !p.ti;
        if (p.ti)
            selectFiles(st, *p.ti, opts);
        else
            st.name_ = p.name;
        auto excluded = split(opts.getView(PrefId::bt_exclude_tracker));
        // Keep tier indices aligned with the filtered URLs for native BT and RPC.
        const auto appended = split(opts.getView(PrefId::bt_tracker));
        auto& tiers = task->tracker_tiers_;
        tiers.reserve(p.trackers.size() + appended.size());
        const bool exclude_all = std::ranges::find(excluded, "*") != excluded.end();
        for (std::size_t i = 0; i < p.trackers.size(); ++i)
        {
            auto& url = p.trackers[i];
            if (exclude_all || std::ranges::find(excluded, url) != excluded.end())
                continue;
            if (tiers.size() != i)
                p.trackers[tiers.size()] = std::move(url);
            tiers.push_back(i < p.tracker_tiers.size() ? p.tracker_tiers[i] : 0);
        }
        p.trackers.resize(tiers.size());
        const int extra_tier = tiers.empty() ? 0 : tiers.back() + 1;
        for (const auto& url : appended)
        {
            // A metadata parent may already have exported an option-supplied tracker.
            if (magnet && std::ranges::contains(p.trackers, url))
                continue;
            p.trackers.push_back(url);
            tiers.push_back(extra_tier);
        }
        p.tracker_tiers.clear();
        st.trackers_ = p.trackers;
        if (!st.metadata_ && !st.private_ && opts.getView(PrefId::bt_backend) == "native" &&
            (opts.getBool(PrefId::enable_dht) || opts.getBool(PrefId::enable_dht6)))
        {
            for (const auto& [host, port] : p.dht_nodes)
            {
                if (task->dht_nodes_.size() == 16)
                    break;
                if (port > 0 && port <= 65535 && !host.empty() && host.size() <= 253 &&
                    host.find(char{}) == std::string::npos)
                    task->dht_nodes_.emplace_back(host, static_cast<std::uint16_t>(port));
            }
        }
        task->web_seeds_ = web_seeds;
        p.url_seeds.insert(p.url_seeds.end(), web_seeds.begin(), web_seeds.end());
        task->has_web_seeds_ =
            !p.url_seeds.empty() || !p.http_seeds.empty() || (p.ti && !p.ti->web_seeds().empty());
        if (task->has_web_seeds_ && opts.getView(PrefId::bt_backend) == "native")
            task->native_web_seeds_ = webSeeds(*task);
        if (!opts.getBool(PrefId::enable_peer_exchange))
            p.flags |= lt::torrent_flags::disable_pex;
        if (!opts.getBool(PrefId::enable_dht) && !opts.getBool(PrefId::enable_dht6))
            p.flags |= lt::torrent_flags::disable_dht;
        p.flags &= ~lt::torrent_flags::auto_managed;
        p.flags |= lt::torrent_flags::paused | lt::torrent_flags::duplicate_is_error;
        return task;
    }
    void prepareMetadata(Task& task)
    {
        const auto& link = task.source_->params;
        const auto hashes = link.ti ? link.ti->info_hashes() : link.info_hashes;
        if (!link.peers.empty() || (!hashes.has_v1() && !hashes.has_v2()))
            throw native::ProtocolError("Expected a metadata identity without explicit peers");
        task.hybrid_metadata_ = hashes.has_v1() && hashes.has_v2();
        if (hashes.has_v2())
        {
            auto& full = task.native_v2_hash_;
            std::memcpy(full.data(), hashes.v2.data(), full.size());
        }
        // Match the RPC and cache identity. A hybrid also searches by its v2 prefix.
        if (hashes.has_v1())
            std::memcpy(task.native_hash_.data(), hashes.v1.data(), task.native_hash_.size());
        else
            std::copy_n(task.native_v2_hash_.begin(), task.native_hash_.size(),
                        task.native_hash_.begin());

        if (task.repair_layers_)
        {
            // Keep the original cache bytes as input, never a partially downloaded layer.
            auto& st = task.status_;
            st.hash_ = task.source_->repair_key;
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
        if (!task.source_->params.peers.empty())
            throw native::ProtocolError("Explicit magnet peers require libtorrent");
        const auto& info = *task.source_->params.ti;
        const auto& layout = info.layout();
        const auto& st = task.status_;
        if (st.total_ <= 0)
            throw native::ProtocolError("Expected non-empty selection");
        if (torrent.empty())
            torrent = task.torrent_;
        auto payload = pieces(task.source_->params.ti, std::as_bytes(std::span(torrent)));
        const bool padded = st.files_.size() != static_cast<std::size_t>(info.num_files());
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
        for (auto idx : layout.file_range())
        {
            const auto length = static_cast<std::uint64_t>(layout.file_size(idx));
            if (offset != static_cast<std::uint64_t>(layout.file_offset(idx)) ||
                length > payload.length_ - offset)
                throw native::ProtocolError("Inconsistent torrent file range");
            const auto end = offset + length;
            const bool pad = layout.pad_file_at(idx);
            if (pad)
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
                if (file.slot_ != static_cast<int>(idx) || file.length_ != layout.file_size(idx))
                    throw native::ProtocolError("Inconsistent torrent file order");
                // Each non-empty v2 member starts on a piece boundary. Its
                // final real byte must precede exactly the same gap in both views.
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
            auto& counts = pad ? selection->pad_bytes_ : selection->wanted_;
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
        constexpr std::size_t max_bytes = 10'000'000;
        if (torrent.empty() || torrent.size() > max_bytes)
            throw ProtocolError("Invalid torrent size");
        const std::string_view view(reinterpret_cast<const char*>(torrent.data()), torrent.size());
        const auto parsed = parseTorrent(view, max_bytes, V1Payload::max_pieces);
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
    auto encodeResume(const Resume& data) -> std::vector<std::byte>
    {
        auto buf = lt::write_resume_data_buf(data.params);
        auto bytes = std::as_bytes(std::span(buf));
        return {bytes.begin(), bytes.end()};
    }
    auto restoreResume(Task& t, const std::vector<std::byte>& blob) -> bool
    {
        lt::error_code ec;
        auto saved = lt::read_resume_data(
            lt::span<char const>(reinterpret_cast<const char*>(blob.data()), blob.size()), ec);
        auto& p = t.source_->params;
        if (ec || !p.ti || saved.info_hashes != p.ti->info_hashes() ||
            saved.have_pieces.size() != p.ti->num_pieces())
            return false;
        // Paths, priorities, trackers and policy always come from the validated task.
        p.have_pieces = std::move(saved.have_pieces);
        p.unfinished_pieces = std::move(saved.unfinished_pieces);
        // The last one-second status sample may predate the flush. Count only
        // verified piece bytes, splitting boundary pieces across adjacent files.
        auto& st = t.status_;
        st.completed_ = 0;
        for (auto& file : st.files_)
        {
            file.completed_ = 0;
            const auto begin = p.ti->layout().file_offset(lt::file_index_t(file.slot_));
            const auto end = begin + file.length_;
            for (auto pos = begin; pos < end;)
            {
                const auto piece = pos / st.piece_length_;
                const auto next = std::min(end, (piece + 1) * st.piece_length_);
                if (p.have_pieces[lt::piece_index_t(static_cast<int>(piece))])
                    file.completed_ += next - pos;
                pos = next;
            }
            if (file.selected_)
                st.completed_ += file.completed_;
        }
        return true;
    }
    void exportMetadata(Task& t)
    {
        if (t.native_)
        {
            // The verified minimal torrent contains the original info bytes. Insert
            // only the outer announce list, in configuration order, not runtime order.
            auto& raw = t.metadata_;
            if (!raw.starts_with("d4:info") || raw.size() > 10000000)
                throw Error(ExitCode::bittorrent_parse_error, "Missing magnet metadata");
            if (t.status_.trackers_.empty())
                return;
            std::string list = "13:announce-listl";
            const auto& tiers = t.tracker_tiers_;
            const auto& urls = t.status_.trackers_;
            const auto room = 10000000 - raw.size();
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
            return;
        }
        auto& metadata = t.source_->metadata;
        if (!metadata)
            throw Error(ExitCode::bittorrent_parse_error, "Missing magnet metadata");
        auto bytes =
            lt::write_torrent_file_buf(*metadata, lt::write_flags::allow_missing_piece_layer);
        metadata.reset();
        if (bytes.size() > 10000000)
            throw Error(ExitCode::bittorrent_parse_error, "Torrent exceeds metadata limit");
        t.metadata_.assign(bytes.begin(), bytes.end());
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
            lt::session session;
            bool failed = false;
            std::map<Task*, std::shared_ptr<Task>> pending;
            std::map<lt::torrent_handle, std::shared_ptr<Task>> live;
            std::map<const Task*, lt::torrent_handle> handles;
            int download_limit{}, upload_limit{};
            explicit Impl(const OptionStore& opts) : session(lt::session_params{settings(opts)})
            {
                // Libtorrent normally excludes LAN and loopback peers from its global quota.
                lt::ip_filter peers;
                constexpr auto global =
                    1u << static_cast<std::uint32_t>(lt::session::global_peer_class_id);
                peers.add_rule(lt::make_address("0.0.0.0"), lt::make_address("255.255.255.255"),
                               global);
                peers.add_rule(lt::make_address("::"),
                               lt::make_address("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), global);
                session.set_peer_class_filter(peers);
            }
            void complete(Task& t)
            {
                t.finished_ = true;
                if (t.wake_)
                    t.wake_();
            }
            void remove(const lt::torrent_handle& h)
            {
                if (auto it = live.find(h); it != live.end() && handles.erase(it->second.get()))
                    session.remove_torrent(h);
            }
            void save(Task& t, const lt::torrent_handle& h)
            {
                auto& source = *t.source_;
                if (source.saving)
                    return;
                source.saving = true;
                source.final_save = source.paused;
                h.save_resume_data(lt::torrent_handle::save_info_dict |
                                   lt::torrent_handle::flush_disk_cache);
            }
            std::function<void(bool, std::uint16_t, std::string)> listen;
            void handle(lt::alert* alert);
    };
    Session::Session(const OptionStore& opts) : impl_(std::make_unique<Impl>(opts)) {}
    Session::~Session() = default;
    void Session::observeListen(std::function<void(bool, std::uint16_t, std::string)> callback)
    {
        impl_->listen = std::move(callback);
    }
    void Session::notify(std::function<void()> wake) { impl_->session.set_alert_notify(wake); }
    void Session::start(const std::shared_ptr<Task>& task, const OptionStore& opts)
    {
        auto& t = *task;
        if (impl_->failed)
            throw Error(ExitCode::unknown_error, "BitTorrent session failed");
        // The pending entry keeps userdata alive until add_torrent_alert. Re-add is
        // only possible after the previous handle's torrent_removed_alert.
        auto p = t.source_->params;
        // Metadata does not authenticate the private flag until the child is created.
        if (t.status_.metadata_ || t.status_.private_ || !opts.getBool(PrefId::bt_enable_lpd))
            p.flags |= lt::torrent_flags::disable_lsd;
        t.source_->params.have_pieces.clear();
        t.source_->params.unfinished_pieces.clear();
        p.total_uploaded = t.status_.uploaded_;
        t.status_.received_ = 0;
        t.source_->saving = t.source_->paused = t.source_->final_save = t.source_->checked = false;
        t.draining_ = false;
        t.source_->peers_pending = t.source_->files_pending = false;
        t.finished_ = false;
        t.error_.clear();
        t.result_ = ExitCode::finished;
        auto path = directory(opts);
        if (t.status_.metadata_)
        {
            p.flags |= lt::torrent_flags::default_dont_download | lt::torrent_flags::upload_mode;
            path /= ".aria2-metadata-" + std::string(opts.getView(PrefId::gid));
        }
        else
        {
            p.file_priorities.assign(static_cast<std::size_t>(p.ti->num_files()),
                                     lt::dont_download);
            for (const auto& file : t.status_.files_)
            {
                if (file.selected_)
                    p.file_priorities[file.slot_] = lt::default_priority;
                p.renamed_files[lt::file_index_t(file.slot_)] = file.path_;
            }
        }
        auto dir = path.generic_u8string();
        p.save_path.assign(dir.begin(), dir.end());
        p.userdata = task.get();
        p.max_connections = static_cast<int>(opts.getInt64(PrefId::bt_max_peers));
        if (!p.max_connections)
            p.max_connections = -1;
        auto limit = [&](PrefId id)
        {
            return static_cast<int>(
                std::min<std::int64_t>(opts.getInt64(id), std::numeric_limits<int>::max()));
        };
        p.download_limit = limit(PrefId::max_download_limit);
        p.upload_limit = limit(PrefId::max_upload_limit);
        impl_->pending.emplace(task.get(), task);
        try
        {
            impl_->session.async_add_torrent(std::move(p));
        }
        catch (...)
        {
            impl_->pending.erase(task.get());
            throw;
        }
    }
    void Session::checkpoint(Task& t)
    {
        if (auto it = impl_->handles.find(&t);
            it != impl_->handles.end() && !t.status_.metadata_ && !t.draining_)
            impl_->save(t, it->second);
    }
    void Session::stop(Task& t, bool finished)
    {
        t.result_ = finished ? ExitCode::finished : ExitCode::in_progress;
        t.draining_ = true;
        if (auto it = impl_->handles.find(&t); it != impl_->handles.end())
            it->second.pause();
    }
    void Session::setLimits(std::int64_t down, std::int64_t up)
    {
        auto limit = [](std::int64_t rate)
        { return static_cast<int>(std::min<std::int64_t>(rate, std::numeric_limits<int>::max())); };
        auto dl = limit(down), ul = limit(up);
        if (dl == impl_->download_limit && ul == impl_->upload_limit)
            return;
        Settings s;
        s.set_int(Settings::download_rate_limit, dl);
        s.set_int(Settings::upload_rate_limit, ul);
        impl_->session.apply_settings(std::move(s));
        impl_->download_limit = dl;
        impl_->upload_limit = ul;
    }
    void Session::update()
    {
        if (!impl_->live.empty())
            impl_->session.post_torrent_updates(lt::status_flags_t{});
    }
    void Session::query(const Task& task, bool peers)
    {
        auto it = impl_->handles.find(&task);
        if (it == impl_->handles.end())
            return;
        auto& pending = peers ? task.source_->peers_pending : task.source_->files_pending;
        if (std::exchange(pending, true))
            return;
        if (peers)
            it->second.post_peer_info();
        else
            it->second.post_file_progress({});
    }
    void Session::poll()
    {
        std::vector<lt::alert*> alerts;
        impl_->session.pop_alerts(&alerts);
        for (auto* a : alerts)
            impl_->handle(a);
    }
    void Session::Impl::handle(lt::alert* a)
    {
        if (auto* bound = lt::alert_cast<lt::listen_succeeded_alert>(a))
        {
            // libtorrent shares its uTP socket with DHT.
            const auto type = bound->socket_type;
            if (listen && bound->address.is_v4() &&
                (type == lt::socket_type_t::tcp || type == lt::socket_type_t::utp))
                listen(type == lt::socket_type_t::utp, static_cast<std::uint16_t>(bound->port),
                       bound->address.to_string());
            return;
        }
        if (auto* add = lt::alert_cast<lt::add_torrent_alert>(a))
        {
            auto node = pending.extract(add->params.userdata.get<Task>());
            if (!node)
            {
                if (!add->error)
                    session.remove_torrent(add->handle);
                return;
            }
            auto t = std::move(node.mapped());
            if (add->error)
            {
                t->result_ = add->error == lt::errors::duplicate_torrent
                                 ? ExitCode::duplicate_info_hash
                                 : ExitCode::bittorrent_parse_error;
                t->error_ = add->error.message();
                complete(*t);
                return;
            }
            live.emplace(add->handle, t);
            handles.emplace(t.get(), add->handle);
            if (t->result_ != ExitCode::finished)
                remove(add->handle);
            else
                add->handle.resume();
            return;
        }
        if (auto* update = lt::alert_cast<lt::state_update_alert>(a))
        {
            for (auto& status : update->status)
            {
                auto it = live.find(status.handle);
                if (it == live.end())
                    continue;
                auto& task = *it->second;
                auto& st = task.status_;
                if (task.draining_)
                    continue;
                st.connections_ = status.num_peers;
                st.seeds_ = status.num_seeds;
                st.upload_speed_ = status.upload_payload_rate;
                st.uploaded_ = status.all_time_upload;
                st.received_ = status.total_payload_download;
                if (!st.seeding_)
                    st.completed_ = status.total_wanted_done;
                if (task.wake_)
                    task.wake_();
            }
            return;
        }
        if (auto* removed = lt::alert_cast<lt::torrent_removed_alert>(a))
        {
            auto node = live.extract(removed->handle);
            if (node)
            {
                auto& t = *node.mapped();
                handles.erase(&t);
                complete(t);
            }
            return;
        }
        if (lt::alert_cast<lt::alerts_dropped_alert>(a))
        {
            // A lost add/remove acknowledgement must never leave a waiter blocked.
            failed = true;
            for (auto& [id, t] : pending)
            {
                t->result_ = ExitCode::unknown_error;
                t->error_ = "BitTorrent alert queue overflow";
                complete(*t);
            }
            pending.clear();
            for (auto& [h, t] : live)
            {
                t->result_ = ExitCode::unknown_error;
                t->error_ = "BitTorrent alert queue overflow";
                remove(h);
                complete(*t);
            }
            live.clear();
            return;
        }
        auto* ta = dynamic_cast<lt::torrent_alert*>(a);
        if (!ta)
            return;
        auto it = live.find(ta->handle);
        if (it == live.end() || !handles.contains(it->second.get()))
            return;
        auto& t = *it->second;
        auto& s = t.status_;
        auto h = ta->handle;
        if (lt::alert_cast<lt::torrent_paused_alert>(a))
        {
            if (t.result_ == ExitCode::in_progress && !s.metadata_)
            {
                t.source_->paused = true;
                save(t, h);
            }
            else if (t.result_ != ExitCode::finished || t.draining_)
                remove(h);
        }
        else if (auto* error = lt::alert_cast<lt::torrent_error_alert>(a))
        {
            t.result_ = ExitCode::file_io_error;
            t.error_ = error->error.message();
            remove(h);
        }
        else if (auto* progress = lt::alert_cast<lt::file_progress_alert>(a))
        {
            t.source_->files_pending = false;
            if (t.draining_)
                return;
            for (auto& file : s.files_)
                if (file.slot_ < static_cast<int>(progress->files.size()))
                    file.completed_ = progress->files[lt::file_index_t(file.slot_)];
        }
        else if (auto* peers = lt::alert_cast<lt::peer_info_alert>(a))
        {
            t.source_->peers_pending = false;
            s.peers_.clear();
            for (auto& p : peers->peer_info)
            {
                s.peers_.push_back({p.ip.address().to_string(),
                                    (std::ostringstream{} << p.pid).str(), p.ip.port(),
                                    p.down_speed, p.up_speed, bool(p.flags & lt::peer_info::seed),
                                    bool(p.flags & lt::peer_info::choked),
                                    bool(p.flags & lt::peer_info::remote_choked),
                                    !bool(p.flags & lt::peer_info::outgoing_connection)});
            }
        }
        else if (!s.metadata_ && (lt::alert_cast<lt::save_resume_data_alert>(a) ||
                                  lt::alert_cast<lt::save_resume_data_failed_alert>(a)))
        {
            auto& src = *t.source_;
            src.saving = false;
            if (src.paused && !src.final_save)
            {
                // A periodic request predated the pause acknowledgement.
                save(t, h);
                return;
            }
            if (auto* saved = lt::alert_cast<lt::save_resume_data_alert>(a))
            {
                s.uploaded_ = std::max(s.uploaded_, saved->params.total_uploaded);
                t.checkpoint_paused_ = src.final_save;
                t.checkpoint_ = std::make_shared<Resume>(std::move(saved->params));
            }
            else
                t.checkpoint_error_ =
                    lt::alert_cast<lt::save_resume_data_failed_alert>(a)->error.message();
            if (src.final_save)
                remove(h);
            if (t.wake_)
                t.wake_();
        }
        else if (s.metadata_ && !t.draining_ && lt::alert_cast<lt::metadata_received_alert>(a))
        {
            h.save_resume_data(lt::torrent_handle::save_info_dict);
        }
        else if (s.metadata_ && lt::alert_cast<lt::save_resume_data_failed_alert>(a))
        {
            t.result_ = ExitCode::bittorrent_parse_error;
            t.error_ = "Cannot export magnet metadata";
            remove(h);
        }
        else if (auto* saved = lt::alert_cast<lt::save_resume_data_alert>(a); s.metadata_ && saved)
        {
            try
            {
                if (!saved->params.ti ||
                    !matches(t.source_->params.info_hashes, saved->params.ti->info_hashes()))
                    throw std::runtime_error("Magnet info-hash mismatch");
                t.source_->metadata.emplace(std::move(saved->params));
                t.draining_ = true;
                h.pause();
            }
            catch (const std::exception& ex)
            {
                t.error_ = ex.what();
                t.result_ = ExitCode::bittorrent_parse_error;
                remove(h);
            }
        }
        else if (lt::alert_cast<lt::torrent_checked_alert>(a))
            t.source_->checked = true;
        else if (!s.metadata_ && !s.seeding_ && !t.draining_ &&
                 lt::alert_cast<lt::torrent_finished_alert>(a))
        {
            t.local_completion_ = !t.source_->checked;
            s.seeding_ = true;
            t.seed_start_ = std::chrono::steady_clock::now();
            s.completed_ = s.total_;
            for (auto& f : s.files_)
                if (f.selected_)
                    f.completed_ = f.length_;
            if (t.wake_)
                t.wake_();
        }
    }
} // namespace aria2_next::bt
