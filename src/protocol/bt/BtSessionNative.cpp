#include "protocol/bt/BtSession.hpp"
#include "protocol/bt/BtSessionCommon.hpp"
#include "protocol/bt/native/Bencode.hpp"
#include "protocol/bt/native/MagnetUri.hpp"
#include "protocol/bt/native/TorrentInfo.hpp"
#include "protocol/bt/native/V1Payload.hpp"
#include "protocol/bt/native/V2Payload.hpp"
#include "util/PathUtil.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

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
        auto matches(const native::ParsedMagnet& expected, const native::ParsedInfo& actual) -> bool
        {
            return (!expected.hash_v1_ || expected.hash_v1_ == actual.hash_v1_) &&
                   (!expected.hash_v2_ || expected.hash_v2_ == actual.hash_v2_);
        }

        auto decodeTorrent(const std::shared_ptr<const std::string>& owner) -> native::ParsedTorrent
        {
            auto parsed = native::parseTorrent(*owner, detail::max_torrent_bytes,
                                               native::V1Payload::max_pieces);
            if (!parsed)
                throw Error(parsed.error().code_, parsed.error().message_);
            return std::move(*parsed);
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

        auto webSeeds(Task& task) -> std::vector<std::string>
        {
            const auto& src = *task.source_;
            const auto& st = task.status_;
            if (!src.has_info_ || !src.parsed_torrent_ || st.private_ || src.url_seeds_.empty() ||
                !src.http_seeds_.empty())
                return {};
            const auto& info = src.parsed_torrent_->info_;

            const auto doc = native::bdecode(task.torrent_, {100, 4'000'000, false});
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
                task.native_web_paths_ =
                    detail::v2WebPaths(task, info, info_dict.dictFind("file tree"));
                if (task.native_web_paths_.empty())
                    return {};
            }
            else if (const auto files = info_dict.dictFind("files"))
            {
                task.native_web_paths_ = detail::webPaths(task, info, files);
                if (task.native_web_paths_.empty())
                    return {};
            }
            else if (info.files_.size() != 1 || st.multi_ ||
                     info_dict.dictFindInt("length", -1) != st.total_)
                return {};
            return urls;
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
            if (raw.empty() || raw.size() > detail::max_torrent_bytes - 8)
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
        detail::checkNetwork(opts, true);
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
            task->explicit_peers_ = link->peers_;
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
                auto saved = detail::directory(opts) /
                             (detail::hexHash(link->hash_v1_, link->hash_v2_) + ".torrent");
                if (fs::is_regular_file(saved) && !fs::is_symlink(saved))
                {
                    try
                    {
                        auto content = detail::readTorrent(saved);
                        auto owner = std::make_shared<std::string>(std::move(content));
                        auto cached = decodeTorrent(owner);
                        if (matches(*link, cached.info_))
                        {
                            task->repair_layers_ = opts.getView(PrefId::bt_backend) == "native" &&
                                                   cached.info_.hash_v2_.has_value() &&
                                                   detail::missingLayers(cached.info_, *owner);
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
                    src.repair_key_ = detail::hexHash(link->hash_v1_, link->hash_v2_);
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
                task->torrent_ = detail::readTorrent(util::pathFromUtf8(task->location_));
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
                detail::missingLayers(src.parsed_torrent_->info_, task->torrent_);
        }

        if (src.parsed_torrent_)
        {
            const auto& parsed = *src.parsed_torrent_;
            st.hash_ = detail::hexHash(parsed.info_.hash_v1_, parsed.info_.hash_v2_);
            if (parsed.info_.hash_v2_)
                st.hash_v2_ = detail::hexEncode(*parsed.info_.hash_v2_);
            trackers = parsed.trackers_;
            raw_tiers = parsed.tracker_tiers_;
            src.url_seeds_ = parsed.web_seeds_;
            src.http_seeds_ = parsed.http_seeds_;
        }
        else if (src.native_magnet_)
        {
            st.hash_ = detail::hexHash(src.native_magnet_->hash_v1_, src.native_magnet_->hash_v2_);
            if (src.native_magnet_->hash_v2_)
                st.hash_v2_ = detail::hexEncode(*src.native_magnet_->hash_v2_);
        }

        st.metadata_ = !src.has_info_;
        if (src.has_info_)
            detail::selectFiles(st, src.parsed_torrent_->info_, opts);
        detail::applyTrackerFilters(*task, trackers, raw_tiers, magnet, opts);
        if (src.parsed_torrent_)
            detail::copyDhtNodes(*task, src.parsed_torrent_->dht_nodes_, st.metadata_, st.private_,
                                 opts);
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
        if (!has_v1 && !has_v2)
            throw native::ProtocolError("Expected a metadata identity");
        task.hybrid_metadata_ = has_v1 && has_v2;
        if (has_v2)
            task.native_v2_hash_ = src.parsed_torrent_ ? *src.parsed_torrent_->info_.hash_v2_
                                                       : *src.native_magnet_->hash_v2_;
        if (has_v1)
            task.native_hash_ = src.parsed_torrent_ ? *src.parsed_torrent_->info_.hash_v1_
                                                    : *src.native_magnet_->hash_v1_;
        else
            std::copy_n(task.native_v2_hash_.begin(), task.native_hash_.size(),
                        task.native_hash_.begin());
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

    auto encodeResume(const Resume&) -> std::vector<std::byte> { return {}; }
    auto restoreResume(Task&, const std::vector<std::byte>&) -> bool { return false; }

    void exportMetadata(Task& t)
    {
        if (!t.native_)
            throw Error(ExitCode::bittorrent_parse_error, "Missing magnet metadata");
        detail::exportNativeMetadata(t);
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
