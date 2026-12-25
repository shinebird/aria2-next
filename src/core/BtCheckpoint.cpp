#include "core/BtCheckpoint.hpp"
#include "core/DownloadItem.hpp"
#include "core/NativeBt.hpp"
#include "protocol/bt/native/VerifiedPieces.hpp"
#include "util/PathUtil.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <memory>
#include <span>
#include <utility>

namespace aria2_next::core
{
    namespace fs = std::filesystem;
    using option::PrefId;
    using State = storage::PersistedTaskState;
    namespace
    {
        auto utf8(const fs::path& path) -> std::string
        {
            auto text = path.generic_u8string();
            return {text.begin(), text.end()};
        }

        auto loadBigU64(std::span<const std::byte> bytes) noexcept -> std::uint64_t
        {
            std::uint64_t value = 0ULL;
            std::memcpy(&value, bytes.data(), sizeof(value));
            if constexpr (std::endian::native == std::endian::little)
            {
                return std::byteswap(value);
            }
            return value;
        }

        auto storeBigU64(std::span<std::byte> bytes, std::uint64_t value) noexcept -> void
        {
            if constexpr (std::endian::native == std::endian::little)
            {
                value = std::byteswap(value);
            }
            std::memcpy(bytes.data(), &value, sizeof(value));
        }
        auto base(const option::OptionStore& opts) -> fs::path
        {
            auto dir = opts.getView(PrefId::dir);
            return fs::weakly_canonical(fs::absolute(util::pathFromUtf8(dir.empty() ? "." : dir)));
        }
        auto stamp(const fs::path& file, std::uint64_t& size) -> std::int64_t
        {
            std::error_code ec;
            size = fs::file_size(file, ec);
            if (ec)
                return 0;
            auto time = fs::last_write_time(file, ec);
            return ec ? 0
                      : std::chrono::duration_cast<std::chrono::nanoseconds>(
                            time.time_since_epoch())
                            .count();
        }
        void requireMatch(bool ok)
        {
            if (!ok)
                throw bt::Error(ExitCode::duplicate_download,
                                "Torrent checkpoint identity or output mismatch");
        }
    } // namespace
    auto btKey(const bt::Status& st, const option::OptionStore& opts) -> std::string
    {
        return std::string(st.metadata_ ? "magnet:" : "bt:") + st.hash_ + ":" + st.hash_v2_ + ":" +
               utf8(base(opts));
    }
    auto restoreBt(storage::ResumeRecord& r, option::OptionStore& opts,
                   std::shared_ptr<bt::Task> task) -> std::shared_ptr<bt::Task>
    {
        requireMatch(r.protocol_ == "bt" &&
                     (opts.isBlank(PrefId::gid) || r.gid_ == opts.getView(PrefId::gid)));
        if (!task)
        {
            std::string bytes;
            for (const auto& ext : r.proto_extensions_)
                if (ext.proto_ns_ == "bt.torrent" && ext.ext_version_ == 1 &&
                    !ext.payload_blob_.empty())
                    bytes.assign(reinterpret_cast<const char*>(ext.payload_blob_.data()),
                                 ext.payload_blob_.size());
            auto& origin = r.options_.at("origin");
            requireMatch(!bytes.empty() || origin.starts_with("magnet:"));
            std::vector<std::string> seeds;
            for (auto& source : r.sources_)
                seeds.push_back(source.uri_);
            opts.put(PrefId::select_file, r.options_.at("select-file"));
            opts.put(PrefId::index_out, r.options_.at("index-out"));
            // A restored online parent must keep its GID and identity even if a
            // saved torrent appeared after its last checkpoint.
            if (r.options_.contains("native-metadata"))
            {
                auto online = opts;
                online.put(PrefId::bt_load_saved_metadata, "false");
                task = bt::load(online, origin, bytes, seeds, !bytes.empty());
            }
            else
                task = bt::load(opts, origin, bytes, seeds);
            prepareNative(*task, opts);
        }
        auto& st = task->status_;
        requireMatch(r.primary_path_ == btKey(st, opts) && r.base_dir_ == utf8(base(opts)) &&
                     r.options_.at("hash") == st.hash_ && r.options_.at("hash-v2") == st.hash_v2_ &&
                     r.options_.at("index-out") == opts.getView(PrefId::index_out) &&
                     r.files_.size() == st.files_.size());
        st.restored_ = r.options_.at("planned") == "1";
        // A planned legacy task may have no usable resume blob after an unclean stop.
        // Never reinterpret libtorrent state as a verified native prefix.
        std::uint64_t prefix = 0;
        std::span<const std::byte> bits;
        if (task->native_ && st.metadata_)
        {
            // No file state or partial info is persisted. Never take ownership
            // of an old parent's libtorrent checkpoint.
            task->native_ = r.options_.contains("native-metadata") &&
                            std::ranges::none_of(r.proto_extensions_, [](const auto& ext)
                                                 { return ext.proto_ns_ == "bt.resume"; });
            if (task->native_)
            {
                opts.put(PrefId::gid, r.gid_);
                task->db_id_ = r.task_id_;
                return task;
            }
            task->skipped_trackers_.clear();
        }
        if (task->native_ && task->pending_content_layers_)
        {
            const bool legacy = std::ranges::any_of(r.proto_extensions_, [](const auto& ext)
                                                    { return ext.proto_ns_ == "bt.resume"; });
            if (!legacy && r.options_.contains("native-layers"))
            {
                requireMatch(!st.restored_ && !r.downloaded_bytes_);
                opts.put(PrefId::gid, r.gid_);
                task->db_id_ = r.task_id_;
                return task;
            }
            // Reopening the original .torrent can bring back its incomplete layers.
            // Reuse a completed native checkpoint only after validating its identity.
            const bool native =
                !legacy && std::ranges::any_of(r.proto_extensions_,
                                               [](const auto& ext)
                                               {
                                                   return ext.proto_ns_ == "bt.cobalt" ||
                                                          ext.proto_ns_ == "bt.cobalt.selection";
                                               });
            if (native)
            {
                for (const auto& ext : r.proto_extensions_)
                    if (ext.proto_ns_ == "bt.torrent" && ext.ext_version_ == 1 &&
                        !ext.payload_blob_.empty())
                    {
                        std::string full(reinterpret_cast<const char*>(ext.payload_blob_.data()),
                                         ext.payload_blob_.size());
                        task->native_file_ = std::make_shared<const bt::native::V1Payload>(
                            bt::nativePayload(*task, full));
                        task->torrent_ = std::move(full);
                        task->pending_content_layers_ = false;
                        break;
                    }
                requireMatch(task->native_file_ != nullptr);
            }
            else
            {
                task->native_ = false;
                task->skipped_trackers_.clear();
            }
        }
        const bool mapped = task->native_ && task->native_file_->selection_;
        if (task->native_)
        {
            bool legacy = false, marker = false;
            for (const auto& ext : r.proto_extensions_)
            {
                if (ext.proto_ns_ == "bt.resume")
                    legacy = true;
                if (mapped)
                {
                    if (ext.proto_ns_ == "bt.cobalt.selection" && ext.ext_version_ == 1)
                    {
                        marker = true;
                        bits = ext.payload_blob_;
                    }
                    continue;
                }
                if (ext.proto_ns_ == "bt.cobalt.pieces" && ext.ext_version_ == 1)
                    bits = ext.payload_blob_;
                if (ext.proto_ns_ != "bt.cobalt" || ext.ext_version_ != 1 ||
                    ext.payload_blob_.size() != 8)
                    continue;
                const auto hint = loadBigU64(ext.payload_blob_);
                if (hint <= static_cast<std::uint64_t>(st.total_) &&
                    (hint == static_cast<std::uint64_t>(st.total_) || hint % st.piece_length_ == 0))
                {
                    marker = true;
                    prefix = hint;
                }
            }
            if (legacy || (st.restored_ && !marker))
            {
                task->native_ = false;
                task->native_file_.reset();
            }
        }
        bool clean = st.restored_ && r.state_ == State::paused &&
                     !opts.getBool(PrefId::check_integrity) &&
                     !opts.getBool(PrefId::hash_check_only);
        // Never use a cached bitmap to skip the read-only scan on unpause.
        std::shared_ptr<bt::native::VerifiedPieces> sparse;
        if (clean && task->native_ && (mapped || prefix != r.downloaded_bytes_ || !bits.empty()))
        {
            sparse = std::make_shared<bt::native::VerifiedPieces>(*task->native_file_);
            clean = sparse->restore(bits) && sparse->completedBytes() == r.downloaded_bytes_ &&
                    (mapped || sparse->prefixBytes() == prefix);
        }
        auto root = util::pathFromUtf8(r.base_dir_);
        // All files must use the same collision suffix from the original reservation.
        int attempt = 0;
        if (st.restored_ && !st.files_.empty())
            while (attempt < 1000 &&
                   utf8(torrentPath(st, st.files_.front(), attempt)) != r.files_.front().rel_path_)
                ++attempt;
        requireMatch(attempt < 1000);
        std::uint64_t offset = 0;
        for (std::size_t i = 0; i < st.files_.size(); ++i)
        {
            auto& file = st.files_[i];
            auto& saved = r.files_[i];
            const auto path = root / util::pathFromUtf8(saved.rel_path_);
            requireMatch(
                saved.file_index_ == static_cast<std::uint32_t>(file.slot_) &&
                saved.length_ == static_cast<std::uint64_t>(file.length_) &&
                saved.selected_ == file.selected_ && saved.abs_path_ == utf8(path) &&
                !saved.rel_path_.empty() &&
                (!st.restored_ || utf8(torrentPath(st, file, attempt)) == saved.rel_path_));
            file.path_ = saved.rel_path_;
            if (sparse && !task->native_file_->offsets().empty())
                offset = task->native_file_->offsets()[i];
            const auto end = offset + saved.length_;
            const auto covered = !clean || !task->native_ || !file.selected_ ? 0
                                 : sparse          ? sparse->requiredSize(offset, end)
                                 : prefix > offset ? std::min(prefix, end) - offset
                                                   : 0;
            offset = end;
            if (clean && (task->native_ ? covered != 0 : (file.selected_ || saved.mtime_ns_)))
            {
                std::uint64_t size{};
                auto prior = r.options_.find("partial-size." + std::to_string(file.slot_));
                auto expected = prior == r.options_.end()
                                    ? file.length_
                                    : util::parseInt64(prior->second).value_or(-1);
                clean = saved.mtime_ns_ && stamp(path, size) == saved.mtime_ns_ && expected >= 0 &&
                        expected <= file.length_ && size == static_cast<std::uint64_t>(expected);
                if (task->native_ && size < covered)
                    clean = false;
            }
        }
        // Publish only after checking every covered file. Resuming still rechecks all pieces.
        if (clean && task->native_)
        {
            if (sparse)
            {
                NativeProgress(st, task->native_file_->offsets()).restore(*sparse);
                task->verified_ = std::move(sparse);
            }
            else
                NativeProgress(st).set(prefix);
        }
        if (clean && !task->native_)
            for (auto& ext : r.proto_extensions_)
                if (ext.proto_ns_ == "bt.resume" && ext.ext_version_ == 1 &&
                    !ext.payload_blob_.empty() && bt::restoreResume(*task, ext.payload_blob_))
                    break;
        opts.put(PrefId::gid, r.gid_);
        task->db_id_ = r.task_id_;
        st.uploaded_ = static_cast<std::int64_t>(r.uploaded_bytes_);
        task->seeded_ =
            std::chrono::seconds(r.seed_seconds_) +
            std::chrono::milliseconds(util::parseInt64(r.options_.at("seed-ms")).value_or(0));
        task->notified_ = r.options_.at("notified") == "1";
        if (task->native_ && task->notified_)
            task->local_completion_ = !r.options_.contains("native-downloaded");
        return task;
    }
    auto saveBt(bt::Task& t, const option::OptionStore& opts, State state, BlockingPool& pool,
                storage::ResumeDatabase& db) -> boost::cobalt::promise<void>
    {
        // The job owns the immutable file layout and source through commit. Snapshot
        // live counters here, before the alert dispatcher can update them again.
        auto data = std::exchange(t.checkpoint_, {});
        storage::ResumeRecord r;
        const auto& st = t.status_;
        r.gid_ = opts.getView(PrefId::gid);
        r.protocol_ = "bt";
        r.state_ = state;
        r.total_length_ = st.total_;
        r.downloaded_bytes_ = st.completed_;
        r.uploaded_bytes_ = st.uploaded_;
        if (t.native_ && st.metadata_)
            r.options_["native-metadata"] = "1";
        else if (t.native_ && t.pending_content_layers_)
            r.options_["native-layers"] = "1";
        else if (t.native_ && t.native_file_->selection_)
        {
            // Selection progress is not a prefix or a claim of complete pieces.
            auto& ext = r.proto_extensions_.emplace_back();
            ext.proto_ns_ = "bt.cobalt.selection";
            ext.ext_version_ = 1;
            if (t.verified_)
            {
                const auto bits = t.verified_->progressMap();
                ext.payload_blob_.assign(bits.begin(), bits.end());
            }
        }
        else if (t.native_)
        {
            auto& marker = r.proto_extensions_.emplace_back();
            marker.proto_ns_ = "bt.cobalt";
            marker.ext_version_ = 1;
            marker.payload_blob_.resize(8);
            const auto prefix = t.verified_ ? t.verified_->prefixBytes() : r.downloaded_bytes_;
            storeBigU64(marker.payload_blob_, prefix);
            if (t.verified_ && prefix != r.downloaded_bytes_)
            {
                auto& ext = r.proto_extensions_.emplace_back();
                ext.proto_ns_ = "bt.cobalt.pieces";
                ext.ext_version_ = 1;
                auto bits = t.verified_->bitmap();
                ext.payload_blob_.assign(bits.begin(), bits.end());
            }
        }
        auto duration = t.seedDuration().count();
        r.seed_seconds_ = duration / 1000;
        r.options_["seed-ms"] = std::to_string(duration % 1000);
        r.options_["notified"] = t.notified_ ? "1" : "0";
        if (t.native_ && t.notified_ && !t.local_completion_)
            r.options_["native-downloaded"] = "1";
        r.options_["planned"] = t.planned_ ? "1" : "0";
        co_await pool.asyncRun(
            [&]
            {
                auto root = base(opts);
                r.base_dir_ = utf8(root);
                r.primary_path_ = btKey(st, opts);
                r.piece_length_ = st.piece_length_;
                r.options_["origin"] = t.location_;
                r.options_["hash"] = st.hash_;
                r.options_["hash-v2"] = st.hash_v2_;
                r.options_["select-file"] = opts.getView(PrefId::select_file);
                r.options_["index-out"] = opts.getView(PrefId::index_out);
                for (auto& url : t.web_seeds_)
                    r.sources_.push_back({url, {}, {}});
                if (!t.torrent_.empty())
                {
                    auto bytes = std::as_bytes(std::span(t.torrent_));
                    auto& ext = r.proto_extensions_.emplace_back();
                    ext.proto_ns_ = "bt.torrent";
                    ext.payload_blob_.assign(bytes.begin(), bytes.end());
                }
                if (data && !t.native_)
                    r.proto_extensions_.push_back({"bt.resume", 1, bt::encodeResume(*data), {}});
                r.files_.reserve(st.files_.size());
                for (auto& file : st.files_)
                {
                    auto path = root / util::pathFromUtf8(file.path_);
                    auto& f = r.files_.emplace_back();
                    f.file_index_ = file.slot_;
                    f.rel_path_ = file.path_;
                    f.abs_path_ = utf8(path);
                    f.length_ = file.length_;
                    f.selected_ = file.selected_;
                    if (state == State::paused &&
                        (data || (t.native_ && file.selected_ && r.downloaded_bytes_ != 0)))
                    {
                        std::uint64_t size{};
                        f.mtime_ns_ = stamp(path, size);
                        if (f.mtime_ns_ && size != f.length_)
                            r.options_["partial-size." + std::to_string(file.slot_)] =
                                std::to_string(size);
                    }
                }
            });
        t.db_id_ = co_await db.asyncUpsertTask(std::move(r));
    }
} // namespace aria2_next::core
