#include "core/SessionFile.hpp"
#include "option/OptionSpec.hpp"
#include "util/AsyncFile.hpp"
#include "util/PathUtil.hpp"

namespace aria2_next::core
{
    using option::PrefId;
    namespace
    {
        void appendOption(std::string& text, std::string_view name, std::string_view value)
        {
            while (!value.empty())
            {
                auto eol = value.find('\n');
                text += "  ";
                text += name;
                text += '=';
                text += value.substr(0, eol);
                text += '\n';
                if (eol == value.npos)
                    break;
                value.remove_prefix(eol + 1);
            }
        }
    } // namespace
    bool appendSessionItem(std::string& text, const DownloadItem& item)
    {
        const auto& torrent = item.request_.torrent_;
        bool stored = torrent && torrent->db_id_ &&
                      item.request_.options_.getView(PrefId::resume_db) != ":memory:";
        if (!item.followed_by_.empty() || item.hidden_ ||
            (!stored && item.request_.uris_.empty()) ||
            item.result_.exit_code_ == ExitCode::removed)
            return false;
        const auto& options = item.request_.options_;
        if (item.state_ == DownloadState::finished && !options.getBool(PrefId::force_save) &&
            (item.result_.exit_code_ == ExitCode::finished ||
             (item.result_.exit_code_ == ExitCode::resource_not_found &&
              !options.getBool(PrefId::save_not_found))))
            return false;
        if (stored)
            text += "bt-resume:" + item.gid_ + ":" + torrent->status_.hash_;
        else
            for (std::size_t i = 0; i < item.request_.uris_.size(); ++i)
            {
                if (i)
                    text += '\t';
                text += item.request_.uris_[i];
            }
        text += '\n';
        appendOption(text, "gid", item.gid_);
        if (item.state_ == DownloadState::paused)
            appendOption(text, "pause", "true");
        for (const auto& spec : option::allOptionSpecs())
        {
            if (spec.id_ == PrefId::gid || spec.id_ == PrefId::out || spec.id_ == PrefId::pause ||
                !(spec.flags_ & option::perm::initial) ||
                (!options.isDefinedLocal(spec.id_) &&
                 !(options.parent() && options.parent()->isDefinedLocal(spec.id_) &&
                   options.parent()->parent())))
                continue;
            appendOption(text, spec.name_, options.getView(spec.id_));
        }
        std::string out(options.getView(PrefId::out));
        {
            std::lock_guard lock(item.runtime_.metadata_mutex_);
            if (!item.request_.torrent_ && !item.runtime_.output_path_.empty())
                out = item.runtime_.output_path_;
        }
        appendOption(text, "out", out);
        return true;
    }
    auto saveSession(const std::list<DownloadItem>& items, const std::deque<DownloadItem*>& order,
                     const std::string& archive, BlockingPool& pool, std::string path)
        -> boost::cobalt::promise<void>
    {
        if (path.empty())
            co_return;
        std::string text(archive);
        for (const auto& item : items)
            if (item.state_ == DownloadState::active || item.state_ == DownloadState::finished)
                appendSessionItem(text, item);
        for (const auto* item : order)
            appendSessionItem(text, *item);
        auto bytes = std::as_bytes(std::span(text));
        co_await util::asyncWriteFileAtomic(pool, util::pathFromUtf8(path),
                                            {bytes.begin(), bytes.end()});
    }
} // namespace aria2_next::core
