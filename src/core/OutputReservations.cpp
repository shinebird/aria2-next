#include "core/DownloadItem.hpp"
#include "util/PathUtil.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <utility>

#ifdef _WIN32
    #include <windows.h>
#endif

namespace aria2_next::core
{
    namespace fs = std::filesystem;
    namespace
    {
        auto keyFor(const fs::path& path) -> fs::path
        {
            auto key = fs::weakly_canonical(fs::absolute(path));
#ifdef _WIN32
            auto native = key.native();
            CharLowerBuffW(native.data(), static_cast<DWORD>(native.size()));
            key = std::move(native);
#endif
            return key;
        }
        auto ancestor(const fs::path& parent, const fs::path& path) -> bool
        {
            return std::mismatch(parent.begin(), parent.end(), path.begin(), path.end()).first ==
                   parent.end();
        }
        auto checkPath(const fs::path& base, const fs::path& name) -> fs::path
        {
            if (name.empty() || name.has_root_path() || !name.has_filename())
                throw bt::Error(ExitCode::option_error, "Expected a relative BT file name");
            auto full = base;
            for (const auto& part : name)
            {
                const auto bytes = part.generic_u8string();
                const std::string value(bytes.begin(), bytes.end());
                if (value.empty() || value == "." || value == ".." ||
                    value.find_first_of(":\\") != value.npos ||
                    std::ranges::any_of(value, [](unsigned char c) { return c < 32 || c == 127; }))
                    throw bt::Error(ExitCode::option_error, "Unsafe torrent path");
                full /= part;
#ifdef _WIN32
                auto stem = util::toLowerAscii(value.substr(0, value.find('.')));
                if (value.ends_with(' ') || value.ends_with('.') ||
                    value.find_first_of("<>\"|?*") != value.npos || stem == "con" ||
                    stem == "prn" || stem == "aux" || stem == "nul" ||
                    (stem.size() == 4 && (stem.starts_with("com") || stem.starts_with("lpt")) &&
                     stem.back() >= '0' && stem.back() <= '9'))
                    throw bt::Error(ExitCode::option_error, "Reserved Windows file name");
                const auto attributes = GetFileAttributesW(full.c_str());
                if (attributes != INVALID_FILE_ATTRIBUTES &&
                    (attributes & FILE_ATTRIBUTE_REPARSE_POINT))
                    throw bt::Error(ExitCode::option_error, "Reparse point in torrent path");
#endif
                if (fs::is_symlink(full))
                    throw bt::Error(ExitCode::option_error, "Symlink in torrent path");
                if (full != base / name && fs::exists(full) && !fs::is_directory(full))
                    throw bt::Error(ExitCode::file_already_exists, "File blocks torrent directory");
            }
            auto key = keyFor(full);
            if (!ancestor(keyFor(base), key))
                throw bt::Error(ExitCode::option_error, "Torrent path escapes output directory");
            return key;
        }
    } // namespace
    bool OutputReservations::reserve(const std::vector<fs::path>& paths,
                                     const std::vector<std::string>& hashes, const std::string& gid)
    {
        std::lock_guard lock(mutex_);
        for (auto& hash : hashes)
            if (hashes_.contains(hash))
                throw bt::Error(ExitCode::duplicate_info_hash, "Duplicate torrent info-hash");
        for (auto& name : paths)
        {
            auto it = paths_.lower_bound(name);
            if (it != paths_.end() && ancestor(name, it->first))
                return false;
            if (it != paths_.begin() && ancestor(std::prev(it)->first, name))
                return false;
        }
        for (auto& path : paths)
            paths_.emplace(path, gid);
        for (auto& hash : hashes)
            hashes_.emplace(hash, gid);
        return true;
    }
    void OutputReservations::releaseGroup(const std::string& gid)
    {
        std::lock_guard lock(mutex_);
        std::erase_if(paths_, [&](auto& pair) { return pair.second == gid; });
        std::erase_if(hashes_, [&](auto& pair) { return pair.second == gid; });
    }

    auto torrentPath(const bt::Status& status, const bt::File& file, int attempt) -> fs::path
    {
        auto name = util::pathFromUtf8(file.path_);
        if (!attempt)
            return name;
        auto suffix = "." + status.hash_.substr(0, 10);
        if (attempt > 1)
            suffix += "." + std::to_string(attempt);
        if (status.multi_ && name.has_parent_path())
        {
            auto first = *name.begin();
            return (first += suffix) / name.lexically_relative(*name.begin());
        }
        auto ext = name.extension();
        name.replace_extension();
        name += suffix;
        name += ext;
        return name;
    }
    auto reserveTorrent(const bt::Status& status, const option::OptionStore& options,
                        OutputReservations& reservations, bool resume) -> std::vector<std::string>
    {
        using option::PrefId;
        auto dir = options.getView(PrefId::dir);
        auto base = fs::absolute(util::pathFromUtf8(dir.empty() ? "." : dir)).lexically_normal();
        auto gid = std::string(options.getView(PrefId::gid));
        std::vector<std::string> hashes{status.hash_};
        if (!status.hash_v2_.empty() && status.hash_ != status.hash_v2_)
            hashes.push_back(status.hash_v2_);
        const bool existing = status.restored_ || options.getBool(PrefId::check_integrity) ||
                              options.getBool(PrefId::hash_check_only);
        const bool allow = !existing && options.getBool(PrefId::auto_file_renaming);
        for (int attempt = 0; attempt < 1000; ++attempt)
        {
            std::vector<fs::path> paths;
            std::vector<std::string> names;
            bool occupied = false;
            for (auto& f : status.files_)
            {
                auto name = torrentPath(status, f, attempt);
                auto key = checkPath(base, name);
                if (!resume && fs::exists(key) &&
                    (!fs::is_regular_file(key) ||
                     (!existing && !options.getBool(PrefId::allow_overwrite))))
                    occupied = true;
                paths.push_back(std::move(key));
                auto text = name.generic_u8string();
                names.emplace_back(text.begin(), text.end());
            }
            if (status.metadata_)
            {
                auto scratch = checkPath(base, ".aria2-metadata-" + gid);
                if (!resume && fs::exists(scratch))
                    throw bt::Error(ExitCode::file_already_exists,
                                    "Metadata directory already occupied");
                paths.push_back(std::move(scratch));
            }
            else
            {
                auto parts =
                    "." + (status.hash_v2_.empty() ? status.hash_ : status.hash_v2_).substr(0, 40) +
                    ".parts";
                paths.push_back(checkPath(base, parts));
            }
            if (resume)
                return names;
            std::ranges::sort(paths);
            for (std::size_t i = 1; i < paths.size(); ++i)
                if (ancestor(paths[i - 1], paths[i]))
                    throw bt::Error(ExitCode::duplicate_download,
                                    "Conflicting paths within torrent");
            if (!occupied && reservations.reserve(paths, hashes, gid))
                return names;
            if (!allow)
                throw bt::Error(occupied ? ExitCode::file_already_exists
                                         : ExitCode::duplicate_download,
                                "Torrent destination already in use");
        }
        throw bt::Error(ExitCode::file_renaming_failed, "Cannot reserve unique torrent paths");
    }
} // namespace aria2_next::core
