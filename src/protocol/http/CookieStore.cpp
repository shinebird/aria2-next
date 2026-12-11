#include "protocol/http/CookieStore.hpp"
#include "util/AsyncFile.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <sqlite3.h>

namespace aria2_next::protocol::http
{
    namespace
    {
        auto unixNow() noexcept -> std::int64_t
        {
            return std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                .count();
        }

        auto domainMatches(std::string_view host, const Cookie& cookie) -> bool
        {
            const std::string lower_host = util::toLowerAscii(host);
            std::string lower_dom = util::toLowerAscii(cookie.domain_);
            if (!lower_dom.empty() && lower_dom.front() == '.')
            {
                lower_dom.erase(lower_dom.begin());
            }
            if (lower_host == lower_dom)
            {
                return true;
            }
            if (cookie.include_subdomains_ && lower_host.size() > lower_dom.size() &&
                lower_host.ends_with(lower_dom) &&
                lower_host[lower_host.size() - lower_dom.size() - 1U] == '.')
            {
                return true;
            }
            return false;
        }

        auto pathMatches(std::string_view req_path, std::string_view cookie_path) -> bool
        {
            if (cookie_path.empty() || cookie_path == "/")
            {
                return true;
            }
            if (req_path == cookie_path)
            {
                return true;
            }
            if (req_path.starts_with(cookie_path))
            {
                return cookie_path.back() == '/' || req_path[cookie_path.size()] == '/';
            }
            return false;
        }

        auto isSqliteFile(const std::filesystem::path& path) -> bool
        {
            std::ifstream in(path, std::ios::binary);
            if (!in)
            {
                return false;
            }
            std::string magic(16U, '\0');
            in.read(magic.data(), 16);
            return in.gcount() == 16 && magic == std::string_view("SQLite format 3\0", 16);
        }

        auto readColumnStr(sqlite3_stmt* stmt, int col) -> std::string
        {
            const unsigned char* ptr = sqlite3_column_text(stmt, col);
            const int len = sqlite3_column_bytes(stmt, col);
            if (ptr == nullptr || len <= 0)
            {
                return {};
            }
            return {reinterpret_cast<const char*>(ptr),
                    static_cast<std::size_t>(
                        len)}; // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
        }
    } // namespace

    auto CookieStore::loadSqlite(std::string_view file_path) -> void
    {
        sqlite3* db = nullptr;
        if (sqlite3_open_v2(std::string(file_path).c_str(), &db, SQLITE_OPEN_READONLY, nullptr) !=
                SQLITE_OK ||
            db == nullptr)
        {
            if (db != nullptr)
            {
                sqlite3_close_v2(db);
            }
            return;
        }

        // Try Firefox moz_cookies first, then Chromium cookies.
        sqlite3_stmt* stmt = nullptr;
        bool is_firefox = true;
        if (sqlite3_prepare_v2(db,
                               "SELECT host, path, isSecure, expiry, name, value FROM moz_cookies;",
                               -1, &stmt, nullptr) != SQLITE_OK)
        {
            is_firefox = false;
            if (sqlite3_prepare_v2(
                    db, "SELECT host_key, path, is_secure, expires_utc, name, value FROM cookies;",
                    -1, &stmt, nullptr) != SQLITE_OK)
            {
                sqlite3_close_v2(db);
                return;
            }
        }

        while (sqlite3_step(stmt) == SQLITE_ROW)
        {
            Cookie c;
            c.domain_ = readColumnStr(stmt, 0);
            c.include_subdomains_ = !c.domain_.empty() && c.domain_.front() == '.';
            c.path_ = readColumnStr(stmt, 1);
            c.secure_ = sqlite3_column_int(stmt, 2) != 0;
            const std::int64_t raw_exp = sqlite3_column_int64(stmt, 3);
            if (is_firefox)
            {
                c.expires_unix_ = raw_exp;
            }
            else if (raw_exp > 0)
            {
                // Chromium timestamps are microseconds since 1601-01-01.
                constexpr std::int64_t chrome_epoch_offset = 11644473600LL;
                c.expires_unix_ = (raw_exp / 1000000LL) - chrome_epoch_offset;
            }
            c.name_ = readColumnStr(stmt, 4);
            c.value_ = readColumnStr(stmt, 5);
            if (!c.name_.empty() && !c.domain_.empty())
            {
                upsertCookie(std::move(c));
            }
        }
        sqlite3_finalize(stmt);
        sqlite3_close_v2(db);
    }

    auto CookieStore::asyncLoadFromFile(core::BlockingPool& pool, std::string file_path)
        -> boost::cobalt::promise<void>
    {
        if (file_path.empty())
            co_return;
        const std::filesystem::path fs_path(std::u8string_view(
            reinterpret_cast<const char8_t*>(file_path.data()), file_path.size()));
        bool sqlite = false;
        co_await pool.asyncRun([&] { sqlite = isSqliteFile(fs_path); });
        if (sqlite)
        {
            CookieStore imported;
            co_await pool.asyncRun([&] { imported.loadSqlite(file_path); });
            for (auto& cookie : imported.cookies_)
                upsertCookie(std::move(cookie));
            co_return;
        }
        auto raw = co_await util::asyncReadFile(pool, fs_path);
        if (!raw || raw->empty())
            co_return;
        // Netscape / Mozilla cookies.txt format
        std::istringstream in(std::string(reinterpret_cast<const char*>(raw->data()), raw->size()));
        std::string line;
        while (std::getline(in, line))
        {
            if (!line.empty() && line.back() == '\r')
            {
                line.pop_back();
            }
            if (line.empty())
            {
                continue;
            }
            bool http_only = false;
            std::string_view view(line);
            if (view.starts_with("#HttpOnly_"))
            {
                http_only = true;
                view.remove_prefix(10U);
            }
            else if (view.front() == '#')
            {
                continue;
            }

            std::vector<std::string_view> cols;
            std::size_t pos = 0U;
            while (pos <= view.size())
            {
                const auto tab = view.find('\t', pos);
                if (tab == std::string_view::npos)
                {
                    cols.push_back(view.substr(pos));
                    break;
                }
                cols.push_back(view.substr(pos, tab - pos));
                pos = tab + 1U;
            }
            if (cols.size() < 7U)
            {
                continue;
            }

            Cookie c;
            c.domain_ = std::string(cols[0]);
            c.include_subdomains_ = util::iequalsAscii(cols[1], "TRUE");
            c.path_ = std::string(cols[2]);
            c.secure_ = util::iequalsAscii(cols[3], "TRUE");
            c.http_only_ = http_only;
            c.expires_unix_ = util::parseInt64(cols[4]).value_or(0);
            c.name_ = std::string(cols[5]);
            c.value_ = std::string(cols[6]);
            if (!c.name_.empty() && !c.domain_.empty())
            {
                upsertCookie(std::move(c));
            }
        }
    }

    auto CookieStore::asyncSaveToNetscapeFile(core::BlockingPool& pool, std::string file_path) const
        -> boost::cobalt::promise<void>
    {
        if (file_path.empty())
        {
            co_return;
        }
        const std::u8string_view u8(
            reinterpret_cast<const char8_t*>(file_path.data()),
            file_path.size()); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
        const std::filesystem::path fs_path(u8);
        std::ostringstream out;
        out << "# Netscape HTTP Cookie File\n";
        const auto snapshot = [&]
        {
            std::lock_guard lock(mutex_);
            return cookies_;
        }();
        const std::int64_t now = unixNow();
        for (const auto& c : snapshot)
        {
            if (c.expires_unix_ > 0 && c.expires_unix_ <= now)
            {
                continue;
            }
            if (c.http_only_)
            {
                out << "#HttpOnly_";
            }
            out << c.domain_ << '\t' << (c.include_subdomains_ ? "TRUE" : "FALSE") << '\t'
                << (c.path_.empty() ? "/" : c.path_) << '\t' << (c.secure_ ? "TRUE" : "FALSE")
                << '\t' << c.expires_unix_ << '\t' << c.name_ << '\t' << c.value_ << '\n';
        }
        const auto data = std::as_bytes(std::span(out.view()));
        co_await util::asyncWriteFileAtomic(pool, fs_path,
                                            std::vector<std::byte>(data.begin(), data.end()));
    }

    auto CookieStore::ingestSetCookie(std::string_view set_cookie_header,
                                      std::string_view request_host, std::string_view request_path)
        -> void
    {
        const auto first_semi = set_cookie_header.find(';');
        const auto pair = util::trim(first_semi == std::string_view::npos
                                         ? set_cookie_header
                                         : set_cookie_header.substr(0U, first_semi));
        const auto eq = pair.find('=');
        if (eq == std::string_view::npos || eq == 0U)
        {
            return;
        }

        Cookie c;
        c.name_ = std::string(util::trim(pair.substr(0U, eq)));
        c.value_ = std::string(util::trim(pair.substr(eq + 1U)));
        c.domain_ = util::toLowerAscii(request_host);
        c.include_subdomains_ = false;
        c.path_ = request_path.empty() ? "/" : std::string(request_path);
        if (const auto last_slash = c.path_.rfind('/');
            last_slash != std::string::npos && last_slash > 0U)
        {
            c.path_.resize(last_slash);
        }
        else
        {
            c.path_ = "/";
        }

        if (first_semi != std::string_view::npos)
        {
            std::size_t pos = first_semi + 1U;
            while (pos <= set_cookie_header.size())
            {
                const auto next_semi = set_cookie_header.find(';', pos);
                const auto attr = util::trim(next_semi == std::string_view::npos
                                                 ? set_cookie_header.substr(pos)
                                                 : set_cookie_header.substr(pos, next_semi - pos));
                pos = next_semi == std::string_view::npos ? set_cookie_header.size() + 1U
                                                          : next_semi + 1U;
                if (attr.empty())
                {
                    continue;
                }
                const auto aeq = attr.find('=');
                const auto key =
                    util::trim(aeq == std::string_view::npos ? attr : attr.substr(0U, aeq));
                const auto val = aeq == std::string_view::npos ? std::string_view{}
                                                               : util::trim(attr.substr(aeq + 1U));

                if (util::iequalsAscii(key, "domain") && !val.empty())
                {
                    c.domain_ = util::toLowerAscii(val);
                    c.include_subdomains_ = true;
                }
                else if (util::iequalsAscii(key, "path") && !val.empty())
                {
                    c.path_ = std::string(val);
                }
                else if (util::iequalsAscii(key, "secure"))
                {
                    c.secure_ = true;
                }
                else if (util::iequalsAscii(key, "httponly"))
                {
                    c.http_only_ = true;
                }
                else if (util::iequalsAscii(key, "max-age"))
                {
                    if (const auto delta = util::parseInt64(val))
                    {
                        c.expires_unix_ = (*delta <= 0) ? 1 : (unixNow() + *delta);
                    }
                }
            }
        }

        upsertCookie(std::move(c));
    }

    auto CookieStore::buildCookieHeader(std::string_view host, std::string_view path,
                                        bool is_https) const -> std::string
    {
        std::lock_guard lock(mutex_);
        const std::int64_t now = unixNow();
        std::string out;
        for (const auto& c : cookies_)
        {
            if (c.secure_ && !is_https)
            {
                continue;
            }
            if (c.expires_unix_ > 0 && c.expires_unix_ <= now)
            {
                continue;
            }
            if (!domainMatches(host, c) || !pathMatches(path, c.path_))
            {
                continue;
            }
            if (!out.empty())
            {
                out += "; ";
            }
            out += c.name_;
            out.push_back('=');
            out += c.value_;
        }
        return out;
    }

    auto CookieStore::size() const noexcept -> std::size_t
    {
        std::lock_guard lock(mutex_);
        return cookies_.size();
    }

    auto CookieStore::upsertCookie(Cookie cookie) -> void
    {
        std::lock_guard lock(mutex_);
        for (auto& existing : cookies_)
        {
            if (existing.name_ == cookie.name_ &&
                util::iequalsAscii(existing.domain_, cookie.domain_) &&
                existing.path_ == cookie.path_)
            {
                existing = std::move(cookie);
                return;
            }
        }
        cookies_.push_back(std::move(cookie));
    }
} // namespace aria2_next::protocol::http
