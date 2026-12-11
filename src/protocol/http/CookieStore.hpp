#pragma once

#include "core/BlockingPool.hpp"

#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace aria2_next::protocol::http
{
    struct Cookie
    {
            std::string domain_;
            bool include_subdomains_ = false;
            std::string path_ = "/";
            bool secure_ = false;
            bool http_only_ = false;
            std::int64_t expires_unix_ = 0; // 0 = session cookie
            std::string name_;
            std::string value_;
    };

    class CookieStore
    {
        public:
            CookieStore() = default;

            auto asyncLoadFromFile(core::BlockingPool& pool, std::string file_path)
                -> boost::cobalt::promise<void>;
            auto asyncSaveToNetscapeFile(core::BlockingPool& pool, std::string file_path) const
                -> boost::cobalt::promise<void>;

            auto ingestSetCookie(std::string_view set_cookie_header, std::string_view request_host,
                                 std::string_view request_path) -> void;

            [[nodiscard]] auto buildCookieHeader(std::string_view host, std::string_view path,
                                                 bool is_https) const -> std::string;

            [[nodiscard]] auto size() const noexcept -> std::size_t;

        private:
            auto loadSqlite(std::string_view file_path) -> void;
            auto upsertCookie(Cookie cookie) -> void;

            mutable std::mutex mutex_;
            std::vector<Cookie> cookies_;
    };
} // namespace aria2_next::protocol::http
