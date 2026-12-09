#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace aria2_next::protocol::http
{
    struct Credentials
    {
            std::string username_;
            std::string password_;
    };

    [[nodiscard]] auto encodeBasicAuthHeader(std::string_view username, std::string_view password)
        -> std::string;

    [[nodiscard]] auto lookupNetrcCredentials(std::string_view netrc_path, std::string_view host)
        -> std::optional<Credentials>;
} // namespace aria2_next::protocol::http
