#pragma once

#include "util/Netrc.hpp"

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

    [[nodiscard]] auto lookupNetrcCredentials(const util::NetrcStore& netrc, std::string_view host)
        -> std::optional<Credentials>;
} // namespace aria2_next::protocol::http
