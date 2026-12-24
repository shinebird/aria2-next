#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace aria2_next::protocol::http
{
    [[nodiscard]] auto parseContentDispositionFilename(std::string_view header_value,
                                                       bool default_utf8 = false)
        -> std::optional<std::string>;

    [[nodiscard]] auto extractFilenameFromUrlPath(std::string_view url_path) -> std::string;

    [[nodiscard]] auto sanitizeFilename(std::string_view raw_name) -> std::string;
} // namespace aria2_next::protocol::http
