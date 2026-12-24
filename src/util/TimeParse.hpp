#pragma once

#include <chrono>
#include <optional>
#include <string>
#include <string_view>

namespace aria2_next::util
{
    // Parses RFC 3659 FTP MDTM timestamp: "YYYYMMDDhhmmss" (optional ".sss" fraction), UTC.
    [[nodiscard]] auto parseFtpMdtmTime(std::string_view mdtm_value) noexcept
        -> std::optional<std::chrono::system_clock::time_point>;

    // Parses RFC 7231 / IMF-fixdate HTTP Last-Modified timestamp (e.g. "Sun, 06 Nov 1994 08:49:37
    // GMT").
    [[nodiscard]] auto parseHttpDate(std::string_view http_date) noexcept
        -> std::optional<std::chrono::system_clock::time_point>;

    // Formats a UTC system_clock timestamp as RFC 7231 IMF-fixdate.
    [[nodiscard]] auto formatHttpDate(std::chrono::system_clock::time_point tp) -> std::string;
} // namespace aria2_next::util
