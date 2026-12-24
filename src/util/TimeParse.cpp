#include "util/TimeParse.hpp"
#include "util/StringUtil.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>

namespace aria2_next::util
{
    namespace
    {
        auto parseDigits(std::string_view text, std::size_t pos, std::size_t count) noexcept
            -> std::optional<unsigned>
        {
            if (pos + count > text.size())
            {
                return std::nullopt;
            }
            unsigned value = 0U;
            for (std::size_t i = 0U; i < count; ++i)
            {
                const char ch = text[pos + i];
                if (ch < '0' || ch > '9')
                {
                    return std::nullopt;
                }
                value = (value * 10U) + static_cast<unsigned>(ch - '0');
            }
            return value;
        }

        auto makeUtcTimePoint(int year, unsigned month, unsigned day, unsigned hour,
                              unsigned minute, unsigned second) noexcept
            -> std::optional<std::chrono::system_clock::time_point>
        {
            if (month < 1U || month > 12U || day < 1U || day > 31U || hour > 23U || minute > 59U ||
                second > 60U)
            {
                return std::nullopt;
            }
            const std::chrono::year_month_day ymd{std::chrono::year{year},
                                                  std::chrono::month{month}, std::chrono::day{day}};
            if (!ymd.ok())
            {
                return std::nullopt;
            }
            const std::chrono::sys_days days{ymd};
            const auto tp = days + std::chrono::hours{hour} + std::chrono::minutes{minute} +
                            std::chrono::seconds{second};
            return std::chrono::time_point_cast<std::chrono::system_clock::duration>(tp);
        }

        auto parseMonthAbbrev(std::string_view mon) noexcept -> std::optional<unsigned>
        {
            static constexpr std::array<std::string_view, 12> months{
                "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
            };
            for (std::size_t i = 0U; i < months.size(); ++i)
            {
                if (iequalsAscii(mon, months[i]))
                {
                    return static_cast<unsigned>(i + 1U);
                }
            }
            return std::nullopt;
        }
    } // namespace

    auto parseFtpMdtmTime(std::string_view mdtm_value) noexcept
        -> std::optional<std::chrono::system_clock::time_point>
    {
        const auto s = trim(mdtm_value);
        if (s.size() < 14U)
        {
            return std::nullopt;
        }
        const auto year = parseDigits(s, 0U, 4U);
        const auto month = parseDigits(s, 4U, 2U);
        const auto day = parseDigits(s, 6U, 2U);
        const auto hour = parseDigits(s, 8U, 2U);
        const auto minute = parseDigits(s, 10U, 2U);
        const auto second = parseDigits(s, 12U, 2U);
        if (!year || !month || !day || !hour || !minute || !second)
        {
            return std::nullopt;
        }
        return makeUtcTimePoint(static_cast<int>(*year), *month, *day, *hour, *minute, *second);
    }

    auto parseHttpDate(std::string_view http_date) noexcept
        -> std::optional<std::chrono::system_clock::time_point>
    {
        // IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT"
        auto s = trim(http_date);
        const auto comma = s.find(',');
        if (comma != std::string_view::npos)
        {
            s = trim(s.substr(comma + 1U));
        }

        // Expect: DD Mon YYYY HH:MM:SS [GMT]
        if (s.size() < 20U)
        {
            return std::nullopt;
        }
        const auto day = parseDigits(s, 0U, 2U);
        if (!day || s[2] != ' ')
        {
            return std::nullopt;
        }
        const auto month = parseMonthAbbrev(s.substr(3U, 3U));
        if (!month || s[6] != ' ')
        {
            return std::nullopt;
        }
        const auto year = parseDigits(s, 7U, 4U);
        if (!year || s[11] != ' ')
        {
            return std::nullopt;
        }
        const auto hour = parseDigits(s, 12U, 2U);
        const auto minute = parseDigits(s, 15U, 2U);
        const auto second = parseDigits(s, 18U, 2U);
        if (!hour || !minute || !second || s[14] != ':' || s[17] != ':')
        {
            return std::nullopt;
        }
        return makeUtcTimePoint(static_cast<int>(*year), *month, *day, *hour, *minute, *second);
    }

    auto formatHttpDate(std::chrono::system_clock::time_point tp) -> std::string
    {
        static constexpr std::array<std::string_view, 7> weekdays{
            "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat",
        };
        static constexpr std::array<std::string_view, 12> months{
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        };
        const auto days = std::chrono::floor<std::chrono::days>(tp);
        const std::chrono::year_month_day ymd{days};
        const std::chrono::weekday wd{days};
        const std::chrono::hh_mm_ss hms{
            std::chrono::duration_cast<std::chrono::seconds>(tp - days)};
        const auto mon_idx = static_cast<unsigned>(ymd.month()) - 1U;
        return std::format("{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT", weekdays[wd.c_encoding()],
                           static_cast<unsigned>(ymd.day()), months[mon_idx],
                           static_cast<int>(ymd.year()), static_cast<unsigned>(hms.hours().count()),
                           static_cast<unsigned>(hms.minutes().count()),
                           static_cast<unsigned>(hms.seconds().count()));
    }
} // namespace aria2_next::util
