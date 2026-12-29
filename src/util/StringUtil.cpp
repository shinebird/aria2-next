#include "util/StringUtil.hpp"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#if defined(ARIA2_NEXT_HAVE_EVE)
    #include <eve/eve.hpp>
    #include <eve/module/algo.hpp>
    #include <eve/module/core.hpp>
#endif

namespace aria2_next::util
{
    namespace
    {
        constexpr std::string_view whitespace_chars = " \t\r\n";
        constexpr std::size_t trim_std_find_threshold = 256UZ;
#if defined(ARIA2_NEXT_HAVE_EVE)
        constexpr std::size_t eve_string_threshold = 32UZ;
#endif
        constexpr std::int64_t kib_factor = 1024LL;
        constexpr std::int64_t mib_factor = 1024LL * 1024LL;
        constexpr std::int64_t gib_factor = 1024LL * 1024LL * 1024LL;

        constexpr auto isWsChar(char ch) noexcept -> bool
        {
            return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
        }

        constexpr auto toLowerChar(char ch) noexcept -> char
        {
            const auto uc = static_cast<unsigned char>(ch);
            return (uc >= 'A' && uc <= 'Z') ? static_cast<char>(uc + 0x20U) : ch;
        }

        constexpr auto isHexChar(char ch) noexcept -> bool
        {
            return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
        }
    } // namespace

    auto trimLeft(std::string_view text) noexcept -> std::string_view
    {
        if (text.empty() || !isWsChar(text.front()))
        {
            return text;
        }
        if (text.size() >= trim_std_find_threshold)
        {
            const auto first = text.find_first_not_of(whitespace_chars);
            return first == std::string_view::npos ? std::string_view{} : text.substr(first);
        }
        std::size_t idx = 1UZ;
        while (idx < text.size() && isWsChar(text[idx]))
        {
            ++idx;
        }
        return text.substr(idx);
    }

    auto trimRight(std::string_view text) noexcept -> std::string_view
    {
        if (text.empty() || !isWsChar(text.back()))
        {
            return text;
        }
        if (text.size() >= trim_std_find_threshold)
        {
            const auto last = text.find_last_not_of(whitespace_chars);
            return last == std::string_view::npos ? std::string_view{}
                                                  : text.substr(0UZ, last + 1U);
        }
        std::size_t len = text.size() - 1UZ;
        while (len > 0UZ && isWsChar(text[len - 1UZ]))
        {
            --len;
        }
        return text.substr(0UZ, len);
    }

    auto trim(std::string_view text) noexcept -> std::string_view
    {
        return trimRight(trimLeft(text));
    }

    auto toLowerAscii(std::string_view text) -> std::string
    {
        // Zen5 clang-cl auto-vectorization matches manual eve::wide<uint8_t> here;
        // resize_and_overwrite skips the redundant zero-fill before transformation.
        std::string result;
        result.resize_and_overwrite(text.size(),
                                    [text](char* buf, std::size_t n) noexcept -> std::size_t
                                    {
                                        for (std::size_t idx = 0UZ; idx < n; ++idx)
                                        {
                                            buf[idx] = toLowerChar(text[idx]);
                                        }
                                        return n;
                                    });
        return result;
    }

    auto iequalsAscii(std::string_view lhs, std::string_view rhs) noexcept -> bool
    {
        if (lhs.size() != rhs.size())
        {
            return false;
        }
#if defined(ARIA2_NEXT_HAVE_EVE)
        if (lhs.size() >= eve_string_threshold)
        {
            return eve::algo::equal(lhs, rhs,
                                    [](auto ca, auto cb)
                                    {
                                        const auto ua = eve::convert(ca, eve::as<std::uint8_t>{});
                                        const auto ub = eve::convert(cb, eve::as<std::uint8_t>{});
                                        const auto la = eve::if_else((ua >= std::uint8_t{'A'}) &&
                                                                         (ua <= std::uint8_t{'Z'}),
                                                                     ua + std::uint8_t{0x20U}, ua);
                                        const auto lb = eve::if_else((ub >= std::uint8_t{'A'}) &&
                                                                         (ub <= std::uint8_t{'Z'}),
                                                                     ub + std::uint8_t{0x20U}, ub);
                                        return la == lb;
                                    });
        }
#endif
        for (std::size_t idx = 0UZ; idx < lhs.size(); ++idx)
        {
            if (toLowerChar(lhs[idx]) != toLowerChar(rhs[idx]))
            {
                return false;
            }
        }
        return true;
    }

    auto isValidHex(std::string_view text) noexcept -> bool
    {
        if (text.empty() || (text.size() % 2U) != 0U)
        {
            return false;
        }
#if defined(ARIA2_NEXT_HAVE_EVE)
        if (text.size() >= eve_string_threshold)
        {
            const auto bad = eve::algo::find_if_not(
                text,
                [](auto c)
                {
                    const auto u = eve::convert(c, eve::as<std::uint8_t>{});
                    const auto is_dig = (u >= std::uint8_t{'0'}) && (u <= std::uint8_t{'9'});
                    const auto lower = u | std::uint8_t{0x20U};
                    const auto is_alpha =
                        (lower >= std::uint8_t{'a'}) && (lower <= std::uint8_t{'f'});
                    return is_dig || is_alpha;
                });
            return bad == text.end();
        }
#endif
        return std::ranges::all_of(text, isHexChar);
    }

    auto parseInt64(std::string_view text) noexcept -> std::optional<std::int64_t>
    {
        const auto cleaned = trim(text);
        if (cleaned.empty())
        {
            return std::nullopt;
        }
        std::int64_t parsed = 0;
        const char* begin_ptr = cleaned.data();
        const char* end_ptr =
            cleaned.data() +
            cleaned.size(); // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        const auto [ptr, ec] = std::from_chars(begin_ptr, end_ptr, parsed);
        if (ec != std::errc{} || ptr != end_ptr)
        {
            return std::nullopt;
        }
        return parsed;
    }

    auto parseDouble(std::string_view text) noexcept -> std::optional<double>
    {
        const auto cleaned = trim(text);
        if (cleaned.empty())
        {
            return std::nullopt;
        }
        double parsed = 0.0;
        const char* begin_ptr = cleaned.data();
        const char* end_ptr =
            cleaned.data() +
            cleaned.size(); // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        const auto [ptr, ec] = std::from_chars(begin_ptr, end_ptr, parsed);
        if (ec != std::errc{} || ptr != end_ptr)
        {
            return std::nullopt;
        }
        return parsed;
    }

    auto parseUnitNumber(std::string_view text) noexcept -> std::optional<std::int64_t>
    {
        auto cleaned = trim(text);
        if (cleaned.empty())
        {
            return std::nullopt;
        }

        std::int64_t multiplier = 1;
        const char tail = cleaned.back();
        if (tail == 'K' || tail == 'k')
        {
            multiplier = kib_factor;
            cleaned.remove_suffix(1);
        }
        else if (tail == 'M' || tail == 'm')
        {
            multiplier = mib_factor;
            cleaned.remove_suffix(1);
        }
        else if (tail == 'G' || tail == 'g')
        {
            multiplier = gib_factor;
            cleaned.remove_suffix(1);
        }

        const auto base_val = parseInt64(cleaned);
        if (!base_val.has_value())
        {
            return std::nullopt;
        }
        if (*base_val < 0)
        {
            return *base_val;
        }
        if (*base_val > (std::numeric_limits<std::int64_t>::max() / multiplier))
        {
            return std::nullopt;
        }
        return (*base_val) * multiplier;
    }

    auto parseIntSegments(std::string_view text, IntBounds bounds)
        -> std::optional<std::vector<std::pair<std::int32_t, std::int32_t>>>
    {
        const auto cleaned = trim(text);
        if (cleaned.empty())
        {
            return std::nullopt;
        }

        std::vector<std::pair<std::int32_t, std::int32_t>> segments;
        std::size_t cursor = 0;
        while (cursor < cleaned.size())
        {
            const auto comma_pos = cleaned.find(',', cursor);
            const auto token = trim(cleaned.substr(cursor, comma_pos == std::string_view::npos
                                                               ? std::string_view::npos
                                                               : comma_pos - cursor));
            if (token.empty())
            {
                return std::nullopt;
            }

            const auto dash_pos = token.find('-');
            std::optional<std::int64_t> first_num;
            std::optional<std::int64_t> second_num;
            if (dash_pos == std::string_view::npos)
            {
                first_num = parseInt64(token);
                second_num = first_num;
            }
            else
            {
                first_num = parseInt64(token.substr(0, dash_pos));
                second_num = parseInt64(token.substr(dash_pos + 1));
            }

            if (!first_num.has_value() || !second_num.has_value())
            {
                return std::nullopt;
            }
            if (*first_num > *second_num || *first_num < bounds.min_ || *second_num > bounds.max_)
            {
                return std::nullopt;
            }
            segments.emplace_back(static_cast<std::int32_t>(*first_num),
                                  static_cast<std::int32_t>(*second_num));

            if (comma_pos == std::string_view::npos)
            {
                break;
            }
            cursor = comma_pos + 1;
        }

        std::ranges::sort(segments);
        std::vector<std::pair<std::int32_t, std::int32_t>> merged;
        merged.reserve(segments.size());
        for (const auto& seg : segments)
        {
            if (!merged.empty() && seg.first <= merged.back().second + 1)
            {
                merged.back().second = std::max(merged.back().second, seg.second);
            }
            else
            {
                merged.push_back(seg);
            }
        }
        return merged;
    }

    auto damerauLevenshtein(std::string_view source, std::string_view target) -> int
    {
        constexpr int swap_cost = 0;
        constexpr int sub_cost = 2;
        constexpr int add_cost = 1;
        constexpr int del_cost = 3;

        const std::size_t src_len = source.size();
        const std::size_t tgt_len = target.size();
        std::vector<int> prev2(tgt_len + 1, 0);
        std::vector<int> prev1(tgt_len + 1, 0);
        std::vector<int> curr(tgt_len + 1, 0);

        for (std::size_t col = 0; col <= tgt_len; ++col)
        {
            prev1.at(col) = static_cast<int>(col) * add_cost;
        }

        for (std::size_t row = 1; row <= src_len; ++row)
        {
            curr.at(0) = static_cast<int>(row) * del_cost;
            for (std::size_t col = 1; col <= tgt_len; ++col)
            {
                const int match_delta = (source.at(row - 1) == target.at(col - 1)) ? 0 : sub_cost;
                int best = prev1.at(col - 1) + match_delta;
                if (row >= 2 && col >= 2 && source.at(row - 1) != target.at(col - 1) &&
                    source.at(row - 2) == target.at(col - 1) &&
                    source.at(row - 1) == target.at(col - 2))
                {
                    best = std::min(best, prev2.at(col - 2) + swap_cost);
                }
                best =
                    std::min(best, std::min(prev1.at(col) + del_cost, curr.at(col - 1) + add_cost));
                curr.at(col) = best;
            }
            prev2 = prev1;
            prev1 = curr;
        }
        return prev1.at(tgt_len);
    }
} // namespace aria2_next::util
