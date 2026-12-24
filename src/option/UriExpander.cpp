#include "option/UriExpander.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace aria2_next::option
{
    namespace
    {
        constexpr std::uint32_t max_loop_value = std::numeric_limits<std::uint16_t>::max();

        auto isAllDigits(std::string_view s) noexcept -> bool
        {
            if (s.empty())
            {
                return false;
            }
            for (const char ch : s)
            {
                if (ch < '0' || ch > '9')
                {
                    return false;
                }
            }
            return true;
        }

        auto isAllCase(std::string_view s, char lo, char hi) noexcept -> bool
        {
            if (s.empty())
            {
                return false;
            }
            for (const char ch : s)
            {
                if (ch < lo || ch > hi)
                {
                    return false;
                }
            }
            return true;
        }

        auto parseBoundedUint(std::string_view s, std::uint32_t& out) noexcept -> bool
        {
            if (!isAllDigits(s))
            {
                return false;
            }
            std::uint64_t val = 0U;
            for (const char ch : s)
            {
                val = val * 10U + static_cast<std::uint64_t>(ch - '0');
                if (val > max_loop_value)
                {
                    return false;
                }
            }
            out = static_cast<std::uint32_t>(val);
            return true;
        }

        auto fromBase26(std::string_view s, char zero, std::uint32_t& out) noexcept -> bool
        {
            std::uint64_t val = 0U;
            for (const char ch : s)
            {
                val = val * 26U + static_cast<std::uint64_t>(ch - zero);
                if (val > max_loop_value)
                {
                    return false;
                }
            }
            out = static_cast<std::uint32_t>(val);
            return true;
        }

        auto toBase26(std::uint32_t n, char zero, std::size_t width) -> std::string
        {
            std::string res;
            if (n == 0U && width == 0U)
            {
                width = 1U;
            }
            while (n > 0U)
            {
                res.push_back(static_cast<char>(zero + static_cast<char>(n % 26U)));
                n /= 26U;
            }
            if (width > res.size())
            {
                res.append(width - res.size(), zero);
            }
            std::reverse(res.begin(), res.end());
            return res;
        }

        auto formatDecimal(std::uint32_t value, std::size_t width) -> std::string
        {
            auto s = std::to_string(value);
            if (width > s.size())
            {
                s.insert(0U, width - s.size(), '0');
            }
            return s;
        }

        auto checkProductLimit(std::size_t current, std::size_t factor, std::size_t max_results)
            -> void
        {
            if (factor > 0U && current > max_results / factor)
            {
                throw std::invalid_argument("Parameterized URI expansion exceeds limit");
            }
        }

        auto appendLiteral(std::vector<std::string>& res, std::string_view text) -> void
        {
            for (auto& item : res)
            {
                item.append(text);
            }
        }

        auto multiply(std::vector<std::string>& res, const std::vector<std::string>& values,
                      std::size_t max_results) -> void
        {
            checkProductLimit(res.size(), values.size(), max_results);
            std::vector<std::string> next;
            next.reserve(res.size() * values.size());
            for (const auto& prefix : res)
            {
                for (const auto& suffix : values)
                {
                    next.push_back(prefix);
                    next.back().append(suffix);
                }
            }
            res.swap(next);
        }

        auto tryExpandChoice(std::string_view input, std::size_t open_pos,
                             std::vector<std::string>& res, std::size_t max_results,
                             std::size_t& next_pos) -> bool
        {
            const auto close_pos = input.find('}', open_pos + 1U);
            if (close_pos == std::string_view::npos)
            {
                return false;
            }
            const auto inner = input.substr(open_pos + 1U, close_pos - open_pos - 1U);
            std::vector<std::string> choices;
            std::size_t pos = 0U;
            for (;;)
            {
                const auto comma = inner.find(',', pos);
                if (comma == std::string_view::npos)
                {
                    choices.emplace_back(inner.substr(pos));
                    break;
                }
                choices.emplace_back(inner.substr(pos, comma - pos));
                pos = comma + 1U;
            }
            multiply(res, choices, max_results);
            next_pos = close_pos + 1U;
            return true;
        }

        auto tryExpandLoop(std::string_view input, std::size_t open_pos,
                           std::vector<std::string>& res, std::size_t max_results,
                           std::size_t& next_pos) -> bool
        {
            const auto close_pos = input.find(']', open_pos + 1U);
            if (close_pos == std::string_view::npos)
            {
                return false;
            }
            const auto inner = input.substr(open_pos + 1U, close_pos - open_pos - 1U);
            const auto colon = inner.find(':');
            std::uint32_t step = 1U;
            if (colon != std::string_view::npos)
            {
                if (!parseBoundedUint(inner.substr(colon + 1U), step) || step == 0U)
                {
                    return false;
                }
            }
            const auto range_part =
                colon == std::string_view::npos ? inner : inner.substr(0U, colon);
            const auto minus = range_part.find('-');
            if (minus == std::string_view::npos)
            {
                return false;
            }
            const auto start_str = range_part.substr(0U, minus);
            const auto end_str = range_part.substr(minus + 1U);
            std::vector<std::string> values;

            if (isAllDigits(start_str) && isAllDigits(end_str))
            {
                std::uint32_t start = 0U;
                std::uint32_t end = 0U;
                if (!parseBoundedUint(start_str, start) || !parseBoundedUint(end_str, end))
                {
                    return false;
                }
                const std::size_t width =
                    (start_str.size() == end_str.size()) ? start_str.size() : 0U;
                if (start <= end)
                {
                    const std::size_t count = static_cast<std::size_t>((end - start) / step) + 1U;
                    checkProductLimit(res.size(), count, max_results);
                    values.reserve(count);
                    for (std::uint32_t v = start; v <= end; v += step)
                    {
                        values.push_back(formatDecimal(v, width));
                    }
                }
                else
                {
                    const std::size_t count = static_cast<std::size_t>((start - end) / step) + 1U;
                    checkProductLimit(res.size(), count, max_results);
                    values.reserve(count);
                    for (std::uint32_t v = start;; v -= step)
                    {
                        values.push_back(formatDecimal(v, width));
                        if (v - end < step)
                        {
                            break;
                        }
                    }
                }
            }
            else if ((isAllCase(start_str, 'a', 'z') && isAllCase(end_str, 'a', 'z')) ||
                     (isAllCase(start_str, 'A', 'Z') && isAllCase(end_str, 'A', 'Z')))
            {
                const char zero =
                    (start_str.front() >= 'a' && start_str.front() <= 'z') ? 'a' : 'A';
                std::uint32_t start = 0U;
                std::uint32_t end = 0U;
                if (!fromBase26(start_str, zero, start) || !fromBase26(end_str, zero, end))
                {
                    return false;
                }
                const std::size_t width =
                    (start_str.size() == end_str.size()) ? start_str.size() : 0U;
                if (start <= end)
                {
                    const std::size_t count = static_cast<std::size_t>((end - start) / step) + 1U;
                    checkProductLimit(res.size(), count, max_results);
                    values.reserve(count);
                    for (std::uint32_t v = start; v <= end; v += step)
                    {
                        values.push_back(toBase26(v, zero, width));
                    }
                }
                else
                {
                    const std::size_t count = static_cast<std::size_t>((start - end) / step) + 1U;
                    checkProductLimit(res.size(), count, max_results);
                    values.reserve(count);
                    for (std::uint32_t v = start;; v -= step)
                    {
                        values.push_back(toBase26(v, zero, width));
                        if (v - end < step)
                        {
                            break;
                        }
                    }
                }
            }
            else
            {
                return false;
            }

            multiply(res, values, max_results);
            next_pos = close_pos + 1U;
            return true;
        }
    } // namespace

    auto expandParameterizedUri(std::string_view input, std::size_t max_results)
        -> std::vector<std::string>
    {
        if (input.empty() || max_results == 0U)
        {
            return {};
        }
        std::vector<std::string> res;
        res.emplace_back();
        std::size_t pos = 0U;
        while (pos < input.size())
        {
            const auto next_special = input.find_first_of("{[", pos);
            if (next_special == std::string_view::npos)
            {
                appendLiteral(res, input.substr(pos));
                break;
            }
            if (next_special > pos)
            {
                appendLiteral(res, input.substr(pos, next_special - pos));
            }
            std::size_t after = next_special + 1U;
            const bool expanded =
                (input[next_special] == '{')
                    ? tryExpandChoice(input, next_special, res, max_results, after)
                    : tryExpandLoop(input, next_special, res, max_results, after);
            if (!expanded)
            {
                appendLiteral(res, input.substr(next_special, 1U));
                pos = next_special + 1U;
            }
            else
            {
                pos = after;
            }
        }
        return res;
    }

    auto expandParameterizedUris(const std::vector<std::string>& inputs, std::size_t max_results)
        -> std::vector<std::string>
    {
        std::vector<std::string> out;
        for (const auto& uri : inputs)
        {
            const std::size_t remaining =
                out.size() >= max_results ? 0U : (max_results - out.size());
            if (remaining == 0U)
            {
                throw std::invalid_argument("Parameterized URI expansion exceeds limit");
            }
            auto expanded = expandParameterizedUri(uri, remaining);
            out.reserve(out.size() + expanded.size());
            for (auto& item : expanded)
            {
                out.push_back(std::move(item));
            }
        }
        return out;
    }
} // namespace aria2_next::option
