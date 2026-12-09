#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aria2_next::util
{
    struct IntBounds
    {
            std::int32_t min_ = 0;
            std::int32_t max_ = 0;
    };

    [[nodiscard]] auto trim(std::string_view text) noexcept -> std::string_view;
    [[nodiscard]] auto trimLeft(std::string_view text) noexcept -> std::string_view;
    [[nodiscard]] auto trimRight(std::string_view text) noexcept -> std::string_view;

    [[nodiscard]] auto toLowerAscii(std::string_view text) -> std::string;
    [[nodiscard]] auto iequalsAscii(std::string_view lhs, std::string_view rhs) noexcept -> bool;
    [[nodiscard]] auto isValidHex(std::string_view text) noexcept -> bool;

    [[nodiscard]] auto parseInt64(std::string_view text) noexcept -> std::optional<std::int64_t>;
    [[nodiscard]] auto parseDouble(std::string_view text) noexcept -> std::optional<double>;
    [[nodiscard]] auto parseUnitNumber(std::string_view text) noexcept
        -> std::optional<std::int64_t>;

    [[nodiscard]] auto parseIntSegments(std::string_view text, IntBounds bounds)
        -> std::optional<std::vector<std::pair<std::int32_t, std::int32_t>>>;

    [[nodiscard]] auto damerauLevenshtein(std::string_view source, std::string_view target) -> int;
} // namespace aria2_next::util
