#pragma once

#include <filesystem>
#include <string_view>

namespace aria2_next::util
{
    [[nodiscard]] inline auto pathFromUtf8(std::string_view utf8) -> std::filesystem::path
    {
        return std::filesystem::path(
            std::u8string_view(reinterpret_cast<const char8_t*>(utf8.data()), utf8.size()));
    }
} // namespace aria2_next::util
