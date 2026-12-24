#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace aria2_next::option
{
    [[nodiscard]] auto expandParameterizedUri(std::string_view input,
                                              std::size_t max_results = 65536U)
        -> std::vector<std::string>;

    [[nodiscard]] auto expandParameterizedUris(const std::vector<std::string>& inputs,
                                               std::size_t max_results = 65536U)
        -> std::vector<std::string>;
} // namespace aria2_next::option
