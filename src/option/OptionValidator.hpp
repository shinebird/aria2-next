#pragma once

#include "option/OptionSpec.hpp"
#include "option/OptionStore.hpp"

#include <optional>
#include <string>
#include <string_view>

namespace aria2_next::option
{
    // Validates raw_value according to spec and stores the normalized value(s) into store.
    // Returns std::nullopt on success, or a human-readable error message on failure.
    [[nodiscard]] auto validateAndStoreOption(const OptionSpec& spec, std::string_view raw_value,
                                              OptionStore& store) -> std::optional<std::string>;

    [[nodiscard]] auto formatPossibleValues(const OptionSpec& spec) -> std::string;
} // namespace aria2_next::option
