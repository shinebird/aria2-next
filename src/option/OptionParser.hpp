#pragma once

#include "core/ExitCode.hpp"
#include "option/OptionStore.hpp"

#include <cstdint>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aria2_next::option
{
    enum class ImmediateAction : std::uint8_t
    {
        none,
        printed_version,
        printed_help,
    };

    struct RawArgvView
    {
            int argc_ = 0;
            char** argv_ = nullptr;
    };

    struct ProcessOutcome
    {
            core::ExitCode exit_code_ = core::ExitCode::finished;
            ImmediateAction action_ = ImmediateAction::none;
            OptionStore options_;
            std::vector<std::string> positional_uris_;
            std::string error_message_;
    };

    [[nodiscard]] auto processCommandLine(std::span<std::string> utf8_args, bool standalone = true,
                                          std::ostream& out_stream = std::cout,
                                          RawArgvView raw_argv = {}) -> ProcessOutcome;

    // Parses key=value lines (aria2.conf or indented -i option blocks).
    // Unknown options emit a warning and are skipped; invalid values for known options return an
    // error.
    [[nodiscard]] auto parseKeyValueStream(std::string_view content, OptionStore& target,
                                           std::uint16_t required_perm_mask = 0U)
        -> std::optional<std::string>;

    // Merges key=value updates into an existing config file while preserving UTF-8 BOM, comments,
    // blank lines, and untouched keys. Duplicate keys update the last matching line; missing keys
    // are appended. Throws std::invalid_argument if a key is empty or any key/value contains CR/LF.
    [[nodiscard]] auto
    mergeConfigFileUpdates(std::string_view existing,
                           std::span<const std::pair<std::string, std::string>> updates)
        -> std::string;

    auto renderVersion(std::ostream& out_stream) -> void;
    auto renderHelp(std::string_view keyword, std::ostream& out_stream) -> void;
} // namespace aria2_next::option
