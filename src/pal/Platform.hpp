#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace aria2_next::pal
{
    auto initializeConsole() noexcept -> void;

    [[nodiscard]] auto collectUtf8Arguments(int argc, char** argv) -> std::vector<std::string>;
    auto maskSensitiveArgv(int argc, char** argv, std::size_t index, bool after_equals) noexcept
        -> void;

    [[nodiscard]] auto getEnvUtf8(std::string_view name) -> std::optional<std::string>;

    [[nodiscard]] auto currentWorkingDir() -> std::string;
    [[nodiscard]] auto userHomeDir() -> std::string;
    [[nodiscard]] auto defaultConfigFilePath() -> std::string;
    [[nodiscard]] auto defaultResumeDbPath() -> std::string;
    [[nodiscard]] auto defaultNetrcPath() -> std::string;
    [[nodiscard]] auto defaultDhtFilePath(bool ipv6) -> std::string;
    [[nodiscard]] auto expandHomePlaceholder(std::string_view raw_path) -> std::string;
    [[nodiscard]] auto isProcessAlive(std::uint64_t pid) noexcept -> bool;
} // namespace aria2_next::pal
