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
    [[nodiscard]] auto modernConfigFilePath() -> std::string;
    [[nodiscard]] auto defaultResumeDbPath() -> std::string;
    [[nodiscard]] auto defaultNetrcPath() -> std::string;
    [[nodiscard]] auto defaultDhtFilePath(bool ipv6) -> std::string;
    [[nodiscard]] auto expandHomePlaceholder(std::string_view raw_path) -> std::string;
    struct SocketPressureSnapshot
    {
            std::uint64_t nonpaged_used_bytes_{};
            std::uint64_t nonpaged_limit_bytes_{}; // Windows registry NonPagedPoolSize (0 if unset)
            std::uint64_t avail_phys_bytes_{};
            std::uint64_t total_phys_bytes_{};
            std::uint64_t time_wait_count_{};    // TCPv4+v6 TIME_WAIT / Linux sockstat tw
            std::uint64_t tcp_attempt_fails_{};  // Monotonic total; monitor computes window delta
            std::uint64_t tcp_mem_used_bytes_{}; // Linux tcp_mem
            std::uint64_t tcp_mem_high_bytes_{}; // Linux tcp_mem high
            bool supported_{false};
    };

    [[nodiscard]] auto isProcessAlive(std::uint64_t pid) noexcept -> bool;
    [[nodiscard]] auto querySocketPressureSnapshot() noexcept -> SocketPressureSnapshot;
} // namespace aria2_next::pal
