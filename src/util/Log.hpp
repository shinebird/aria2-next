#pragma once

#include "util/Compiler.hpp"

#include <cstdint>
#include <format>
#include <source_location>
#include <string_view>

namespace aria2_next::log
{
    enum class Level : std::uint8_t
    {
        debug = 0,
        info = 1,
        notice = 2,
        warn = 3,
        error = 4,
    };

    struct LogConfig
    {
            std::string_view log_file_;
            Level file_level_ = Level::debug;
            Level console_level_ = Level::notice;
            bool use_color_ = true;
            bool quiet_ = false;
            bool console_to_stderr_ = false;
    };

    auto parseLevel(std::string_view text) noexcept -> Level;
    auto initialize(const LogConfig& config) -> void;
    auto shutdown() noexcept -> void;
    [[nodiscard]] auto shouldLog(Level level) noexcept -> bool;
    auto writeRaw(Level level, std::source_location loc, std::string_view message) -> void;

    template <typename... FormatArgs>
    NO_INLINE auto writeFormatted(Level level, std::source_location loc,
                                  std::format_string<FormatArgs...> fmt, FormatArgs&&... args)
        -> void
    {
        const auto formatted = std::format(fmt, std::forward<FormatArgs>(args)...);
        writeRaw(level, loc, formatted);
    }
} // namespace aria2_next::log

#define A2_LOG(lvl, ...)                                                                           \
    do                                                                                             \
    {                                                                                              \
        if (::aria2_next::log::shouldLog(lvl))                                                     \
        {                                                                                          \
            const auto call_loc = ::std::source_location::current();                               \
            [&]() NO_INLINE { ::aria2_next::log::writeFormatted(lvl, call_loc, __VA_ARGS__); }();  \
        }                                                                                          \
    }                                                                                              \
    while (false)

#define A2_LOG_DEBUG(...) A2_LOG(::aria2_next::log::Level::debug, __VA_ARGS__)
#define A2_LOG_INFO(...) A2_LOG(::aria2_next::log::Level::info, __VA_ARGS__)
#define A2_LOG_NOTICE(...) A2_LOG(::aria2_next::log::Level::notice, __VA_ARGS__)
#define A2_LOG_WARN(...) A2_LOG(::aria2_next::log::Level::warn, __VA_ARGS__)
#define A2_LOG_ERROR(...) A2_LOG(::aria2_next::log::Level::error, __VA_ARGS__)
