#include "util/Log.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <ctime>
#include <memory>
#include <mutex>
#include <source_location>
#include <string>
#include <string_view>
#include <vector>

#include <spdlog/common.h>
#include <spdlog/details/log_msg.h>
#include <spdlog/logger.h>
#include <spdlog/pattern_formatter.h>
#include <spdlog/sinks/basic_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/sinks/stdout_sinks.h>
#include <spdlog/spdlog.h>

namespace aria2_next::log
{
    namespace
    {
        constexpr std::uint8_t disabled_threshold = 0xFFU;

        std::atomic<std::uint8_t> min_enabled_level{static_cast<std::uint8_t>(Level::notice)};
        std::mutex logger_mutex;
        std::shared_ptr<spdlog::logger> active_logger;

        constexpr auto toSpdlogLevel(Level level) noexcept -> spdlog::level::level_enum
        {
            switch (level)
            {
            case Level::debug:
                return spdlog::level::trace;
            case Level::info:
                return spdlog::level::debug;
            case Level::notice:
                return spdlog::level::info;
            case Level::warn:
                return spdlog::level::warn;
            case Level::error:
                return spdlog::level::err;
            }
            return spdlog::level::info;
        }

        constexpr auto fromSpdlogLevel(spdlog::level::level_enum level) noexcept -> std::string_view
        {
            switch (level)
            {
            case spdlog::level::trace:
                return "DEBUG";
            case spdlog::level::debug:
                return "INFO";
            case spdlog::level::info:
                return "NOTICE";
            case spdlog::level::warn:
                return "WARN";
            case spdlog::level::err:
            case spdlog::level::critical:
                return "ERROR";
            case spdlog::level::off:
            case spdlog::level::n_levels:
                break;
            }
            return "NOTICE";
        }

        class Aria2LevelFlag final : public spdlog::custom_flag_formatter
        {
            public:
                auto format(const spdlog::details::log_msg& msg, const std::tm& /*tm_time*/,
                            spdlog::memory_buf_t& dest) -> void override
                {
                    const auto label = fromSpdlogLevel(msg.level);
                    dest.append(
                        label.data(),
                        label.data() +
                            label
                                .size()); // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                }

                [[nodiscard]] auto clone() const -> std::unique_ptr<custom_flag_formatter> override
                {
                    return std::make_unique<Aria2LevelFlag>();
                }
        };

        auto makeAria2Formatter(bool with_color) -> std::unique_ptr<spdlog::pattern_formatter>
        {
            auto formatter = std::make_unique<spdlog::pattern_formatter>();
            formatter->add_flag<Aria2LevelFlag>('*');
            if (with_color)
            {
                formatter->set_pattern("%Y-%m-%d %H:%M:%S.%f [%^%*%$] [%s:%#] %v");
            }
            else
            {
                formatter->set_pattern("%Y-%m-%d %H:%M:%S.%f [%*] [%s:%#] %v");
            }
            return formatter;
        }
    } // namespace

    auto parseLevel(std::string_view text) noexcept -> Level
    {
        if (util::iequalsAscii(text, "debug"))
        {
            return Level::debug;
        }
        if (util::iequalsAscii(text, "info"))
        {
            return Level::info;
        }
        if (util::iequalsAscii(text, "notice"))
        {
            return Level::notice;
        }
        if (util::iequalsAscii(text, "warn"))
        {
            return Level::warn;
        }
        if (util::iequalsAscii(text, "error"))
        {
            return Level::error;
        }
        return Level::notice;
    }

    auto initialize(const LogConfig& config) -> void
    {
        std::vector<spdlog::sink_ptr> sinks;
        std::uint8_t effective_min = disabled_threshold;

        if (!config.quiet_)
        {
            spdlog::sink_ptr console_sink;
            if (config.use_color_)
            {
                if (config.console_to_stderr_)
                {
                    console_sink = std::make_shared<spdlog::sinks::stderr_color_sink_mt>();
                }
                else
                {
                    console_sink = std::make_shared<spdlog::sinks::stdout_color_sink_mt>();
                }
            }
            else
            {
                if (config.console_to_stderr_)
                {
                    console_sink = std::make_shared<spdlog::sinks::stderr_sink_mt>();
                }
                else
                {
                    console_sink = std::make_shared<spdlog::sinks::stdout_sink_mt>();
                }
            }
            console_sink->set_level(toSpdlogLevel(config.console_level_));
            console_sink->set_formatter(makeAria2Formatter(config.use_color_));
            sinks.push_back(std::move(console_sink));
            effective_min =
                std::min(effective_min, static_cast<std::uint8_t>(config.console_level_));
        }

        if (!config.log_file_.empty())
        {
            spdlog::sink_ptr file_sink;
            if (config.log_file_ == "-")
            {
                if (config.console_to_stderr_)
                {
                    file_sink = std::make_shared<spdlog::sinks::stderr_sink_mt>();
                }
                else
                {
                    file_sink = std::make_shared<spdlog::sinks::stdout_sink_mt>();
                }
            }
            else
            {
                file_sink = std::make_shared<spdlog::sinks::basic_file_sink_mt>(
                    std::string(config.log_file_), /*truncate=*/false);
            }
            file_sink->set_level(toSpdlogLevel(config.file_level_));
            file_sink->set_formatter(makeAria2Formatter(/*with_color=*/false));
            sinks.push_back(std::move(file_sink));
            effective_min = std::min(effective_min, static_cast<std::uint8_t>(config.file_level_));
        }

        auto logger = std::make_shared<spdlog::logger>("aria2_next", sinks.begin(), sinks.end());
        logger->set_level(spdlog::level::trace);
        logger->flush_on(spdlog::level::warn);

        {
            const std::scoped_lock guard(logger_mutex);
            active_logger = std::move(logger);
        }
        min_enabled_level.store(effective_min, std::memory_order_release);
    }

    auto shutdown() noexcept -> void
    {
        min_enabled_level.store(disabled_threshold, std::memory_order_release);
        const std::scoped_lock guard(logger_mutex);
        if (active_logger)
        {
            active_logger->flush();
            active_logger.reset();
        }
    }

    auto shouldLog(Level level) noexcept -> bool
    {
        return static_cast<std::uint8_t>(level) >=
               min_enabled_level.load(std::memory_order_acquire);
    }

    auto writeRaw(Level level, std::source_location loc, std::string_view message) -> void
    {
        std::shared_ptr<spdlog::logger> logger_copy;
        {
            const std::scoped_lock guard(logger_mutex);
            logger_copy = active_logger;
        }
        if (!logger_copy)
        {
            return;
        }
        const spdlog::source_loc spd_loc{loc.file_name(), static_cast<int>(loc.line()),
                                         loc.function_name()};
        logger_copy->log(spd_loc, toSpdlogLevel(level), message);
    }
} // namespace aria2_next::log
