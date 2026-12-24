#include "pal/Platform.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <signal.h>
#include <sys/types.h>

namespace aria2_next::pal
{
    auto initializeConsole() noexcept -> void {}

    auto collectUtf8Arguments(int argc, char** argv) -> std::vector<std::string>
    {
        std::vector<std::string> result;
        if (argc > 0 && argv != nullptr)
        {
            const std::span<char*> narrow_args(argv, static_cast<std::size_t>(argc));
            result.reserve(narrow_args.size());
            for (const char* arg_ptr : narrow_args)
            {
                result.emplace_back(arg_ptr != nullptr ? arg_ptr : "");
            }
        }
        return result;
    }

    auto maskSensitiveArgv(int argc, char** argv, std::size_t index, bool after_equals) noexcept
        -> void
    {
        if (argc <= 0 || argv == nullptr)
        {
            return;
        }
        const std::span<char*> narrow_args(argv, static_cast<std::size_t>(argc));
        if (index >= narrow_args.size() || narrow_args[index] == nullptr)
        {
            return;
        }
        char* target = narrow_args[index];
        if (after_equals)
        {
            char* eq_ptr = std::strchr(target, '=');
            if (eq_ptr == nullptr)
            {
                return;
            }
            target = eq_ptr + 1; // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        }
        const std::size_t len = std::strlen(target);
        std::memset(target, '*', len);
    }

    auto getEnvUtf8(std::string_view name) -> std::optional<std::string>
    {
        if (name.empty())
        {
            return std::nullopt;
        }
        const std::string key(name);
        const char* val = std::getenv(key.c_str()); // NOLINT(concurrency-mt-unsafe)
        if (val == nullptr)
        {
            return std::nullopt;
        }
        return std::string(val);
    }

    auto currentWorkingDir() -> std::string
    {
        std::error_code ec;
        const auto cwd = std::filesystem::current_path(ec);
        if (ec)
        {
            return ".";
        }
        return cwd.string();
    }

    auto userHomeDir() -> std::string
    {
        if (const auto home = getEnvUtf8("HOME"); home.has_value() && !home->empty())
        {
            return *home;
        }
        return currentWorkingDir();
    }

    auto defaultConfigFilePath() -> std::string
    {
        std::error_code ec;
        if (const auto xdg = getEnvUtf8("XDG_CONFIG_HOME"); xdg.has_value() && !xdg->empty())
        {
            const auto modern = std::filesystem::path(*xdg) / "aria2-next" / "aria2-next.conf";
            if (std::filesystem::is_regular_file(modern, ec))
            {
                return modern.string();
            }
            const auto xdg_aria2 = std::filesystem::path(*xdg) / "aria2" / "aria2.conf";
            if (std::filesystem::is_regular_file(xdg_aria2, ec))
            {
                return xdg_aria2.string();
            }
        }
        return (std::filesystem::path(userHomeDir()) / ".aria2" / "aria2.conf").string();
    }

    auto defaultResumeDbPath() -> std::string
    {
        if (const auto xdg_state = getEnvUtf8("XDG_STATE_HOME");
            xdg_state.has_value() && !xdg_state->empty())
        {
            return (std::filesystem::path(*xdg_state) / "aria2-next" / "resume.db").string();
        }
        return (std::filesystem::path(userHomeDir()) / ".local" / "state" / "aria2-next" /
                "resume.db")
            .string();
    }

    auto defaultNetrcPath() -> std::string
    {
        return (std::filesystem::path(userHomeDir()) / ".netrc").string();
    }

    auto defaultDhtFilePath(bool ipv6) -> std::string
    {
        const char* filename = ipv6 ? "dht6.dat" : "dht.dat";
        if (const auto xdg_cache = getEnvUtf8("XDG_CACHE_HOME");
            xdg_cache.has_value() && !xdg_cache->empty())
        {
            return (std::filesystem::path(*xdg_cache) / "aria2-next" / filename).string();
        }
        return (std::filesystem::path(userHomeDir()) / ".aria2" / filename).string();
    }

    auto expandHomePlaceholder(std::string_view raw_path) -> std::string
    {
        constexpr std::string_view placeholder = "${HOME}";
        std::string out(raw_path);
        const auto pos = out.find(placeholder);
        if (pos != std::string::npos)
        {
            const auto home = userHomeDir();
            out.replace(pos, placeholder.size(), home);
        }
        return out;
    }

    auto isProcessAlive(std::uint64_t pid) noexcept -> bool
    {
        if (pid == 0U || pid > static_cast<std::uint64_t>(std::numeric_limits<pid_t>::max()))
        {
            return false;
        }
        if (::kill(static_cast<pid_t>(pid), 0) == 0)
        {
            return true;
        }
        return errno == EPERM;
    }
} // namespace aria2_next::pal
