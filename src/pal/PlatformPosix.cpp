#include "pal/Platform.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <signal.h>
#include <sys/types.h>
#include <unistd.h>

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

    auto modernConfigFilePath() -> std::string
    {
        if (const auto xdg = getEnvUtf8("XDG_CONFIG_HOME"); xdg.has_value() && !xdg->empty())
        {
            return (std::filesystem::path(*xdg) / "aria2-next" / "aria2-next.conf").string();
        }
        return (std::filesystem::path(userHomeDir()) / ".config" / "aria2-next" / "aria2-next.conf")
            .string();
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

    auto querySocketPressureSnapshot() noexcept -> SocketPressureSnapshot
    {
        SocketPressureSnapshot snap;
#if defined(__linux__)
        try
        {
            const long raw_page = ::sysconf(_SC_PAGESIZE);
            const std::uint64_t page_size =
                raw_page > 0 ? static_cast<std::uint64_t>(raw_page) : 4096U;
            snap.supported_ = true;

            if (std::ifstream sockstat("/proc/net/sockstat"); sockstat.is_open())
            {
                std::string line;
                while (std::getline(sockstat, line))
                {
                    if (line.starts_with("TCP:"))
                    {
                        std::istringstream iss(line);
                        std::string token;
                        std::uint64_t value = 0;
                        while (iss >> token)
                        {
                            if (token == "tw" && (iss >> value))
                            {
                                snap.time_wait_count_ += value;
                            }
                            else if (token == "mem" && (iss >> value))
                            {
                                snap.tcp_mem_used_bytes_ = value * page_size;
                            }
                        }
                        break;
                    }
                }
            }

            if (std::ifstream tcp_mem("/proc/sys/net/ipv4/tcp_mem"); tcp_mem.is_open())
            {
                std::uint64_t low = 0;
                std::uint64_t pressure = 0;
                std::uint64_t high = 0;
                if (tcp_mem >> low >> pressure >> high)
                {
                    snap.tcp_mem_high_bytes_ = high * page_size;
                }
            }

            if (std::ifstream meminfo("/proc/meminfo"); meminfo.is_open())
            {
                std::string key;
                std::uint64_t kb = 0;
                std::string unit;
                while (meminfo >> key >> kb >> unit)
                {
                    if (key == "MemTotal:")
                    {
                        snap.total_phys_bytes_ = kb * 1024U;
                    }
                    else if (key == "MemAvailable:")
                    {
                        snap.avail_phys_bytes_ = kb * 1024U;
                    }
                }
            }

            if (std::ifstream snmp("/proc/net/snmp"); snmp.is_open())
            {
                std::string header;
                std::string values;
                while (std::getline(snmp, header) && std::getline(snmp, values))
                {
                    if (header.starts_with("Tcp:") && values.starts_with("Tcp:"))
                    {
                        std::istringstream hss(header);
                        std::istringstream vss(values);
                        std::string htok;
                        std::string vtok;
                        while (hss >> htok && vss >> vtok)
                        {
                            if (htok == "AttemptFails")
                            {
                                snap.tcp_attempt_fails_ = std::strtoull(vtok.c_str(), nullptr, 10);
                                break;
                            }
                        }
                        break;
                    }
                }
            }
        }
        catch (...)
        {
        }
#endif
        return snap;
    }
} // namespace aria2_next::pal
