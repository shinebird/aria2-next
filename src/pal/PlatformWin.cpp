#include "pal/Platform.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#include <windows.h>

#include <shellapi.h>

namespace aria2_next::pal
{
    namespace
    {
        auto wideToUtf8(std::wstring_view wide_str) -> std::string
        {
            if (wide_str.empty())
            {
                return {};
            }
            const int needed =
                WideCharToMultiByte(CP_UTF8, 0, wide_str.data(), static_cast<int>(wide_str.size()),
                                    nullptr, 0, nullptr, nullptr);
            if (needed <= 0)
            {
                return {};
            }
            std::string utf8(static_cast<std::size_t>(needed), '\0');
            WideCharToMultiByte(CP_UTF8, 0, wide_str.data(), static_cast<int>(wide_str.size()),
                                utf8.data(), needed, nullptr, nullptr);
            return utf8;
        }

        auto utf8ToWide(std::string_view utf8_str) -> std::wstring
        {
            if (utf8_str.empty())
            {
                return {};
            }
            const int needed = MultiByteToWideChar(CP_UTF8, 0, utf8_str.data(),
                                                   static_cast<int>(utf8_str.size()), nullptr, 0);
            if (needed <= 0)
            {
                return {};
            }
            std::wstring wide(static_cast<std::size_t>(needed), L'\0');
            MultiByteToWideChar(CP_UTF8, 0, utf8_str.data(), static_cast<int>(utf8_str.size()),
                                wide.data(), needed);
            return wide;
        }

        auto enableVtOnHandle(DWORD std_handle_id) noexcept -> void
        {
            HANDLE console_handle = GetStdHandle(std_handle_id);
            if (console_handle == INVALID_HANDLE_VALUE || console_handle == nullptr)
            {
                return;
            }
            DWORD mode = 0;
            if (GetConsoleMode(console_handle, &mode) != 0)
            {
                SetConsoleMode(console_handle,
                               mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING | ENABLE_PROCESSED_OUTPUT);
            }
        }

        auto pathToUtf8(const std::filesystem::path& fs_path) -> std::string
        {
            const auto u8_str = fs_path.u8string();
            return {reinterpret_cast<const char*>(u8_str.data()),
                    u8_str.size()}; // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
        }
    } // namespace

    auto initializeConsole() noexcept -> void
    {
        SetConsoleOutputCP(CP_UTF8);
        SetConsoleCP(CP_UTF8);
        enableVtOnHandle(STD_OUTPUT_HANDLE);
        enableVtOnHandle(STD_ERROR_HANDLE);
    }

    auto collectUtf8Arguments(int argc, char** argv) -> std::vector<std::string>
    {
        int wide_argc = 0;
        LPWSTR* wide_argv = CommandLineToArgvW(GetCommandLineW(), &wide_argc);
        if (wide_argv != nullptr && wide_argc > 0)
        {
            std::vector<std::string> result;
            result.reserve(static_cast<std::size_t>(wide_argc));
            const std::span<LPWSTR> wide_args(wide_argv, static_cast<std::size_t>(wide_argc));
            for (LPWSTR arg_ptr : wide_args)
            {
                result.push_back(wideToUtf8(arg_ptr != nullptr ? std::wstring_view(arg_ptr) : L""));
            }
            LocalFree(wide_argv);
            return result;
        }

        std::vector<std::string> fallback;
        if (argc > 0 && argv != nullptr)
        {
            const std::span<char*> narrow_args(argv, static_cast<std::size_t>(argc));
            fallback.reserve(narrow_args.size());
            for (const char* arg_ptr : narrow_args)
            {
                fallback.emplace_back(arg_ptr != nullptr ? arg_ptr : "");
            }
        }
        return fallback;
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
        const auto wide_name = utf8ToWide(name);
        if (wide_name.empty())
        {
            return std::nullopt;
        }
        const DWORD required = GetEnvironmentVariableW(wide_name.c_str(), nullptr, 0);
        if (required == 0)
        {
            return std::nullopt;
        }
        std::wstring buffer(static_cast<std::size_t>(required), L'\0');
        const DWORD written = GetEnvironmentVariableW(wide_name.c_str(), buffer.data(), required);
        if (written == 0 || written >= required)
        {
            return std::nullopt;
        }
        buffer.resize(static_cast<std::size_t>(written));
        return wideToUtf8(buffer);
    }

    auto currentWorkingDir() -> std::string
    {
        std::error_code ec;
        const auto cwd = std::filesystem::current_path(ec);
        if (ec)
        {
            return ".";
        }
        return pathToUtf8(cwd);
    }

    auto userHomeDir() -> std::string
    {
        if (const auto profile = getEnvUtf8("USERPROFILE");
            profile.has_value() && !profile->empty())
        {
            return *profile;
        }
        const auto drive = getEnvUtf8("HOMEDRIVE");
        const auto home_path = getEnvUtf8("HOMEPATH");
        if (drive.has_value() && home_path.has_value())
        {
            return (*drive) + (*home_path);
        }
        return currentWorkingDir();
    }

    auto defaultConfigFilePath() -> std::string
    {
        std::error_code ec;
        if (const auto appdata = getEnvUtf8("APPDATA"); appdata.has_value() && !appdata->empty())
        {
            const auto modern_conf =
                std::filesystem::path(utf8ToWide(*appdata)) / L"aria2-next" / L"aria2-next.conf";
            if (std::filesystem::is_regular_file(modern_conf, ec))
            {
                return pathToUtf8(modern_conf);
            }
        }
        const auto legacy_conf =
            std::filesystem::path(utf8ToWide(userHomeDir())) / L".aria2" / L"aria2.conf";
        return pathToUtf8(legacy_conf);
    }

    auto defaultResumeDbPath() -> std::string
    {
        if (const auto local_appdata = getEnvUtf8("LOCALAPPDATA");
            local_appdata.has_value() && !local_appdata->empty())
        {
            const auto db_path =
                std::filesystem::path(utf8ToWide(*local_appdata)) / L"aria2-next" / L"resume.db";
            return pathToUtf8(db_path);
        }
        const auto fallback_path =
            std::filesystem::path(utf8ToWide(userHomeDir())) / L".aria2-next" / L"resume.db";
        return pathToUtf8(fallback_path);
    }

    auto defaultNetrcPath() -> std::string
    {
        std::error_code ec;
        const auto home_fs = std::filesystem::path(utf8ToWide(userHomeDir()));
        const auto win_netrc = home_fs / L"_netrc";
        if (std::filesystem::is_regular_file(win_netrc, ec))
        {
            return pathToUtf8(win_netrc);
        }
        return pathToUtf8(home_fs / L".netrc");
    }

    auto defaultDhtFilePath(bool ipv6) -> std::string
    {
        const wchar_t* filename = ipv6 ? L"dht6.dat" : L"dht.dat";
        if (const auto local_appdata = getEnvUtf8("LOCALAPPDATA");
            local_appdata.has_value() && !local_appdata->empty())
        {
            return pathToUtf8(std::filesystem::path(utf8ToWide(*local_appdata)) / L"aria2-next" /
                              filename);
        }
        return pathToUtf8(std::filesystem::path(utf8ToWide(userHomeDir())) / L".aria2" / filename);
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
        if (pid == 0U || pid > static_cast<std::uint64_t>(std::numeric_limits<DWORD>::max()))
        {
            return false;
        }
        HANDLE proc =
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid));
        if (proc == nullptr)
        {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        DWORD exit_code = 0;
        const BOOL ok = GetExitCodeProcess(proc, &exit_code);
        CloseHandle(proc);
        return ok != 0 && exit_code == STILL_ACTIVE;
    }
} // namespace aria2_next::pal
