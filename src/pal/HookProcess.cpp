#include "pal/HookProcess.hpp"
#include "util/PathUtil.hpp"

#include <filesystem>
#include <system_error>

#ifdef _WIN32
    #include <windows.h>
#else
    #include <cerrno>
    #include <sys/wait.h>
    #include <unistd.h>
#endif
namespace aria2_next::pal
{
#ifdef _WIN32
    namespace
    {
        auto quote(std::wstring_view arg) -> std::wstring
        {
            std::wstring result = L"\"";
            std::size_t slashes = 0;
            for (auto c : arg)
            {
                if (c == L'\\')
                {
                    ++slashes;
                    continue;
                }
                result.append(c == L'"' ? 2 * slashes + 1 : slashes, L'\\');
                slashes = 0;
                result += c;
            }
            result.append(2 * slashes, L'\\');
            result += L'"';
            return result;
        }
    } // namespace
#endif
    void launchHook(const std::string& executable, const std::string& gid, const std::string& path)
    {
#ifdef _WIN32
        auto exe = util::pathFromUtf8(executable).wstring();
        auto cmd = quote(exe) + L" " + std::wstring(gid.begin(), gid.end()) + L" 1 " +
                   quote(util::pathFromUtf8(path).wstring());
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process{};
        if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                            nullptr, nullptr, &startup, &process))
            throw std::system_error(static_cast<int>(GetLastError()), std::system_category(),
                                    "start hook");
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
#else
        auto pid = fork();
        if (pid < 0)
            throw std::system_error(errno, std::generic_category(), "fork hook");
        if (pid == 0)
        {
            auto child = fork();
            if (child < 0)
                _exit(1);
            if (child > 0)
                _exit(0);
            execlp(executable.c_str(), executable.c_str(), gid.c_str(), "1", path.c_str(),
                   static_cast<char*>(nullptr));
            _exit(127);
        }
        int status = 0;
        while (waitpid(pid, &status, 0) < 0)
        {
            if (errno != EINTR)
                throw std::system_error(errno, std::generic_category(), "wait for hook launcher");
        }
#endif
    }
} // namespace aria2_next::pal
