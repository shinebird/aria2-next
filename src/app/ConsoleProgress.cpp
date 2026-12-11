#include "app/ConsoleProgress.hpp"

#include <array>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>

#ifdef _WIN32
    #include <windows.h>
#else
    #include <sys/ioctl.h>
    #include <unistd.h>
#endif

namespace aria2_next::app
{
    namespace
    {
        auto terminalWidth() -> std::size_t
        {
#ifdef _WIN32
            CONSOLE_SCREEN_BUFFER_INFO info{};
            if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &info))
                return static_cast<std::size_t>(info.srWindow.Right - info.srWindow.Left + 1);
#else
            winsize w{};
            if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &w) == 0 && w.ws_col)
                return w.ws_col;
#endif
            return std::numeric_limits<std::size_t>::max();
        }
    } // namespace
    void renderProgress(const option::OptionStore& opts,
                        std::span<const core::DownloadSnapshot> items, std::size_t active,
                        std::size_t waiting, double speed, bool summary)
    {
        using option::PrefId;
        auto& out = opts.getBool(PrefId::stderr_redirect) ? std::cerr : std::cout;
        auto sizeText = [&](std::uint64_t bytes)
        {
            if (!opts.getBool(PrefId::human_readable))
                return std::to_string(bytes) + "B";
            static constexpr std::array<std::string_view, 5> units{"B", "KiB", "MiB", "GiB", "TiB"};
            std::size_t i = 0;
            double value = static_cast<double>(bytes);
            while (value >= 1024 && i + 1 < units.size())
            {
                value /= 1024;
                ++i;
            }
            std::ostringstream str;
            str << std::fixed << std::setprecision(i ? 1 : 0) << value << units.at(i);
            return str.str();
        };
        std::ostringstream line;
        line << "[active " << active << ", waiting " << waiting << ", "
             << sizeText(static_cast<std::uint64_t>(speed)) << "/s]";
        for (const auto& item : items)
            if (item.state_ == core::DownloadState::active)
            {
                auto current = item.downloaded_;
                line << " [" << item.gid_.substr(0, 6) << " " << sizeText(current);
                if (item.total_ && *item.total_)
                {
                    line << "/" << sizeText(*item.total_) << " "
                         << static_cast<unsigned>(100. * current / *item.total_) << "%";
                    if (item.bytes_per_second_ > 0 && current < *item.total_)
                        line << " ETA "
                             << static_cast<std::uint64_t>((*item.total_ - current) /
                                                           item.bytes_per_second_)
                             << "s";
                }
                line << "]";
                if (summary)
                    line << " " << item.output_path_;
            }
        auto output = line.str();
        if (opts.getBool(PrefId::truncate_console_readout) && !summary &&
            output.size() > terminalWidth())
            output.resize(terminalWidth());
        out << output;
        out << '\n';
    }
} // namespace aria2_next::app
