#include "pal/Platform.hpp"

#include <filesystem>
#include <fstream>

auto main(int argc, char* argv[]) -> int
{
    auto args = aria2_next::pal::collectUtf8Arguments(argc, argv);
    if (args.size() != 4)
        return 1;
    auto filename = std::filesystem::u8path(args.front()).stem().string() + "-" + args[1] + ".log";
    std::ofstream out(filename, std::ios::binary | std::ios::app);
    out << args[2] << '\t' << args[3] << '\n';
    return out ? 0 : 1;
}
