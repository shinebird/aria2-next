#pragma once
#include <string>

namespace aria2_next::pal
{
    void launchHook(const std::string& executable, const std::string& gid, const std::string& path);
}
