#pragma once
#include "option/InputFileReader.hpp"

namespace aria2_next::metalink
{
    std::vector<option::DownloadRequest> parse(std::string_view document,
                                               const option::OptionStore& options);
}
