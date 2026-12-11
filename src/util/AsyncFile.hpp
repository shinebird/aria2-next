#pragma once

#include "core/BlockingPool.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::util
{
    constexpr std::uint64_t default_max_whole_file_bytes = 64ULL * 1024 * 1024;
    auto asyncReadFile(core::BlockingPool& pool, std::filesystem::path path,
                       std::uint64_t max_bytes = default_max_whole_file_bytes)
        -> boost::cobalt::promise<std::optional<std::vector<std::byte>>>;
    auto asyncWriteFileAtomic(core::BlockingPool& pool, std::filesystem::path path,
                              std::vector<std::byte> content) -> boost::cobalt::promise<void>;
    auto asyncCreateDirectories(core::BlockingPool& pool, std::filesystem::path dir)
        -> boost::cobalt::promise<void>;
} // namespace aria2_next::util
