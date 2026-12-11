#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include <boost/cobalt/promise.hpp>

#include <proxy/proxy.h>
#include <proxy/proxy_macros.h>

namespace aria2_next::storage
{
    enum class FileAllocMode : std::uint8_t
    {
        none = 0,
        trunc = 1,
        falloc = 2,
        prealloc = 3,
    };

    [[nodiscard]] inline auto parseFileAllocMode(std::string_view mode_str) noexcept
        -> FileAllocMode
    {
        if (mode_str == "none")
        {
            return FileAllocMode::none;
        }
        if (mode_str == "trunc")
        {
            return FileAllocMode::trunc;
        }
        if (mode_str == "falloc")
        {
            return FileAllocMode::falloc;
        }
        return FileAllocMode::prealloc;
    }

    PRO_DEF_MEM_DISPATCH(MemOpenOrCreate, openOrCreate);
    PRO_DEF_MEM_DISPATCH(MemAllocateSpace, allocateSpace);
    PRO_DEF_MEM_DISPATCH(MemWriteAt, writeAt);
    PRO_DEF_MEM_DISPATCH(MemReadAt, readAt);
    PRO_DEF_MEM_DISPATCH(MemSyncData, syncData);
    PRO_DEF_MEM_DISPATCH(MemFlushAndClose, flushAndClose);
    PRO_DEF_MEM_DISPATCH(MemApplyRemoteTime, applyRemoteTime);

    struct DiskAdaptorFacade
        : pro::facade_builder::add_convention<
              MemOpenOrCreate, auto(std::uint64_t, bool)->boost::cobalt::promise<void>>::
              add_convention<MemAllocateSpace,
                             auto(FileAllocMode, std::uint64_t)->boost::cobalt::promise<void>>::
                  add_convention<MemWriteAt, auto(std::uint64_t, std::span<const std::byte>)
                                                 ->boost::cobalt::promise<void>>::
                      add_convention<MemReadAt, auto(std::uint64_t, std::span<std::byte>)
                                                    ->boost::cobalt::promise<std::size_t>>::
                          add_convention<MemSyncData, auto()->boost::cobalt::promise<void>>::
                              add_convention<MemFlushAndClose,
                                             auto()->boost::cobalt::promise<void>>::
                                  add_convention<
                                      MemApplyRemoteTime,
                                      auto(std::chrono::system_clock::time_point)->void>::build
    {
    };
} // namespace aria2_next::storage
