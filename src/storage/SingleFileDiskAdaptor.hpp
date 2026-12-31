#pragma once

#include "core/BlockingPool.hpp"
#include "storage/DiskAdaptor.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>

#include <boost/cobalt/promise.hpp>

#include <proxy/proxy.h>

namespace aria2_next::storage
{
    enum class FileSyncPolicy : std::uint8_t
    {
        shared,
        isolated,
    };

    class SingleFileDiskAdaptor
    {
        public:
            SingleFileDiskAdaptor(std::filesystem::path file_path, core::BlockingPool& pool,
                                  FileSyncPolicy sync_policy = FileSyncPolicy::shared);
            ~SingleFileDiskAdaptor();

            SingleFileDiskAdaptor(SingleFileDiskAdaptor&&) noexcept;
            auto operator=(SingleFileDiskAdaptor&&) noexcept -> SingleFileDiskAdaptor&;

            SingleFileDiskAdaptor(const SingleFileDiskAdaptor&) = delete;
            auto operator=(const SingleFileDiskAdaptor&) -> SingleFileDiskAdaptor& = delete;

            auto openOrCreate(std::uint64_t total_length, bool truncate_existing)
                -> boost::cobalt::promise<void>;
            auto allocateSpace(FileAllocMode mode, std::uint64_t no_alloc_limit)
                -> boost::cobalt::promise<void>;
            auto writeAt(std::uint64_t offset, std::span<const std::byte> data)
                -> boost::cobalt::promise<void>;
            auto readAt(std::uint64_t offset, std::span<std::byte> buffer)
                -> boost::cobalt::promise<std::size_t>;
            auto syncData() -> boost::cobalt::promise<void>;
            auto flushAndClose() -> boost::cobalt::promise<void>;
            auto applyRemoteTime(std::chrono::system_clock::time_point mtime) -> void;

            [[nodiscard]] static auto makeProxy(std::filesystem::path file_path,
                                                core::BlockingPool& pool,
                                                FileSyncPolicy sync_policy = FileSyncPolicy::shared)
                -> pro::proxy<DiskAdaptorFacade>;

        private:
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::storage
