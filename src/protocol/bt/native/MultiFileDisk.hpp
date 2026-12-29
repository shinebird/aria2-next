#pragma once

#include "protocol/bt/BtSession.hpp"
#include "storage/SingleFileDiskAdaptor.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <list>
#include <span>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    // Logical v1 offsets stay independent of the reserved (possibly renamed) paths.
    class FileLayout
    {
        public:
            // The task owns the immutable wire offsets for the lifetime of the layout.
            explicit FileLayout(std::span<const File> files,
                                std::span<const std::uint64_t> offsets = {});
            auto size() const -> std::uint64_t
            {
                return offsets_.empty() ? ends_.back() : offsets_.back();
            }
            auto begin(std::size_t i) const -> std::uint64_t
            {
                return offsets_.empty() ? (i ? ends_[i - 1] : 0) : offsets_[i];
            }
            auto end(std::size_t i) const -> std::uint64_t { return ends_[i]; }
            // In a padding gap, locate returns the next file or the end sentinel.
            auto locate(std::uint64_t offset) const -> std::size_t;
            auto readPadding(std::size_t i, std::uint64_t offset, std::span<std::byte> buffer) const
                -> std::size_t;

        private:
            std::vector<std::uint64_t> ends_;
            std::span<const std::uint64_t> offsets_;
    };

    // One serial reader/writer per transfer. The task owns the file list until drain.
    class MultiFileDisk
    {
        public:
            MultiFileDisk(std::filesystem::path root, std::span<const File> files,
                          core::BlockingPool& pool, std::function<bool()> cancelled,
                          std::span<const std::uint64_t> offsets = {});
            auto openOrCreate(std::uint64_t length, bool truncate) -> boost::cobalt::promise<void>;
            auto readAt(std::uint64_t offset, std::span<std::byte> buffer)
                -> boost::cobalt::promise<std::size_t>;
            auto writeAt(std::uint64_t offset, std::span<const std::byte> data)
                -> boost::cobalt::promise<void>;
            auto flushAndClose() -> boost::cobalt::promise<void>;
            auto syncData() -> boost::cobalt::promise<void>;
            auto allocateSpace(storage::FileAllocMode, std::uint64_t)
                -> boost::cobalt::promise<void>;
            void applyRemoteTime(std::chrono::system_clock::time_point) {}

        private:
            static constexpr std::size_t max_open_files_ = 16U;

            struct OpenEntry
            {
                    std::size_t index_{};
                    storage::SingleFileDiskAdaptor disk_;
                    bool dirty_ = false;
            };

            auto select(std::size_t index) -> boost::cobalt::promise<void>;
            auto member(std::uint64_t offset) const -> std::size_t;

            std::filesystem::path root_;
            std::span<const File> files_;
            FileLayout layout_;
            core::BlockingPool& pool_;
            std::function<bool()> cancelled_;
            std::list<OpenEntry> open_files_;
            std::vector<bool> truncate_;
    };
} // namespace aria2_next::bt::native
