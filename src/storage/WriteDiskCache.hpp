#pragma once

#include "segment/ByteRangeSet.hpp"
#include "storage/DiskAdaptor.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <span>
#include <vector>

#include <boost/cobalt/promise.hpp>

#include <proxy/proxy.h>

namespace aria2_next::storage
{
    class WriteDiskCache
    {
            struct BlockBuffer
            {
                    std::unique_ptr<std::byte[]> data_;
                    std::size_t cap_ = 0U;
                    std::size_t size_ = 0U;

                    auto ensureCapacity(std::size_t cap) -> void
                    {
                        if (cap_ < cap)
                        {
                            data_ = std::make_unique_for_overwrite<std::byte[]>(cap);
                            cap_ = cap;
                            size_ = 0U;
                        }
                    }

                    [[nodiscard]] auto fullSpan() noexcept -> std::span<std::byte>
                    {
                        return {data_.get(), cap_};
                    }

                    [[nodiscard]] auto usedSpan() const noexcept -> std::span<const std::byte>
                    {
                        return {data_.get(), size_};
                    }
            };

            using BlockMap = std::map<std::uint64_t, BlockBuffer>;

        public:
            // One worker owns this slot across suspended reads and writes. Returning a
            // partial block transfers it to the cache without allocating in cleanup.
            class Lane
            {
                public:
                    Lane() = default;
                    Lane(const Lane&) = delete;
                    Lane& operator=(const Lane&) = delete;
                    ~Lane();
                    [[nodiscard]] auto borrow(WriteDiskCache& cache, std::uint64_t offset) -> bool;
                    [[nodiscard]] auto writable(std::size_t want) noexcept -> std::span<std::byte>;
                    [[nodiscard]] auto tryCommit(std::uint64_t offset, std::size_t n) -> bool;
                    auto commit(std::uint64_t offset, std::size_t n)
                        -> boost::cobalt::promise<void>;
                    auto release() noexcept -> void;

                private:
                    WriteDiskCache* owner_ = nullptr;
                    BlockMap::node_type pending_;
                    std::size_t used_ = 0;
            };

            WriteDiskCache(pro::proxy<DiskAdaptorFacade>& disk,
                           std::size_t max_cache_bytes) noexcept;

            // A zero cache budget bypasses buffering.
            // Any ranges flushed to the underlying DiskAdaptor are merged into committed_ranges_.
            auto write(std::uint64_t offset, std::span<const std::byte> data)
                -> boost::cobalt::promise<void>;

            // Flushes all buffered extents sequentially in ascending offset order.
            auto flush() -> boost::cobalt::promise<void>;

            [[nodiscard]] auto cachedBytes() const noexcept -> std::size_t;
            [[nodiscard]] auto committedRanges() const noexcept -> const segment::ByteRangeSet&;
            [[nodiscard]] auto flushedVersion() const noexcept -> std::uint64_t;
            static constexpr std::size_t max_coordinated_writers_ = 8;
            // Enable before starting the writers on this file's executor.
            void enableCoordination(std::uint64_t total);
            auto seedCommittedRanges(segment::ByteRangeSet existing) noexcept -> void;

        private:
            auto reserveSparePool() -> void;
            [[nodiscard]] auto takeNode(std::uint64_t offset) -> BlockMap::node_type;
            auto recycleNode(BlockMap::node_type node) noexcept -> void;
            struct Frontier;
            std::shared_ptr<Frontier> frontier_;
            auto writeBlock(std::uint64_t offset, std::span<const std::byte> data)
                -> boost::cobalt::promise<void>;
            auto flushBlock(BlockMap::iterator entry) -> boost::cobalt::promise<void>;

            pro::proxy<DiskAdaptorFacade>* disk_ = nullptr;
            std::size_t block_limit_ = 0U;
            std::size_t max_slots_ = 0U;
            // Both dirty blocks and outstanding writes occupy a slot.
            std::size_t free_slots_ = 0U;
            std::size_t cached_bytes_ = 0U;
            BlockMap dirty_blocks_;
            std::vector<BlockMap::node_type> spare_nodes_;
            segment::ByteRangeSet committed_ranges_;
            std::uint64_t flushed_version_ = 0U;
    };
} // namespace aria2_next::storage
