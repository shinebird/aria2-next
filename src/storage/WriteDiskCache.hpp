#pragma once

#include "segment/ByteRangeSet.hpp"
#include "storage/DiskAdaptor.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <vector>

#include <boost/cobalt/promise.hpp>

#include <proxy/proxy.h>

namespace aria2_next::storage
{
    class WriteDiskCache
    {
        public:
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
            auto seedCommittedRanges(segment::ByteRangeSet existing) noexcept -> void;

        private:
            using BlockMap = std::map<std::uint64_t, std::vector<std::byte>>;

            auto writeBlock(std::uint64_t offset, std::span<const std::byte> data)
                -> boost::cobalt::promise<void>;
            auto flushBlock(BlockMap::iterator entry) -> boost::cobalt::promise<void>;

            pro::proxy<DiskAdaptorFacade>* disk_ = nullptr;
            std::size_t block_limit_ = 0U;
            // Both dirty blocks and outstanding writes occupy a slot.
            std::size_t free_slots_ = 0U;
            std::size_t cached_bytes_ = 0U;
            BlockMap dirty_blocks_;
            std::vector<std::byte> spare_;
            segment::ByteRangeSet committed_ranges_;
    };
} // namespace aria2_next::storage
