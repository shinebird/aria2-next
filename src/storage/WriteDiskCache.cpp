#include "storage/WriteDiskCache.hpp"
#include "segment/ByteRangeSet.hpp"
#include "storage/DiskAdaptor.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <span>
#include <utility>
#include <vector>

#include <boost/cobalt/promise.hpp>

#include <proxy/proxy.h>

namespace aria2_next::storage
{
    namespace
    {
        constexpr std::size_t write_block_size = 1024UZ * 1024UZ;
    } // namespace

    WriteDiskCache::WriteDiskCache(pro::proxy<DiskAdaptorFacade>& disk,
                                   std::size_t max_cache_bytes) noexcept
        : disk_(&disk), block_limit_(std::min(max_cache_bytes, write_block_size)),
          free_slots_(block_limit_ == 0U ? 0U : max_cache_bytes / block_limit_)
    {
    }

    auto WriteDiskCache::writeBlock(std::uint64_t offset, std::span<const std::byte> data)
        -> boost::cobalt::promise<void>
    {
        co_await (*disk_)->writeAt(offset, data);
        committed_ranges_.add(offset, data.size());
    }

    auto WriteDiskCache::flushBlock(BlockMap::iterator entry) -> boost::cobalt::promise<void>
    {
        // A different segment can enter write() while the I/O is outstanding.
        auto pending = dirty_blocks_.extract(entry);
        auto& block = pending.mapped();
        cached_bytes_ -= block.size();
        try
        {
            co_await writeBlock(pending.key(), block);
        }
        catch (...)
        {
            // Earlier reads in this block have already advanced the segment cursor.
            cached_bytes_ += block.size();
            dirty_blocks_.insert(std::move(pending));
            throw;
        }
        ++free_slots_;
        block.clear();
        spare_.swap(block);
    }

    auto WriteDiskCache::write(std::uint64_t offset, std::span<const std::byte> data)
        -> boost::cobalt::promise<void>
    {
        if (data.empty())
        {
            co_return;
        }
        if (block_limit_ == 0U)
        {
            co_await writeBlock(offset, data);
            co_return;
        }

        while (!data.empty())
        {
            const auto next = dirty_blocks_.upper_bound(offset);
            auto entry = next == dirty_blocks_.begin() ? dirty_blocks_.end() : std::prev(next);
            if (entry != dirty_blocks_.end() && offset - entry->first > entry->second.size())
            {
                entry = dirty_blocks_.end();
            }

            // Stop at the next extent. Retries can overwrite part of a dirty block.
            auto chunk = data;
            if (next != dirty_blocks_.end() && next->first - offset < chunk.size())
            {
                chunk = chunk.first(static_cast<std::size_t>(next->first - offset));
            }

            if (entry == dirty_blocks_.end())
            {
                if (chunk.size() >= block_limit_ || (free_slots_ == 0U && dirty_blocks_.empty()))
                {
                    // Borrow the caller's buffer for complete blocks or a busy cache.
                    chunk = chunk.first(std::min(chunk.size(), write_block_size));
                    co_await writeBlock(offset, chunk);
                    offset += chunk.size();
                    data = data.subspan(chunk.size());
                    continue;
                }
                if (free_slots_ == 0U)
                {
                    co_await flushBlock(dirty_blocks_.begin());
                    continue;
                }
                spare_.reserve(block_limit_);
                entry = dirty_blocks_.try_emplace(next, offset);
                entry->second.swap(spare_);
                --free_slots_;
            }

            auto& block = entry->second;
            const auto pos = static_cast<std::size_t>(offset - entry->first);
            const auto count = std::min(chunk.size(), block_limit_ - pos);
            const auto overwrite = std::min(count, block.size() - pos);
            if (overwrite != 0U)
            {
                std::ranges::copy(chunk.first(overwrite), std::span(block).subspan(pos).begin());
            }
            const auto tail = chunk.subspan(overwrite, count - overwrite);
            block.insert(block.end(), tail.begin(), tail.end());
            cached_bytes_ += tail.size();
            offset += count;
            data = data.subspan(count);
            if (block.size() == block_limit_)
            {
                co_await flushBlock(entry);
            }
        }
    }

    auto WriteDiskCache::flush() -> boost::cobalt::promise<void>
    {
        while (!dirty_blocks_.empty())
        {
            co_await flushBlock(dirty_blocks_.begin());
        }
    }

    auto WriteDiskCache::cachedBytes() const noexcept -> std::size_t { return cached_bytes_; }

    auto WriteDiskCache::committedRanges() const noexcept -> const segment::ByteRangeSet&
    {
        return committed_ranges_;
    }

    auto WriteDiskCache::seedCommittedRanges(segment::ByteRangeSet existing) noexcept -> void
    {
        committed_ranges_ = std::move(existing);
    }
} // namespace aria2_next::storage
