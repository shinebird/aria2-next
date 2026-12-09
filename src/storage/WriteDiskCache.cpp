#include "storage/WriteDiskCache.hpp"
#include "segment/ByteRangeSet.hpp"
#include "storage/DiskAdaptor.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <utility>
#include <vector>

#include <boost/cobalt/promise.hpp>

#include <proxy/proxy.h>

namespace aria2_next::storage
{
    WriteDiskCache::WriteDiskCache(pro::proxy<DiskAdaptorFacade>& disk,
                                   std::size_t max_cache_bytes) noexcept
        : disk_(&disk), max_cache_bytes_(max_cache_bytes)
    {
    }

    auto WriteDiskCache::write(std::uint64_t offset, std::span<const std::byte> data)
        -> boost::cobalt::promise<void>
    {
        if (data.empty())
        {
            co_return;
        }

        if (max_cache_bytes_ == 0U)
        {
            co_await (*disk_)->writeAt(offset, data);
            committed_ranges_.add(offset, data.size());
            co_return;
        }

        // Fast coalesce with an immediately preceding dirty block if contiguous
        auto next_it = dirty_blocks_.upper_bound(offset);
        if (next_it != dirty_blocks_.begin())
        {
            auto prev_it = std::prev(next_it);
            if (prev_it->first + prev_it->second.size() == offset)
            {
                prev_it->second.insert(prev_it->second.end(), data.begin(), data.end());
                cached_bytes_ += data.size();
                if (cached_bytes_ >= max_cache_bytes_)
                {
                    co_await flush();
                }
                co_return;
            }
        }

        auto [it, inserted] =
            dirty_blocks_.emplace(offset, std::vector<std::byte>(data.begin(), data.end()));
        if (inserted)
        {
            cached_bytes_ += data.size();
        }
        else
        {
            if (data.size() > it->second.size())
            {
                cached_bytes_ += (data.size() - it->second.size());
                it->second.assign(data.begin(), data.end());
            }
            else
            {
                std::ranges::copy(data, it->second.begin());
            }
        }

        if (cached_bytes_ >= max_cache_bytes_)
        {
            co_await flush();
        }
    }

    auto WriteDiskCache::flush() -> boost::cobalt::promise<void>
    {
        if (dirty_blocks_.empty())
        {
            co_return;
        }

        auto pending = std::move(dirty_blocks_);
        dirty_blocks_.clear();
        cached_bytes_ = 0U;

        for (const auto& [offset, block] : pending)
        {
            co_await (*disk_)->writeAt(offset, block);
            committed_ranges_.add(offset, block.size());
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
