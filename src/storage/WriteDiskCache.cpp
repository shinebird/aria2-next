#include "storage/WriteDiskCache.hpp"
#include "segment/ByteRangeSet.hpp"
#include "storage/DiskAdaptor.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <span>
#include <stdexcept>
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

    auto WriteDiskCache::Lane::borrow(WriteDiskCache& c, std::uint64_t offset) -> bool
    {
        if (owner_ || !c.free_slots_ || !c.block_limit_)
            return false;
        // Retries may start inside an extent that has not been flushed.
        const auto next = c.dirty_blocks_.upper_bound(offset);
        if (next != c.dirty_blocks_.begin())
        {
            const auto& previous = *std::prev(next);
            if (offset - previous.first < previous.second.size())
                return false;
        }
        BlockMap fresh;
        auto entry = fresh.try_emplace(offset).first;
        entry->second.swap(c.spare_);
        entry->second.resize(c.block_limit_);
        pending_ = fresh.extract(entry);
        --c.free_slots_;
        owner_ = &c;
        return true;
    }
    auto WriteDiskCache::Lane::writable(std::size_t want) noexcept -> std::span<std::byte>
    {
        auto dest = std::span(pending_.mapped()).subspan(used_);
        return dest.first(std::min(want, dest.size()));
    }
    auto WriteDiskCache::Lane::tryCommit(std::uint64_t offset, std::size_t n) -> bool
    {
        auto& c = *owner_;
        if (offset != pending_.key() + used_ || n > c.block_limit_ - used_)
            throw std::logic_error("Noncontiguous cache write");
        if (used_ + n == c.block_limit_)
            return false;
        used_ += n;
        c.cached_bytes_ += n;
        return true;
    }

    auto WriteDiskCache::Lane::commit(std::uint64_t offset, std::size_t n)
        -> boost::cobalt::promise<void>
    {
        auto& c = *owner_;
        if (offset != pending_.key() + used_ || n > c.block_limit_ - used_)
            throw std::logic_error("Noncontiguous cache write");
        if (used_ + n == c.block_limit_)
        {
            // Do not advance the cursor until the write has succeeded. On failure,
            // release() keeps only bytes reported by earlier calls.
            co_await c.writeBlock(pending_.key(), pending_.mapped());
            pending_.key() += c.block_limit_;
            c.cached_bytes_ -= used_;
            used_ = 0;
            co_return;
        }
        used_ += n;
        c.cached_bytes_ += n;
    }
    WriteDiskCache::Lane::~Lane() { release(); }
    auto WriteDiskCache::Lane::release() noexcept -> void
    {
        if (!owner_)
            return;
        auto& c = *owner_;
        owner_ = nullptr;
        auto& block = pending_.mapped();
        block.resize(used_);
        if (used_)
        {
            auto result = c.dirty_blocks_.insert(std::move(pending_));
            if (!result.inserted)
            {
                // Overwriting a dirty prefix must neither drop the suffix nor
                // count the same bytes twice. Cleanup must not allocate.
                auto& prior = result.position->second;
                auto& returned = result.node.mapped();
                c.cached_bytes_ -= std::min(prior.size(), returned.size());
                if (returned.size() >= prior.size())
                    prior.swap(returned);
                else
                    std::ranges::copy(returned, prior.begin());
                ++c.free_slots_;
            }
        }
        else
        {
            c.spare_.swap(block);
            pending_ = {};
            ++c.free_slots_;
        }
        used_ = 0;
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
