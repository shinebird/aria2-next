#include "storage/WriteDiskCache.hpp"
#include "segment/ByteRangeSet.hpp"
#include "storage/DiskAdaptor.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <boost/asio/error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/this_coro.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/system_error.hpp>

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
          max_slots_(block_limit_ == 0U ? 0U : max_cache_bytes / block_limit_),
          free_slots_(max_slots_)
    {
    }

    auto WriteDiskCache::reserveSparePool() -> void
    {
        if (spare_nodes_.capacity() < max_slots_)
        {
            spare_nodes_.reserve(max_slots_);
        }
    }

    auto WriteDiskCache::takeNode(std::uint64_t offset) -> BlockMap::node_type
    {
        if (!spare_nodes_.empty())
        {
            auto node = std::move(spare_nodes_.back());
            spare_nodes_.pop_back();
            node.key() = offset;
            node.mapped().size_ = 0U;
            node.mapped().ensureCapacity(block_limit_);
            return node;
        }
        BlockMap fresh;
        auto entry = fresh.try_emplace(offset).first;
        entry->second.ensureCapacity(block_limit_);
        return fresh.extract(entry);
    }

    auto WriteDiskCache::recycleNode(BlockMap::node_type node) noexcept -> void
    {
        if (!node.empty() && spare_nodes_.size() < spare_nodes_.capacity())
        {
            node.mapped().size_ = 0U;
            spare_nodes_.push_back(std::move(node));
        }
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
            if (offset - previous.first < previous.second.size_)
                return false;
        }
        c.reserveSparePool();
        pending_ = c.takeNode(offset);
        --c.free_slots_;
        owner_ = &c;
        return true;
    }
    auto WriteDiskCache::Lane::writable(std::size_t want) noexcept -> std::span<std::byte>
    {
        auto dest = pending_.mapped().fullSpan().first(owner_->block_limit_).subspan(used_);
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
            co_await c.writeBlock(
                pending_.key(),
                std::span<const std::byte>(pending_.mapped().data_.get(), c.block_limit_));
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
        block.size_ = used_;
        if (used_)
        {
            auto result = c.dirty_blocks_.insert(std::move(pending_));
            if (!result.inserted)
            {
                // Overwriting a dirty prefix must neither drop the suffix nor
                // count the same bytes twice. Cleanup must not allocate.
                auto& prior = result.position->second;
                auto& returned = result.node.mapped();
                c.cached_bytes_ -= std::min(prior.size_, returned.size_);
                if (returned.size_ >= prior.size_)
                    std::swap(prior, returned);
                else
                    std::memcpy(prior.data_.get(), returned.data_.get(), returned.size_);
                c.recycleNode(std::move(result.node));
                ++c.free_slots_;
            }
        }
        else
        {
            c.recycleNode(std::move(pending_));
            ++c.free_slots_;
        }
        used_ = 0;
    }

    // Each file's writers run on one executor. Only serialize writes that
    // jump ahead of the highest successful write. The high-water mark says
    // nothing about holes: resume data always comes from committed_ranges_.
    struct WriteDiskCache::Frontier
    {
            static constexpr std::uint64_t gap_ = 1024ULL * 1024ULL;
            static constexpr unsigned max_skips_ = 8;
            enum class State : std::uint8_t
            {
                idle,
                queued,
                granted,
                bypassed,
            };

            struct Permit
            {
                private:
                    friend struct Frontier;
                    friend class WriteDiskCache;
                    Frontier& owner_;
                    std::uint64_t offset_;
                    State state_ = State::idle;
                    unsigned skips_ = 0;
                    std::optional<boost::asio::steady_timer> signal_;

                public:
                    Permit(Frontier& owner, std::uint64_t offset) noexcept
                        : owner_(owner), offset_(offset)
                    {
                    }
                    Permit(const Permit&) = delete;
                    Permit& operator=(const Permit&) = delete;
                    Permit(Permit&&) = delete;
                    Permit& operator=(Permit&&) = delete;
                    ~Permit()
                    {
                        if (state_ == State::queued)
                        {
                            owner_.remove(*this);
                        }
                        if (state_ == State::granted)
                        {
                            owner_.busy_ = false;
                            if (owner_.waiting_ != 0)
                            {
                                owner_.wake();
                            }
                        }
                    }

                    auto wait() -> boost::cobalt::promise<void>
                    {
                        signal_.emplace(boost::cobalt::this_thread::get_executor());
                        signal_->expires_at(std::chrono::steady_clock::time_point::max());
                        owner_.enqueue(*this);
                        const auto [error] = co_await boost::cobalt::as_tuple(
                            signal_->async_wait(boost::cobalt::use_op));
                        // Both an explicit wake and coroutine cancellation abort the timer.
                        // A wake always records its reason before cancelling the wait.
                        if (error && error != boost::asio::error::operation_aborted)
                        {
                            throw boost::system::system_error(error);
                        }
                        if (state_ != State::granted && state_ != State::bypassed)
                        {
                            throw boost::system::system_error(
                                boost::asio::error::operation_aborted);
                        }
                    }
            };

            explicit Frontier(std::uint64_t total) noexcept : total_(total) {}

        private:
            friend class WriteDiskCache;
            std::uint64_t total_;
            std::uint64_t end_ = 0;
            bool busy_ = false;
            std::array<Permit*, max_coordinated_writers_> queue_{};
            std::size_t waiting_ = 0;

            [[nodiscard]] bool needsPermit(std::uint64_t offset) const noexcept
            {
                return offset > end_ && offset - end_ >= gap_;
            }

            void grant(Permit& entry) noexcept
            {
                busy_ = true;
                entry.state_ = State::granted;
            }

            void enqueue(Permit& entry)
            {
                if (waiting_ == queue_.size())
                {
                    throw std::logic_error("Too many concurrent cache writers");
                }
                entry.state_ = State::queued;
                queue_.at(waiting_++) = &entry;
            }

            void remove(Permit& entry) noexcept
            {
                for (std::size_t i = 0; i < waiting_; ++i)
                {
                    if (queue_.at(i) != &entry)
                    {
                        continue;
                    }
                    while (++i < waiting_)
                    {
                        queue_.at(i - 1) = queue_.at(i);
                    }
                    queue_.at(--waiting_) = nullptr;
                    entry.state_ = State::idle;
                    return;
                }
            }

            void wake() noexcept
            {
                Permit* pick = nullptr;
                for (std::size_t i = 0; i < waiting_;)
                {
                    auto* entry = queue_.at(i);
                    if (!needsPermit(entry->offset_))
                    {
                        remove(*entry);
                        entry->state_ = State::bypassed;
                        entry->signal_->cancel();
                        continue;
                    }
                    // Prefer nearby writes, then the oldest after repeated overtaking.
                    if (pick == nullptr ||
                        (pick->skips_ < max_skips_ &&
                         (entry->skips_ >= max_skips_ || entry->offset_ < pick->offset_)))
                    {
                        pick = entry;
                    }
                    ++i;
                }
                if (busy_ || pick == nullptr)
                {
                    return;
                }
                remove(*pick);
                for (std::size_t i = 0; i < waiting_; ++i)
                {
                    ++queue_.at(i)->skips_;
                }
                grant(*pick);
                pick->signal_->cancel();
            }
    };

    void WriteDiskCache::enableCoordination(std::uint64_t total)
    {
        if (!frontier_)
        {
            frontier_ = std::make_shared<Frontier>(total);
        }
    }

    auto WriteDiskCache::writeBlock(std::uint64_t offset, std::span<const std::byte> data)
        -> boost::cobalt::promise<void>
    {
        if (frontier_ && (offset > frontier_->total_ || data.size() > frontier_->total_ - offset))
        {
            throw std::out_of_range("Write exceeds the coordinated file size");
        }

        std::optional<Frontier::Permit> permit;
        if (frontier_ && frontier_->needsPermit(offset))
        {
            permit.emplace(*frontier_, offset);
            if (frontier_->busy_)
            {
                co_await permit->wait();
            }
            else
            {
                frontier_->grant(*permit);
            }
            if (!!(co_await boost::cobalt::this_coro::cancelled))
            {
                throw boost::system::system_error(boost::asio::error::operation_aborted);
            }
        }

        co_await (*disk_)->writeAt(offset, data);
        committed_ranges_.add(offset, data.size());
        ++flushed_version_;
        if (frontier_)
        {
            frontier_->end_ = std::max<std::uint64_t>(frontier_->end_, offset + data.size());
            // A holder releases and wakes the queue in its destructor, also on failure.
            if (frontier_->waiting_ != 0 && (!permit || permit->state_ != Frontier::State::granted))
            {
                frontier_->wake();
            }
        }
    }

    auto WriteDiskCache::flushBlock(BlockMap::iterator entry) -> boost::cobalt::promise<void>
    {
        // A different segment can enter write() while the I/O is outstanding.
        auto pending = dirty_blocks_.extract(entry);
        auto& block = pending.mapped();
        cached_bytes_ -= block.size_;
        try
        {
            co_await writeBlock(pending.key(), block.usedSpan());
        }
        catch (...)
        {
            // Earlier reads in this block have already advanced the segment cursor.
            cached_bytes_ += block.size_;
            dirty_blocks_.insert(std::move(pending));
            throw;
        }
        ++free_slots_;
        recycleNode(std::move(pending));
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
            if (entry != dirty_blocks_.end() && offset - entry->first > entry->second.size_)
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
                reserveSparePool();
                entry = dirty_blocks_.insert(next, takeNode(offset));
                --free_slots_;
            }

            auto& block = entry->second;
            const auto pos = static_cast<std::size_t>(offset - entry->first);
            const auto count = std::min(chunk.size(), block_limit_ - pos);
            const auto overwrite = std::min(count, block.size_ - pos);
            if (overwrite != 0U)
            {
                std::memcpy(block.data_.get() + pos, chunk.data(), overwrite);
            }
            const auto tail = chunk.subspan(overwrite, count - overwrite);
            if (!tail.empty())
            {
                std::memcpy(block.data_.get() + block.size_, tail.data(), tail.size());
                block.size_ += tail.size();
                cached_bytes_ += tail.size();
            }
            offset += count;
            data = data.subspan(count);
            if (block.size_ == block_limit_)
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

    auto WriteDiskCache::flushedVersion() const noexcept -> std::uint64_t
    {
        return flushed_version_;
    }

    auto WriteDiskCache::seedCommittedRanges(segment::ByteRangeSet existing) noexcept -> void
    {
        committed_ranges_ = std::move(existing);
    }
} // namespace aria2_next::storage
