#include "protocol/bt/native/MultiFileDisk.hpp"
#include "util/PathUtil.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

#include <boost/asio/error.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::bt::native
{
    namespace co = boost::cobalt;

    FileLayout::FileLayout(std::span<const File> files, std::span<const std::uint64_t> offsets)
        : offsets_(offsets)
    {
        if (!offsets.empty() && offsets.size() != files.size() + 1)
            throw std::invalid_argument("Invalid v1 offset count");
        std::uint64_t total = 0;
        ends_.reserve(files.size());
        for (const auto& file : files)
        {
            if (!offsets.empty())
            {
                if (offsets[ends_.size()] < total)
                    throw std::invalid_argument("Overlapping v1 files");
                total = offsets[ends_.size()];
            }
            if (file.length_ < 0 || static_cast<std::uint64_t>(file.length_) >
                                        std::numeric_limits<std::uint64_t>::max() - total)
                throw std::invalid_argument("Invalid v1 file length");
            total += static_cast<std::uint64_t>(file.length_);
            ends_.push_back(total);
        }
        if (!total || (!offsets.empty() && total > offsets.back()))
            throw std::invalid_argument("Invalid v1 layout size");
    }

    auto FileLayout::locate(std::uint64_t offset) const -> std::size_t
    {
        if (offset >= size())
            throw std::out_of_range("Offset outside v1 layout");
        // Equal ends are empty files. A boundary belongs to the next non-empty file.
        return static_cast<std::size_t>(std::ranges::upper_bound(ends_, offset) - ends_.begin());
    }

    auto FileLayout::readPadding(std::size_t i, std::uint64_t offset,
                                 std::span<std::byte> buffer) const -> std::size_t
    {
        if (offsets_.empty() || offset >= offsets_[i])
            return 0;
        const auto n = std::min<std::uint64_t>(buffer.size(), offsets_[i] - offset);
        std::ranges::fill(buffer.first(n), std::byte{});
        return n;
    }

    MultiFileDisk::MultiFileDisk(std::filesystem::path root, std::span<const File> files,
                                 core::BlockingPool& pool, std::function<bool()> cancelled,
                                 std::span<const std::uint64_t> offsets)
        : root_(std::move(root)), files_(files), layout_(files, offsets), pool_(pool),
          cancelled_(std::move(cancelled))
    {
    }

    auto MultiFileDisk::openOrCreate(std::uint64_t length, bool truncate) -> co::promise<void>
    {
        if (length != layout_.size())
            throw std::invalid_argument("Inconsistent v1 file layout");
        truncate_.assign(files_.size(), truncate);
        // No piece will ever touch an empty member, including trailing empty files.
        for (std::size_t i = 0; i < files_.size(); ++i)
            if (files_[i].selected_ && !files_[i].length_)
            {
                co_await select(i);
                co_await flushAndClose();
            }
        co_return;
    }

    auto MultiFileDisk::member(std::uint64_t offset) const -> std::size_t
    {
        if (!open_files_.empty())
        {
            const auto current = open_files_.front().index_;
            if (offset >= layout_.begin(current) && offset < layout_.end(current))
                return current;
        }
        return layout_.locate(offset);
    }

    auto MultiFileDisk::select(std::size_t index) -> co::promise<void>
    {
        if (!open_files_.empty() && open_files_.front().index_ == index)
            co_return;
        for (auto it = open_files_.begin(); it != open_files_.end(); ++it)
        {
            if (it->index_ == index)
            {
                open_files_.splice(open_files_.begin(), open_files_, it);
                co_return;
            }
        }
        if (cancelled_())
            throw boost::system::system_error(boost::asio::error::operation_aborted);
        if (open_files_.size() >= max_open_files_)
        {
            auto victim = std::move(open_files_.back());
            open_files_.pop_back();
            co_await victim.disk_.flushAndClose();
        }
        const auto& file = files_[index];
        storage::SingleFileDiskAdaptor next(root_ / util::pathFromUtf8(file.path_), pool_);
        co_await next.openOrCreate(file.length_, truncate_[index]);
        truncate_[index] = false;
        open_files_.push_front({index, std::move(next), false});
    }

    auto MultiFileDisk::readAt(std::uint64_t offset, std::span<std::byte> buffer)
        -> co::promise<std::size_t>
    {
        std::size_t total = 0;
        while (!buffer.empty() && offset < layout_.size())
        {
            const auto i = member(offset);
            auto n = layout_.readPadding(i, offset, buffer);
            if (!n)
            {
                if (!files_[i].selected_)
                    break;
                if (open_files_.empty() || i != open_files_.front().index_)
                    co_await select(i);
                const auto length = std::min<std::uint64_t>(buffer.size(), layout_.end(i) - offset);
                n = co_await open_files_.front().disk_.readAt(offset - layout_.begin(i),
                                                              buffer.first(length));
            }
            if (!n)
                break;
            total += n;
            offset += n;
            buffer = buffer.subspan(n);
        }
        co_return total;
    }

    auto MultiFileDisk::writeAt(std::uint64_t offset, std::span<const std::byte> data)
        -> co::promise<void>
    {
        if (offset > layout_.size() || data.size() > layout_.size() - offset)
            throw std::out_of_range("Write outside v1 layout");
        while (!data.empty())
        {
            const auto i = member(offset);
            const auto start = layout_.begin(i);
            const bool padding = offset < start;
            const auto length =
                std::min<std::uint64_t>(data.size(), (padding ? start : layout_.end(i)) - offset);
            if (!padding && files_[i].selected_)
            {
                if (open_files_.empty() || i != open_files_.front().index_)
                    co_await select(i);
                open_files_.front().dirty_ = true;
                co_await open_files_.front().disk_.writeAt(offset - start, data.first(length));
            }
            data = data.subspan(length);
            offset += length;
        }
    }

    auto MultiFileDisk::flushAndClose() -> co::promise<void>
    {
        while (!open_files_.empty())
        {
            auto entry = std::move(open_files_.front());
            open_files_.pop_front();
            co_await entry.disk_.flushAndClose();
        }
    }

    auto MultiFileDisk::syncData() -> co::promise<void>
    {
        for (auto& entry : open_files_)
        {
            if (entry.dirty_)
            {
                co_await entry.disk_.syncData();
                entry.dirty_ = false;
            }
        }
    }

    auto MultiFileDisk::allocateSpace(storage::FileAllocMode mode, std::uint64_t)
        -> co::promise<void>
    {
        if (mode != storage::FileAllocMode::none)
            throw std::logic_error("Native v1 uses incremental file allocation");
        co_return;
    }
} // namespace aria2_next::bt::native
