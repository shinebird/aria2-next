#include "protocol/bt/native/PieceWindow.hpp"

#include "protocol/bt/native/VerifiedPieces.hpp"

#include <algorithm>
#include <stdexcept>

#include <boost/endian/conversion.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        constexpr std::uint8_t missing = 255, complete = 254;
    }

    PieceWindow::PieceWindow(const V1Payload& file, std::uint64_t budget) : file_(file)
    {
        if (!file.valid())
            throw std::invalid_argument("Invalid piece layout");
        size_ = static_cast<std::uint32_t>(std::min<std::uint64_t>(file.piece_size_, file.length_));
        count_ = static_cast<std::uint32_t>(
            std::min<std::uint64_t>({budget / size_, 8, file.pieceCount()}));
        if (!count_)
            throw std::length_error("Piece exceeds task budget");
    }
    auto PieceWindow::bytes() const -> std::uint64_t { return std::uint64_t(count_) * size_; }
    void PieceWindow::allocate(const VerifiedPieces& verified,
                               std::span<const std::uint32_t> priority)
    {
        verified_ = &verified;
        head_ = next_ = 0;
        priority_pos_ = 0;
        priority_.clear();
        in_priority_.clear();
        if (!priority.empty())
        {
            in_priority_.assign(file_.pieceCount(), 0);
            priority_.reserve(priority.size());
            for (const auto p : priority)
            {
                if (p >= file_.pieceCount() || in_priority_[p])
                    continue;
                in_priority_[p] = 1;
                priority_.push_back(p);
            }
            if (priority_.empty())
                in_priority_.clear();
        }
        slots_.resize(count_);
        for (auto& slot : slots_)
            fill(slot);
    }
    void PieceWindow::fill(Piece& slot)
    {
        while (priority_pos_ < priority_.size())
        {
            const auto candidate = priority_[priority_pos_++];
            if (verified_->has(candidate) ||
                (file_.selection_ && !file_.selection_->wanted_[candidate]))
                continue;
            reset(slot, candidate);
            return;
        }
        while (next_ < file_.pieceCount() &&
               (verified_->has(next_) || (file_.selection_ && !file_.selection_->wanted_[next_]) ||
                (!in_priority_.empty() && in_priority_[next_])))
            ++next_;
        if (next_ == file_.pieceCount())
        {
            slot.index_ = next_;
            slot.owners_.clear();
            return;
        }
        reset(slot, next_++);
    }
    void PieceWindow::reset(Piece& slot, std::uint32_t index)
    {
        slot.index_ = index;
        const auto offset = std::uint64_t(index) * file_.piece_size_;
        const auto length =
            file_.pureV2() ? file_.v2_->piece(index).size_ : file_.slotLength(index);
        slot.data_.resize(length);
        slot.next_ = 0;
        slot.remaining_ = (length + block_size - 1) / block_size;
        slot.owners_.assign(slot.remaining_, missing);
        slot.contributors_.assign(slot.remaining_, 0U);
        // Keep the original request size for mixed blocks. A fully virtual
        // block, including a short last one, never needs an owner.
        for (const auto& pad : file_.paddingFor(index))
        {
            const auto begin = std::max(offset, pad.begin_) - offset;
            const auto end = std::min(offset + length, pad.end_) - offset;
            for (auto b = (begin + block_size - 1) / block_size;
                 b < slot.owners_.size() &&
                 std::min<std::uint64_t>((b + 1) * block_size, length) <= end;
                 ++b)
            {
                slot.owners_[b] = complete;
                --slot.remaining_;
            }
        }
    }
    auto PieceWindow::Piece::request(std::uint32_t index, std::uint32_t block) const -> BlockRequest
    {
        const auto offset = block * block_size;
        return {index, offset,
                std::min(block_size, static_cast<std::uint32_t>(data_.size()) - offset)};
    }
    // Only the current window can make progress. Completed out-of-order slots
    // and virtual blocks no longer need a source.
    auto PieceWindow::canSupply(std::span<const std::byte> available) const -> bool
    {
        for (const auto& slot : slots_)
        {
            const auto i = slot.index_;
            if (i < file_.pieceCount() && slot.remaining_ &&
                (available[i / 8] & std::byte(0x80U >> (i % 8))) != std::byte{})
                return true;
        }
        return false;
    }

    auto PieceWindow::pick(std::uint8_t peer, std::span<const std::byte> available)
        -> std::optional<BlockRequest>
    {
        for (std::uint32_t n = 0; n < count_; ++n)
        {
            auto& slot = slots_[(head_ + n) % count_];
            const auto i = slot.index_;
            if (i >= file_.pieceCount())
                break;
            if ((available[i / 8] & std::byte(0x80U >> (i % 8))) == std::byte{})
                continue;
            while (slot.next_ < slot.owners_.size())
            {
                const auto b = slot.next_++;
                if (slot.owners_[b] != missing)
                    continue;
                slot.owners_[b] = peer;
                return slot.request(i, b);
            }
        }
        return std::nullopt;
    }
    auto PieceWindow::accept(std::uint8_t peer, const MessageView& message,
                             const BlockRequest* unsent, std::uint64_t contributor) -> std::size_t
    {
        if (message.id_ != MessageId::piece || message.payload_.size() < 9)
            throw ProtocolError("Expected piece data");
        const auto* p = reinterpret_cast<const unsigned char*>(message.payload_.data());
        const auto i = boost::endian::load_big_u32(p);
        // A late duplicate can land in a gap between two active slots.
        if (!in_priority_.empty())
        {
            if (verified_->has(i))
                return 0;
        }
        else
        {
            if (i < index() || verified_->has(i))
                return 0;
            if (i >= next_)
                throw ProtocolError("Piece outside current window");
        }
        auto it = std::ranges::find(slots_, i, &Piece::index_);
        if (it == slots_.end())
            throw ProtocolError("Piece outside current window");
        auto& slot = *it;
        const auto offset = boost::endian::load_big_u32(p + 4);
        if (offset % block_size || offset >= slot.data_.size())
            throw ProtocolError("Invalid block offset");
        const auto b = offset / block_size;
        const auto request = slot.request(i, b);
        if (unsent && request == *unsent)
            throw ProtocolError("Unsent block request");
        const auto bytes = message.pieceData(request);
        auto& owner = slot.owners_[b];
        // Duplicate or late block after a choke. Never charge another peer's request.
        if (owner != peer)
            return 0;
        std::ranges::copy(bytes, slot.data_.begin() + offset);
        slot.contributors_[b] = contributor;
        owner = complete;
        --slot.remaining_;
        return bytes.size();
    }
    auto PieceWindow::release(std::uint8_t peer, BlockRequest request,
                              std::optional<std::uint8_t> next) -> bool
    {
        const auto it = std::ranges::find(slots_, request.piece_, &Piece::index_);
        const auto b = request.offset_ / block_size;
        if (it == slots_.end() || b >= it->owners_.size() || it->owners_[b] != peer ||
            it->request(it->index_, b) != request)
            return false;
        it->owners_[b] = next.value_or(missing);
        if (!next)
            it->next_ = std::min(it->next_, b);
        return true;
    }
    auto PieceWindow::reclaim(std::uint8_t peer) -> std::uint32_t
    {
        std::uint32_t released = 0;
        for (auto& slot : slots_)
        {
            for (std::uint32_t i = 0; i < slot.owners_.size(); ++i)
            {
                if (slot.owners_[i] != peer)
                    continue;
                slot.owners_[i] = missing;
                slot.next_ = std::min(slot.next_, i);
                ++released;
            }
        }
        return released;
    }
    auto PieceWindow::index() const -> std::uint32_t { return slots_[head_].index_; }
    auto PieceWindow::front() -> std::span<std::byte>
    {
        if (index() >= file_.pieceCount())
            return {};
        auto& slot = slots_[head_];
        if (slot.remaining_)
            return {};
        return slot.data_;
    }
    auto PieceWindow::frontContributors() const -> std::span<const std::uint64_t>
    {
        if (index() >= file_.pieceCount())
            return {};
        return slots_[head_].contributors_;
    }
    auto PieceWindow::nextGap() -> Gap
    {
        auto& slot = slots_[head_];
        const auto& owners = slot.owners_;
        while (slot.next_ < owners.size() && owners[slot.next_] == complete)
            ++slot.next_;
        if (slot.next_ == owners.size() || owners[slot.next_] != missing)
            throw std::logic_error("Expected a reclaimed piece range");
        auto end = slot.next_ + 1;
        while (end < owners.size() && owners[end] == missing)
            ++end;
        const auto offset = slot.next_ * block_size;
        const auto limit = std::min<std::size_t>(end * block_size, slot.data_.size());
        return {offset, std::span(slot.data_).subspan(offset, limit - offset)};
    }

    void PieceWindow::completeGap(Gap gap)
    {
        auto& slot = slots_[head_];
        const auto blocks =
            static_cast<std::uint32_t>((gap.bytes_.size() + block_size - 1) / block_size);
        if (!blocks || blocks > slot.remaining_ || gap.offset_ != slot.next_ * block_size ||
            gap.bytes_.data() != slot.data_.data() + gap.offset_ ||
            blocks > slot.owners_.size() - slot.next_)
            throw std::logic_error("Invalid piece range");
        std::fill_n(slot.owners_.begin() + slot.next_, blocks, complete);
        slot.remaining_ -= blocks;
        slot.next_ += blocks;
    }

    void PieceWindow::retry() { reset(slots_[head_], index()); }
    void PieceWindow::advance()
    {
        fill(slots_[head_]);
        head_ = (head_ + 1) % count_;
    }
} // namespace aria2_next::bt::native
