#include "protocol/bt/native/PieceWindow.hpp"

#include <algorithm>
#include <stdexcept>

#include <boost/endian/conversion.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        constexpr std::uint8_t missing = 255, complete = 254;
    }

    PieceWindow::PieceWindow(const SingleFileV1& file, std::uint64_t budget) : file_(file)
    {
        if (!file.valid())
            throw std::invalid_argument("Invalid single-file torrent");
        size_ = static_cast<std::uint32_t>(std::min<std::uint64_t>(file.piece_size_, file.length_));
        count_ = static_cast<std::uint32_t>(
            std::min<std::uint64_t>({budget / size_, 8, file.piece_hashes_.size()}));
        if (!count_)
            throw std::length_error("Piece exceeds task budget");
    }
    auto PieceWindow::bytes() const -> std::uint64_t { return std::uint64_t(count_) * size_; }
    void PieceWindow::allocate(std::uint32_t first)
    {
        head_ = first;
        slots_.resize(count_);
        for (auto i = head_; i < head_ + count_ && i < file_.piece_hashes_.size(); ++i)
            reset(i);
    }
    void PieceWindow::reset(std::uint32_t index)
    {
        auto& slot = slots_[index % count_];
        const auto offset = std::uint64_t(index) * file_.piece_size_;
        const auto length =
            static_cast<std::uint32_t>(std::min<std::uint64_t>(file_.length_ - offset, size_));
        slot.data_.resize(length);
        slot.next_ = 0;
        slot.remaining_ = (length + block_size - 1) / block_size;
        slot.owners_.assign(slot.remaining_, missing);
    }
    auto PieceWindow::Piece::request(std::uint32_t index, std::uint32_t block) const -> BlockRequest
    {
        const auto offset = block * block_size;
        return {index, offset,
                std::min(block_size, static_cast<std::uint32_t>(data_.size()) - offset)};
    }
    auto PieceWindow::pick(std::uint8_t peer, std::span<const std::byte> available)
        -> std::optional<BlockRequest>
    {
        for (auto i = head_; i < head_ + count_ && i < file_.piece_hashes_.size(); ++i)
        {
            if ((available[i / 8] & std::byte(0x80U >> (i % 8))) == std::byte{})
                continue;
            auto& slot = slots_[i % count_];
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
    auto PieceWindow::accept(std::uint8_t peer, const MessageView& message) -> std::size_t
    {
        if (message.id_ != MessageId::piece || message.payload_.size() < 9)
            throw ProtocolError("Expected piece data");
        const auto* p = reinterpret_cast<const unsigned char*>(message.payload_.data());
        const auto i = boost::endian::load_big_u32(p);
        if (i < head_)
            return 0;
        if (i >= head_ + count_ || i >= file_.piece_hashes_.size())
            throw ProtocolError("Piece outside current window");
        auto& slot = slots_[i % count_];
        const auto offset = boost::endian::load_big_u32(p + 4);
        if (offset % block_size || offset >= slot.data_.size())
            throw ProtocolError("Invalid block offset");
        const auto b = offset / block_size;
        const auto bytes = message.pieceData(slot.request(i, b));
        auto& owner = slot.owners_[b];
        // Duplicate or late block after a choke. Never charge another peer's request.
        if (owner != peer)
            return 0;
        std::ranges::copy(bytes, slot.data_.begin() + offset);
        owner = complete;
        --slot.remaining_;
        return bytes.size();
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
    auto PieceWindow::index() const -> std::uint32_t { return head_; }
    auto PieceWindow::front() const -> std::span<const std::byte>
    {
        if (head_ >= file_.piece_hashes_.size())
            return {};
        const auto& slot = slots_[head_ % count_];
        if (slot.remaining_)
            return {};
        return slot.data_;
    }
    void PieceWindow::retry() { reset(head_); }
    void PieceWindow::advance()
    {
        if (head_ + count_ < file_.piece_hashes_.size())
            reset(head_ + count_);
        ++head_;
    }
} // namespace aria2_next::bt::native
