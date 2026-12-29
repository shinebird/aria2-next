#include "protocol/bt/native/PieceWindow.hpp"

#include "protocol/bt/native/VerifiedPieces.hpp"

#include <algorithm>
#include <bit>
#include <limits>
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
        total_missing_blocks_ = 0U;
        total_inflight_blocks_ = 0U;
        remaining_unplaced_pieces_ = 0U;
        const auto total = static_cast<std::uint32_t>(file_.pieceCount());
        for (std::uint32_t i = 0U; i < total; ++i)
        {
            if (!verified.has(i) && (!file_.selection_ || file_.selection_->wanted_[i]))
                ++remaining_unplaced_pieces_;
        }
        const auto empty_index = total;
        for (auto& slot : slots_)
        {
            slot.index_ = empty_index;
            slot.missing_count_ = 0U;
            slot.inflight_count_ = 0U;
        }
        for (auto& slot : slots_)
            fill(slot);
    }

    void PieceWindow::setPiecePriorities(std::span<const std::uint8_t> weights)
    {
        piece_weights_.assign(weights.begin(), weights.end());
    }

    void PieceWindow::initAvailability(std::size_t piece_count)
    {
        availability_.assign(piece_count, 0U);
    }

    void PieceWindow::updateAvailability(std::span<const std::uint16_t> counts)
    {
        availability_.assign(counts.begin(), counts.end());
    }

    void PieceWindow::incrementAvailability(std::uint32_t piece) noexcept
    {
        if (piece < availability_.size() &&
            availability_[piece] < std::numeric_limits<std::uint16_t>::max())
        {
            ++availability_[piece];
        }
    }

    void PieceWindow::decrementAvailability(std::uint32_t piece) noexcept
    {
        if (piece < availability_.size() && availability_[piece] > 0U)
        {
            --availability_[piece];
        }
    }

    void PieceWindow::decrementAvailabilityBits(std::span<const std::byte> bits) noexcept
    {
        if (availability_.empty())
            return;
        const std::size_t total = availability_.size();
        const std::size_t nbytes = std::min(bits.size(), (total + 7U) / 8U);
        for (std::size_t byte_idx = 0U; byte_idx < nbytes; ++byte_idx)
        {
            auto v = std::to_integer<std::uint8_t>(bits[byte_idx]);
            while (v != 0U)
            {
                const auto bit = static_cast<unsigned>(std::countl_zero(v));
                const std::size_t idx = byte_idx * 8U + bit;
                if (idx < total && availability_[idx] > 0U)
                    --availability_[idx];
                v = static_cast<std::uint8_t>(v & ~(0x80U >> bit));
            }
        }
    }

    void PieceWindow::clearSlotCounts(Piece& slot) noexcept
    {
        total_missing_blocks_ -= slot.missing_count_;
        total_inflight_blocks_ -= slot.inflight_count_;
        slot.missing_count_ = 0U;
        slot.inflight_count_ = 0U;
    }

    auto PieceWindow::activePiece(std::uint32_t piece) const noexcept -> bool
    {
        for (const auto& s : slots_)
            if (s.index_ == piece)
                return true;
        return false;
    }

    void PieceWindow::fill(Piece& slot)
    {
        while (priority_pos_ < priority_.size())
        {
            const auto candidate = priority_[priority_pos_++];
            if (verified_->has(candidate) || activePiece(candidate) ||
                (file_.selection_ && !file_.selection_->wanted_[candidate]))
                continue;
            reset(slot, candidate);
            return;
        }
        if (!piece_weights_.empty() || (rarest_first_ && !availability_.empty()))
        {
            std::optional<std::uint32_t> best;
            int best_weight = -1;
            std::uint16_t best_count = std::numeric_limits<std::uint16_t>::max();
            const auto total = static_cast<std::uint32_t>(file_.pieceCount());
            for (std::uint32_t i = 0; i < total; ++i)
            {
                if (verified_->has(i) || activePiece(i) ||
                    (file_.selection_ && !file_.selection_->wanted_[i]) ||
                    (!in_priority_.empty() && in_priority_[i]))
                    continue;
                const int w = i < piece_weights_.size() ? static_cast<int>(piece_weights_[i]) : 1;
                const std::uint16_t c =
                    (rarest_first_ && i < availability_.size()) ? availability_[i] : 0U;
                // When rarest-first is enabled without priorities, skip zero-availability pieces
                // so the ascending fallback can cover them uniformly.
                if (piece_weights_.empty() && rarest_first_ && !c)
                    continue;
                const bool better =
                    !best || w > best_weight ||
                    (w == best_weight && rarest_first_ && c && (!best_count || c < best_count));
                if (better)
                {
                    best = i;
                    best_weight = w;
                    best_count = c ? c : std::numeric_limits<std::uint16_t>::max();
                    if (piece_weights_.empty() && best_count == 1)
                        break;
                }
            }
            if (best)
            {
                reset(slot, *best);
                return;
            }
        }
        while (next_ < file_.pieceCount() &&
               (verified_->has(next_) || activePiece(next_) ||
                (file_.selection_ && !file_.selection_->wanted_[next_]) ||
                (!in_priority_.empty() && in_priority_[next_])))
            ++next_;
        if (next_ == file_.pieceCount())
        {
            clearSlotCounts(slot);
            slot.index_ = next_;
            slot.owners_.clear();
            return;
        }
        reset(slot, next_++);
    }
    void PieceWindow::reset(Piece& slot, std::uint32_t index)
    {
        const bool is_new_piece = (slot.index_ != index);
        clearSlotCounts(slot);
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
        slot.missing_count_ = slot.remaining_;
        slot.inflight_count_ = 0U;
        total_missing_blocks_ += slot.missing_count_;
        if (is_new_piece && remaining_unplaced_pieces_ > 0U)
        {
            --remaining_unplaced_pieces_;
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

    auto PieceWindow::pick(std::uint8_t peer, std::span<const std::byte> available,
                           std::span<const std::uint32_t> allowed_pieces,
                           std::span<const std::uint32_t> suggested_pieces)
        -> std::optional<BlockRequest>
    {
        const bool filter_allowed = !allowed_pieces.empty();
        auto piece_allowed = [&](std::uint32_t piece) -> bool
        {
            return !filter_allowed ||
                   std::ranges::find(allowed_pieces, piece) != allowed_pieces.end();
        };

        auto try_slot = [&](Piece& slot) -> std::optional<BlockRequest>
        {
            const auto i = slot.index_;
            if (i >= file_.pieceCount() || !piece_allowed(i))
                return std::nullopt;
            if ((available[i / 8] & std::byte(0x80U >> (i % 8))) == std::byte{})
                return std::nullopt;
            while (slot.next_ < slot.owners_.size())
            {
                const auto b = slot.next_++;
                if (slot.owners_[b] != missing)
                    continue;
                slot.owners_[b] = peer;
                --slot.missing_count_;
                --total_missing_blocks_;
                ++slot.inflight_count_;
                ++total_inflight_blocks_;
                return slot.request(i, b);
            }
            return std::nullopt;
        };

        // Honor BEP 6 suggest_piece hints first when they fall inside the active window.
        if (!suggested_pieces.empty())
        {
            for (const auto hint : suggested_pieces)
            {
                for (std::uint32_t n = 0; n < count_; ++n)
                {
                    auto& slot = slots_[(head_ + n) % count_];
                    if (slot.index_ != hint)
                        continue;
                    if (auto req = try_slot(slot))
                        return req;
                }
            }
        }

        for (std::uint32_t n = 0; n < count_; ++n)
        {
            auto& slot = slots_[(head_ + n) % count_];
            if (slot.index_ >= file_.pieceCount())
                continue;
            if (auto req = try_slot(slot))
                return req;
        }
        return std::nullopt;
    }

    auto PieceWindow::isEndgame() const noexcept -> bool
    {
        return verified_ != nullptr && endgame_enabled_ && remaining_unplaced_pieces_ == 0U &&
               total_missing_blocks_ == 0U && total_inflight_blocks_ > 0U;
    }

    auto PieceWindow::pickEndgame(std::uint8_t peer, std::span<const std::byte> available,
                                  std::span<const BlockRequest> already_sent)
        -> std::optional<BlockRequest>
    {
        for (std::uint32_t n = 0; n < count_; ++n)
        {
            const auto& slot = slots_[(head_ + n) % count_];
            const auto i = slot.index_;
            if (i >= file_.pieceCount() || !slot.remaining_)
                continue;
            if ((available[i / 8] & std::byte(0x80U >> (i % 8))) == std::byte{})
                continue;
            for (std::uint32_t b = 0; b < slot.owners_.size(); ++b)
            {
                const auto owner = slot.owners_[b];
                if (owner == missing || owner == complete || owner == peer)
                    continue;
                const auto req = slot.request(i, b);
                if (std::ranges::find(already_sent, req) != already_sent.end())
                    continue;
                return req;
            }
        }
        return std::nullopt;
    }

    auto PieceWindow::accept(std::uint8_t peer, const MessageView& message,
                             const BlockRequest* unsent, std::uint64_t contributor,
                             bool allow_endgame, std::uint8_t* prev_owner) -> std::size_t
    {
        if (prev_owner)
            *prev_owner = missing;
        if (message.id_ != MessageId::piece || message.payload_.size() < 9)
            throw ProtocolError("Expected piece data");
        const auto* p = reinterpret_cast<const unsigned char*>(message.payload_.data());
        const auto i = boost::endian::load_big_u32(p);
        // A late duplicate can land in a gap between two active slots.
        if (!in_priority_.empty() || rarest_first_ || !piece_weights_.empty())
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
        Piece* slot_ptr = nullptr;
        if (last_slot_ < slots_.size() && slots_[last_slot_].index_ == i)
        {
            slot_ptr = &slots_[last_slot_];
        }
        else
        {
            auto it = std::ranges::find(slots_, i, &Piece::index_);
            if (it == slots_.end())
                throw ProtocolError("Piece outside current window");
            last_slot_ = static_cast<std::size_t>(it - slots_.begin());
            slot_ptr = &*it;
        }
        auto& slot = *slot_ptr;
        const auto offset = boost::endian::load_big_u32(p + 4);
        if (offset % block_size || offset >= slot.data_.size())
            throw ProtocolError("Invalid block offset");
        const auto b = offset / block_size;
        const auto request = slot.request(i, b);
        if (unsent && request == *unsent)
            throw ProtocolError("Unsent block request");
        const auto bytes = message.pieceData(request);
        auto& owner = slot.owners_[b];
        if (owner == complete || (owner != peer && (!allow_endgame || owner == missing)))
            return 0;
        if (prev_owner)
            *prev_owner = owner;
        if (owner == missing)
        {
            --slot.missing_count_;
            --total_missing_blocks_;
        }
        else
        {
            --slot.inflight_count_;
            --total_inflight_blocks_;
        }
        std::ranges::copy(bytes, slot.data_.begin() + offset);
        slot.contributors_[b] = contributor;
        owner = complete;
        --slot.remaining_;
        return bytes.size();
    }

    auto PieceWindow::reserveDirectTarget(std::uint8_t peer, std::uint32_t i, std::uint32_t offset,
                                          std::uint32_t length, const BlockRequest* unsent,
                                          bool allow_endgame) -> std::span<std::byte>
    {
        if (allow_endgame || (endgame_enabled_ && isEndgame()) || !length || length > block_size ||
            offset % block_size)
            return {};
        if (in_priority_.empty() && !rarest_first_ && piece_weights_.empty())
        {
            if (i < index() || i >= next_)
                return {};
        }
        if (verified_->has(i))
            return {};
        Piece* slot_ptr = nullptr;
        if (last_slot_ < slots_.size() && slots_[last_slot_].index_ == i)
        {
            slot_ptr = &slots_[last_slot_];
        }
        else
        {
            auto it = std::ranges::find(slots_, i, &Piece::index_);
            if (it == slots_.end())
                return {};
            last_slot_ = static_cast<std::size_t>(it - slots_.begin());
            slot_ptr = &*it;
        }
        auto& slot = *slot_ptr;
        if (offset >= slot.data_.size())
            return {};
        const auto b = offset / block_size;
        const auto request = slot.request(i, b);
        if (request.length_ != length || (unsent && request == *unsent))
            return {};
        if (slot.owners_[b] != peer)
            return {};
        ++slot.direct_readers_;
        return std::span<std::byte>(slot.data_).subspan(offset, length);
    }

    void PieceWindow::releaseDirectTarget(std::uint32_t i) noexcept
    {
        if (last_slot_ < slots_.size() && slots_[last_slot_].index_ == i)
        {
            if (slots_[last_slot_].direct_readers_ > 0U)
                --slots_[last_slot_].direct_readers_;
            return;
        }
        if (auto it = std::ranges::find(slots_, i, &Piece::index_); it != slots_.end())
        {
            if (it->direct_readers_ > 0U)
                --it->direct_readers_;
        }
    }

    auto PieceWindow::completeDirectTarget(std::uint8_t peer, std::uint32_t i, std::uint32_t offset,
                                           std::uint32_t length, std::uint64_t contributor,
                                           std::uint8_t* prev_owner) -> std::size_t
    {
        if (prev_owner)
            *prev_owner = missing;
        if (verified_->has(i))
            return 0U;
        Piece* slot_ptr = nullptr;
        if (last_slot_ < slots_.size() && slots_[last_slot_].index_ == i)
        {
            slot_ptr = &slots_[last_slot_];
        }
        else
        {
            auto it = std::ranges::find(slots_, i, &Piece::index_);
            if (it == slots_.end())
                return 0U;
            last_slot_ = static_cast<std::size_t>(it - slots_.begin());
            slot_ptr = &*it;
        }
        auto& slot = *slot_ptr;
        const auto b = offset / block_size;
        auto& owner = slot.owners_[b];
        if (owner != peer)
            return 0U;
        if (prev_owner)
            *prev_owner = owner;
        slot.contributors_[b] = contributor;
        owner = complete;
        --slot.inflight_count_;
        --total_inflight_blocks_;
        --slot.remaining_;
        return length;
    }

    auto PieceWindow::promoteReady() noexcept -> bool
    {
        if (index() < file_.pieceCount() && !slots_[head_].remaining_)
            return true;
        for (std::uint32_t n = 1; n < count_; ++n)
        {
            const auto pos = (head_ + n) % count_;
            if (slots_[pos].index_ < file_.pieceCount() && !slots_[pos].remaining_)
            {
                std::swap(slots_[head_], slots_[pos]);
                return true;
            }
        }
        return false;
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
        {
            --it->inflight_count_;
            --total_inflight_blocks_;
            ++it->missing_count_;
            ++total_missing_blocks_;
            it->next_ = std::min(it->next_, b);
        }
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
                --slot.inflight_count_;
                --total_inflight_blocks_;
                ++slot.missing_count_;
                ++total_missing_blocks_;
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
        slot.missing_count_ -= blocks;
        total_missing_blocks_ -= blocks;
        slot.remaining_ -= blocks;
        slot.next_ += blocks;
    }

    void PieceWindow::retry() { reset(slots_[head_], index()); }
    void PieceWindow::advance()
    {
        fill(slots_[head_]);
        head_ = (head_ + 1) % count_;
    }

    auto parseFilePriorities(std::string_view spec, std::size_t file_count)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> priorities(file_count, 1U); // default = normal
        if (spec.empty() || !file_count)
            return priorities;
        auto trim = [](std::string_view s) noexcept -> std::string_view
        {
            while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
                s.remove_prefix(1);
            while (!s.empty() && (s.back() == ' ' || s.back() == '\t'))
                s.remove_suffix(1);
            return s;
        };
        auto parse_level = [](std::string_view v) -> std::uint8_t
        {
            if (v == "0" || v == "low")
                return 0U;
            if (v == "1" || v == "normal")
                return 1U;
            if (v == "2" || v == "high")
                return 2U;
            if (v == "3" || v == "top")
                return 3U;
            throw std::invalid_argument("Invalid bt-file-priority level");
        };
        std::size_t pos = 0;
        while (pos <= spec.size())
        {
            const auto comma = spec.find(',', pos);
            const auto token = trim(spec.substr(
                pos, comma == std::string_view::npos ? spec.size() - pos : comma - pos));
            if (!token.empty())
            {
                const auto eq = token.find('=');
                if (eq == std::string_view::npos)
                    throw std::invalid_argument("Expected INDEX=PRIORITY in bt-file-priority");
                const auto idx_str = trim(token.substr(0, eq));
                const auto val_str = trim(token.substr(eq + 1));
                std::size_t idx = 0;
                for (char ch : idx_str)
                {
                    if (ch < '0' || ch > '9')
                        throw std::invalid_argument("Invalid file index in bt-file-priority");
                    idx = idx * 10 + static_cast<std::size_t>(ch - '0');
                }
                if (idx == 0 || idx > file_count)
                    throw std::invalid_argument("File index out of range in bt-file-priority");
                priorities[idx - 1] = parse_level(val_str);
            }
            if (comma == std::string_view::npos)
                break;
            pos = comma + 1;
        }
        return priorities;
    }
} // namespace aria2_next::bt::native
