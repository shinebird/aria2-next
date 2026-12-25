#include "protocol/bt/native/PeerPriority.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>

namespace aria2_next::bt::native
{
    namespace
    {
        constexpr auto makeCrc32cTable() noexcept -> std::array<std::uint32_t, 256>
        {
            std::array<std::uint32_t, 256> table{};
            for (std::uint32_t i = 0; i < 256; ++i)
            {
                std::uint32_t c = i;
                for (int j = 0; j < 8; ++j)
                    c = (c & 1U) ? (0x82F63B78U ^ (c >> 1)) : (c >> 1);
                table[i] = c;
            }
            return table;
        }

        constexpr auto kCrc32cTable = makeCrc32cTable();

        auto crc32cUpdate(std::uint32_t crc, std::span<const std::byte> data) noexcept
            -> std::uint32_t
        {
            for (const std::byte b : data)
            {
                const auto idx =
                    static_cast<std::size_t>((crc ^ std::to_integer<std::uint32_t>(b)) & 0xffU);
                crc = kCrc32cTable[idx] ^ (crc >> 8);
            }
            return crc;
        }

        auto normalizeAddress(const boost::asio::ip::address& addr) noexcept
            -> boost::asio::ip::address
        {
            if (addr.is_v6() && addr.to_v6().is_v4_mapped())
                return boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, addr.to_v6());
            return addr;
        }
    } // namespace

    auto crc32c(std::span<const std::byte> data) noexcept -> std::uint32_t
    {
        return ~crc32cUpdate(0xffffffffU, data);
    }

    auto canonicalPeerPriority(const boost::asio::ip::address& local_raw,
                               const boost::asio::ip::address& remote_raw) noexcept -> std::uint32_t
    {
        const auto local = normalizeAddress(local_raw);
        const auto remote = normalizeAddress(remote_raw);
        if (local.is_v4() != remote.is_v4())
            return std::numeric_limits<std::uint32_t>::max();

        if (local.is_v4())
        {
            auto a = local.to_v4().to_bytes();
            auto b = remote.to_v4().to_bytes();
            std::size_t prefix = 2; // /16
            if (a[0] == b[0] && a[1] == b[1])
                prefix = (a[2] == b[2]) ? 4 : 3; // /32 or /24
            for (std::size_t i = prefix; i < a.size(); ++i)
            {
                a[i] = 0;
                b[i] = 0;
            }
            if (b < a)
                std::swap(a, b);
            std::array<std::byte, 8> combined{};
            for (std::size_t i = 0; i < 4; ++i)
            {
                combined[i] = static_cast<std::byte>(a[i]);
                combined[4 + i] = static_cast<std::byte>(b[i]);
            }
            return crc32c(combined);
        }

        auto a = local.to_v6().to_bytes();
        auto b = remote.to_v6().to_bytes();
        std::size_t prefix = 6; // /48
        while (prefix < 16 &&
               std::equal(a.begin(), a.begin() + static_cast<std::ptrdiff_t>(prefix), b.begin()))
            ++prefix;
        for (std::size_t i = prefix; i < a.size(); ++i)
        {
            a[i] = 0;
            b[i] = 0;
        }
        if (b < a)
            std::swap(a, b);
        std::array<std::byte, 32> combined{};
        for (std::size_t i = 0; i < 16; ++i)
        {
            combined[i] = static_cast<std::byte>(a[i]);
            combined[16 + i] = static_cast<std::byte>(b[i]);
        }
        return crc32c(combined);
    }

    void SmartBan::recordFailedPiece(std::uint32_t piece, std::span<const std::byte> data,
                                     std::uint32_t block_size,
                                     std::span<const boost::asio::ip::address> block_ips)
    {
        if (data.empty() || !block_size || block_ips.empty())
            return;
        if (!failed_.contains(piece) && failed_.size() >= kMaxTrackedPieces)
            failed_.erase(failed_.begin());
        auto& attempts = failed_[piece];
        if (attempts.size() >= kMaxAttemptsPerPiece)
            attempts.pop_front();

        std::vector<BlockSample> samples;
        samples.reserve(block_ips.size());
        for (std::size_t b = 0; b < block_ips.size(); ++b)
        {
            const auto offset = b * static_cast<std::size_t>(block_size);
            if (offset >= data.size())
                break;
            const auto len = std::min<std::size_t>(block_size, data.size() - offset);
            const auto ip = normalizeAddress(block_ips[b]);
            if (ip.is_unspecified())
                samples.push_back({0U, {}});
            else
                samples.push_back({crc32c(data.subspan(offset, len)), ip});
        }
        attempts.push_back(std::move(samples));
    }

    auto SmartBan::recordGoodPiece(std::uint32_t piece, std::span<const std::byte> data,
                                   std::uint32_t block_size)
        -> std::vector<boost::asio::ip::address>
    {
        std::vector<boost::asio::ip::address> newly_banned;
        const auto it = failed_.find(piece);
        if (it == failed_.end() || !block_size)
            return newly_banned;

        std::vector<std::uint32_t> good_crcs;
        const std::size_t count = (data.size() + block_size - 1) / block_size;
        good_crcs.reserve(count);
        for (std::size_t b = 0; b < count; ++b)
        {
            const auto offset = b * static_cast<std::size_t>(block_size);
            const auto len = std::min<std::size_t>(block_size, data.size() - offset);
            good_crcs.push_back(crc32c(data.subspan(offset, len)));
        }

        std::set<boost::asio::ip::address> blamed;
        for (const auto& attempt : it->second)
        {
            for (std::size_t b = 0; b < attempt.size() && b < good_crcs.size(); ++b)
            {
                const auto& sample = attempt[b];
                if (sample.ip_.is_unspecified())
                    continue;
                if (sample.crc_ != good_crcs[b])
                    blamed.insert(sample.ip_);
            }
        }
        failed_.erase(it);

        for (const auto& ip : blamed)
        {
            if (banned_.contains(ip))
                continue;
            const auto count_strikes = ++strikes_[ip];
            if (count_strikes >= kBanStrikes && banned_.size() < kMaxBannedIps)
            {
                banned_.insert(ip);
                newly_banned.push_back(ip);
            }
        }
        return newly_banned;
    }

    auto SmartBan::isBanned(const boost::asio::ip::address& ip) const noexcept -> bool
    {
        return banned_.contains(normalizeAddress(ip));
    }

    SuperSeeder::SuperSeeder(std::size_t piece_count, std::size_t max_slots)
        : pieces_(piece_count), allowed_(max_slots), waiting_piece_(max_slots),
          remaining_pieces_(piece_count)
    {
    }

    auto SuperSeeder::assignNext(std::size_t slot) -> std::optional<std::uint32_t>
    {
        if (slot >= allowed_.size() || pieces_.empty())
            return std::nullopt;
        if (auto prev = waiting_piece_[slot]; prev && *prev < pieces_.size())
        {
            if (pieces_[*prev].active_owner_ == slot)
                pieces_[*prev].active_owner_.reset();
            waiting_piece_[slot].reset();
        }

        std::optional<std::uint32_t> best;
        std::uint32_t best_offers = std::numeric_limits<std::uint32_t>::max();
        for (std::size_t i = 0; i < pieces_.size(); ++i)
        {
            const auto piece = static_cast<std::uint32_t>(i);
            const auto& st = pieces_[i];
            if (st.propagated_ || allowed_[slot].contains(piece))
                continue;
            if (!best || st.offers_ < best_offers)
            {
                best = piece;
                best_offers = st.offers_;
                if (best_offers == 0U)
                    break;
            }
        }
        if (!best)
            return std::nullopt;
        auto& chosen = pieces_[*best];
        ++chosen.offers_;
        chosen.active_owner_ = slot;
        allowed_[slot].insert(*best);
        waiting_piece_[slot] = *best;
        return *best;
    }

    auto SuperSeeder::onPeerHave(std::size_t slot, std::uint32_t piece) -> std::vector<std::size_t>
    {
        std::vector<std::size_t> wake_slots;
        if (slot >= allowed_.size() || piece >= pieces_.size())
            return wake_slots;
        auto& st = pieces_[piece];
        // Confirm propagation only when a different peer reports having the piece.
        if (!st.propagated_ && st.offers_ > 0U && !allowed_[slot].contains(piece))
        {
            st.propagated_ = true;
            if (remaining_pieces_ > 0U)
                --remaining_pieces_;
            if (auto owner = st.active_owner_)
            {
                st.active_owner_.reset();
                if (*owner < waiting_piece_.size() && waiting_piece_[*owner] == piece)
                {
                    waiting_piece_[*owner].reset();
                    wake_slots.push_back(*owner);
                }
            }
        }
        return wake_slots;
    }

    void SuperSeeder::disconnect(std::size_t slot) noexcept
    {
        if (slot >= allowed_.size())
            return;
        if (auto prev = waiting_piece_[slot]; prev && *prev < pieces_.size())
        {
            if (pieces_[*prev].active_owner_ == slot)
                pieces_[*prev].active_owner_.reset();
        }
        waiting_piece_[slot].reset();
        allowed_[slot].clear();
    }

    auto SuperSeeder::isAllowed(std::size_t slot, std::uint32_t piece) const noexcept -> bool
    {
        if (remaining_pieces_ == 0U)
            return true;
        if (slot >= allowed_.size() || piece >= pieces_.size())
            return false;
        return pieces_[piece].propagated_ || allowed_[slot].contains(piece);
    }
} // namespace aria2_next::bt::native
