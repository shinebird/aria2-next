#include "protocol/bt/native/PeerPriority.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <utility>

#include <boost/endian/conversion.hpp>

#include <openssl/evp.h>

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

    auto allowedFastSet(const boost::asio::ip::address& remote_ip,
                        std::span<const std::byte, 20> info_hash, std::uint32_t num_pieces,
                        std::size_t k) -> std::vector<std::uint32_t>
    {
        std::vector<std::uint32_t> result;
        if (!num_pieces || !k)
            return result;
        const auto norm = normalizeAddress(remote_ip);
        const std::size_t target = std::min<std::size_t>(k, num_pieces);
        result.reserve(target);

        // BEP 6: x = (ipv4 & 0xffffff00) || info_hash (IPv6 uses first 4 bytes & 0xffffff00)
        std::array<unsigned char, 24> x{};
        if (norm.is_v4())
        {
            const auto octets = norm.to_v4().to_bytes();
            x[0] = octets[0];
            x[1] = octets[1];
            x[2] = octets[2];
            x[3] = 0U;
        }
        else
        {
            const auto octets = norm.to_v6().to_bytes();
            x[0] = octets[0];
            x[1] = octets[1];
            x[2] = octets[2];
            x[3] = 0U;
        }
        std::memcpy(x.data() + 4, info_hash.data(), info_hash.size());

        std::array<unsigned char, 20> digest{};
        unsigned int digest_len = 0;
        if (EVP_Digest(x.data(), x.size(), digest.data(), &digest_len, EVP_sha1(), nullptr) != 1 ||
            digest_len != 20U)
            return result;

        constexpr std::size_t max_rounds = 1024;
        std::size_t round = 0;
        while (result.size() < target && round++ < max_rounds)
        {
            for (std::size_t i = 0; i < 5 && result.size() < target; ++i)
            {
                const std::uint32_t val = boost::endian::load_big_u32(digest.data() + i * 4);
                const std::uint32_t index = val % num_pieces;
                if (std::ranges::find(result, index) == result.end())
                    result.push_back(index);
            }
            if (result.size() < target)
            {
                std::array<unsigned char, 20> next{};
                if (EVP_Digest(digest.data(), digest.size(), next.data(), &digest_len, EVP_sha1(),
                               nullptr) != 1 ||
                    digest_len != 20U)
                    break;
                digest = next;
            }
        }
        return result;
    }

    auto ChokeScheduler::evaluate(std::span<const PeerMetrics> peers, Clock::time_point now)
        -> std::vector<std::size_t>
    {
        std::vector<PeerMetrics> interested;
        interested.reserve(peers.size());
        for (const auto& p : peers)
            if (p.interested_)
                interested.push_back(p);

        // Sort: non-snubbed ahead of snubbed, higher recent_bytes_ first, deterministic slot
        // tie-break.
        std::ranges::sort(interested,
                          [](const PeerMetrics& a, const PeerMetrics& b)
                          {
                              if (a.snubbed_ != b.snubbed_)
                                  return !a.snubbed_;
                              if (a.recent_bytes_ != b.recent_bytes_)
                                  return a.recent_bytes_ > b.recent_bytes_;
                              return a.slot_ < b.slot_;
                          });

        std::vector<std::size_t> unchoked;
        unchoked.reserve(max_unchoked_ + 1);
        for (const auto& p : interested)
        {
            if (unchoked.size() >= max_unchoked_)
                break;
            unchoked.push_back(p.slot_);
        }

        // Collect choked interested candidates for optimistic unchoke rotation.
        std::vector<std::size_t> choked;
        for (const auto& p : interested)
            if (std::ranges::find(unchoked, p.slot_) == unchoked.end())
                choked.push_back(p.slot_);

        if (choked.empty())
        {
            optimistic_slot_.reset();
        }
        else
        {
            const bool keep_current =
                optimistic_slot_.has_value() &&
                std::ranges::find(choked, *optimistic_slot_) != choked.end() &&
                last_optimistic_ != Clock::time_point{} &&
                now - last_optimistic_ < kOptimisticInterval;
            if (!keep_current)
            {
                std::ranges::sort(choked);
                optimistic_slot_ = choked[optimistic_cursor_++ % choked.size()];
                last_optimistic_ = now;
            }
            unchoked.push_back(*optimistic_slot_);
        }
        last_rechoke_ = now;
        std::ranges::sort(unchoked);
        return unchoked;
    }

    auto parseSeedChokingAlgorithm(std::string_view name) noexcept -> SeedChokingAlgorithm
    {
        if (name == "fastest_upload")
            return SeedChokingAlgorithm::fastest_upload;
        if (name == "anti_leech")
            return SeedChokingAlgorithm::anti_leech;
        return SeedChokingAlgorithm::round_robin;
    }

    auto SeedChokeScheduler::evaluate(std::span<const PeerMetrics> peers, Clock::time_point now)
        -> std::vector<std::size_t>
    {
        std::vector<PeerMetrics> eligible;
        eligible.reserve(peers.size());
        for (const auto& p : peers)
        {
            if (p.interested_)
                eligible.push_back(p);
        }
        if (eligible.empty())
            return {};

        auto anti_leech_score = [](const PeerMetrics& p) noexcept -> double
        {
            // Prefer peers near completion (about to become seeds) or near start (bootstrap).
            const double x = std::clamp(p.progress_, 0.0, 1.0);
            const double u = std::abs(x - 0.5) * 2.0; // 1.0 at edges, 0.0 at midpoint
            return u + static_cast<double>(p.upload_rate_) * 1e-9;
        };

        std::vector<std::size_t> chosen;
        chosen.reserve(std::min(max_unchoked_, eligible.size()));
        if (algo_ == SeedChokingAlgorithm::fastest_upload)
        {
            std::stable_sort(eligible.begin(), eligible.end(),
                             [](const PeerMetrics& a, const PeerMetrics& b)
                             {
                                 return a.upload_rate_ != b.upload_rate_
                                            ? a.upload_rate_ > b.upload_rate_
                                            : a.slot_ < b.slot_;
                             });
            for (std::size_t i = 0; i < eligible.size() && chosen.size() < max_unchoked_; ++i)
                chosen.push_back(eligible[i].slot_);
        }
        else if (algo_ == SeedChokingAlgorithm::anti_leech)
        {
            std::stable_sort(eligible.begin(), eligible.end(),
                             [&](const PeerMetrics& a, const PeerMetrics& b)
                             {
                                 const double sa = anti_leech_score(a);
                                 const double sb = anti_leech_score(b);
                                 return sa != sb ? sa > sb : a.slot_ < b.slot_;
                             });
            for (std::size_t i = 0; i < eligible.size() && chosen.size() < max_unchoked_; ++i)
                chosen.push_back(eligible[i].slot_);
        }
        else
        {
            // round_robin: order by oldest unchoke timestamp, breaking ties via rotating cursor.
            const std::size_t start = rr_cursor_ % eligible.size();
            std::rotate(eligible.begin(), eligible.begin() + static_cast<std::ptrdiff_t>(start),
                        eligible.end());
            std::stable_sort(eligible.begin(), eligible.end(),
                             [&](const PeerMetrics& a, const PeerMetrics& b)
                             {
                                 const auto ta = last_unchoked_.contains(a.slot_)
                                                     ? last_unchoked_[a.slot_]
                                                     : Clock::time_point{};
                                 const auto tb = last_unchoked_.contains(b.slot_)
                                                     ? last_unchoked_[b.slot_]
                                                     : Clock::time_point{};
                                 return ta < tb;
                             });
            for (std::size_t i = 0; i < eligible.size() && chosen.size() < max_unchoked_; ++i)
                chosen.push_back(eligible[i].slot_);
            rr_cursor_ = (rr_cursor_ + 1U) % eligible.size();
        }
        for (const auto slot : chosen)
            last_unchoked_[slot] = now;
        std::sort(chosen.begin(), chosen.end());
        return chosen;
    }
} // namespace aria2_next::bt::native
