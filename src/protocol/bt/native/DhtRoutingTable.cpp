#include "protocol/bt/native/DhtRoutingTable.hpp"
#include "protocol/bt/native/PeerPriority.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <random>
#include <stdexcept>
#include <utility>

namespace aria2_next::bt::native
{
    namespace
    {
        constexpr auto lifetime = std::chrono::minutes(15);
        enum class Scope
        {
            invalid,
            loopback,
            local,
            global
        };

        auto scope(const boost::asio::ip::address& address) -> Scope
        {
            if (address.is_loopback())
                return Scope::loopback;
            if (address.is_v6())
            {
                const auto ip = address.to_v6();
                if (ip.scope_id())
                    return Scope::invalid;
                const auto first = ip.to_bytes()[0];
                if ((first & 0xfe) == 0xfc)
                    return Scope::local;
                return (first & 0xe0) == 0x20 ? Scope::global : Scope::invalid;
            }
            const auto b = address.to_v4().to_bytes();
            if (!b[0] || b[0] >= 224 || (b[0] == 169 && b[1] == 254))
                return Scope::invalid;
            if (b[0] == 10 || (b[0] == 172 && (b[1] & 0xf0) == 16) ||
                (b[0] == 192 && b[1] == 168) || (b[0] == 100 && (b[1] & 0xc0) == 64))
                return Scope::local;
            return Scope::global;
        }
    } // namespace

    auto validDhtAddress(const boost::asio::ip::address& address) -> bool
    {
        return scope(address) != Scope::invalid;
    }

    auto dhtReferralAllowed(const boost::asio::ip::address& source,
                            const boost::asio::ip::address& contact) -> bool
    {
        const auto origin = scope(source);
        return origin != Scope::invalid && origin == scope(contact);
    }

    DhtRoutingTable::DhtRoutingTable(DhtNode local) : local_(std::move(local))
    {
        if (!local_.endpoint_.port())
            throw std::invalid_argument("Expected bound DHT endpoint");
    }

    auto DhtRoutingTable::closer(const NodeId& a, const NodeId& b, const NodeId& target) noexcept
        -> bool
    {
        for (std::size_t i = 0; i < a.size(); ++i)
            if (a[i] != b[i])
                return (a[i] ^ target[i]) < (b[i] ^ target[i]);
        return false;
    }

    // Bucket i holds IDs whose first differing bit is i (MSB first).
    // Only the final bucket contains the local ID and can split again.
    auto DhtRoutingTable::index(const NodeId& id) const noexcept -> std::size_t
    {
        std::size_t prefix = 0;
        for (std::size_t i = 0; i < id.size(); ++i)
        {
            const auto diff = std::to_integer<unsigned char>(id[i] ^ local_.id_[i]);
            if (diff)
            {
                prefix += static_cast<std::size_t>(std::countl_zero(diff));
                break;
            }
            prefix += 8;
        }
        return std::min(prefix, buckets_.size() - 1);
    }

    void DhtRoutingTable::split()
    {
        const auto depth = buckets_.size() - 1;
        buckets_.emplace_back();
        buckets_.back().activity_ = buckets_[depth].activity_;
        auto& live = buckets_[depth].live_;
        auto& next = buckets_.back().live_;
        next.reserve(k);
        std::erase_if(live,
                      [&](const Entry& item)
                      {
                          if (index(item.node_.id_) == depth)
                              return false;
                          next.push_back(item);
                          return true;
                      });
    }

    namespace
    {
        auto computeBep42Crc(const boost::asio::ip::address& raw_address,
                             std::uint8_t rand_byte) noexcept -> std::uint32_t
        {
            const auto addr = (raw_address.is_v6() && raw_address.to_v6().is_v4_mapped())
                                  ? boost::asio::ip::address(boost::asio::ip::make_address_v4(
                                        boost::asio::ip::v4_mapped, raw_address.to_v6()))
                                  : raw_address;
            const std::uint8_t r = static_cast<std::uint8_t>(rand_byte & 0x07U);
            if (addr.is_v4())
            {
                constexpr std::array<std::uint8_t, 4> mask{0x03U, 0x0fU, 0x3fU, 0xffU};
                const auto octets = addr.to_v4().to_bytes();
                std::array<std::byte, 4> buf{};
                for (std::size_t i = 0; i < 4; ++i)
                    buf[i] = std::byte(octets[i] & mask[i]);
                buf[0] |= std::byte(r << 5U);
                return crc32c(buf);
            }
            constexpr std::array<std::uint8_t, 8> mask{0x01U, 0x03U, 0x07U, 0x0fU,
                                                       0x1fU, 0x3fU, 0x7fU, 0xffU};
            const auto octets = addr.to_v6().to_bytes();
            std::array<std::byte, 8> buf{};
            for (std::size_t i = 0; i < 8; ++i)
                buf[i] = std::byte(octets[i] & mask[i]);
            buf[0] |= std::byte(r << 5U);
            return crc32c(buf);
        }
    } // namespace

    auto bep42NodeIdValid(const NodeId& id, const boost::asio::ip::address& address) noexcept
        -> bool
    {
        if (scope(address) != Scope::global)
            return true;
        const std::uint32_t expected =
            computeBep42Crc(address, std::to_integer<std::uint8_t>(id[19]));
        const auto b0 = std::to_integer<std::uint8_t>(id[0]);
        const auto b1 = std::to_integer<std::uint8_t>(id[1]);
        const auto b2 = std::to_integer<std::uint8_t>(id[2]);
        return b0 == static_cast<std::uint8_t>((expected >> 24U) & 0xffU) &&
               b1 == static_cast<std::uint8_t>((expected >> 16U) & 0xffU) &&
               (b2 & 0xf8U) == static_cast<std::uint8_t>((expected >> 8U) & 0xf8U);
    }

    auto generateBep42NodeId(const boost::asio::ip::address& address,
                             std::uint8_t rand_byte) noexcept -> NodeId
    {
        NodeId id{};
        std::random_device rd;
        for (std::size_t i = 0; i < id.size(); ++i)
            id[i] = static_cast<std::byte>(rd() & 0xffU);
        const std::uint32_t crc = computeBep42Crc(address, rand_byte);
        id[0] = static_cast<std::byte>((crc >> 24U) & 0xffU);
        id[1] = static_cast<std::byte>((crc >> 16U) & 0xffU);
        id[2] = static_cast<std::byte>(((crc >> 8U) & 0xf8U) |
                                       (std::to_integer<std::uint8_t>(id[2]) & 0x07U));
        id[19] = static_cast<std::byte>(rand_byte);
        return id;
    }

    auto DhtRoutingTable::accepts(const DhtNode& node) const -> bool
    {
        if (node.id_ == local_.id_ || node.endpoint_ == local_.endpoint_ ||
            node.endpoint_.protocol() != local_.endpoint_.protocol() || !node.endpoint_.port() ||
            !validDhtAddress(node.endpoint_.address()))
            return false;
        if (enforce_bep42_ && !bep42NodeIdValid(node.id_, node.endpoint_.address()))
            return false;
        const auto conflict = [&](const Entry& e)
        { return (e.node_.id_ == node.id_) != (e.node_.endpoint_ == node.endpoint_); };
        for (const auto& bucket : buckets_)
            if (std::ranges::any_of(bucket.live_, conflict) ||
                std::ranges::any_of(bucket.spare_, conflict))
                return false;
        return true;
    }

    auto DhtRoutingTable::confirm(const DhtNode& node, Clock::time_point now) -> bool
    {
        if (!accepts(node))
            return false;
        const auto same = [&](const Entry& e) { return e.node_.id_ == node.id_; };
        const Entry fresh{node, now, ++revision_};
        for (;;)
        {
            const auto pos = index(node.id_);
            auto& bucket = buckets_[pos];
            bucket.activity_ = now;
            std::erase_if(bucket.live_, same);
            if (bucket.live_.size() < k)
            {
                bucket.live_.push_back(fresh);
                return true;
            }
            if (pos + 1 == buckets_.size())
            {
                split();
                continue;
            }
            auto& spare = bucket.spare_;
            std::erase_if(spare, same);
            if (spare.size() == 2)
                spare.erase(spare.begin());
            spare.push_back(fresh);
            return true;
        }
    }

    auto DhtRoutingTable::closest(const NodeId& target, std::size_t limit, const DhtNode* requester,
                                  Clock::time_point now) const -> std::vector<DhtNode>
    {
        std::vector<DhtNode> result;
        const auto before = [&](const DhtNode& a, const DhtNode& b)
        { return closer(a.id_, b.id_, target); };
        for (const auto& bucket : buckets_)
            for (const auto& entry : bucket.live_)
            {
                if (requester &&
                    (now - entry.seen_ >= lifetime || entry.node_.id_ == requester->id_ ||
                     entry.node_.endpoint_ == requester->endpoint_ ||
                     !dhtReferralAllowed(requester->endpoint_.address(),
                                         entry.node_.endpoint_.address())))
                    continue;
                const auto it = std::lower_bound(result.begin(), result.end(), entry.node_, before);
                if (it == result.end() && result.size() == limit)
                    continue;
                result.insert(it, entry.node_);
                if (result.size() > limit)
                    result.pop_back();
            }
        return result;
    }

    auto DhtRoutingTable::fresh(const DhtNode& node, Clock::time_point now) const -> bool
    {
        const auto& bucket = buckets_[index(node.id_)];
        const auto match = [&](const Entry& e)
        {
            return e.node_.id_ == node.id_ && e.node_.endpoint_ == node.endpoint_ &&
                   now - e.seen_ < lifetime;
        };
        return std::ranges::any_of(bucket.live_, match) ||
               std::ranges::any_of(bucket.spare_, match);
    }

    auto DhtRoutingTable::snapshot(Clock::time_point now) const -> std::vector<DhtNode>
    {
        std::vector<DhtNode> nodes;
        for (const auto& bucket : buckets_)
            for (const auto& e : bucket.live_)
                if (now - e.seen_ < lifetime)
                    nodes.push_back(e.node_);
        return nodes;
    }

    auto DhtRoutingTable::refreshTarget(Clock::time_point now, NodeId random)
        -> std::optional<NodeId>
    {
        for (std::size_t i = 0; i < buckets_.size(); ++i)
        {
            const auto pos = cursor_;
            cursor_ = (cursor_ + 1) % buckets_.size();
            auto& bucket = buckets_[pos];
            if (now - bucket.activity_ < lifetime)
                continue;
            bucket.activity_ = now;
            // All preceding bits match our ID. Only the terminal bucket has no differing bit.
            for (std::size_t bit = 0; bit < pos; ++bit)
            {
                const auto mask = std::byte{0x80} >> (bit % 8);
                random[bit / 8] = (random[bit / 8] & ~mask) | (local_.id_[bit / 8] & mask);
            }
            if (pos + 1 < buckets_.size())
            {
                const auto mask = std::byte{0x80} >> (pos % 8);
                random[pos / 8] = (random[pos / 8] & ~mask) | (~local_.id_[pos / 8] & mask);
            }
            return random;
        }
        return std::nullopt;
    }

    auto DhtRoutingTable::probe(Clock::time_point now) const -> std::optional<Probe>
    {
        const Entry* oldest = nullptr;
        for (const auto& bucket : buckets_)
        {
            if (bucket.spare_.empty() || now - bucket.spare_.back().seen_ >= lifetime)
                continue;
            const auto& first = bucket.live_.front();
            if (now - first.seen_ >= lifetime && (!oldest || first.seen_ < oldest->seen_))
                oldest = &first;
        }
        if (!oldest)
            return std::nullopt;
        return Probe{oldest->node_, oldest->revision_};
    }

    auto DhtRoutingTable::replace(const Probe& probe, Clock::time_point now) -> bool
    {
        auto& bucket = buckets_[index(probe.node_.id_)];
        if (bucket.spare_.empty() || now - bucket.spare_.back().seen_ >= lifetime)
            return false;
        auto& live = bucket.live_;
        const auto it = std::ranges::find(live, probe.revision_, &Entry::revision_);
        if (it == live.end() || it->node_.endpoint_ != probe.node_.endpoint_ ||
            it->node_.id_ != probe.node_.id_ || now - it->seen_ < lifetime)
            return false;
        live.erase(it);
        const auto& spare = bucket.spare_.back();
        live.insert(std::ranges::upper_bound(live, spare.seen_, {}, &Entry::seen_), spare);
        bucket.spare_.pop_back();
        return true;
    }
} // namespace aria2_next::bt::native
