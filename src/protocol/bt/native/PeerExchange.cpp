#include "protocol/bt/native/PeerExchange.hpp"

#include <algorithm>
#include <cstring>
#include <string_view>
#include <utility>

#include <boost/asio/ip/address.hpp>
#include <boost/endian/conversion.hpp>

#include <libtorrent/bdecode.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace ip = boost::asio::ip;
        using Endpoint = PeerExchange::Endpoint;
        constexpr auto interval = std::chrono::minutes(1);

        auto normalize(Endpoint ep) -> Endpoint
        {
            auto ip = ep.address();
            if (ip.is_v6() && ip.to_v6().is_v4_mapped())
                ep.address(
                    boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, ip.to_v6()));
            return ep;
        }

        enum class Scope
        {
            invalid,
            loopback,
            local,
            global
        };
        auto scope(const ip::address& addr) -> Scope
        {
            if (addr.is_loopback())
                return Scope::loopback;
            if (addr.is_unspecified() || addr.is_multicast())
                return Scope::invalid;
            if (addr.is_v6())
            {
                const auto v6 = addr.to_v6();
                if (v6.is_link_local() || v6.scope_id())
                    return Scope::invalid;
                const auto first = v6.to_bytes()[0];
                if ((first & 0xfe) == 0xfc)
                    return Scope::local;
                return (first & 0xe0) == 0x20 ? Scope::global : Scope::invalid;
            }
            const auto b = addr.to_v4().to_bytes();
            if (!b[0] || b[0] >= 224 || (b[0] == 169 && b[1] == 254))
                return Scope::invalid;
            if (b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                (b[0] == 192 && b[1] == 168) || (b[0] == 100 && (b[1] & 0xc0) == 64))
                return Scope::local;
            return Scope::global;
        }

        void compact(std::string& bytes, const Endpoint& ep)
        {
            const auto address = ep.address();
            if (address.is_v4())
            {
                const auto octets = address.to_v4().to_bytes();
                bytes.append(reinterpret_cast<const char*>(octets.data()), octets.size());
            }
            else
            {
                const auto octets = address.to_v6().to_bytes();
                bytes.append(reinterpret_cast<const char*>(octets.data()), octets.size());
            }
            bytes += static_cast<char>(ep.port() >> 8);
            bytes += static_cast<char>(ep.port() & 255);
        }

        auto endpoint(std::string_view packed) -> Endpoint
        {
            const auto* data = reinterpret_cast<const unsigned char*>(packed.data());
            const auto port = boost::endian::load_big_u16(data + packed.size() - 2);
            if (packed.size() == 6)
                return {ip::address_v4(boost::endian::load_big_u32(data)), port};
            ip::address_v6::bytes_type bytes{};
            std::memcpy(bytes.data(), data, bytes.size());
            return normalize({ip::address_v6(bytes), port});
        }

        // In bencoded key order. Flags are optional hints, never proof that
        // a peer has a piece, supports encryption, or is reachable.
        constexpr std::array<std::string_view, 6> keys{"added",    "added.f", "added6",
                                                       "added6.f", "dropped", "dropped6"};
        using Fields = std::array<std::string_view, keys.size()>;
        auto fields(std::span<const std::byte> body) -> Fields
        {
            if (body.size() > max_extension_bytes)
                throw ProtocolError("Oversize PEX message");
            lt::error_code ec;
            const auto root =
                lt::bdecode(lt::span<const char>(reinterpret_cast<const char*>(body.data()),
                                                 static_cast<std::ptrdiff_t>(body.size())),
                            ec, nullptr, 8, 128);
            if (ec || root.type() != lt::bdecode_node::dict_t ||
                root.data_section().size() != static_cast<std::ptrdiff_t>(body.size()))
                throw ProtocolError("Invalid PEX dictionary");
            Fields result{};
            for (const auto& [k, v] : root.dict_items())
            {
                const auto it = std::ranges::find(keys, k);
                if (it == keys.end())
                    continue;
                auto& entry = result[static_cast<std::size_t>(it - keys.begin())];
                if (entry.data() || v.type() != lt::bdecode_node::string_t)
                    throw ProtocolError("Invalid PEX field");
                const auto value = v.string_value();
                entry = {value.data(), value.size()};
            }
            if (!result[0].data() && !result[2].data() && !result[4].data() && !result[5].data())
                throw ProtocolError("Missing PEX contacts");
            for (std::size_t i = 0; i < 2; ++i)
            {
                const auto stride = i ? 18U : 6U;
                const auto flags = result[2 * i + 1];
                if (result[2 * i].size() % stride || result[4 + i].size() % stride ||
                    (flags.data() && flags.size() != result[2 * i].size() / stride))
                    throw ProtocolError("Invalid compact PEX list");
            }
            return result;
        }
    } // namespace

    void PeerExchange::changed() noexcept
    {
        for (auto& peer : links_)
            if (peer.enabled_)
                peer.dirty_ = true;
    }

    void PeerExchange::connected(std::size_t slot, Endpoint remote, const PeerId& id, bool incoming,
                                 Endpoint local)
    {
        auto& peer = links_.at(slot);
        peer.id_ = id;
        peer.remote_ = normalize(remote);
        peer.local_ = normalize(local);
        peer.incoming_ = incoming;
        if (incoming)
            peer.remote_.port(0); // The source port is ephemeral.
        else
            changed();
    }

    void PeerExchange::disconnected(std::size_t slot) noexcept
    {
        auto& peer = links_[slot];
        const bool visible = peer.remote_.port() != 0;
        peer = {};
        // A last useful referral can outlive the socket that supplied it.
        // Never let the next occupant withdraw that previous peer's referrals.
        const auto bit = 1U << slot;
        for (auto& item : pending_)
            if (item.mask_ & bit)
                item.mask_ = (item.mask_ & ~bit) | (1U << links_.size());
        if (visible)
            changed();
    }

    auto PeerExchange::negotiate(std::size_t slot, std::uint8_t id, std::uint16_t port) -> bool
    {
        auto& peer = links_[slot];
        const bool notify = peer.incoming_ && peer.remote_.port() != port;
        if (notify)
        {
            peer.remote_.port(port);
            changed();
        }
        const bool enabled = id != 0;
        if (peer.enabled_ == enabled)
            return notify;
        peer.enabled_ = enabled;
        peer.dirty_ = enabled;
        if (!enabled)
            peer.sent_.clear();
        return true;
    }

    auto PeerExchange::eligible(const Link& recipient, const Endpoint& ep) const -> bool
    {
        if (!ep.port() || ep == recipient.remote_)
            return false;
        const auto kind = scope(ep.address());
        if (kind == Scope::invalid || kind != scope(recipient.remote_.address()))
            return false;
        if (ep.port() != port_)
            return true;
        return kind != Scope::loopback &&
               std::ranges::none_of(links_, [&](const Link& link)
                                    { return link.local_.address() == ep.address(); });
    }

    auto PeerExchange::next(std::size_t slot) const -> Clock::time_point
    {
        const auto& peer = links_[slot];
        return peer.dirty_ ? peer.send_after_ : Clock::time_point::max();
    }

    auto PeerExchange::take(std::size_t slot, Clock::time_point now) -> std::string
    {
        auto& peer = links_[slot];
        if (!peer.dirty_ || now < peer.send_after_)
            return {};
        peer.dirty_ = false;
        std::vector<Endpoint> current;
        std::array<std::string, keys.size()> parts;
        for (const auto& link : links_)
        {
            const auto& ep = link.remote_;
            if (&link == &peer || link.id_ == peer.id_ || !eligible(peer, ep) ||
                std::ranges::contains(current, ep))
                continue;
            current.push_back(ep);
            if (!std::ranges::contains(peer.sent_, ep))
            {
                const auto i = ep.address().is_v4() ? 0U : 2U;
                compact(parts[i], ep);
                parts[i + 1] += static_cast<char>(link.incoming_ ? 0 : 0x10);
            }
        }
        for (const auto& old : peer.sent_)
            if (!std::ranges::contains(current, old))
                compact(parts[old.address().is_v4() ? 4 : 5], old);
        std::string out;
        for (std::size_t i = 0; i < keys.size(); ++i)
        {
            if (parts[i].empty())
                continue;
            if (out.empty())
                out += 'd';
            out += std::to_string(keys[i].size());
            out += ':';
            out += keys[i];
            out += std::to_string(parts[i].size());
            out += ':';
            out += parts[i];
        }
        if (!out.empty())
        {
            out += 'e';
            peer.send_after_ = now + interval;
            peer.sent_ = std::move(current);
        }
        return out;
    }

    auto PeerExchange::receive(std::size_t slot, std::span<const std::byte> body,
                               Clock::time_point now) -> Delta
    {
        auto& peer = links_[slot];
        Delta result;
        if (!peer.enabled_ || now < peer.receive_after_)
            return result;
        // aria2c 1.37 sends an empty dictionary before it has any contacts.
        // It changes nothing and does not consume the first real update.
        if (body.size() == 2 && body[0] == std::byte{'d'} && body[1] == std::byte{'e'})
            return result;
        const auto values = fields(body);
        const bool initial = peer.receive_after_ == Clock::time_point{};
        if (!initial && (values[0].size() / 6 + values[2].size() / 18 > 50 ||
                         values[4].size() / 6 + values[5].size() / 18 > 50))
            throw ProtocolError("Excessive PEX update");
        peer.receive_after_ = now + interval;
        for (const auto i : {0U, 2U, 4U, 5U})
        {
            auto& entries = i < 4 ? result.added_ : result.dropped_;
            const auto stride = (i == 0 || i == 4) ? 6U : 18U;
            auto bytes = values[i];
            while (!bytes.empty() && entries.size() < capacity)
            {
                const auto ep = endpoint(bytes.substr(0, stride));
                bytes.remove_prefix(stride);
                if (!eligible(peer, ep) || std::ranges::contains(entries, ep))
                    continue;
                if (i >= 4 && std::ranges::contains(result.added_, ep))
                    throw ProtocolError("Conflicting PEX update");
                entries.push_back(ep);
            }
        }
        return result;
    }

    void PeerExchange::endorse(const Endpoint& ep, std::optional<std::uint8_t> source)
    {
        auto it = std::ranges::find(pending_, ep, &Recommendation::endpoint_);
        if (it == pending_.end())
            return;
        if (source)
            it->mask_ |= 1U << *source;
        else
            pending_.erase(it);
    }

    void PeerExchange::remember(std::span<const Endpoint> batch, std::uint8_t source)
    {
        for (const auto& ep : batch)
            pending_.push_back({ep, 1U << source});
    }

    void PeerExchange::withdraw(std::uint8_t source, std::span<const Endpoint> dropped,
                                std::vector<Endpoint>& queue, std::size_t cursor)
    {
        for (const auto& ep : dropped)
        {
            auto it = std::ranges::find(pending_, ep, &Recommendation::endpoint_);
            if (it == pending_.end())
                continue;
            it->mask_ &= ~(1U << source);
            if (it->mask_)
                continue;
            pending_.erase(it);
            const auto queued =
                std::find(queue.begin() + static_cast<std::ptrdiff_t>(cursor), queue.end(), ep);
            if (queued != queue.end())
                queue.erase(queued);
        }
    }
} // namespace aria2_next::bt::native
