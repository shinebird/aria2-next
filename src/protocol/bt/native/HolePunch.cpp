#include "protocol/bt/native/HolePunch.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"

#include <algorithm>
#include <array>
#include <cstring>

#include <boost/asio/ip/address.hpp>
#include <boost/endian/conversion.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace ip = boost::asio::ip;
        constexpr std::size_t v4_msg_size = 12;
        constexpr std::size_t v6_msg_size = 24;

        auto normalizeEndpoint(ip::tcp::endpoint ep) -> ip::tcp::endpoint
        {
            const auto addr = ep.address();
            if (addr.is_v6() && addr.to_v6().is_v4_mapped())
            {
                ep.address(ip::make_address_v4(ip::v4_mapped, addr.to_v6()));
            }
            return ep;
        }

        void validateEndpoint(const ip::tcp::endpoint& ep)
        {
            const auto addr = ep.address();
            if (ep.port() == 0 || addr.is_unspecified() || addr.is_multicast())
            {
                throw ProtocolError("Invalid BEP 55 holepunch endpoint");
            }
        }
    } // namespace

    auto encodeHolePunch(const HolePunchMessage& msg) -> std::string
    {
        const auto ep = normalizeEndpoint(msg.endpoint_);
        validateEndpoint(ep);
        const bool is_v6 = ep.address().is_v6();
        std::string out(is_v6 ? v6_msg_size : v4_msg_size, '\0');
        auto* raw = reinterpret_cast<unsigned char*>(out.data());
        raw[0] = static_cast<unsigned char>(msg.type_);
        raw[1] = is_v6 ? 1U : 0U;
        std::size_t offset = 2;
        if (is_v6)
        {
            const auto bytes = ep.address().to_v6().to_bytes();
            std::memcpy(raw + offset, bytes.data(), bytes.size());
            offset += bytes.size();
        }
        else
        {
            const auto bytes = ep.address().to_v4().to_bytes();
            std::memcpy(raw + offset, bytes.data(), bytes.size());
            offset += bytes.size();
        }
        boost::endian::store_big_u16(raw + offset, ep.port());
        offset += 2;
        const std::uint32_t err = (msg.type_ == HolePunchMsgType::error) ? msg.error_code_ : 0U;
        boost::endian::store_big_u32(raw + offset, err);
        return out;
    }

    auto decodeHolePunch(std::span<const std::byte> body) -> HolePunchMessage
    {
        if (body.size() != v4_msg_size && body.size() != v6_msg_size)
        {
            throw ProtocolError("Invalid BEP 55 holepunch message size");
        }
        const auto* raw = reinterpret_cast<const unsigned char*>(body.data());
        if (raw[0] > static_cast<unsigned char>(HolePunchMsgType::error))
        {
            throw ProtocolError("Unknown BEP 55 holepunch message type");
        }
        const auto type = static_cast<HolePunchMsgType>(raw[0]);
        const unsigned char addr_type = raw[1];
        if ((addr_type == 0U && body.size() != v4_msg_size) ||
            (addr_type == 1U && body.size() != v6_msg_size) || addr_type > 1U)
        {
            throw ProtocolError("Invalid BEP 55 holepunch address type");
        }

        ip::address addr;
        std::size_t offset = 2;
        if (addr_type == 0U)
        {
            ip::address_v4::bytes_type bytes{};
            std::memcpy(bytes.data(), raw + offset, bytes.size());
            addr = ip::address_v4(bytes);
            offset += bytes.size();
        }
        else
        {
            ip::address_v6::bytes_type bytes{};
            std::memcpy(bytes.data(), raw + offset, bytes.size());
            addr = ip::address_v6(bytes);
            offset += bytes.size();
        }
        const std::uint16_t port = boost::endian::load_big_u16(raw + offset);
        offset += 2;
        const std::uint32_t err = boost::endian::load_big_u32(raw + offset);
        const auto ep = normalizeEndpoint({addr, port});
        validateEndpoint(ep);
        return HolePunchMessage{
            .type_ = type,
            .endpoint_ = ep,
            .error_code_ = (type == HolePunchMsgType::error) ? err : 0U,
        };
    }

    auto HolePunchState::canRequestRendezvous(const Endpoint& target, Clock::time_point now) const
        -> bool
    {
        const auto norm = normalizeEndpoint(target);
        for (const auto& entry : pending_)
        {
            if (entry.endpoint_ == norm && now - entry.requested_at_ < retry_cooldown)
            {
                return false;
            }
        }
        return true;
    }

    void HolePunchState::recordRendezvous(const Endpoint& target, Clock::time_point now)
    {
        const auto norm = normalizeEndpoint(target);
        for (auto& entry : pending_)
        {
            if (entry.endpoint_ == norm)
            {
                entry.requested_at_ = now;
                return;
            }
        }
        if (pending_.size() >= max_pending)
        {
            pending_.pop_front();
        }
        pending_.push_back({norm, now});
    }

    void HolePunchState::clearTarget(const Endpoint& target) noexcept
    {
        const auto norm = normalizeEndpoint(target);
        std::erase_if(pending_, [&](const PendingEntry& entry) { return entry.endpoint_ == norm; });
    }

    auto HolePunchState::allowRelay(std::uint8_t from_slot, Clock::time_point now) -> bool
    {
        if (const auto it = last_relay_.find(from_slot);
            it != last_relay_.end() && now - it->second < relay_interval)
        {
            return false;
        }
        last_relay_[from_slot] = now;
        return true;
    }

    auto HolePunchState::decideRelay(const Endpoint& requester, const Endpoint& target,
                                     bool target_connected, bool target_supports_holepunch) noexcept
        -> RelayDecision
    {
        if (normalizeEndpoint(requester) == normalizeEndpoint(target))
        {
            return {false, HolePunchError::no_self};
        }
        if (!target_connected)
        {
            return {false, HolePunchError::no_such_peer};
        }
        if (!target_supports_holepunch)
        {
            return {false, HolePunchError::no_support};
        }
        return {true, HolePunchError::none};
    }
} // namespace aria2_next::bt::native
