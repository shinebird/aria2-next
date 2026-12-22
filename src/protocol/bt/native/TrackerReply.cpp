#include "protocol/bt/native/TrackerReply.hpp"

#include "protocol/bt/native/PeerProtocol.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <utility>

#include <boost/asio/ip/address.hpp>
#include <boost/endian/conversion.hpp>
#include <boost/system/error_code.hpp>

#include <libtorrent/bdecode.hpp>

namespace aria2_next::bt::native
{
    namespace ip = boost::asio::ip;

    void TrackerPeers::add(ip::address address, std::uint16_t port)
    {
        if (address.is_v6() && address.to_v6().is_v4_mapped())
            address = ip::make_address_v4(ip::v4_mapped, address.to_v6());
        if (!port || address.is_unspecified() || address.is_multicast())
            return;
        auto& list = address.is_v6() ? v6_ : v4_;
        const Endpoint endpoint(address, port);
        if (list.size() < 32 && seen_.insert(endpoint).second)
            list.push_back(endpoint);
    }

    auto TrackerPeers::finish(std::int64_t wait) const -> TrackerReply
    {
        TrackerReply reply;
        if (wait < 0 || wait > 86400)
            throw ProtocolError("Invalid tracker interval");
        reply.interval_ = std::chrono::seconds(wait);
        reply.peers_.reserve(v4_.size() + v6_.size());
        for (std::size_t i = 0; i < std::max(v4_.size(), v6_.size()); ++i)
        {
            if (i < v4_.size())
                reply.peers_.push_back(v4_[i]);
            if (i < v6_.size())
                reply.peers_.push_back(v6_[i]);
        }
        return reply;
    }

    namespace
    {
        void appendCompact(TrackerPeers& peers, std::string_view compact, std::size_t width)
        {
            const auto stride = width + 2;
            if (compact.size() % stride)
                throw ProtocolError("Invalid compact tracker length");
            for (std::size_t offset = 0; offset < compact.size(); offset += stride)
            {
                const auto* data = reinterpret_cast<const unsigned char*>(compact.data() + offset);
                const auto port = boost::endian::load_big_u16(data + width);
                if (width == 4)
                    peers.add(ip::address_v4(boost::endian::load_big_u32(data)), port);
                else
                {
                    ip::address_v6::bytes_type bytes{};
                    std::memcpy(bytes.data(), data, bytes.size());
                    peers.add(ip::address_v6(bytes), port);
                }
            }
        }

        void appendField(TrackerPeers& peers, const lt::bdecode_node& node, std::size_t width)
        {
            if (!node)
                return;
            if (node.type() != lt::bdecode_node::string_t)
                throw ProtocolError("Expected compact tracker addresses");
            const auto bytes = node.string_value();
            appendCompact(peers, {bytes.data(), bytes.size()}, width);
        }

        void addHost(std::vector<TrackerHost>& hosts, std::string_view value, std::uint16_t port)
        {
            // Only DNS host labels. Do not pass malformed numeric addresses to getaddrinfo.
            std::string name(value);
            std::size_t label = 0;
            bool alpha = false;
            for (auto& c : name)
            {
                if (c >= 'A' && c <= 'Z')
                    c = static_cast<char>(c + ('a' - 'A'));
                if (c == '.')
                {
                    if (!label)
                        return;
                    label = 0;
                    continue;
                }
                if (c >= 'a' && c <= 'z')
                    alpha = true;
                else if ((c < '0' || c > '9') && (c != '-' || !label))
                    return;
                if (++label > 63)
                    return;
            }
            if (!alpha || name.back() == '-' || name.contains("-."))
                return;
            auto it = std::ranges::find(hosts, name, &TrackerHost::name_);
            if (it == hosts.end())
            {
                if (hosts.size() < 8)
                    hosts.push_back({std::move(name), {port}});
                return;
            }
            auto& ports = it->ports_;
            if (ports.size() < 32 && std::ranges::find(ports, port) == ports.end())
                ports.push_back(port);
        }

        void appendList(TrackerPeers& peers, const lt::bdecode_node& list,
                        std::vector<TrackerHost>& hosts)
        {
            const auto count = list.list_size();
            for (int i = 0; i < count; ++i)
            {
                const auto entry = list.list_at(i);
                if (entry.type() != lt::bdecode_node::dict_t)
                    continue;
                const auto raw = entry.dict_find_string_value("ip");
                const auto number = entry.dict_find_int_value("port");
                if (raw.empty() || raw.size() > 253 || number < 1 || number > 65535)
                    continue;
                const std::string_view value(raw.data(), raw.size());
                if (value.contains('\0') || value.contains('%'))
                    continue;
                const auto port = static_cast<std::uint16_t>(number);
                boost::system::error_code ec;
                const auto address = ip::make_address(value, ec);
                if (!ec)
                    peers.add(address, port);
                else
                    addHost(hosts, value, port);
            }
        }
    } // namespace

    auto decodeUdpPeers(std::string_view compact, bool ipv6, std::uint32_t interval) -> TrackerReply
    {
        TrackerPeers peers;
        appendCompact(peers, compact, ipv6 ? 16U : 4U);
        return peers.finish(interval);
    }

    auto decodeTrackerReply(std::string_view body, std::vector<TrackerHost>* hosts) -> TrackerReply
    {
        lt::error_code ec;
        const auto root = lt::bdecode(
            lt::span<const char>(body.data(), static_cast<std::ptrdiff_t>(body.size())), ec);
        if (ec || root.type() != lt::bdecode_node::dict_t || root.dict_find("failure reason"))
            throw ProtocolError("Tracker reply rejected");
        TrackerPeers peers;
        std::vector<TrackerHost> names;
        const auto field = root.dict_find("peers");
        const bool list = field && field.type() == lt::bdecode_node::list_t;
        if (list)
            appendList(peers, field, names);
        else
            appendField(peers, field, 4);
        appendField(peers, root.dict_find("peers6"), 16);
        const auto wait = std::max(root.dict_find_int_value("interval", 0),
                                   root.dict_find_int_value("min interval", 0));
        auto reply = peers.finish(wait);
        if (reply.peers_.empty() && list && field.list_size() && names.empty())
            throw ProtocolError("No valid tracker addresses");
        if (hosts)
        {
            hosts->clear();
            if (reply.peers_.empty())
                *hosts = std::move(names);
        }
        return reply;
    }
} // namespace aria2_next::bt::native
