#include "protocol/bt/native/TrackerReply.hpp"

#include "protocol/bt/native/PeerProtocol.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <set>

#include <boost/asio/ip/address.hpp>
#include <boost/endian/conversion.hpp>

#include <libtorrent/bdecode.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace ip = boost::asio::ip;
        using Endpoint = ip::tcp::endpoint;

        // Bound retained candidates independently of the response byte limit.
        struct Candidates
        {
                std::set<Endpoint> seen_;
                std::vector<Endpoint> v4_, v6_;

                void appendCompact(const lt::bdecode_node& root, const char* key, std::size_t width)
                {
                    const auto node = root.dict_find(key);
                    if (!node)
                        return;
                    if (node.type() != lt::bdecode_node::string_t)
                        throw ProtocolError("Expected compact tracker addresses");
                    const auto bytes = node.string_value();
                    append({bytes.data(), bytes.size()}, width);
                }

                void append(std::string_view compact, std::size_t width)
                {
                    const auto stride = width + 2;
                    if (compact.size() % stride)
                        throw ProtocolError("Invalid compact tracker length");
                    for (std::size_t offset = 0; offset < compact.size(); offset += stride)
                    {
                        const auto* data =
                            reinterpret_cast<const unsigned char*>(compact.data() + offset);
                        const auto port = boost::endian::load_big_u16(data + width);
                        if (!port)
                            continue;
                        ip::address address;
                        if (width == 4)
                            address = ip::address_v4(boost::endian::load_big_u32(data));
                        else
                        {
                            ip::address_v6::bytes_type bytes{};
                            std::memcpy(bytes.data(), data, bytes.size());
                            const ip::address_v6 value(bytes);
                            if (value.is_v4_mapped())
                                address = ip::make_address_v4(ip::v4_mapped, value);
                            else
                                address = value;
                        }
                        if (address.is_unspecified() || address.is_multicast())
                            continue;
                        auto& list = address.is_v6() ? v6_ : v4_;
                        const Endpoint endpoint(address, port);
                        if (list.size() < 32 && seen_.insert(endpoint).second)
                            list.push_back(endpoint);
                    }
                }
                auto finish(std::int64_t wait) const -> TrackerReply
                {
                    TrackerReply reply;
                    if (wait < 0 || wait > 86400)
                        throw ProtocolError("Invalid tracker interval");
                    reply.interval_ = std::chrono::seconds(wait);
                    for (std::size_t i = 0; i < std::max(v4_.size(), v6_.size()); ++i)
                    {
                        if (i < v4_.size())
                            reply.peers_.push_back(v4_[i]);
                        if (i < v6_.size())
                            reply.peers_.push_back(v6_[i]);
                    }
                    return reply;
                }
        };
    } // namespace

    auto decodeUdpPeers(std::string_view compact, bool ipv6, std::uint32_t interval) -> TrackerReply
    {
        Candidates candidates;
        candidates.append(compact, ipv6 ? 16U : 4U);
        return candidates.finish(interval);
    }

    auto decodeTrackerReply(std::string_view body) -> TrackerReply
    {
        lt::error_code ec;
        const auto root = lt::bdecode(
            lt::span<const char>(body.data(), static_cast<std::ptrdiff_t>(body.size())), ec);
        if (ec || root.type() != lt::bdecode_node::dict_t || root.dict_find("failure reason"))
            throw ProtocolError("Tracker reply rejected");
        Candidates candidates;
        candidates.appendCompact(root, "peers", 4);
        candidates.appendCompact(root, "peers6", 16);
        const auto wait = std::max(root.dict_find_int_value("interval", 0),
                                   root.dict_find_int_value("min interval", 0));
        return candidates.finish(wait);
    }
} // namespace aria2_next::bt::native
