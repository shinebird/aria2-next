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
                    const auto compact = node.string_value();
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
        };
    } // namespace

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
        TrackerReply reply;
        const auto wait = std::max(root.dict_find_int_value("interval", 0),
                                   root.dict_find_int_value("min interval", 0));
        if (wait < 0 || wait > 86400)
            throw ProtocolError("Invalid tracker interval");
        reply.interval_ = std::chrono::seconds(wait);
        for (std::size_t i = 0; i < std::max(candidates.v4_.size(), candidates.v6_.size()); ++i)
        {
            if (i < candidates.v4_.size())
                reply.peers_.push_back(candidates.v4_[i]);
            if (i < candidates.v6_.size())
                reply.peers_.push_back(candidates.v6_[i]);
        }
        return reply;
    }
} // namespace aria2_next::bt::native
