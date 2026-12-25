#include "protocol/bt/native/TrackerReply.hpp"

#include "protocol/bt/native/Bencode.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <utility>

#include <boost/asio/ip/address.hpp>
#include <boost/endian/conversion.hpp>
#include <boost/system/error_code.hpp>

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

        void appendField(TrackerPeers& peers, BencodeView node, std::size_t width)
        {
            if (!node)
                return;
            if (node.type() != BencodeView::Type::string)
                throw ProtocolError("Expected compact tracker addresses");
            appendCompact(peers, node.stringValue(), width);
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

        void appendList(TrackerPeers& peers, BencodeView list, std::vector<TrackerHost>& hosts)
        {
            const auto count = list.listSize();
            for (std::size_t i = 0; i < count; ++i)
            {
                const auto entry = list.listAt(i);
                if (entry.type() != BencodeView::Type::dict)
                    continue;
                const auto value = entry.dictFindString("ip");
                const auto number = entry.dictFindInt("port");
                if (value.empty() || value.size() > 253 || number < 1 || number > 65535)
                    continue;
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
        const auto doc = bdecode(body, {100, 1'000'000, false});
        if (!doc || doc->root().type() != BencodeView::Type::dict ||
            doc->root().dictFind("failure reason"))
            throw ProtocolError("Tracker reply rejected");
        const auto root = doc->root();
        TrackerPeers peers;
        std::vector<TrackerHost> names;
        const auto field = root.dictFind("peers");
        const bool list = field && field.type() == BencodeView::Type::list;
        if (list)
            appendList(peers, field, names);
        else
            appendField(peers, field, 4);
        appendField(peers, root.dictFind("peers6"), 16);
        const auto wait =
            std::max(root.dictFindInt("interval", 0), root.dictFindInt("min interval", 0));
        auto reply = peers.finish(wait);
        if (reply.peers_.empty() && list && field.listSize() && names.empty())
            throw ProtocolError("No valid tracker addresses");
        if (hosts)
        {
            hosts->clear();
            if (reply.peers_.empty())
                *hosts = std::move(names);
        }
        return reply;
    }

    auto deriveScrapeUrl(std::string_view announce_url) -> std::optional<std::string>
    {
        const auto scheme_end = announce_url.find("://");
        if (scheme_end == std::string_view::npos)
            return std::nullopt;
        const auto auth_start = scheme_end + 3;
        const auto path_start = announce_url.find('/', auth_start);
        if (path_start == std::string_view::npos)
            return std::nullopt;
        const auto frag_pos = announce_url.find('#', path_start);
        const auto without_frag =
            frag_pos == std::string_view::npos ? announce_url : announce_url.substr(0, frag_pos);
        const auto query_pos = without_frag.find('?', path_start);
        const auto path = query_pos == std::string_view::npos
                              ? without_frag.substr(path_start)
                              : without_frag.substr(path_start, query_pos - path_start);
        const auto last_slash = path.rfind('/');
        if (last_slash == std::string_view::npos)
            return std::nullopt;
        const auto leaf = path.substr(last_slash + 1);
        if (!leaf.starts_with("announce"))
            return std::nullopt;
        std::string out;
        out.reserve(without_frag.size());
        out.append(without_frag.substr(0, path_start + last_slash + 1));
        out.append("scrape");
        out.append(leaf.substr(8));
        if (query_pos != std::string_view::npos)
            out.append(without_frag.substr(query_pos));
        return out;
    }

    auto decodeScrapeReply(std::string_view body, std::span<const std::byte, 20> info_hash)
        -> ScrapeResult
    {
        const auto doc = bdecode(body, {32, 256 * 1024, false});
        if (!doc || doc->root().type() != BencodeView::Type::dict ||
            doc->root().dictFind("failure reason"))
            throw ProtocolError("Scrape reply rejected");
        const auto files = doc->root().dictFind("files");
        if (!files || files.type() != BencodeView::Type::dict)
            throw ProtocolError("Scrape reply missing files dictionary");
        const std::string_view key(reinterpret_cast<const char*>(info_hash.data()),
                                   info_hash.size());
        const auto entry = files.dictFind(key);
        if (!entry || entry.type() != BencodeView::Type::dict)
            return {};
        ScrapeResult res;
        res.complete_ =
            static_cast<std::uint32_t>(std::max<std::int64_t>(0, entry.dictFindInt("complete", 0)));
        res.incomplete_ = static_cast<std::uint32_t>(
            std::max<std::int64_t>(0, entry.dictFindInt("incomplete", 0)));
        res.downloaded_ = static_cast<std::uint32_t>(
            std::max<std::int64_t>(0, entry.dictFindInt("downloaded", 0)));
        res.valid_ = true;
        return res;
    }

    auto decodeUdpScrapeReply(std::span<const unsigned char> packet, std::uint32_t expected_tx)
        -> ScrapeResult
    {
        if (packet.size() < 8)
            throw ProtocolError("UDP scrape reply too short");
        const auto action = boost::endian::load_big_u32(packet.data());
        const auto tx = boost::endian::load_big_u32(packet.data() + 4);
        if (tx != expected_tx)
            throw ProtocolError("UDP scrape transaction mismatch");
        if (action == 3)
            throw ProtocolError("UDP tracker scrape error");
        if (action != 2 || packet.size() < 20)
            throw ProtocolError("Invalid UDP scrape reply");
        ScrapeResult res;
        res.complete_ = boost::endian::load_big_u32(packet.data() + 8);
        res.downloaded_ = boost::endian::load_big_u32(packet.data() + 12);
        res.incomplete_ = boost::endian::load_big_u32(packet.data() + 16);
        res.valid_ = true;
        return res;
    }
} // namespace aria2_next::bt::native
