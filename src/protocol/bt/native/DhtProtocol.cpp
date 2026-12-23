#include "protocol/bt/native/DhtProtocol.hpp"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <format>
#include <utility>

#include <boost/asio/ip/address.hpp>
#include <boost/endian/conversion.hpp>

#include <libtorrent/bdecode.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace ip = boost::asio::ip;
        using Field = lt::bdecode_node;
        constexpr std::size_t max_transaction = 32, max_token = 256, max_contacts = 64;

        auto binary(const NodeId& id) -> std::string_view
        {
            return {reinterpret_cast<const char*>(id.data()), id.size()};
        }

        void checkDict(const Field& dict)
        {
            std::array<std::string_view, 32> seen;
            if (dict.type() != Field::dict_t || dict.dict_size() > static_cast<int>(seen.size()))
                throw ProtocolError("Invalid DHT dictionary");
            auto end = seen.begin();
            for (const auto& [key, value] : dict.dict_items())
            {
                const std::string_view name(key.data(), key.size());
                if (name.size() > 64 || std::find(seen.begin(), end, name) != end)
                    throw ProtocolError("Invalid or duplicate DHT key");
                *end++ = name;
            }
        }

        auto bytes(const Field& field, std::size_t min, std::size_t max) -> std::string_view
        {
            if (field.type() != Field::string_t)
                throw ProtocolError("Expected DHT string");
            const auto s = field.string_value();
            if (s.size() < min || s.size() > max)
                throw ProtocolError("Invalid DHT string length");
            return {s.data(), s.size()};
        }

        auto contact(std::string_view packed) -> ip::udp::endpoint
        {
            const auto* p = reinterpret_cast<const unsigned char*>(packed.data());
            const auto port = boost::endian::load_big_u16(p + packed.size() - 2);
            ip::address address;
            if (packed.size() == 6)
                address = ip::address_v4(boost::endian::load_big_u32(p));
            else
            {
                ip::address_v6::bytes_type octets;
                std::memcpy(octets.data(), p, octets.size());
                address = ip::address_v6(octets);
            }
            if (!port || address.is_unspecified() || address.is_multicast() ||
                (address.is_v6() && address.to_v6().is_v4_mapped()) ||
                (address.is_v4() && address.to_v4() == ip::address_v4::broadcast()))
                throw ProtocolError("Invalid DHT contact");
            return {address, port};
        }

        void nodes(DhtReply& reply, const Field& field, std::size_t stride)
        {
            if (!field)
                return;
            auto packed = bytes(field, 0, max_contacts * stride);
            const auto count = packed.size() / stride;
            if (packed.size() % stride || count + reply.nodes_.size() > max_contacts)
                throw ProtocolError("Invalid compact DHT nodes");
            reply.has_nodes_ = true;
            reply.nodes_.reserve(reply.nodes_.size() + count);
            while (!packed.empty())
            {
                NodeId id;
                std::memcpy(id.data(), packed.data(), id.size());
                reply.nodes_.push_back({id, contact(packed.substr(id.size(), stride - id.size()))});
                packed.remove_prefix(stride);
            }
        }

        auto decodeError(const Field& error) -> DhtError
        {
            if (error.type() != Field::list_t || error.list_size() != 2 ||
                error.list_at(0).type() != Field::int_t)
                throw ProtocolError("Invalid DHT error");
            const auto raw = error.list_at(0).data_section();
            int code{};
            const auto* end = raw.data() + raw.size() - 1;
            const auto parsed = std::from_chars(raw.data() + 1, end, code);
            if (parsed.ec != std::errc{} || parsed.ptr != end || code <= 0)
                throw ProtocolError("Invalid DHT error code");
            return {code, std::string(bytes(error.list_at(1), 0, 256))};
        }
        auto unsignedValue(const Field& field) -> unsigned
        {
            if (field.type() != Field::int_t)
                throw ProtocolError("Expected DHT integer");
            const auto raw = field.data_section();
            unsigned value{};
            const auto* end = raw.data() + raw.size() - 1;
            const auto parsed = std::from_chars(raw.data() + 1, end, value);
            if (parsed.ec != std::errc{} || parsed.ptr != end)
                throw ProtocolError("Invalid DHT integer");
            return value;
        }

        auto decodeRequest(const Field& root, std::string tx) -> DhtRequest
        {
            const auto args = root.dict_find("a");
            checkDict(args);
            DhtRequest req;
            req.transaction_ = std::move(tx);
            const auto id = bytes(args.dict_find("id"), 20, 20);
            std::memcpy(req.id_.data(), id.data(), id.size());
            if (auto ro = root.dict_find("ro"))
                req.read_only_ = unsignedValue(ro) != 0;
            const auto method = bytes(root.dict_find("q"), 1, 64);
            auto& query = req.query_;
            if (method == "ping")
                return req;
            if (method == "find_node")
                query.method_ = DhtMethod::find_node;
            else if (method == "get_peers")
                query.method_ = DhtMethod::get_peers;
            else if (method == "announce_peer")
                query.method_ = DhtMethod::announce_peer;
            else
            {
                req.unknown_ = true;
                return req;
            }
            const auto target =
                bytes(args.dict_find(method == "find_node" ? "target" : "info_hash"), 20, 20);
            std::memcpy(query.target_.data(), target.data(), target.size());
            if (method == "announce_peer")
            {
                if (auto port = args.dict_find("implied_port"))
                    req.implied_port_ = unsignedValue(port) != 0;
                if (!req.implied_port_)
                {
                    const auto port = unsignedValue(args.dict_find("port"));
                    if (!port || port > 65535)
                        throw ProtocolError("Invalid DHT announce port");
                    query.port_ = static_cast<std::uint16_t>(port);
                }
                query.token_ = bytes(args.dict_find("token"), 1, max_token);
            }
            else if (auto want = args.dict_find("want"))
            {
                if (want.type() != Field::list_t || want.list_size() > 16)
                    throw ProtocolError("Invalid DHT want");
                for (int i = 0; i < want.list_size(); ++i)
                {
                    auto name = bytes(want.list_at(i), 1, 32);
                    req.want4_ |= name == "n4";
                    req.want6_ |= name == "n6";
                }
            }
            query.want_both_ = req.want4_ && req.want6_;
            return req;
        }

        void appendAddress(std::string& out, const ip::address& address, std::uint16_t port)
        {
            if (address.is_v4())
            {
                auto b = address.to_v4().to_bytes();
                out.append(reinterpret_cast<const char*>(b.data()), b.size());
            }
            else
            {
                auto b = address.to_v6().to_bytes();
                out.append(reinterpret_cast<const char*>(b.data()), b.size());
            }
            out.push_back(static_cast<char>(port >> 8));
            out.push_back(static_cast<char>(port & 255));
        }
    } // namespace

    auto encodeDhtQuery(const DhtQuery& query, const NodeId& local, std::string_view transaction,
                        bool readOnly) -> std::string
    {
        if (transaction.empty() || transaction.size() > max_transaction)
            throw ProtocolError("Invalid DHT transaction");
        auto packet = std::format("d1:ad2:id20:{}", binary(local));
        switch (query.method_)
        {
        case DhtMethod::ping:
            packet += "e1:q4:ping";
            break;
        case DhtMethod::find_node:
        case DhtMethod::get_peers:
        {
            const bool find = query.method_ == DhtMethod::find_node;
            packet += find ? "6:target20:" : "9:info_hash20:";
            packet += binary(query.target_);
            if (query.want_both_)
                packet += "4:wantl2:n42:n6e";
            packet += find ? "e1:q9:find_node" : "e1:q9:get_peers";
            break;
        }
        case DhtMethod::announce_peer:
            if (!query.port_ || query.token_.empty() || query.token_.size() > max_token)
                throw ProtocolError("Expected TCP listen port and DHT token");
            packet += std::format(
                "12:implied_porti0e9:info_hash20:{}4:porti{}e5:token{}:{}e1:q13:announce_peer",
                binary(query.target_), query.port_, query.token_.size(), query.token_);
            break;
        default:
            throw ProtocolError("Unknown DHT method");
        }
        if (readOnly)
            packet += "2:roi1e";
        packet += std::format("1:t{}:{}1:y1:qe", transaction.size(), transaction);
        return packet;
    }

    auto DhtReply::matches(DhtMethod method) const noexcept -> bool
    {
        if (error_)
            return true;
        switch (method)
        {
        case DhtMethod::find_node:
            return has_nodes_ && !has_values_ && token_.empty();
        case DhtMethod::get_peers:
            return (has_nodes_ || has_values_) && !token_.empty();
        case DhtMethod::ping:
        case DhtMethod::announce_peer:
            return !has_nodes_ && !has_values_ && token_.empty();
        }
        return false;
    }

    auto decodeDhtPacket(std::string_view packet) -> DhtPacket
    {
        if (packet.empty() || packet.size() > max_dht_reply_bytes)
            throw ProtocolError("Invalid DHT packet size");
        lt::error_code ec;
        const auto size = static_cast<std::ptrdiff_t>(packet.size());
        const auto root =
            lt::bdecode(lt::span<const char>(packet.data(), size), ec, nullptr, 8, 256);
        if (ec || root.data_section().size() != size)
            throw ProtocolError("Malformed DHT packet");
        checkDict(root);
        DhtReply reply;
        reply.transaction_ = bytes(root.dict_find("t"), 1, max_transaction);
        const auto type = bytes(root.dict_find("y"), 1, 1);
        const auto result = root.dict_find("r");
        const auto error = root.dict_find("e");
        if (type == "q" && !result && !error)
            return decodeRequest(root, std::move(reply.transaction_));
        if (type == "e" && !result)
        {
            reply.error_ = decodeError(error);
            return reply;
        }
        if (type != "r" || error)
            throw ProtocolError("Expected a DHT reply");
        checkDict(result);
        const auto id = bytes(result.dict_find("id"), reply.id_.size(), reply.id_.size());
        std::memcpy(reply.id_.data(), id.data(), id.size());
        if (const auto token = result.dict_find("token"))
            reply.token_ = bytes(token, 1, max_token);
        nodes(reply, result.dict_find("nodes"), 26);
        nodes(reply, result.dict_find("nodes6"), 38);
        if (const auto values = result.dict_find("values"))
        {
            if (values.type() != Field::list_t ||
                values.list_size() > static_cast<int>(max_contacts))
                throw ProtocolError("Invalid DHT values");
            reply.has_values_ = true;
            const auto count = values.list_size();
            reply.peers_.reserve(static_cast<std::size_t>(count));
            for (int i = 0; i < count; ++i)
            {
                const auto packed = bytes(values.list_at(i), 6, 18);
                if (packed.size() != 6 && packed.size() != 18)
                    throw ProtocolError("Invalid compact DHT peer");
                const auto ep = contact(packed);
                reply.peers_.emplace_back(ep.address(), ep.port());
            }
        }
        return reply;
    }
    auto decodeDhtReply(std::string_view packet) -> DhtReply
    {
        auto message = decodeDhtPacket(packet);
        if (auto* reply = std::get_if<DhtReply>(&message))
            return std::move(*reply);
        throw ProtocolError("Expected a DHT reply");
    }

    auto encodeDhtReply(const DhtReply& reply, bool nodes4, bool nodes6) -> std::string
    {
        constexpr std::size_t maxPayload = 1024;
        const auto& tx = reply.transaction_;
        if (tx.empty() || tx.size() > max_transaction || reply.token_.size() > max_token ||
            reply.nodes_.size() > max_contacts || reply.peers_.size() > max_contacts)
            throw ProtocolError("Invalid outgoing DHT reply");
        std::string packet;
        const auto tail = std::format("e1:t{}:{}1:y1:{}e", tx.size(), tx, reply.error_ ? 'e' : 'r');
        if (reply.error_)
        {
            const auto& e = *reply.error_;
            packet = std::format("d1:eli{}e{}:{}", e.code_, e.message_.size(), e.message_);
        }
        else
        {
            packet = std::format("d1:rd2:id20:{}", binary(reply.id_));
            for (bool v6 : {false, true})
            {
                if (!(v6 ? nodes6 : nodes4))
                    continue;
                std::string list;
                for (const auto& node : reply.nodes_)
                {
                    const auto& ep = node.endpoint_;
                    if (ep.address().is_v6() != v6)
                        continue;
                    list += binary(node.id_);
                    appendAddress(list, ep.address(), ep.port());
                }
                packet += v6 ? "6:nodes6" : "5:nodes";
                packet += std::format("{}:{}", list.size(), list);
            }
            if (!reply.token_.empty())
                packet += std::format("5:token{}:{}", reply.token_.size(), reply.token_);
            if (!reply.peers_.empty())
            {
                packet += "6:valuesl";
                for (const auto& ep : reply.peers_)
                {
                    const bool v6 = ep.address().is_v6();
                    if (packet.size() + (v6 ? 21 : 8) + 1 + tail.size() > maxPayload)
                        break;
                    packet += v6 ? "18:" : "6:";
                    appendAddress(packet, ep.address(), ep.port());
                }
                packet += 'e';
            }
        }
        packet += tail;
        if (packet.size() > maxPayload)
            throw ProtocolError("Oversized DHT reply");
        return packet;
    }
} // namespace aria2_next::bt::native
