#pragma once

#include "protocol/bt/native/PeerProtocol.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>

namespace aria2_next::bt::native
{
    using NodeId = std::array<std::byte, 20>;
    inline constexpr std::size_t max_dht_reply_bytes = 4096;

    struct DhtNode
    {
            NodeId id_;
            boost::asio::ip::udp::endpoint endpoint_;
    };

    enum class DhtMethod
    {
        ping,
        find_node,
        get_peers,
        announce_peer
    };

    struct DhtQuery
    {
            DhtMethod method_;
            // Node ID for find_node, v1 info hash for get_peers and announce_peer.
            InfoHash target_{};
            std::uint16_t port_{};
            std::string token_{};
            // Omit BEP 32 want for same-family lookups after bootstrap.
            bool want_both_{true};
    };

    struct DhtError
    {
            int code_;
            std::string message_;
    };

    struct DhtReply
    {
            std::string transaction_;
            NodeId id_{};
            std::vector<DhtNode> nodes_;
            std::vector<boost::asio::ip::tcp::endpoint> peers_;
            std::string token_;
            std::optional<DhtError> error_;
            // An empty compact list is still a response to a lookup.
            bool has_nodes_{}, has_values_{};

            [[nodiscard]] auto matches(DhtMethod method) const noexcept -> bool;
    };

    auto encodeDhtQuery(const DhtQuery& query, const NodeId& local, std::string_view transaction)
        -> std::string;
    auto decodeDhtReply(std::string_view packet) -> DhtReply;
} // namespace aria2_next::bt::native
