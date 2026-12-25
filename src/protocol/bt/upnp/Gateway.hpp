#pragma once

#include <chrono>
#include <string_view>

#include <boost/asio/ip/udp.hpp>

namespace aria2_next::bt::upnp
{
    struct Route
    {
            boost::asio::ip::address_v4 local_, gateway_;
            boost::asio::ip::udp::endpoint discovery_;
            std::chrono::milliseconds second_{1000};
            std::uint16_t portmap_port_{5351};
    };

    // Query the local routing table only. Kept in its own translation unit so
    // the loopback test executable can supply its own route and lease clock.
    auto selectGateway(std::string_view local) -> Route;
} // namespace aria2_next::bt::upnp
