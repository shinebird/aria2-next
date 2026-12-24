#include "protocol/bt/upnp/Gateway.hpp"

#include <cstdlib>
#include <stdexcept>
#include <string>

namespace aria2_next::bt::upnp
{
    auto selectGateway(std::string_view local) -> Route
    {
        const auto* value = std::getenv("ARIA2_NEXT_TEST_SSDP");
        if (!value || (!local.empty() && local != "127.0.0.1"))
            throw std::runtime_error("Missing loopback gateway");
        const auto port = std::stoi(value);
        if (port <= 0 || port > 65535)
            throw std::runtime_error("Invalid loopback port");
        const auto host = boost::asio::ip::address_v4::loopback();
        return {
            host, host, {host, static_cast<std::uint16_t>(port)},
              std::chrono::milliseconds(50)
        };
    }
} // namespace aria2_next::bt::upnp
