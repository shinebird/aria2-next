#pragma once

#include "protocol/bt/native/PeerProtocol.hpp"

#include <cstdint>
#include <optional>

#include <boost/asio/ip/address.hpp>

namespace aria2_next::bt::native
{
    // One mapping per connection. Each side assigns the IDs it receives.
    struct PeerExtensions
    {
            std::uint8_t local_metadata_{};
            std::uint8_t remote_metadata_{};
            std::uint32_t remote_metadata_size_{}; // Zero until advertised.

            std::uint8_t local_pex_{}, remote_pex_{};
            std::uint8_t local_holepunch_{}, remote_holepunch_{};
            std::uint8_t local_donthave_{}, remote_donthave_{};
            std::uint16_t listen_port_{};
            std::uint32_t remote_reqq_{};
            std::optional<boost::asio::ip::address> your_ip_;

            // Deliver mapping changes and locally enabled messages only.
            [[nodiscard]] auto receive(ExtensionView message) -> bool;
    };
} // namespace aria2_next::bt::native
