#pragma once

#include "protocol/bt/native/PeerProtocol.hpp"

#include <cstdint>

namespace aria2_next::bt::native
{
    // One mapping per connection. Each side assigns the IDs it receives.
    struct PeerExtensions
    {
            std::uint8_t local_metadata_{};
            std::uint8_t remote_metadata_{};
            std::uint32_t remote_metadata_size_{}; // Zero until advertised.

            // Deliver mapping changes and locally enabled messages only.
            [[nodiscard]] auto receive(ExtensionView message) -> bool;
    };
} // namespace aria2_next::bt::native
