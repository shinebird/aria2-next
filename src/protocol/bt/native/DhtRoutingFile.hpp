#pragma once

#include "protocol/bt/native/DhtProtocol.hpp"

#include <filesystem>
#include <optional>
#include <vector>

namespace aria2_next::bt::native
{
    struct DhtRoutingFile
    {
            NodeId id_{};
            std::vector<DhtNode> nodes_;

            // Blocking I/O. Missing files are normal, malformed or unreadable files throw.
            static auto read(const std::filesystem::path& path, boost::asio::ip::udp family)
                -> std::optional<DhtRoutingFile>;
            void save(const std::filesystem::path& path, boost::asio::ip::udp family) const;
    };
} // namespace aria2_next::bt::native
