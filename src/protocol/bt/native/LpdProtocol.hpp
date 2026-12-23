#pragma once

#include "protocol/bt/native/PeerProtocol.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace aria2_next::bt::native
{
    inline constexpr std::size_t max_lpd_bytes = 1400;
    inline constexpr std::uint16_t lpd_port = 6771;
    inline constexpr std::string_view lpd_group4 = "239.192.152.143";
    inline constexpr std::string_view lpd_group6 = "ff15::efc0:988f";

    struct LpdMessage
    {
            std::uint16_t port_{};
            std::vector<InfoHash> hashes_;
            std::string cookie_;
    };

    [[nodiscard]] auto encodeLpd(const LpdMessage&, bool ipv6, std::uint16_t groupPort = lpd_port)
        -> std::string;
    [[nodiscard]] auto decodeLpd(std::string_view packet, bool ipv6,
                                 std::uint16_t groupPort = lpd_port) -> std::optional<LpdMessage>;
} // namespace aria2_next::bt::native
