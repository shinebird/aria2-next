#pragma once

#include <compare>
#include <cstdint>
#include <string>
#include <string_view>

namespace aria2_next::bt::upnp
{
    struct Key
    {
            bool udp_;
            std::uint16_t port_;
            auto operator<=>(const Key&) const -> std::strong_ordering = default;
    };
    struct Target
    {
            std::string authority_, path_;
            std::uint16_t port_;
    };
    struct Control
    {
            Target endpoint_;
            std::string service_;
    };
    struct Reply
    {
            unsigned fault_{};
            std::string client_, description_;
            unsigned port_{}, lease_{};
            bool enabled_{};
    };
    inline constexpr std::string_view lookup = "GetSpecificPortMappingEntry";
    inline constexpr std::string_view add = "AddPortMapping";
    inline constexpr std::string_view removeMapping = "DeletePortMapping";
    auto location(std::string_view packet) -> std::string;
    auto target(std::string_view url, std::string_view gateway) -> Target;
    auto control(std::string_view xml, std::string_view url, std::string_view gateway) -> Control;
    auto envelope(std::string_view service, std::string_view action, Key key,
                  std::string_view client, std::string_view owner) -> std::string;
    auto parseReply(unsigned status, std::string_view xml, std::string_view service,
                    std::string_view action) -> Reply;
} // namespace aria2_next::bt::upnp
