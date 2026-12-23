#include "protocol/bt/native/LpdProtocol.hpp"

#include "util/StringUtil.hpp"

#include <algorithm>
#include <charconv>

namespace aria2_next::bt::native
{
    namespace
    {
        constexpr std::string_view request = "BT-SEARCH * HTTP/1.1\r\n";
        constexpr std::string_view digits = "0123456789abcdef";

        auto host(bool ipv6, std::uint16_t port) -> std::string
        {
            auto name = ipv6 ? "[" + std::string(lpd_group6) + "]" : std::string(lpd_group4);
            return name + ":" + std::to_string(port);
        }

        auto validCookie(std::string_view value) -> bool
        {
            return !value.empty() && value.size() <= 64 &&
                   std::ranges::all_of(value, [](unsigned char c) { return c >= 33 && c <= 126; });
        }

        auto parseHash(std::string_view value) -> std::optional<InfoHash>
        {
            InfoHash hash;
            if (value.size() != hash.size() * 2)
                return std::nullopt;
            for (auto& byte : hash)
            {
                unsigned n{};
                const auto* end = value.data() + 2;
                const auto [ptr, ec] = std::from_chars(value.data(), end, n, 16);
                if (ec != std::errc{} || ptr != end)
                    return std::nullopt;
                byte = static_cast<std::byte>(n);
                value.remove_prefix(2);
            }
            return hash;
        }
    } // namespace

    auto encodeLpd(const LpdMessage& message, bool ipv6, std::uint16_t groupPort) -> std::string
    {
        if (!groupPort || !message.port_ || message.hashes_.empty() ||
            (!message.cookie_.empty() && !validCookie(message.cookie_)))
            throw ProtocolError("Invalid LPD announcement");
        std::string packet(request);
        packet += "Host: " + host(ipv6, groupPort) + "\r\nPort: " + std::to_string(message.port_) +
                  "\r\n";
        for (const auto& hash : message.hashes_)
        {
            packet += "Infohash: ";
            for (const auto byte : hash)
            {
                const auto n = std::to_integer<unsigned>(byte);
                packet += digits[n >> 4];
                packet += digits[n & 15];
            }
            packet += "\r\n";
            if (packet.size() > max_lpd_bytes)
                throw ProtocolError("LPD announcement too long");
        }
        if (!message.cookie_.empty())
            packet += "cookie: " + message.cookie_ + "\r\n";
        packet += "\r\n\r\n";
        if (packet.size() > max_lpd_bytes)
            throw ProtocolError("LPD announcement too long");
        return packet;
    }

    auto decodeLpd(std::string_view packet, bool ipv6, std::uint16_t groupPort)
        -> std::optional<LpdMessage>
    {
        if (!groupPort || packet.size() > max_lpd_bytes || !packet.starts_with(request))
            return std::nullopt;
        packet.remove_prefix(request.size());
        LpdMessage message;
        bool sawHost = false;
        for (;;)
        {
            const auto end = packet.find("\r\n");
            if (end == std::string_view::npos)
                return std::nullopt;
            const auto line = packet.substr(0, end);
            packet.remove_prefix(end + 2);
            if (line.empty())
                break;
            const auto colon = line.find(':');
            if (colon == 0 || colon == std::string_view::npos ||
                std::ranges::any_of(line, [](unsigned char c)
                                    { return (c < 32 && c != '\t') || c == 127; }))
                return std::nullopt;
            const auto key = line.substr(0, colon);
            if (key.find_first_of(" \t") != std::string_view::npos)
                return std::nullopt;
            const auto value = util::trim(line.substr(colon + 1));
            if (util::iequalsAscii(key, "Host"))
            {
                if (sawHost || !util::iequalsAscii(value, host(ipv6, groupPort)))
                    return std::nullopt;
                sawHost = true;
            }
            else if (util::iequalsAscii(key, "Port"))
            {
                if (message.port_ || value.empty())
                    return std::nullopt;
                const auto* last = value.data() + value.size();
                const auto [ptr, ec] = std::from_chars(value.data(), last, message.port_);
                if (ec != std::errc{} || ptr != last || !message.port_)
                    return std::nullopt;
            }
            else if (util::iequalsAscii(key, "Infohash"))
            {
                const auto hash = parseHash(value);
                if (!hash)
                    return std::nullopt;
                if (!std::ranges::contains(message.hashes_, *hash))
                    message.hashes_.push_back(*hash);
            }
            else if (util::iequalsAscii(key, "cookie"))
            {
                if (!message.cookie_.empty() || !validCookie(value))
                    return std::nullopt;
                message.cookie_ = value;
            }
        }
        // Accept the normal HTTP terminator and BEP 14's extra blank line.
        if ((!packet.empty() && packet != "\r\n") || !sawHost || !message.port_ ||
            message.hashes_.empty())
            return std::nullopt;
        return message;
    }
} // namespace aria2_next::bt::native
