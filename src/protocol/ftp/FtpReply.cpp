#include "protocol/ftp/FtpReply.hpp"
#include "util/StringUtil.hpp"
#include "util/TimeParse.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <boost/asio/ip/address.hpp>
#include <boost/system/error_code.hpp>
#include <boost/url/parse.hpp>

namespace aria2_next::protocol::ftp
{
    namespace
    {
        auto hexValue(char ch) noexcept -> int
        {
            if (ch >= '0' && ch <= '9')
            {
                return ch - '0';
            }
            if (ch >= 'a' && ch <= 'f')
            {
                return 10 + (ch - 'a');
            }
            if (ch >= 'A' && ch <= 'F')
            {
                return 10 + (ch - 'A');
            }
            return -1;
        }

        auto percentDecode(std::string_view encoded) -> std::string
        {
            std::string out;
            out.reserve(encoded.size());
            for (std::size_t i = 0U; i < encoded.size(); ++i)
            {
                if (encoded[i] == '%' && i + 2U < encoded.size())
                {
                    const int hi = hexValue(encoded[i + 1U]);
                    const int lo = hexValue(encoded[i + 2U]);
                    if (hi >= 0 && lo >= 0)
                    {
                        out.push_back(static_cast<char>((hi << 4) | lo));
                        i += 2U;
                        continue;
                    }
                }
                out.push_back(encoded[i]);
            }
            return out;
        }
    } // namespace

    auto parseFtpSecurityMode(std::string_view mode_str) noexcept -> FtpSecurityMode
    {
        if (util::iequalsAscii(mode_str, "explicit"))
        {
            return FtpSecurityMode::explicit_tls;
        }
        if (util::iequalsAscii(mode_str, "implicit"))
        {
            return FtpSecurityMode::implicit_tls;
        }
        return FtpSecurityMode::none;
    }

    auto parseFtpUri(std::string_view uri, FtpSecurityMode default_ftp_security) -> ParsedFtpUri
    {
        const auto parsed = boost::urls::parse_uri(uri);
        if (!parsed)
        {
            throw std::invalid_argument(std::format("Invalid FTP URI: '{}'", uri));
        }

        const auto scheme = util::toLowerAscii(parsed->scheme());
        ParsedFtpUri out;
        if (scheme == "ftp")
        {
            out.security_ = default_ftp_security;
        }
        else if (scheme == "ftps")
        {
            out.security_ = (default_ftp_security == FtpSecurityMode::explicit_tls)
                                ? FtpSecurityMode::explicit_tls
                                : FtpSecurityMode::implicit_tls;
        }
        else if (scheme == "ftpes")
        {
            out.security_ = FtpSecurityMode::explicit_tls;
        }
        else
        {
            throw std::invalid_argument(std::format("Unsupported FTP scheme: '{}'", scheme));
        }

        out.host_ = std::string(parsed->host_address());
        if (out.host_.empty())
        {
            throw std::invalid_argument(std::format("FTP URI missing host: '{}'", uri));
        }

        const std::uint16_t default_port =
            (out.security_ == FtpSecurityMode::implicit_tls) ? 990U : 21U;
        out.port_ = (parsed->has_port() && parsed->port_number() != 0U) ? parsed->port_number()
                                                                        : default_port;

        if (parsed->has_userinfo())
        {
            out.user_ = parsed->user();
            out.password_ = parsed->password();
        }

        // RFC 1738 path handling:
        //   ftp://host/dir/file      -> relative to initial login PWD
        //   ftp://host/%2Fdir/file   -> absolute from root '/'
        //   ftp://host//dir/file     -> absolute from root '/'
        std::string_view enc_path = parsed->encoded_path();
        if (const auto semi = enc_path.rfind(";type="); semi != std::string_view::npos)
        {
            const auto type_val = enc_path.substr(semi + 6U);
            if (util::iequalsAscii(type_val, "a"))
            {
                out.uri_type_override_ = FtpTransferType::ascii;
            }
            else if (util::iequalsAscii(type_val, "i"))
            {
                out.uri_type_override_ = FtpTransferType::binary;
            }
            enc_path = enc_path.substr(0U, semi);
        }

        if (!enc_path.empty() && enc_path.front() == '/')
        {
            enc_path.remove_prefix(1U);
        }

        if (enc_path.starts_with("/") || enc_path.starts_with("%2F") || enc_path.starts_with("%2f"))
        {
            out.is_absolute_root_ = true;
            if (enc_path.front() == '/')
            {
                enc_path.remove_prefix(1U);
            }
            else
            {
                enc_path.remove_prefix(3U);
            }
        }

        std::vector<std::string> parts;
        std::size_t pos = 0U;
        while (pos <= enc_path.size())
        {
            const auto slash = enc_path.find('/', pos);
            const auto raw_seg = (slash == std::string_view::npos)
                                     ? enc_path.substr(pos)
                                     : enc_path.substr(pos, slash - pos);
            pos = (slash == std::string_view::npos) ? (enc_path.size() + 1U) : (slash + 1U);
            auto decoded = percentDecode(raw_seg);
            if (!decoded.empty())
            {
                parts.push_back(std::move(decoded));
            }
        }

        if (parts.empty())
        {
            throw std::invalid_argument(std::format("FTP URI missing file path: '{}'", uri));
        }

        out.filename_ = std::move(parts.back());
        parts.pop_back();
        out.dir_segments_ = std::move(parts);
        return out;
    }

    auto parseEpsvReply(std::string_view reply_message) -> std::optional<PasvEndpoint>
    {
        // RFC 2428: "Entering Extended Passive Mode (|||6446|)"
        const auto open_paren = reply_message.find('(');
        const auto close_paren = (open_paren == std::string_view::npos)
                                     ? std::string_view::npos
                                     : reply_message.find(')', open_paren + 1U);
        if (open_paren == std::string_view::npos || close_paren == std::string_view::npos ||
            close_paren <= open_paren + 4U)
        {
            return std::nullopt;
        }

        const std::string_view inside =
            reply_message.substr(open_paren + 1U, close_paren - open_paren - 1U);
        const char delim = inside.front();
        if (inside.back() != delim)
        {
            return std::nullopt;
        }

        std::array<std::string_view, 3> fields{};
        std::size_t pos = 1U;
        for (std::size_t idx = 0U; idx < 3U; ++idx)
        {
            const auto next = inside.find(delim, pos);
            if (next == std::string_view::npos)
            {
                return std::nullopt;
            }
            fields[idx] = inside.substr(pos, next - pos);
            pos = next + 1U;
        }

        const auto port_val = util::parseInt64(fields[2]);
        if (!port_val || *port_val <= 0 || *port_val > 65535)
        {
            return std::nullopt;
        }

        PasvEndpoint ep;
        ep.host_ = std::string(fields[1]);
        ep.port_ = static_cast<std::uint16_t>(*port_val);
        return ep;
    }

    auto parsePasvReply(std::string_view reply_message) -> std::optional<PasvEndpoint>
    {
        // RFC 959: "Entering Passive Mode (h1,h2,h3,h4,p1,p2)."
        const auto open_paren = reply_message.find('(');
        const auto close_paren = (open_paren == std::string_view::npos)
                                     ? std::string_view::npos
                                     : reply_message.find(')', open_paren + 1U);
        if (open_paren == std::string_view::npos || close_paren == std::string_view::npos)
        {
            return std::nullopt;
        }

        const std::string_view inside =
            reply_message.substr(open_paren + 1U, close_paren - open_paren - 1U);
        std::array<std::uint32_t, 6> nums{};
        std::size_t pos = 0U;
        for (std::size_t idx = 0U; idx < 6U; ++idx)
        {
            const auto comma = inside.find(',', pos);
            if (idx < 5U && comma == std::string_view::npos)
            {
                return std::nullopt;
            }
            const auto tok =
                util::trim((comma == std::string_view::npos) ? inside.substr(pos)
                                                             : inside.substr(pos, comma - pos));
            const auto val = util::parseInt64(tok);
            if (!val || *val < 0 || *val > 255)
            {
                return std::nullopt;
            }
            nums[idx] = static_cast<std::uint32_t>(*val);
            pos = (comma == std::string_view::npos) ? inside.size() : (comma + 1U);
        }

        const std::uint32_t port = (nums[4] * 256U) + nums[5];
        if (port == 0U || port > 65535U)
        {
            return std::nullopt;
        }

        PasvEndpoint ep;
        ep.host_ = std::format("{}.{}.{}.{}", nums[0], nums[1], nums[2], nums[3]);
        ep.port_ = static_cast<std::uint16_t>(port);
        return ep;
    }

    auto parseSizeReply(std::string_view reply_message) -> std::optional<std::uint64_t>
    {
        const auto trimmed = util::trim(reply_message);
        const auto parsed = util::parseInt64(trimmed);
        if (!parsed || *parsed < 0)
        {
            return std::nullopt;
        }
        return static_cast<std::uint64_t>(*parsed);
    }

    auto parseMdtmReply(std::string_view reply_message)
        -> std::optional<std::chrono::system_clock::time_point>
    {
        return util::parseFtpMdtmTime(reply_message);
    }

    auto parsePwdReply(std::string_view reply_message) -> std::optional<std::string>
    {
        const auto first_quote = reply_message.find('"');
        if (first_quote == std::string_view::npos)
        {
            return std::nullopt;
        }
        std::string out;
        for (std::size_t i = first_quote + 1U; i < reply_message.size(); ++i)
        {
            if (reply_message[i] == '"')
            {
                if (i + 1U < reply_message.size() && reply_message[i + 1U] == '"')
                {
                    out.push_back('"');
                    ++i;
                    continue;
                }
                return out;
            }
            out.push_back(reply_message[i]);
        }
        return std::nullopt;
    }

    auto isPrivateOrZeroIpv4(std::string_view ipv4_str) noexcept -> bool
    {
        boost::system::error_code ec;
        const auto addr = boost::asio::ip::make_address_v4(ipv4_str, ec);
        if (ec)
        {
            return false;
        }
        const auto bytes = addr.to_bytes();
        if (bytes[0] == 0U || bytes[0] == 10U || bytes[0] == 127U)
        {
            return true;
        }
        if (bytes[0] == 172U && bytes[1] >= 16U && bytes[1] <= 31U)
        {
            return true;
        }
        if (bytes[0] == 192U && bytes[1] == 168U)
        {
            return true;
        }
        return bytes[0] == 169U && bytes[1] == 254U;
    }
} // namespace aria2_next::protocol::ftp
