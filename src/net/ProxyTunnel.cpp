#include "net/ProxyTunnel.hpp"
#include "util/Compiler.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <boost/asio/buffer.hpp>
#include <boost/asio/connect.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/write.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/error_code.hpp>
#include <boost/url/parse.hpp>

namespace aria2_next::net
{
    namespace
    {
        constexpr std::string_view base64_alphabet =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

        auto encodeBase64(std::string_view input) -> std::string
        {
            std::string out;
            out.reserve(((input.size() + 2U) / 3U) * 4U);

            std::size_t idx = 0U;
            while (idx < input.size())
            {
                const auto b0 = static_cast<std::uint8_t>(input[idx++]);
                const bool has_b1 = idx < input.size();
                const auto b1 = has_b1 ? static_cast<std::uint8_t>(input[idx++]) : 0U;
                const bool has_b2 = idx < input.size();
                const auto b2 = has_b2 ? static_cast<std::uint8_t>(input[idx++]) : 0U;

                const std::uint32_t triple = (static_cast<std::uint32_t>(b0) << 16U) |
                                             (static_cast<std::uint32_t>(b1) << 8U) |
                                             static_cast<std::uint32_t>(b2);

                out.push_back(base64_alphabet[(triple >> 18U) & 0x3FU]);
                out.push_back(base64_alphabet[(triple >> 12U) & 0x3FU]);
                out.push_back(has_b1 ? base64_alphabet[(triple >> 6U) & 0x3FU] : '=');
                out.push_back(has_b2 ? base64_alphabet[triple & 0x3FU] : '=');
            }
            return out;
        }

        auto matchCidrV4(const boost::asio::ip::address_v4& addr,
                         const boost::asio::ip::address_v4& net, std::uint32_t prefix_len) -> bool
        {
            if (prefix_len > 32U)
            {
                return false;
            }
            if (prefix_len == 0U)
            {
                return true;
            }
            const std::uint32_t mask = ~((1U << (32U - prefix_len)) - 1U);
            return (addr.to_uint() & mask) == (net.to_uint() & mask);
        }

        auto matchCidrV6(const boost::asio::ip::address_v6& addr,
                         const boost::asio::ip::address_v6& net, std::uint32_t prefix_len) -> bool
        {
            if (prefix_len > 128U)
            {
                return false;
            }
            const auto a = addr.to_bytes();
            const auto n = net.to_bytes();
            const std::size_t full_bytes = prefix_len / 8U;
            const std::uint32_t rem_bits = prefix_len % 8U;

            for (std::size_t i = 0U; i < full_bytes; ++i)
            {
                if (a[i] != n[i])
                {
                    return false;
                }
            }
            if (rem_bits > 0U)
            {
                const auto mask = static_cast<std::uint8_t>(0xFFU << (8U - rem_bits));
                if ((a[full_bytes] & mask) != (n[full_bytes] & mask))
                {
                    return false;
                }
            }
            return true;
        }

        auto handshakeHttpConnect(CobaltTcpSocket& socket, const ProxyConfig& proxy,
                                  std::string_view target_host, std::uint16_t target_port)
            -> boost::cobalt::promise<void>
        {
            const bool is_ipv6_lit = target_host.find(':') != std::string_view::npos;
            const std::string authority = [&]() NO_INLINE
            {
                return is_ipv6_lit ? std::format("[{}]:{}", target_host, target_port)
                                   : std::format("{}:{}", target_host, target_port);
            }();

            std::string req = [&]() NO_INLINE
            { return std::format("CONNECT {} HTTP/1.1\r\nHost: {}\r\n", authority, authority); }();

            if (!proxy.username_.empty() || !proxy.password_.empty())
            {
                const std::string creds = [&]() NO_INLINE
                { return std::format("{}:{}", proxy.username_, proxy.password_); }();
                const std::string encoded = encodeBase64(creds);
                req += [&]() NO_INLINE
                { return std::format("Proxy-Authorization: Basic {}\r\n", encoded); }();
            }
            req += "\r\n";

            co_await boost::asio::async_write(socket, boost::asio::buffer(req),
                                              boost::cobalt::use_op);

            std::string response;
            co_await boost::asio::async_read_until(socket, boost::asio::dynamic_buffer(response),
                                                   "\r\n\r\n", boost::cobalt::use_op);

            const auto line_end = response.find("\r\n");
            const std::string_view status_line(
                response.data(), line_end == std::string::npos ? response.size() : line_end);
            const auto first_space = status_line.find(' ');
            if (first_space == std::string_view::npos || first_space + 4U > status_line.size())
            {
                auto msg = [&]() NO_INLINE
                { return std::format("Malformed HTTP CONNECT response: '{}'", status_line); }();
                throw std::runtime_error(msg);
            }

            const std::string_view code = status_line.substr(first_space + 1U, 3U);
            if (code != "200")
            {
                auto msg = [&]() NO_INLINE
                { return std::format("HTTP CONNECT tunnel rejected: '{}'", status_line); }();
                throw std::runtime_error(msg);
            }
        }

        auto handshakeSocks5(CobaltTcpSocket& socket, DnsResolver& resolver,
                             const ProxyConfig& proxy, std::string_view target_host,
                             std::uint16_t target_port) -> boost::cobalt::promise<void>
        {
            const bool has_auth = !proxy.username_.empty() || !proxy.password_.empty();
            std::vector<std::uint8_t> greeting;
            greeting.push_back(0x05U);
            if (has_auth)
            {
                greeting.push_back(0x02U);
                greeting.push_back(0x00U); // No auth
                greeting.push_back(0x02U); // Username/password
            }
            else
            {
                greeting.push_back(0x01U);
                greeting.push_back(0x00U);
            }

            co_await boost::asio::async_write(socket, boost::asio::buffer(greeting),
                                              boost::cobalt::use_op);

            std::array<std::uint8_t, 2> method_reply{};
            co_await boost::asio::async_read(socket, boost::asio::buffer(method_reply),
                                             boost::cobalt::use_op);
            if (method_reply[0] != 0x05U)
            {
                throw std::runtime_error("SOCKS5 proxy returned invalid protocol version");
            }
            if (method_reply[1] == 0xFFU)
            {
                throw std::runtime_error("SOCKS5 proxy rejected all authentication methods");
            }

            if (method_reply[1] == 0x02U)
            {
                if (proxy.username_.size() > 255U || proxy.password_.size() > 255U)
                {
                    throw std::runtime_error("SOCKS5 username/password exceeds 255 bytes");
                }
                std::vector<std::uint8_t> auth_req;
                auth_req.reserve(3U + proxy.username_.size() + proxy.password_.size());
                auth_req.push_back(0x01U);
                auth_req.push_back(static_cast<std::uint8_t>(proxy.username_.size()));
                for (const char ch : proxy.username_)
                {
                    auth_req.push_back(static_cast<std::uint8_t>(ch));
                }
                auth_req.push_back(static_cast<std::uint8_t>(proxy.password_.size()));
                for (const char ch : proxy.password_)
                {
                    auth_req.push_back(static_cast<std::uint8_t>(ch));
                }

                co_await boost::asio::async_write(socket, boost::asio::buffer(auth_req),
                                                  boost::cobalt::use_op);

                std::array<std::uint8_t, 2> auth_reply{};
                co_await boost::asio::async_read(socket, boost::asio::buffer(auth_reply),
                                                 boost::cobalt::use_op);
                if (auth_reply[1] != 0x00U)
                {
                    throw std::runtime_error("SOCKS5 username/password authentication failed");
                }
            }
            else if (method_reply[1] != 0x00U)
            {
                throw std::runtime_error("SOCKS5 proxy selected unsupported auth method");
            }

            // Build CONNECT request (CMD = 0x01).
            std::vector<std::uint8_t> connect_req;
            connect_req.push_back(0x05U);
            connect_req.push_back(0x01U);
            connect_req.push_back(0x00U);

            boost::system::error_code ip_ec;
            const auto literal_ip = boost::asio::ip::make_address(target_host, ip_ec);
            if (!ip_ec)
            {
                if (literal_ip.is_v4())
                {
                    connect_req.push_back(0x01U);
                    const auto bytes = literal_ip.to_v4().to_bytes();
                    connect_req.insert(connect_req.end(), bytes.begin(), bytes.end());
                }
                else
                {
                    connect_req.push_back(0x04U);
                    const auto bytes = literal_ip.to_v6().to_bytes();
                    connect_req.insert(connect_req.end(), bytes.begin(), bytes.end());
                }
            }
            else if (proxy.kind_ == ProxyKind::socks5h)
            {
                if (target_host.size() > 255U)
                {
                    throw std::runtime_error("SOCKS5h target hostname exceeds 255 bytes");
                }
                connect_req.push_back(0x03U);
                connect_req.push_back(static_cast<std::uint8_t>(target_host.size()));
                for (const char ch : target_host)
                {
                    connect_req.push_back(static_cast<std::uint8_t>(ch));
                }
            }
            else
            {
                // socks5:// resolves locally and sends IPv4/IPv6 address to proxy.
                const auto resolved = co_await resolver.asyncResolve(target_host, target_port);
                const auto& addr = resolved.front().address();
                if (addr.is_v4())
                {
                    connect_req.push_back(0x01U);
                    const auto bytes = addr.to_v4().to_bytes();
                    connect_req.insert(connect_req.end(), bytes.begin(), bytes.end());
                }
                else
                {
                    connect_req.push_back(0x04U);
                    const auto bytes = addr.to_v6().to_bytes();
                    connect_req.insert(connect_req.end(), bytes.begin(), bytes.end());
                }
            }

            connect_req.push_back(static_cast<std::uint8_t>((target_port >> 8U) & 0xFFU));
            connect_req.push_back(static_cast<std::uint8_t>(target_port & 0xFFU));

            co_await boost::asio::async_write(socket, boost::asio::buffer(connect_req),
                                              boost::cobalt::use_op);

            std::array<std::uint8_t, 4> reply_hdr{};
            co_await boost::asio::async_read(socket, boost::asio::buffer(reply_hdr),
                                             boost::cobalt::use_op);
            if (reply_hdr[0] != 0x05U)
            {
                throw std::runtime_error("Invalid SOCKS5 connect reply version");
            }
            if (reply_hdr[1] != 0x00U)
            {
                auto msg = [&]() NO_INLINE
                {
                    return std::format("SOCKS5 connect failed with reply code 0x{:02X}",
                                       reply_hdr[1]);
                }();
                throw std::runtime_error(msg);
            }

            std::size_t extra_bytes = 0U;
            if (reply_hdr[3] == 0x01U)
            {
                extra_bytes = 4U + 2U;
            }
            else if (reply_hdr[3] == 0x04U)
            {
                extra_bytes = 16U + 2U;
            }
            else if (reply_hdr[3] == 0x03U)
            {
                std::uint8_t domain_len = 0U;
                co_await boost::asio::async_read(socket, boost::asio::buffer(&domain_len, 1U),
                                                 boost::cobalt::use_op);
                extra_bytes = static_cast<std::size_t>(domain_len) + 2U;
            }
            else
            {
                throw std::runtime_error("SOCKS5 reply contained unknown address type");
            }

            std::vector<std::uint8_t> discard(extra_bytes);
            co_await boost::asio::async_read(socket, boost::asio::buffer(discard),
                                             boost::cobalt::use_op);
        }
    } // namespace

    auto parseProxyUrl(std::string_view proxy_url, std::string_view fallback_user,
                       std::string_view fallback_pass) -> ProxyConfig
    {
        ProxyConfig cfg;
        const auto trimmed = util::trim(proxy_url);
        if (trimmed.empty())
        {
            return cfg;
        }

        std::string normalized(trimmed);
        if (normalized.find("://") == std::string::npos)
        {
            normalized.insert(0U, "http://");
        }

        const auto parsed = boost::urls::parse_uri(normalized);
        if (!parsed)
        {
            throw std::invalid_argument(std::format("Invalid proxy URI: '{}'", proxy_url));
        }

        const auto scheme = util::toLowerAscii(parsed->scheme());
        if (scheme == "http" || scheme == "https")
        {
            cfg.kind_ = ProxyKind::http;
        }
        else if (scheme == "socks5")
        {
            cfg.kind_ = ProxyKind::socks5;
        }
        else if (scheme == "socks5h")
        {
            cfg.kind_ = ProxyKind::socks5h;
        }
        else
        {
            throw std::invalid_argument(std::format("Unsupported proxy scheme: '{}'", scheme));
        }

        cfg.host_ = std::string(parsed->host_address());
        if (cfg.host_.empty())
        {
            throw std::invalid_argument(std::format("Proxy URI missing host: '{}'", proxy_url));
        }

        if (parsed->has_port() && parsed->port_number() != 0U)
        {
            cfg.port_ = parsed->port_number();
        }
        else
        {
            cfg.port_ = (cfg.kind_ == ProxyKind::http) ? 8080U : 1080U;
        }

        if (parsed->has_userinfo())
        {
            cfg.username_ = parsed->user();
            cfg.password_ = parsed->password();
        }
        else
        {
            cfg.username_ = std::string(fallback_user);
            cfg.password_ = std::string(fallback_pass);
        }

        return cfg;
    }

    auto matchesNoProxy(std::string_view host, std::string_view no_proxy_csv) -> bool
    {
        if (host.empty() || no_proxy_csv.empty())
        {
            return false;
        }

        std::string_view clean_host = host;
        if (clean_host.size() >= 2U && clean_host.front() == '[' && clean_host.back() == ']')
        {
            clean_host = clean_host.substr(1U, clean_host.size() - 2U);
        }
        const std::string lower_host = util::toLowerAscii(clean_host);

        boost::system::error_code host_ip_ec;
        const auto host_ip = boost::asio::ip::make_address(clean_host, host_ip_ec);
        const bool host_is_ip = !host_ip_ec;

        std::size_t pos = 0U;
        while (pos <= no_proxy_csv.size())
        {
            const auto comma = no_proxy_csv.find(',', pos);
            const auto raw_entry = comma == std::string_view::npos
                                       ? no_proxy_csv.substr(pos)
                                       : no_proxy_csv.substr(pos, comma - pos);
            pos = comma == std::string_view::npos ? no_proxy_csv.size() + 1U : comma + 1U;
            const auto entry = util::trim(raw_entry);
            if (entry.empty())
            {
                continue;
            }
            if (entry == "*")
            {
                return true;
            }

            // CIDR match?
            if (const auto slash = entry.find('/'); slash != std::string_view::npos)
            {
                if (!host_is_ip)
                {
                    continue;
                }
                const auto net_str = entry.substr(0U, slash);
                const auto prefix_str = entry.substr(slash + 1U);
                std::uint32_t prefix = 0U;
                bool ok = !prefix_str.empty();
                for (const char ch : prefix_str)
                {
                    if (ch < '0' || ch > '9')
                    {
                        ok = false;
                        break;
                    }
                    prefix = (prefix * 10U) + static_cast<std::uint32_t>(ch - '0');
                    if (prefix > 128U)
                    {
                        ok = false;
                        break;
                    }
                }
                if (!ok)
                {
                    continue;
                }
                boost::system::error_code net_ec;
                const auto net_ip = boost::asio::ip::make_address(net_str, net_ec);
                if (net_ec)
                {
                    continue;
                }
                if (host_ip.is_v4() && net_ip.is_v4() &&
                    matchCidrV4(host_ip.to_v4(), net_ip.to_v4(), prefix))
                {
                    return true;
                }
                if (host_ip.is_v6() && net_ip.is_v6() &&
                    matchCidrV6(host_ip.to_v6(), net_ip.to_v6(), prefix))
                {
                    return true;
                }
                continue;
            }

            std::string pattern = util::toLowerAscii(entry);
            if (!pattern.empty() && pattern.front() == '.')
            {
                pattern.erase(pattern.begin());
            }
            if (pattern.empty())
            {
                continue;
            }
            if (lower_host == pattern)
            {
                return true;
            }
            if (lower_host.size() > pattern.size() && lower_host.ends_with(pattern) &&
                lower_host[lower_host.size() - pattern.size() - 1U] == '.')
            {
                return true;
            }
        }
        return false;
    }

    auto connectTcpDirect(DnsResolver& resolver, std::string_view host, std::uint16_t port)
        -> boost::cobalt::promise<CobaltTcpSocket>
    {
        const auto endpoints = co_await resolver.asyncResolve(host, port);
        CobaltTcpSocket socket(boost::cobalt::this_thread::get_executor());
        co_await boost::asio::async_connect(socket, endpoints, boost::cobalt::use_op);
        co_return socket;
    }

    auto connectThroughProxy(DnsResolver& resolver, const ProxyConfig& proxy,
                             std::string_view target_host, std::uint16_t target_port)
        -> boost::cobalt::promise<CobaltTcpSocket>
    {
        if (proxy.kind_ == ProxyKind::none)
        {
            co_return co_await connectTcpDirect(resolver, target_host, target_port);
        }

        auto socket = co_await connectTcpDirect(resolver, proxy.host_, proxy.port_);

        if (proxy.kind_ == ProxyKind::http)
        {
            if (proxy.use_connect_tunnel_)
            {
                co_await handshakeHttpConnect(socket, proxy, target_host, target_port);
            }
            co_return socket;
        }

        co_await handshakeSocks5(socket, resolver, proxy, target_host, target_port);
        co_return socket;
    }
} // namespace aria2_next::net
