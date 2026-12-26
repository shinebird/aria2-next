#include "net/ProxyTunnel.hpp"
#include "util/Compiler.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <limits>
#include <memory>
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
#include <boost/asio/socket_base.hpp>
#include <boost/asio/steady_timer.hpp>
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

        auto performSocks5Auth(CobaltTcpSocket& socket, const ProxyConfig& proxy)
            -> boost::cobalt::promise<void>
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
        }

        auto handshakeSocks5(CobaltTcpSocket& socket, DnsResolver& resolver,
                             const ProxyConfig& proxy, std::string_view target_host,
                             std::uint16_t target_port) -> boost::cobalt::promise<void>
        {
            co_await performSocks5Auth(socket, proxy);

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

    auto formatBasicProxyAuth(std::string_view username, std::string_view password) -> std::string
    {
        return "Basic " + encodeBase64(std::format("{}:{}", username, password));
    }

    // RFC 8305 §4: Interleave IPv6 and IPv4 endpoints while preserving DNS order per family.
    namespace
    {
        auto interleaveEndpoints(const std::vector<boost::asio::ip::tcp::endpoint>& endpoints)
            -> std::vector<boost::asio::ip::tcp::endpoint>
        {
            std::vector<boost::asio::ip::tcp::endpoint> v6;
            std::vector<boost::asio::ip::tcp::endpoint> v4;
            v6.reserve(endpoints.size());
            v4.reserve(endpoints.size());
            for (const auto& ep : endpoints)
            {
                if (ep.address().is_v6())
                {
                    v6.push_back(ep);
                }
                else
                {
                    v4.push_back(ep);
                }
            }
            if (v6.empty() || v4.empty())
            {
                return endpoints;
            }
            std::vector<boost::asio::ip::tcp::endpoint> out;
            out.reserve(endpoints.size());
            const std::size_t n = std::max(v6.size(), v4.size());
            for (std::size_t i = 0U; i < n; ++i)
            {
                if (i < v6.size())
                {
                    out.push_back(v6[i]);
                }
                if (i < v4.size())
                {
                    out.push_back(v4[i]);
                }
            }
            return out;
        }

        auto attemptDelay(const boost::asio::ip::tcp::endpoint& prev,
                          const boost::asio::ip::tcp::endpoint& next) noexcept
            -> std::chrono::milliseconds
        {
            // Keep RFC 8305 250ms delay on remote hosts, but avoid the Windows [::1] 2s stall
            // when racing loopback IPv6 and IPv4 addresses.
            if (prev.address().is_loopback() && next.address().is_loopback())
            {
                return std::chrono::milliseconds(10);
            }
            return std::chrono::milliseconds(250);
        }

        auto raceConnect(CobaltTcpSocket& out_socket,
                         const std::vector<boost::asio::ip::tcp::endpoint>& targets,
                         const boost::asio::ip::address* bind_local, std::size_t recv_buffer_size)
            -> boost::cobalt::promise<void>
        {
            const bool has_bind = bind_local != nullptr && !bind_local->is_unspecified();
            if (targets.size() == 1U)
            {
                const auto& ep = targets.front();
                boost::system::error_code op_ec;
                out_socket.close(op_ec);
                out_socket.open(ep.protocol(), op_ec);
                if (op_ec)
                {
                    throw boost::system::system_error(op_ec);
                }
                applySocketRecvBufferSize(out_socket, recv_buffer_size);
                if (has_bind)
                {
                    out_socket.bind({*bind_local, 0}, op_ec);
                    if (op_ec)
                    {
                        throw boost::system::system_error(op_ec);
                    }
                }
                co_await out_socket.async_connect(ep, boost::cobalt::use_op);
                co_return;
            }

            struct Attempt
            {
                    CobaltTcpSocket socket_;
                    bool done_ = false;
                    explicit Attempt(const boost::cobalt::executor& ex) : socket_(ex) {}
            };
            struct RaceState
            {
                    boost::cobalt::executor ex_;
                    boost::asio::steady_timer wake_;
                    boost::asio::steady_timer delay_;
                    std::vector<std::shared_ptr<Attempt>> attempts_;
                    std::size_t winner_ = std::numeric_limits<std::size_t>::max();
                    std::size_t active_ = 0U;
                    boost::system::error_code last_ec_ = boost::asio::error::host_not_found;
                    bool cancelled_ = false;

                    explicit RaceState(const boost::cobalt::executor& ex)
                        : ex_(ex), wake_(ex), delay_(ex)
                    {
                    }
            };

            auto ex = boost::cobalt::this_thread::get_executor();
            auto state = std::make_shared<RaceState>(ex);
            state->attempts_.reserve(targets.size());
            std::size_t next_idx = 0U;
            auto delay_deadline = std::chrono::steady_clock::time_point::min();

            auto cancelLosers = [&](std::size_t keep_idx) noexcept
            {
                for (std::size_t i = 0U; i < state->attempts_.size(); ++i)
                {
                    if (i != keep_idx && !state->attempts_[i]->done_)
                    {
                        boost::system::error_code ignored;
                        state->attempts_[i]->socket_.cancel(ignored);
                        state->attempts_[i]->socket_.close(ignored);
                    }
                }
            };

            auto startNext = [&]() -> void
            {
                const auto idx = state->attempts_.size();
                const auto& ep = targets[next_idx++];
                auto attempt = std::make_shared<Attempt>(ex);
                boost::system::error_code op_ec;
                attempt->socket_.open(ep.protocol(), op_ec);
                if (op_ec)
                {
                    state->last_ec_ = op_ec;
                    return;
                }
                applySocketRecvBufferSize(attempt->socket_, recv_buffer_size);
                if (has_bind)
                {
                    attempt->socket_.bind({*bind_local, 0}, op_ec);
                    if (op_ec)
                    {
                        boost::system::error_code ignored;
                        attempt->socket_.close(ignored);
                        state->last_ec_ = op_ec;
                        return;
                    }
                }
                state->attempts_.push_back(attempt);
                ++state->active_;
                attempt->socket_.async_connect(
                    ep,
                    [state, attempt, idx](const boost::system::error_code& ec) noexcept -> void
                    {
                        attempt->done_ = true;
                        if (state->active_ > 0U)
                        {
                            --state->active_;
                        }
                        if (!ec && state->winner_ == std::numeric_limits<std::size_t>::max() &&
                            !state->cancelled_)
                        {
                            state->winner_ = idx;
                            state->delay_.cancel();
                            for (std::size_t i = 0U; i < state->attempts_.size(); ++i)
                            {
                                if (i != idx && !state->attempts_[i]->done_)
                                {
                                    boost::system::error_code ignored;
                                    state->attempts_[i]->socket_.cancel(ignored);
                                    state->attempts_[i]->socket_.close(ignored);
                                }
                            }
                        }
                        else if (ec && ec != boost::asio::error::operation_aborted)
                        {
                            state->last_ec_ = ec;
                        }
                        state->wake_.cancel();
                    });
            };

            while (state->winner_ == std::numeric_limits<std::size_t>::max())
            {
                const auto now = std::chrono::steady_clock::now();
                const bool can_launch =
                    next_idx < targets.size() && (state->active_ == 0U || now >= delay_deadline);
                if (can_launch)
                {
                    startNext();
                    if (state->winner_ != std::numeric_limits<std::size_t>::max())
                    {
                        break;
                    }
                    if (next_idx < targets.size() && state->active_ > 0U)
                    {
                        const auto d = attemptDelay(targets[next_idx - 1U], targets[next_idx]);
                        delay_deadline = std::chrono::steady_clock::now() + d;
                        state->delay_.expires_at(delay_deadline);
                        state->delay_.async_wait(
                            [state](const boost::system::error_code& ec) noexcept
                            {
                                if (!ec &&
                                    state->winner_ == std::numeric_limits<std::size_t>::max() &&
                                    !state->cancelled_)
                                {
                                    state->wake_.cancel();
                                }
                            });
                    }
                    else
                    {
                        delay_deadline = std::chrono::steady_clock::time_point::min();
                        state->delay_.cancel();
                    }
                    continue;
                }
                if (state->active_ == 0U && next_idx >= targets.size())
                {
                    break;
                }
                state->wake_.expires_at(boost::asio::steady_timer::time_point::max());
                static_cast<void>(co_await boost::cobalt::as_tuple(
                    state->wake_.async_wait(boost::cobalt::use_op)));
                if (!!(co_await boost::cobalt::this_coro::cancelled))
                {
                    state->cancelled_ = true;
                    state->delay_.cancel();
                    cancelLosers(std::numeric_limits<std::size_t>::max());
                    throw boost::system::system_error(boost::asio::error::operation_aborted);
                }
            }

            state->delay_.cancel();
            if (state->winner_ == std::numeric_limits<std::size_t>::max())
            {
                throw boost::system::system_error(state->last_ec_);
            }
            out_socket = std::move(state->attempts_[state->winner_]->socket_);
        }
    } // namespace

    auto connectTcpDirect(DnsResolver& resolver, std::string_view host, std::uint16_t port)
        -> boost::cobalt::promise<CobaltTcpSocket>
    {
        const auto endpoints = co_await resolver.asyncResolve(host, port);
        CobaltTcpSocket socket(boost::cobalt::this_thread::get_executor());
        co_await raceConnect(socket, interleaveEndpoints(endpoints), nullptr, 0U);
        co_return socket;
    }

    auto applySocketRecvBufferSize(CobaltTcpSocket& socket, std::size_t recv_buf_bytes) noexcept
        -> void
    {
        if (recv_buf_bytes == 0U || !socket.is_open())
        {
            return;
        }
        const auto clamped = static_cast<int>(std::min<std::size_t>(
            recv_buf_bytes, static_cast<std::size_t>(std::numeric_limits<int>::max())));
        boost::system::error_code ec;
        socket.set_option(boost::asio::socket_base::receive_buffer_size(clamped), ec);
    }

    auto connectThroughProxyOnSocket(CobaltTcpSocket& socket, DnsResolver& resolver,
                                     const ProxyConfig& proxy, std::string_view target_host,
                                     std::uint16_t target_port,
                                     const boost::asio::ip::address* bind_local,
                                     std::size_t recv_buffer_size) -> boost::cobalt::promise<void>
    {
        const bool direct = proxy.kind_ == ProxyKind::none;
        const auto endpoints = co_await resolver.asyncResolve(direct ? target_host : proxy.host_,
                                                              direct ? target_port : proxy.port_);
        const bool has_bind = bind_local && !bind_local->is_unspecified();
        std::vector<boost::asio::ip::tcp::endpoint> filtered;
        const auto& targets = [&]() -> const std::vector<boost::asio::ip::tcp::endpoint>&
        {
            if (!has_bind)
            {
                return endpoints;
            }
            filtered.reserve(endpoints.size());
            for (const auto& ep : endpoints)
            {
                if (ep.address().is_v6() == bind_local->is_v6())
                {
                    filtered.push_back(ep);
                }
            }
            if (filtered.empty())
            {
                throw std::runtime_error("No resolved address matches local bind family");
            }
            return filtered;
        }();
        co_await raceConnect(socket, interleaveEndpoints(targets), has_bind ? bind_local : nullptr,
                             recv_buffer_size);
        if (direct)
            co_return;
        {
            // Avoid Nagle/Delayed-ACK stalls on interactive proxy CONNECT / SOCKS5 handshakes,
            // without imposing extra kernel CPU on direct bulk HTTP downloads.
            boost::system::error_code nodelay_ec;
            socket.set_option(boost::asio::ip::tcp::no_delay(true), nodelay_ec);
        }
        if (proxy.kind_ == ProxyKind::http)
        {
            if (proxy.use_connect_tunnel_)
            {
                co_await handshakeHttpConnect(socket, proxy, target_host, target_port);
            }
            co_return;
        }
        co_await handshakeSocks5(socket, resolver, proxy, target_host, target_port);
    }

    auto connectThroughProxy(DnsResolver& resolver, const ProxyConfig& proxy,
                             std::string_view target_host, std::uint16_t target_port,
                             std::size_t recv_buffer_size)
        -> boost::cobalt::promise<CobaltTcpSocket>
    {
        CobaltTcpSocket socket(boost::cobalt::this_thread::get_executor());
        co_await connectThroughProxyOnSocket(socket, resolver, proxy, target_host, target_port,
                                             nullptr, recv_buffer_size);
        co_return socket;
    }

    auto openSocks5UdpAssociate(CobaltTcpSocket& control, DnsResolver& resolver,
                                const ProxyConfig& proxy,
                                const boost::asio::ip::address* bind_local)
        -> boost::cobalt::promise<boost::asio::ip::udp::endpoint>
    {
        if (proxy.kind_ != ProxyKind::socks5 && proxy.kind_ != ProxyKind::socks5h)
            throw std::invalid_argument("UDP associate requires a SOCKS5 proxy");
        ProxyConfig raw = proxy;
        raw.use_connect_tunnel_ = false;
        const auto endpoints = co_await resolver.asyncResolve(proxy.host_, proxy.port_);
        if (bind_local && !bind_local->is_unspecified())
        {
            std::vector<boost::asio::ip::tcp::endpoint> filtered;
            for (const auto& ep : endpoints)
                if (ep.address().is_v6() == bind_local->is_v6())
                    filtered.push_back(ep);
            if (filtered.empty())
                throw std::runtime_error("No SOCKS5 proxy address matches local bind family");
            boost::system::error_code ec;
            control.close(ec);
            control.open(bind_local->is_v6() ? boost::asio::ip::tcp::v6()
                                             : boost::asio::ip::tcp::v4());
            control.bind({*bind_local, 0});
            co_await boost::asio::async_connect(control, filtered, boost::cobalt::use_op);
        }
        else
        {
            co_await boost::asio::async_connect(control, endpoints, boost::cobalt::use_op);
        }

        co_await performSocks5Auth(control, raw);

        // CMD = 0x03 (UDP ASSOCIATE) with 0.0.0.0:0 (or [::]:0 for IPv6 proxy).
        const auto proxy_addr = control.remote_endpoint().address();
        std::vector<std::uint8_t> req;
        req.push_back(0x05U);
        req.push_back(0x03U);
        req.push_back(0x00U);
        if (proxy_addr.is_v6())
        {
            req.push_back(0x04U);
            req.insert(req.end(), 16U, 0x00U);
        }
        else
        {
            req.push_back(0x01U);
            req.insert(req.end(), 4U, 0x00U);
        }
        req.push_back(0x00U);
        req.push_back(0x00U);

        co_await boost::asio::async_write(control, boost::asio::buffer(req), boost::cobalt::use_op);

        std::array<std::uint8_t, 4> hdr{};
        co_await boost::asio::async_read(control, boost::asio::buffer(hdr), boost::cobalt::use_op);
        if (hdr[0] != 0x05U)
            throw std::runtime_error("Invalid SOCKS5 UDP associate reply version");
        if (hdr[1] != 0x00U)
        {
            auto msg = [&]() NO_INLINE
            {
                return std::format("SOCKS5 UDP associate failed with reply code 0x{:02X}", hdr[1]);
            }();
            throw std::runtime_error(msg);
        }

        boost::asio::ip::address relay_addr;
        if (hdr[3] == 0x01U)
        {
            std::array<unsigned char, 4> b{};
            co_await boost::asio::async_read(control, boost::asio::buffer(b),
                                             boost::cobalt::use_op);
            relay_addr = boost::asio::ip::address_v4(b);
        }
        else if (hdr[3] == 0x04U)
        {
            std::array<unsigned char, 16> b{};
            co_await boost::asio::async_read(control, boost::asio::buffer(b),
                                             boost::cobalt::use_op);
            relay_addr = boost::asio::ip::address_v6(b);
        }
        else if (hdr[3] == 0x03U)
        {
            std::uint8_t len = 0U;
            co_await boost::asio::async_read(control, boost::asio::buffer(&len, 1U),
                                             boost::cobalt::use_op);
            std::string host(len, '\0');
            co_await boost::asio::async_read(control, boost::asio::buffer(host),
                                             boost::cobalt::use_op);
            const auto resolved = co_await resolver.asyncResolve(host, 0U);
            relay_addr = resolved.front().address();
        }
        else
            throw std::runtime_error("SOCKS5 UDP associate returned unknown address type");

        std::array<std::uint8_t, 2> port_bytes{};
        co_await boost::asio::async_read(control, boost::asio::buffer(port_bytes),
                                         boost::cobalt::use_op);
        const auto relay_port = static_cast<std::uint16_t>((std::uint16_t(port_bytes[0]) << 8U) |
                                                           std::uint16_t(port_bytes[1]));
        if (!relay_port)
            throw std::runtime_error("SOCKS5 UDP associate returned port 0");
        if (relay_addr.is_unspecified())
            relay_addr = proxy_addr;
        co_return boost::asio::ip::udp::endpoint{relay_addr, relay_port};
    }

    auto encodeSocks5UdpDatagram(std::string_view target_host, std::uint16_t target_port,
                                 std::span<const unsigned char> payload)
        -> std::vector<unsigned char>
    {
        std::vector<unsigned char> out;
        out.reserve(payload.size() + target_host.size() + 10U);
        out.push_back(0x00U); // RSV
        out.push_back(0x00U); // RSV
        out.push_back(0x00U); // FRAG
        boost::system::error_code ec;
        const auto ip = boost::asio::ip::make_address(target_host, ec);
        if (!ec)
        {
            if (ip.is_v4())
            {
                out.push_back(0x01U);
                const auto b = ip.to_v4().to_bytes();
                out.insert(out.end(), b.begin(), b.end());
            }
            else
            {
                out.push_back(0x04U);
                const auto b = ip.to_v6().to_bytes();
                out.insert(out.end(), b.begin(), b.end());
            }
        }
        else
        {
            if (target_host.empty() || target_host.size() > 255U)
                throw std::invalid_argument("Invalid SOCKS5 UDP domain length");
            out.push_back(0x03U);
            out.push_back(static_cast<unsigned char>(target_host.size()));
            for (const char ch : target_host)
                out.push_back(static_cast<unsigned char>(ch));
        }
        out.push_back(static_cast<unsigned char>((target_port >> 8U) & 0xFFU));
        out.push_back(static_cast<unsigned char>(target_port & 0xFFU));
        out.insert(out.end(), payload.begin(), payload.end());
        return out;
    }

    auto decodeSocks5UdpDatagram(std::span<const unsigned char> datagram)
        -> std::span<const unsigned char>
    {
        if (datagram.size() < 4U || datagram[0] != 0x00U || datagram[1] != 0x00U ||
            datagram[2] != 0x00U)
            return {};
        std::size_t offset = 4U;
        switch (datagram[3])
        {
        case 0x01U:
            offset += 4U + 2U;
            break;
        case 0x04U:
            offset += 16U + 2U;
            break;
        case 0x03U:
            if (datagram.size() < 5U)
                return {};
            offset += 1U + datagram[4] + 2U;
            break;
        default:
            return {};
        }
        if (offset > datagram.size())
            return {};
        return datagram.subspan(offset);
    }
} // namespace aria2_next::net
