#include "protocol/bt/native/BtHttpConnection.hpp"

#include "net/AnyStream.hpp"
#include "net/DnsResolver.hpp"
#include "net/ProxyTunnel.hpp"
#include "net/SamClient.hpp"
#include "net/TlsContextFactory.hpp"
#include "net/TlsStream.hpp"
#include "net/UtpContext.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"

#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

#include <boost/asio/connect.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/url/parse.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace asio = boost::asio;
        namespace co = boost::cobalt;

        // Apply the WebSeed policy to every resolved address, including alternate
        // answers tried by async_connect, without restricting tracker queries.
        auto allowedWebSeed(asio::ip::address addr, bool query) -> bool
        {
            if (addr.is_v6() && addr.to_v6().is_v4_mapped())
                addr = asio::ip::make_address_v4(asio::ip::v4_mapped, addr.to_v6());
            if (addr.is_unspecified() || addr.is_multicast())
                return false;
            if (addr.is_v6())
            {
                const auto v6 = addr.to_v6();
                const auto first = v6.to_bytes()[0];
                return !query || !(v6.is_loopback() || v6.is_link_local() || v6.is_site_local() ||
                                   (first & 0xfe) == 0xfc);
            }
            const auto v4 = addr.to_v4();
            if (v4 == asio::ip::address_v4::broadcast())
                return false;
            const auto b = v4.to_bytes();
            return !query ||
                   !(v4.is_loopback() || b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                     (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254) ||
                     (b[0] == 100 && b[1] >= 64 && b[1] <= 127));
        }

        auto makeDnsConfig(const BtNetworkOptions* net) -> net::DnsConfig
        {
            if (!net)
                return {};
            return {net->async_dns_, net->disable_ipv6_, net->async_dns_server_};
        }
    } // namespace

    auto connectBtPeer(net::CobaltTcpSocket& socket, const asio::ip::tcp::endpoint& endpoint,
                       const BtNetworkOptions* net, std::size_t bind_index) -> co::promise<void>
    {
        const bool v6 = endpoint.address().is_v6();
        if (net && net->disable_ipv6_ && v6)
            throw ProtocolError("IPv6 disabled");
        const auto target_ip = endpoint.address().to_string();
        const std::size_t recv_buf_bytes = net ? net->socket_recv_buffer_size_ : 0U;
        const bool anonymous = net && net->anonymous_mode_;
        const bool use_proxy = net && net->peer_proxy_.kind_ != net::ProxyKind::none &&
                               (anonymous || !net::matchesNoProxy(target_ip, net->no_proxy_));
        if (anonymous && !use_proxy)
            throw ProtocolError("Anonymous mode requires a configured proxy for BitTorrent peers");
        if (use_proxy)
        {
            net::ProxyConfig proxy = net->peer_proxy_;
            if (proxy.kind_ == net::ProxyKind::http)
                proxy.use_connect_tunnel_ = true;
            net::DnsResolver resolver(makeDnsConfig(net));
            const auto* local = net->bindAddress(false, bind_index);
            if (!local)
                local = net->bindAddress(true, bind_index);
            co_await net::connectThroughProxyOnSocket(socket, resolver, proxy, target_ip,
                                                      endpoint.port(), local, recv_buf_bytes);
            co_return;
        }
        bool recv_buf_applied = false;
        if (net)
        {
            if (const auto* local = net->bindAddress(v6, bind_index))
            {
                boost::system::error_code ec;
                socket.close(ec);
                socket.open(v6 ? asio::ip::tcp::v6() : asio::ip::tcp::v4());
                if (recv_buf_bytes > 0U)
                {
                    net::applySocketRecvBufferSize(socket, recv_buf_bytes);
                    recv_buf_applied = true;
                }
                socket.bind({*local, 0});
            }
        }
        if (recv_buf_bytes > 0U && !recv_buf_applied)
        {
            boost::system::error_code ec;
            socket.close(ec);
            socket.open(v6 ? asio::ip::tcp::v6() : asio::ip::tcp::v4(), ec);
            if (!ec)
            {
                net::applySocketRecvBufferSize(socket, recv_buf_bytes);
                recv_buf_applied = true;
            }
        }
        co_await socket.async_connect(endpoint, co::use_op);
        if (recv_buf_bytes > 0U && !recv_buf_applied)
        {
            net::applySocketRecvBufferSize(socket, recv_buf_bytes);
        }
    }

    auto connectBtPeerStream(net::CobaltTcpSocket& socket, const asio::ip::tcp::endpoint& endpoint,
                             const BtNetworkOptions* net, std::size_t bind_index,
                             net::UtpContext* utp, net::UtpConnectCancel* utp_cancel,
                             const bool& alive, bool query_local_endpoint)
        -> co::promise<BtPeerConnection>
    {
        const bool v6 = endpoint.address().is_v6();
        if (net && net->disable_ipv6_ && v6)
            throw ProtocolError("IPv6 disabled");
        const auto target_ip = endpoint.address().to_string();
        const bool anonymous = net && net->anonymous_mode_;
        const bool proxied = net && net->peer_proxy_.kind_ != net::ProxyKind::none &&
                             (anonymous || !net::matchesNoProxy(target_ip, net->no_proxy_));
        const bool utp_family_ready =
            !anonymous && utp != nullptr && (!v6 || utp->localPortV6() != 0U);
        if (utp_family_ready && !proxied)
        {
            try
            {
                const asio::ip::udp::endpoint udp_ep(endpoint.address(), endpoint.port());
                auto stream = co_await utp->asyncConnect(udp_ep, utp_cancel);
                if (!alive)
                {
                    stream.close();
                    co_return BtPeerConnection{};
                }
                asio::ip::tcp::endpoint local;
                if (query_local_endpoint)
                {
                    const auto port = v6 ? utp->localPortV6() : utp->localPort();
                    local = v6 ? asio::ip::tcp::endpoint(asio::ip::address_v6::any(), port)
                               : asio::ip::tcp::endpoint(asio::ip::address_v4::any(), port);
                }
                co_return BtPeerConnection{std::move(stream), true, local};
            }
            catch (const boost::system::system_error& ex)
            {
                if (!alive || ex.code() == asio::error::operation_aborted)
                    throw;
                // Fall back to TCP when the remote peer does not speak uTP or UDP fails.
            }
        }
        co_await connectBtPeer(socket, endpoint, net, bind_index);
        if (!alive)
            co_return BtPeerConnection{};
        boost::system::error_code ignored;
        socket.set_option(asio::ip::tcp::no_delay(true), ignored);
        asio::ip::tcp::endpoint local;
        if (query_local_endpoint)
            local = socket.local_endpoint(ignored);
        co_return BtPeerConnection{net::wrapTcpSocket(std::move(socket)), false, local};
    }

    struct BtHttpConnection::State
    {
            asio::ip::tcp::resolver resolver_{co::this_thread::get_executor()};
            net::CobaltTcpSocket socket_{co::this_thread::get_executor()};
            asio::steady_timer timer_{co::this_thread::get_executor()};
            std::optional<co::promise<void>> alarm_;
            std::optional<co::promise<net::AnyStream>> handshake_;
            std::unique_ptr<net::SamClient> sam_;
            net::AnyStream stream_;
            bool stopped_{};

            void check() const
            {
                if (stopped_)
                    throw ProtocolError("BT HTTP request stopped");
            }

            void stop() noexcept
            {
                stopped_ = true;
                resolver_.cancel();
                boost::system::error_code ignored;
                socket_.close(ignored);
                if (sam_)
                    sam_->close();
                if (handshake_)
                    handshake_->cancel();
                stream_.close();
            }

            auto deadline() -> co::promise<void>
            {
                const auto [ec] = co_await co::as_tuple(timer_.async_wait(co::use_op));
                if (!ec)
                    stop();
            }
    };

    BtHttpConnection::BtHttpConnection(std::string_view url, Role role, BtHttpTls tls)
        : tls_(std::move(tls)), role_(role)
    {
        const auto parsed = boost::urls::parse_uri(url);
        https_ = parsed && parsed->scheme_id() == boost::urls::scheme::https;
        const bool is_web_seed = role == Role::web_seed;
        if (!parsed || (!https_ && parsed->scheme_id() != boost::urls::scheme::http) ||
            !parsed->has_authority() || (!is_web_seed && parsed->has_userinfo()) ||
            (!is_web_seed && parsed->has_fragment()) ||
            (parsed->has_port() && !parsed->port_number()))
            throw ProtocolError("Expected an HTTP or HTTPS URL");
        host_ = parsed->host_address();
        if (host_.empty() || host_.contains(char{}))
            throw ProtocolError("Invalid BT HTTP host");
        port_ = parsed->has_port() ? parsed->port_number() : (https_ ? 443U : 80U);
        service_ = std::to_string(port_);
        authority_ = std::string(parsed->encoded_host_and_port());
        if (is_web_seed && parsed->has_userinfo())
            basic_auth_ = net::formatBasicProxyAuth(parsed->user(), parsed->password());
        path_ = std::string(parsed->encoded_path());
        if (path_.empty())
            path_ = "/";
        if (parsed->has_query())
            query_ = "?" + std::string(parsed->encoded_query());
        if (const auto* net = tls_.network_.get();
            net && (net->anonymous_mode_ || !net::matchesNoProxy(host_, net->no_proxy_)))
        {
            proxy_ = https_ ? net->https_proxy_ : net->http_proxy_;
            if (proxy_.kind_ == net::ProxyKind::http)
            {
                if (https_)
                    proxy_.use_connect_tunnel_ = true;
                else
                {
                    forward_proxy_ = true;
                    if (!proxy_.username_.empty() || !proxy_.password_.empty())
                        proxy_auth_ = net::formatBasicProxyAuth(proxy_.username_, proxy_.password_);
                }
            }
        }
    }

    BtHttpConnection::~BtHttpConnection() = default;

    auto BtHttpConnection::requestTarget(std::string_view target) const -> std::string
    {
        if (!forward_proxy_)
            return std::string(target);
        return "http://" + authority_ + std::string(target);
    }

    void BtHttpConnection::begin(std::chrono::milliseconds timeout)
    {
        if (state_ && state_->alarm_)
            throw std::logic_error("Overlapping BT HTTP requests");
        if (!state_)
            state_ = std::make_unique<State>();
        state_->timer_.expires_after(timeout);
        state_->alarm_.emplace(state_->deadline());
    }

    auto BtHttpConnection::resolve(std::string_view host, std::string_view service)
        -> co::promise<asio::ip::tcp::resolver::results_type>
    {
        state_->check();
        auto results = co_await state_->resolver_.async_resolve(host, service, co::use_op);
        state_->check();
        co_return results;
    }

    auto BtHttpConnection::connect() -> co::promise<net::AnyStream*>
    {
        auto& s = *state_;
        s.check();
        if (s.stream_.valid())
            co_return &s.stream_;
        asio::ssl::context* context = nullptr;
        if (https_)
        {
            if (!tls_.context_)
                throw ProtocolError("Missing BT HTTPS context");
            context = co_await tls_.context_->asyncGet();
            s.check();
        }
        const auto* net = tls_.network_.get();
        if (net::isI2pHost(host_) && net && !net->i2p_sam_proxy_.empty())
        {
            if (https_)
                throw ProtocolError(
                    "HTTPS over I2P SAMv3 is not supported; use HTTP tracker inside I2P");
            s.sam_ = std::make_unique<net::SamClient>(net::parseSamEndpoint(net->i2p_sam_proxy_));
            s.stream_ = co_await s.sam_->asyncConnectStream(host_);
            s.check();
            co_return &s.stream_;
        }
        if (net::isI2pHost(host_) && proxy_.kind_ == net::ProxyKind::none)
            throw ProtocolError("I2P tracker requires --i2p-sam-proxy or SOCKS5h proxy");
        if (net && net->anonymous_mode_ && proxy_.kind_ == net::ProxyKind::none)
            throw ProtocolError(
                "Anonymous mode requires a configured proxy for HTTP/HTTPS trackers");
        if (proxy_.kind_ != net::ProxyKind::none)
        {
            net::DnsResolver resolver(makeDnsConfig(net));
            const auto* local = net ? net->bindAddress(false, 0) : nullptr;
            if (!local && net)
                local = net->bindAddress(true, 0);
            co_await net::connectThroughProxyOnSocket(s.socket_, resolver, proxy_, host_, port_,
                                                      local);
            s.check();
        }
        else
        {
            const auto resolved = co_await resolve(host_, service_);
            std::vector<asio::ip::tcp::endpoint> filtered;
            filtered.reserve(resolved.size());
            for (const auto& entry : resolved)
            {
                const auto ep = entry.endpoint();
                if (net && net->disable_ipv6_ && ep.address().is_v6())
                    continue;
                if (net && !net->bind_v4_.empty() && !ep.address().is_v6())
                    filtered.push_back(ep);
                else if (net && !net->bind_v6_.empty() && ep.address().is_v6())
                    filtered.push_back(ep);
                else if (!net || (net->bind_v4_.empty() && net->bind_v6_.empty()))
                    filtered.push_back(ep);
            }
            if (filtered.empty())
                throw ProtocolError(net && net->disable_ipv6_ ? "IPv6 disabled"
                                                              : "No compatible address");
            bool connected = false;
            std::exception_ptr failure;
            for (const auto& ep : filtered)
            {
                s.check();
                if (role_ == Role::web_seed && !allowedWebSeed(ep.address(), !query_.empty()))
                    continue;
                try
                {
                    if (net)
                    {
                        if (const auto* local = net->bindAddress(ep.address().is_v6(), 0))
                        {
                            boost::system::error_code ec;
                            s.socket_.close(ec);
                            s.socket_.open(ep.address().is_v6() ? asio::ip::tcp::v6()
                                                                : asio::ip::tcp::v4());
                            s.socket_.bind({*local, 0});
                        }
                    }
                    co_await s.socket_.async_connect(ep, co::use_op);
                    connected = true;
                    break;
                }
                catch (...)
                {
                    failure = std::current_exception();
                    boost::system::error_code ignored;
                    s.socket_.close(ignored);
                }
            }
            if (!connected)
            {
                if (failure)
                    std::rethrow_exception(failure);
                throw ProtocolError("No allowed BT HTTP address");
            }
            s.check();
        }
        if (context)
        {
            net::TlsHandshakeOptions hs;
            hs.sni_host_ = host_;
            hs.verify_peer_ = tls_.verify_;
            hs.split_client_hello_size_ = tls_.split_size_;
            hs.split_mode_ = tls_.split_mode_;
            if (role_ == Role::web_seed)
                hs.input_buffer_size_ = 65536U;
            s.handshake_.emplace(
                net::upgradeToTlsStream(std::move(s.socket_), *context, std::move(hs)));
            s.stream_ = co_await *s.handshake_;
            s.handshake_.reset();
            s.check();
        }
        else
            s.stream_ = net::wrapTcpSocket(std::move(s.socket_));
        co_return &s.stream_;
    }

    auto BtHttpConnection::finish(bool keepAlive) -> co::promise<void>
    {
        state_->timer_.cancel();
        co_await *state_->alarm_;
        state_->alarm_.reset();
        const bool stopped = state_->stopped_;
        if (stopped || !keepAlive)
        {
            state_->stream_.close();
            state_.reset();
        }
        if (stopped)
            throw ProtocolError("BT HTTP request timed out or cancelled");
    }

    void BtHttpConnection::cancel() noexcept
    {
        if (state_ && state_->alarm_)
            state_->stop();
        else
            state_.reset();
    }
} // namespace aria2_next::bt::native
