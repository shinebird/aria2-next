#pragma once

#include "net/AnyStream.hpp"
#include "net/HandshakeSplit.hpp"
#include "net/ProxyTunnel.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::net
{
    class ClientTlsContext;
} // namespace aria2_next::net

namespace aria2_next::net
{
    class UtpConnectCancel;
    class UtpContext;
} // namespace aria2_next::net

namespace aria2_next::bt::native
{
    struct BtNetworkOptions
    {
            bool disable_ipv6_{};
            bool async_dns_{};
            bool anonymous_mode_{};
            std::string async_dns_server_;
            std::string external_ip_;
            std::vector<boost::asio::ip::address> bind_v4_;
            std::vector<boost::asio::ip::address> bind_v6_;
            net::ProxyConfig http_proxy_;
            net::ProxyConfig https_proxy_;
            net::ProxyConfig peer_proxy_;
            net::ProxyConfig udp_socks_proxy_;
            std::string i2p_sam_proxy_;
            std::string no_proxy_;
            std::size_t socket_recv_buffer_size_{};

            [[nodiscard]] auto bindAddress(bool v6, std::size_t index) const
                -> const boost::asio::ip::address*
            {
                const auto& list = v6 ? bind_v6_ : bind_v4_;
                return list.empty() ? nullptr : &list[index % list.size()];
            }
    };

    struct BtPeerConnection
    {
            net::AnyStream stream_;
            bool is_utp_{};
            boost::asio::ip::tcp::endpoint local_endpoint_{};
    };

    [[nodiscard]] auto connectBtPeer(net::CobaltTcpSocket& socket,
                                     const boost::asio::ip::tcp::endpoint& endpoint,
                                     const BtNetworkOptions* net, std::size_t bind_index)
        -> boost::cobalt::promise<void>;

    // Tries uTP first when allowed (no applicable proxy and matching address family),
    // falling back to TCP on connect error unless cancelled or !alive.
    [[nodiscard]] auto connectBtPeerStream(net::CobaltTcpSocket& socket,
                                           const boost::asio::ip::tcp::endpoint& endpoint,
                                           const BtNetworkOptions* net, std::size_t bind_index,
                                           net::UtpContext* utp, net::UtpConnectCancel* utp_cancel,
                                           const bool& alive, bool query_local_endpoint = false)
        -> boost::cobalt::promise<BtPeerConnection>;

    struct BtHttpTls
    {
            net::ClientTlsContext* context_{};
            bool verify_{true};
            std::size_t split_size_{};
            net::TlsSplitMode split_mode_{net::TlsSplitMode::record};
            std::shared_ptr<const BtNetworkOptions> network_{};
    };

    // Parse at admission without an executor. All operations after begin()
    // belong to one executor and borrow the task's TLS context.
    class BtHttpConnection
    {
        public:
            enum class Role
            {
                tracker,
                web_seed
            };
            BtHttpConnection(std::string_view url, Role role, BtHttpTls tls);
            ~BtHttpConnection();
            BtHttpConnection(const BtHttpConnection&) = delete;
            auto operator=(const BtHttpConnection&) -> BtHttpConnection& = delete;

            [[nodiscard]] auto https() const noexcept -> bool { return https_; }
            [[nodiscard]] auto authority() const noexcept -> std::string_view { return authority_; }
            [[nodiscard]] auto path() const noexcept -> std::string_view { return path_; }
            // Includes the delimiter, even for an empty query.
            [[nodiscard]] auto query() const noexcept -> std::string_view { return query_; }
            [[nodiscard]] auto requestTarget(std::string_view target) const -> std::string;
            [[nodiscard]] auto proxyAuth() const noexcept -> std::string_view
            {
                return proxy_auth_;
            }
            [[nodiscard]] auto basicAuth() const noexcept -> std::string_view
            {
                return basic_auth_;
            }

            // One deadline covers connect, request, body and any tracker peer DNS.
            // Always await finish before reusing or destroying the connection.
            void begin(std::chrono::milliseconds timeout);
            auto connect() -> boost::cobalt::promise<net::AnyStream*>;
            auto resolve(std::string_view host, std::string_view service)
                -> boost::cobalt::promise<boost::asio::ip::tcp::resolver::results_type>;
            auto finish(bool keepAlive) -> boost::cobalt::promise<void>;
            void cancel() noexcept;

        private:
            struct State;
            std::string host_, service_, authority_, path_, query_, proxy_auth_, basic_auth_;
            net::ProxyConfig proxy_;
            BtHttpTls tls_;
            Role role_;
            bool https_{}, forward_proxy_{};
            std::uint16_t port_{};
            std::unique_ptr<State> state_;
    };
} // namespace aria2_next::bt::native
