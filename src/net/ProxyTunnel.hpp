#pragma once

#include "net/AnyStream.hpp"
#include "net/DnsResolver.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <boost/asio/ip/udp.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::net
{
    enum class ProxyKind : std::uint8_t
    {
        none = 0,
        http = 1,
        socks5 = 2,
        socks5h = 3,
    };

    struct ProxyConfig
    {
            ProxyKind kind_ = ProxyKind::none;
            std::string host_;
            std::uint16_t port_ = 0U;
            std::string username_;
            std::string password_;
            bool use_connect_tunnel_ = false;
    };

    [[nodiscard]] auto parseProxyUrl(std::string_view proxy_url,
                                     std::string_view fallback_user = {},
                                     std::string_view fallback_pass = {}) -> ProxyConfig;

    [[nodiscard]] auto matchesNoProxy(std::string_view host, std::string_view no_proxy_csv) -> bool;

    [[nodiscard]] auto formatBasicProxyAuth(std::string_view username, std::string_view password)
        -> std::string;

    [[nodiscard]] auto connectTcpDirect(DnsResolver& resolver, std::string_view host,
                                        std::uint16_t port)
        -> boost::cobalt::promise<CobaltTcpSocket>;

    auto applySocketRecvBufferSize(CobaltTcpSocket& socket, std::size_t recv_buf_bytes) noexcept
        -> void;

    [[nodiscard]] auto connectThroughProxy(DnsResolver& resolver, const ProxyConfig& proxy,
                                           std::string_view target_host, std::uint16_t target_port,
                                           std::size_t recv_buffer_size = 0U)
        -> boost::cobalt::promise<CobaltTcpSocket>;

    [[nodiscard]] auto
    connectThroughProxyOnSocket(CobaltTcpSocket& socket, DnsResolver& resolver,
                                const ProxyConfig& proxy, std::string_view target_host,
                                std::uint16_t target_port,
                                const boost::asio::ip::address* bind_local = nullptr,
                                std::size_t recv_buffer_size = 0U) -> boost::cobalt::promise<void>;

    [[nodiscard]] auto openSocks5UdpAssociate(CobaltTcpSocket& control, DnsResolver& resolver,
                                              const ProxyConfig& proxy,
                                              const boost::asio::ip::address* bind_local = nullptr)
        -> boost::cobalt::promise<boost::asio::ip::udp::endpoint>;

    [[nodiscard]] auto encodeSocks5UdpDatagram(std::string_view target_host,
                                               std::uint16_t target_port,
                                               std::span<const unsigned char> payload)
        -> std::vector<unsigned char>;

    [[nodiscard]] auto decodeSocks5UdpDatagram(std::span<const unsigned char> datagram)
        -> std::span<const unsigned char>;
} // namespace aria2_next::net
