#pragma once

#include "net/AnyStream.hpp"
#include "net/DnsResolver.hpp"

#include <cstdint>
#include <string>
#include <string_view>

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

    [[nodiscard]] auto connectTcpDirect(DnsResolver& resolver, std::string_view host,
                                        std::uint16_t port)
        -> boost::cobalt::promise<CobaltTcpSocket>;

    [[nodiscard]] auto connectThroughProxy(DnsResolver& resolver, const ProxyConfig& proxy,
                                           std::string_view target_host, std::uint16_t target_port)
        -> boost::cobalt::promise<CobaltTcpSocket>;
} // namespace aria2_next::net
