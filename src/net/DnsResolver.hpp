#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <boost/asio/ip/tcp.hpp>
#include <boost/cobalt/config.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::net
{
    struct DnsConfig
    {
            bool async_dns_ = true;
            bool disable_ipv6_ = false;
            std::string async_dns_servers_;
            std::uint32_t dns_timeout_sec_ = 30U;
    };

    class DnsChannelPool;

    // Create one pool per single-threaded download executor.
    [[nodiscard]] auto makeDnsChannelPool(boost::cobalt::executor owner)
        -> std::shared_ptr<DnsChannelPool>;
    auto closeDnsChannelPool(DnsChannelPool& pool) -> void;

    class DnsResolver
    {
        public:
            explicit DnsResolver(DnsConfig config = {}, std::shared_ptr<DnsChannelPool> pool = {});
            ~DnsResolver();

            DnsResolver(const DnsResolver&) = delete;
            auto operator=(const DnsResolver&) -> DnsResolver& = delete;

            [[nodiscard]] auto asyncResolve(std::string_view host, std::uint16_t port)
                -> boost::cobalt::promise<std::vector<boost::asio::ip::tcp::endpoint>>;

        private:
            struct Impl;
            std::shared_ptr<Impl> impl_;
    };
} // namespace aria2_next::net
