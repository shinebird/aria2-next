#pragma once

#include "net/AnyStream.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>

#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::net
{
    // Design referenced from BitTorrent/libutp (MIT) and BEP 29 v1.
    struct UtpOptions
    {
            std::uint16_t listen_port_ = 0U; // 0 = ephemeral
            boost::asio::ip::address_v4 bind_address_v4_ = boost::asio::ip::address_v4::any();
            boost::asio::ip::address_v6 bind_address_v6_ = boost::asio::ip::address_v6::any();
            bool enable_ipv6_ = false;
            std::size_t recv_buffer_size_ = 0U;
            std::size_t max_connections_ = 256U;
            std::size_t max_payload_size_ = 1200U;
            bool enable_pmtud_ = true;
            std::size_t pmtud_max_payload_ = 0U; // 0 = auto (1452 IPv4 / 1432 IPv6)
            std::size_t recv_window_bytes_ = 1024U * 1024U;
            std::size_t max_send_buffer_bytes_ = 1024U * 1024U;
            std::uint32_t target_delay_us_ = 100000U; // LEDBAT 100 ms
            std::uint32_t max_retransmissions_ = 8U;
            std::uint32_t initial_rto_ms_ = 500U;
            std::uint32_t min_rto_ms_ = 100U;
            std::uint32_t max_rto_ms_ = 60000U;
    };

    struct UtpStats
    {
            std::uint64_t packets_sent_ = 0U;
            std::uint64_t packets_received_ = 0U;
            std::uint64_t retransmissions_ = 0U;
            std::uint64_t fast_resends_ = 0U;
            std::uint64_t resets_sent_ = 0U;
            std::uint64_t dropped_malformed_ = 0U;
            std::size_t active_connections_ = 0U;
    };

    struct UtpAccepted
    {
            AnyStream stream_;
            boost::asio::ip::udp::endpoint remote_;
    };

    // Single-executor cancellation handle for one in-flight UtpContext::asyncConnect().
    class UtpConnectCancel
    {
        public:
            UtpConnectCancel() = default;

            auto cancel() noexcept -> void
            {
                if (cancel_)
                {
                    auto fn = std::move(cancel_);
                    cancel_ = nullptr;
                    fn();
                }
            }

            auto reset() noexcept -> void { cancel_ = nullptr; }

        private:
            friend class UtpContext;
            std::function<void()> cancel_;
    };

    class UtpContext
    {
        public:
            explicit UtpContext(UtpOptions options = {});
            ~UtpContext();

            UtpContext(const UtpContext&) = delete;
            auto operator=(const UtpContext&) -> UtpContext& = delete;

            auto open() -> void;
            [[nodiscard]] auto localPort() const noexcept -> std::uint16_t;
            [[nodiscard]] auto localPortV6() const noexcept -> std::uint16_t;
            [[nodiscard]] auto stats() const noexcept -> UtpStats;

            [[nodiscard]] auto asyncConnect(const boost::asio::ip::udp::endpoint& remote,
                                            UtpConnectCancel* cancel = nullptr)
                -> boost::cobalt::promise<AnyStream>;
            [[nodiscard]] auto asyncAccept() -> boost::cobalt::promise<AnyStream>;
            [[nodiscard]] auto asyncAcceptWithEndpoint() -> boost::cobalt::promise<UtpAccepted>;
            auto shutdown() -> boost::cobalt::promise<void>;

        private:
            struct Impl;
            std::shared_ptr<Impl> impl_;
    };
} // namespace aria2_next::net
