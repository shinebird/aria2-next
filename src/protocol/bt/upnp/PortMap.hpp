#pragma once

#include "protocol/bt/upnp/Gateway.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>

#include <boost/asio/ip/address_v4.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::upnp
{
    enum class PortMapProtocol : std::uint8_t
    {
        none,
        pcp,
        natpmp,
    };

    using PcpNonce = std::array<std::byte, 12>;

    struct PcpMapRequest
    {
            boost::asio::ip::address_v4 client_ip_;
            PcpNonce nonce_{};
            bool udp_{};
            std::uint16_t internal_port_{};
            std::uint16_t external_port_{};
            std::uint32_t lifetime_{};
    };

    struct NatPmpMapRequest
    {
            bool udp_{};
            std::uint16_t internal_port_{};
            std::uint16_t external_port_{};
            std::uint32_t lifetime_{};
    };

    struct PortMapResult
    {
            PortMapProtocol protocol_{PortMapProtocol::none};
            bool udp_{};
            std::uint16_t internal_port_{};
            std::uint16_t external_port_{};
            std::uint32_t lifetime_{};
            std::uint16_t result_code_{};
    };

    [[nodiscard]] auto generatePcpNonce() -> PcpNonce;
    [[nodiscard]] auto encodePcpMapRequest(const PcpMapRequest& req) -> std::array<std::byte, 60>;
    [[nodiscard]] auto decodePcpMapResponse(std::span<const std::byte> data,
                                            const PcpMapRequest& req)
        -> std::optional<PortMapResult>;
    [[nodiscard]] auto encodeNatPmpMapRequest(const NatPmpMapRequest& req)
        -> std::array<std::byte, 12>;
    [[nodiscard]] auto decodeNatPmpMapResponse(std::span<const std::byte> data,
                                               const NatPmpMapRequest& req)
        -> std::optional<PortMapResult>;

    // Executor-confined UDP client supporting PCP (RFC 6887) with NAT-PMP (RFC 6886) fallback.
    class PortMapClient
    {
        public:
            explicit PortMapClient(Route route);
            ~PortMapClient();
            PortMapClient(const PortMapClient&) = delete;
            auto operator=(const PortMapClient&) -> PortMapClient& = delete;

            auto map(PortMapProtocol preferred, bool udp, std::uint16_t internal_port,
                     std::uint32_t lifetime, const PcpNonce& nonce)
                -> boost::cobalt::promise<PortMapResult>;
            void cancel() noexcept;

        private:
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::bt::upnp
