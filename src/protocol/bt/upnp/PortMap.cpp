#include "protocol/bt/upnp/PortMap.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <stdexcept>

#include <boost/asio/ip/udp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <openssl/rand.h>

namespace aria2_next::bt::upnp
{
    namespace
    {
        namespace asio = boost::asio;
        namespace co = boost::cobalt;
        using asio::ip::udp;

        constexpr std::byte kPcpVersion{2};
        constexpr std::byte kPcpOpcodeMap{1};
        constexpr std::byte kPcpResponseBit{0x80};
        constexpr std::uint16_t kPcpResultUnsuppVersion = 1;
        constexpr std::uint16_t kPcpResultUnsuppOpcode = 4;
        constexpr std::uint8_t kProtoTcp = 6;
        constexpr std::uint8_t kProtoUdp = 17;

        constexpr std::byte kNatPmpVersion{0};
        constexpr std::uint8_t kNatPmpOpcodeUdp = 1;
        constexpr std::uint8_t kNatPmpOpcodeTcp = 2;

        constexpr void writeU16Be(std::span<std::byte> out, std::size_t offset,
                                  std::uint16_t value) noexcept
        {
            out[offset] = static_cast<std::byte>((value >> 8) & 0xffU);
            out[offset + 1] = static_cast<std::byte>(value & 0xffU);
        }

        constexpr void writeU32Be(std::span<std::byte> out, std::size_t offset,
                                  std::uint32_t value) noexcept
        {
            out[offset] = static_cast<std::byte>((value >> 24) & 0xffU);
            out[offset + 1] = static_cast<std::byte>((value >> 16) & 0xffU);
            out[offset + 2] = static_cast<std::byte>((value >> 8) & 0xffU);
            out[offset + 3] = static_cast<std::byte>(value & 0xffU);
        }

        [[nodiscard]] constexpr auto readU16Be(std::span<const std::byte> in,
                                               std::size_t offset) noexcept -> std::uint16_t
        {
            return static_cast<std::uint16_t>((static_cast<std::uint16_t>(in[offset]) << 8) |
                                              static_cast<std::uint16_t>(in[offset + 1]));
        }

        [[nodiscard]] constexpr auto readU32Be(std::span<const std::byte> in,
                                               std::size_t offset) noexcept -> std::uint32_t
        {
            return (static_cast<std::uint32_t>(in[offset]) << 24) |
                   (static_cast<std::uint32_t>(in[offset + 1]) << 16) |
                   (static_cast<std::uint32_t>(in[offset + 2]) << 8) |
                   static_cast<std::uint32_t>(in[offset + 3]);
        }
    } // namespace

    auto generatePcpNonce() -> PcpNonce
    {
        PcpNonce nonce{};
        if (RAND_bytes(reinterpret_cast<unsigned char*>(nonce.data()),
                       static_cast<int>(nonce.size())) != 1)
        {
            throw std::runtime_error("Failed to generate PCP nonce");
        }
        return nonce;
    }

    auto encodePcpMapRequest(const PcpMapRequest& req) -> std::array<std::byte, 60>
    {
        std::array<std::byte, 60> packet{};
        packet[0] = kPcpVersion;
        packet[1] = kPcpOpcodeMap;
        // Bytes 2..3 reserved (0).
        writeU32Be(packet, 4, req.lifetime_);
        // IPv4-mapped IPv6 address (::ffff:a.b.c.d) at bytes 8..23.
        packet[18] = std::byte{0xff};
        packet[19] = std::byte{0xff};
        const auto ip = req.client_ip_.to_bytes();
        for (std::size_t i = 0; i < 4; ++i)
            packet[20 + i] = static_cast<std::byte>(ip[i]);
        std::ranges::copy(req.nonce_, packet.begin() + 24);
        packet[36] = static_cast<std::byte>(req.udp_ ? kProtoUdp : kProtoTcp);
        // Bytes 37..39 reserved (0).
        writeU16Be(packet, 40, req.internal_port_);
        writeU16Be(packet, 42, req.external_port_ ? req.external_port_ : req.internal_port_);
        // Bytes 44..59 suggested external IP (all zeros).
        return packet;
    }

    auto decodePcpMapResponse(std::span<const std::byte> data, const PcpMapRequest& req)
        -> std::optional<PortMapResult>
    {
        if (data.size() < 24 || data[0] != kPcpVersion ||
            data[1] != (kPcpResponseBit | kPcpOpcodeMap))
            return std::nullopt;
        const auto result_code = static_cast<std::uint16_t>(std::to_integer<unsigned>(data[3]));
        const auto lifetime = readU32Be(data, 4);
        // RFC 6887 allows a 24-byte header-only error reply (e.g. UNSUPP_VERSION).
        if (data.size() < 60)
        {
            if (result_code == 0)
                return std::nullopt;
            return PortMapResult{
                .protocol_ = PortMapProtocol::pcp,
                .udp_ = req.udp_,
                .internal_port_ = req.internal_port_,
                .external_port_ = 0,
                .lifetime_ = lifetime,
                .result_code_ = result_code,
            };
        }
        if (!std::ranges::equal(data.subspan(24, req.nonce_.size()), req.nonce_))
            return std::nullopt;
        const auto expected_proto = static_cast<std::byte>(req.udp_ ? kProtoUdp : kProtoTcp);
        if (data[36] != expected_proto)
            return std::nullopt;
        const auto internal_port = readU16Be(data, 40);
        if (internal_port != req.internal_port_)
            return std::nullopt;
        const auto external_port = readU16Be(data, 42);
        return PortMapResult{
            .protocol_ = PortMapProtocol::pcp,
            .udp_ = req.udp_,
            .internal_port_ = internal_port,
            .external_port_ = external_port,
            .lifetime_ = lifetime,
            .result_code_ = result_code,
        };
    }

    auto encodeNatPmpMapRequest(const NatPmpMapRequest& req) -> std::array<std::byte, 12>
    {
        std::array<std::byte, 12> packet{};
        packet[0] = kNatPmpVersion;
        packet[1] = static_cast<std::byte>(req.udp_ ? kNatPmpOpcodeUdp : kNatPmpOpcodeTcp);
        // Bytes 2..3 reserved (0).
        writeU16Be(packet, 4, req.internal_port_);
        writeU16Be(packet, 6, req.external_port_ ? req.external_port_ : req.internal_port_);
        writeU32Be(packet, 8, req.lifetime_);
        return packet;
    }

    auto decodeNatPmpMapResponse(std::span<const std::byte> data, const NatPmpMapRequest& req)
        -> std::optional<PortMapResult>
    {
        if (data.size() < 16 || data[0] != kNatPmpVersion)
            return std::nullopt;
        const auto expected_op =
            static_cast<std::byte>(128U + (req.udp_ ? kNatPmpOpcodeUdp : kNatPmpOpcodeTcp));
        if (data[1] != expected_op)
            return std::nullopt;
        const auto result_code = readU16Be(data, 2);
        const auto internal_port = readU16Be(data, 8);
        const auto external_port = readU16Be(data, 10);
        const auto lifetime = readU32Be(data, 12);
        if (result_code == 0 && internal_port != req.internal_port_)
            return std::nullopt;
        return PortMapResult{
            .protocol_ = PortMapProtocol::natpmp,
            .udp_ = req.udp_,
            .internal_port_ = internal_port,
            .external_port_ = external_port,
            .lifetime_ = lifetime,
            .result_code_ = result_code,
        };
    }

    struct PortMapClient::Impl
    {
            Route route_;
            udp::socket socket_{co::this_thread::get_executor()};
            asio::steady_timer timer_{co::this_thread::get_executor()};
            bool cancelled_{false};

            explicit Impl(Route route) : route_(std::move(route)) {}

            void cancel() noexcept
            {
                cancelled_ = true;
                timer_.cancel();
                boost::system::error_code ignored;
                socket_.cancel(ignored);
                socket_.close(ignored);
            }

            auto armTimeout(std::chrono::milliseconds delay) -> co::promise<void>
            {
                timer_.expires_after(delay);
                const auto [ec] = co_await co::as_tuple(timer_.async_wait(co::use_op));
                if (!ec)
                {
                    boost::system::error_code ignored;
                    socket_.cancel(ignored);
                }
            }

            template <typename Decoder>
            auto exchange(std::span<const std::byte> request, Decoder&& decode)
                -> co::promise<std::optional<PortMapResult>>
            {
                if (cancelled_)
                    throw std::runtime_error("Port mapping cancelled");
                const udp::endpoint target{route_.gateway_, route_.portmap_port_};
                if (!socket_.is_open())
                {
                    socket_.open(udp::v4());
                    socket_.bind({route_.local_, 0});
                }
                const auto base = std::clamp(route_.second_ / 2, std::chrono::milliseconds{100},
                                             std::chrono::milliseconds{500});
                std::array<std::byte, 128> reply{};
                for (int attempt = 0; attempt < 2; ++attempt)
                {
                    if (cancelled_)
                        throw std::runtime_error("Port mapping cancelled");
                    const auto [send_ec, sent] = co_await co::as_tuple(socket_.async_send_to(
                        asio::buffer(request.data(), request.size()), target, co::use_op));
                    (void)sent;
                    if (send_ec)
                    {
                        if (cancelled_)
                            throw std::runtime_error("Port mapping cancelled");
                        continue;
                    }
                    const auto wait_ms = attempt == 0 ? base : base * 2;
                    auto watchdog = armTimeout(wait_ms);
                    std::optional<PortMapResult> matched;
                    while (!cancelled_)
                    {
                        udp::endpoint sender;
                        const auto [recv_ec, got] =
                            co_await co::as_tuple(socket_.async_receive_from(
                                asio::buffer(reply.data(), reply.size()), sender, co::use_op));
                        if (recv_ec)
                            break;
                        if (sender != target)
                            continue;
                        if (auto parsed = decode(std::span(reply).first(got)))
                        {
                            matched = *parsed;
                            break;
                        }
                    }
                    timer_.cancel();
                    co_await watchdog;
                    if (matched)
                        co_return matched;
                }
                co_return std::nullopt;
            }
    };

    PortMapClient::PortMapClient(Route route) : impl_(std::make_unique<Impl>(std::move(route))) {}
    PortMapClient::~PortMapClient() = default;

    void PortMapClient::cancel() noexcept
    {
        if (impl_)
            impl_->cancel();
    }

    auto PortMapClient::map(PortMapProtocol preferred, bool udp, std::uint16_t internal_port,
                            std::uint32_t lifetime, const PcpNonce& nonce)
        -> co::promise<PortMapResult>
    {
        if (preferred == PortMapProtocol::none || preferred == PortMapProtocol::pcp)
        {
            const PcpMapRequest req{
                .client_ip_ = impl_->route_.local_,
                .nonce_ = nonce,
                .udp_ = udp,
                .internal_port_ = internal_port,
                .external_port_ = internal_port,
                .lifetime_ = lifetime,
            };
            const auto bytes = encodePcpMapRequest(req);
            auto res = co_await impl_->exchange(bytes, [&](std::span<const std::byte> data)
                                                { return decodePcpMapResponse(data, req); });
            if (res)
            {
                const bool fallback = preferred == PortMapProtocol::none &&
                                      (res->result_code_ == kPcpResultUnsuppVersion ||
                                       res->result_code_ == kPcpResultUnsuppOpcode);
                if (!fallback)
                    co_return *res;
            }
            else if (preferred == PortMapProtocol::pcp)
            {
                throw std::runtime_error("PCP request timed out");
            }
        }

        const NatPmpMapRequest req{
            .udp_ = udp,
            .internal_port_ = internal_port,
            .external_port_ = internal_port,
            .lifetime_ = lifetime,
        };
        const auto bytes = encodeNatPmpMapRequest(req);
        auto res = co_await impl_->exchange(bytes, [&](std::span<const std::byte> data)
                                            { return decodeNatPmpMapResponse(data, req); });
        if (!res)
            throw std::runtime_error("Port mapping gateway timed out");
        co_return *res;
    }
} // namespace aria2_next::bt::upnp
