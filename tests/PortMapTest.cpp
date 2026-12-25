#define BOOST_TEST_MODULE Aria2NextPortMapTests

#include "protocol/bt/upnp/PortMap.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ostream>
#include <stdexcept>

#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/cobalt/join.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/test/unit_test.hpp>

namespace aria2_next::bt::upnp
{
    inline auto operator<<(std::ostream& os, PortMapProtocol p) -> std::ostream&
    {
        switch (p)
        {
        case PortMapProtocol::none:
            return os << "none";
        case PortMapProtocol::pcp:
            return os << "pcp";
        case PortMapProtocol::natpmp:
            return os << "natpmp";
        }
        return os << static_cast<int>(p);
    }
} // namespace aria2_next::bt::upnp

namespace
{
    using namespace aria2_next::bt::upnp;
    namespace asio = boost::asio;
    namespace co = boost::cobalt;
    using asio::ip::udp;

    auto makePcpReply(std::span<const std::byte> req, std::uint8_t result, std::uint16_t ext_port,
                      std::uint32_t lifetime) -> std::array<std::byte, 60>
    {
        std::array<std::byte, 60> resp{};
        resp[0] = std::byte{2};
        resp[1] = std::byte{0x81};
        resp[3] = static_cast<std::byte>(result);
        resp[4] = static_cast<std::byte>((lifetime >> 24) & 0xffU);
        resp[5] = static_cast<std::byte>((lifetime >> 16) & 0xffU);
        resp[6] = static_cast<std::byte>((lifetime >> 8) & 0xffU);
        resp[7] = static_cast<std::byte>(lifetime & 0xffU);
        std::ranges::copy(req.subspan(24, 12), resp.begin() + 24);
        resp[36] = req[36];
        resp[40] = req[40];
        resp[41] = req[41];
        resp[42] = static_cast<std::byte>((ext_port >> 8) & 0xffU);
        resp[43] = static_cast<std::byte>(ext_port & 0xffU);
        return resp;
    }

    auto makeNatPmpReply(std::span<const std::byte> req, std::uint16_t result,
                         std::uint16_t ext_port, std::uint32_t lifetime)
        -> std::array<std::byte, 16>
    {
        std::array<std::byte, 16> resp{};
        resp[0] = std::byte{0};
        resp[1] = static_cast<std::byte>(128U + std::to_integer<unsigned>(req[1]));
        resp[2] = static_cast<std::byte>((result >> 8) & 0xffU);
        resp[3] = static_cast<std::byte>(result & 0xffU);
        resp[8] = req[4];
        resp[9] = req[5];
        resp[10] = static_cast<std::byte>((ext_port >> 8) & 0xffU);
        resp[11] = static_cast<std::byte>(ext_port & 0xffU);
        resp[12] = static_cast<std::byte>((lifetime >> 24) & 0xffU);
        resp[13] = static_cast<std::byte>((lifetime >> 16) & 0xffU);
        resp[14] = static_cast<std::byte>((lifetime >> 8) & 0xffU);
        resp[15] = static_cast<std::byte>(lifetime & 0xffU);
        return resp;
    }

    auto runPcpLoopback() -> co::task<void>
    {
        udp::socket server(co::this_thread::get_executor(), {asio::ip::address_v4::loopback(), 0});
        const auto port = server.local_endpoint().port();
        const Route route{
            asio::ip::address_v4::loopback(),
            asio::ip::address_v4::loopback(),
            {asio::ip::address_v4::loopback(), 0},
            std::chrono::milliseconds(100),
            port,
        };
        PortMapClient client(route);
        const auto nonce = generatePcpNonce();
        std::uint32_t seen_release = 999;

        auto serve = [&]() -> co::promise<void>
        {
            std::array<std::byte, 128> buf{};
            for (int i = 0; i < 2; ++i)
            {
                udp::endpoint sender;
                const auto got = co_await server.async_receive_from(
                    asio::buffer(buf.data(), buf.size()), sender, co::use_op);
                BOOST_REQUIRE_EQUAL(got, 60U);
                const std::uint32_t req_life = (std::to_integer<std::uint32_t>(buf[4]) << 24) |
                                               (std::to_integer<std::uint32_t>(buf[5]) << 16) |
                                               (std::to_integer<std::uint32_t>(buf[6]) << 8) |
                                               std::to_integer<std::uint32_t>(buf[7]);
                if (i == 1)
                    seen_release = req_life;
                const auto reply = makePcpReply(std::span(buf).first(got), 0, 51413, req_life);
                co_await server.async_send_to(asio::buffer(reply.data(), reply.size()), sender,
                                              co::use_op);
            }
        };

        auto ask = [&]() -> co::promise<void>
        {
            const auto mapped =
                co_await client.map(PortMapProtocol::none, false, 6881, 3600, nonce);
            BOOST_TEST(mapped.protocol_ == PortMapProtocol::pcp);
            BOOST_TEST(mapped.result_code_ == 0U);
            BOOST_TEST(mapped.internal_port_ == 6881U);
            BOOST_TEST(mapped.external_port_ == 51413U);
            BOOST_TEST(mapped.lifetime_ == 3600U);

            const auto released = co_await client.map(mapped.protocol_, false, 6881, 0, nonce);
            BOOST_TEST(released.result_code_ == 0U);
            BOOST_TEST(released.lifetime_ == 0U);
        };

        co_await co::join(serve(), ask());
        BOOST_TEST(seen_release == 0U);
    }

    auto runNatPmpFallbackLoopback() -> co::task<void>
    {
        udp::socket server(co::this_thread::get_executor(), {asio::ip::address_v4::loopback(), 0});
        const auto port = server.local_endpoint().port();
        const Route route{
            asio::ip::address_v4::loopback(),
            asio::ip::address_v4::loopback(),
            {asio::ip::address_v4::loopback(), 0},
            std::chrono::milliseconds(100),
            port,
        };
        PortMapClient client(route);
        const auto nonce = generatePcpNonce();
        bool saw_pcp = false;
        int natpmp_reqs = 0;

        auto serve = [&]() -> co::promise<void>
        {
            std::array<std::byte, 128> buf{};
            // 1) PCP request -> 24-byte UNSUPP_VERSION
            // 2) NAT-PMP UDP map
            // 3) NAT-PMP TCP release
            for (int i = 0; i < 3; ++i)
            {
                udp::endpoint sender;
                const auto got = co_await server.async_receive_from(
                    asio::buffer(buf.data(), buf.size()), sender, co::use_op);
                if (got == 60U && buf[0] == std::byte{2})
                {
                    saw_pcp = true;
                    std::array<std::byte, 24> err{};
                    err[0] = std::byte{2};
                    err[1] = std::byte{0x81};
                    err[3] = std::byte{1}; // UNSUPP_VERSION
                    co_await server.async_send_to(asio::buffer(err.data(), err.size()), sender,
                                                  co::use_op);
                }
                else
                {
                    BOOST_REQUIRE_EQUAL(got, 12U);
                    ++natpmp_reqs;
                    const std::uint32_t req_life = (std::to_integer<std::uint32_t>(buf[8]) << 24) |
                                                   (std::to_integer<std::uint32_t>(buf[9]) << 16) |
                                                   (std::to_integer<std::uint32_t>(buf[10]) << 8) |
                                                   std::to_integer<std::uint32_t>(buf[11]);
                    const auto reply =
                        makeNatPmpReply(std::span(buf).first(got), 0, 40001, req_life);
                    co_await server.async_send_to(asio::buffer(reply.data(), reply.size()), sender,
                                                  co::use_op);
                }
            }
        };

        auto ask = [&]() -> co::promise<void>
        {
            const auto mapped = co_await client.map(PortMapProtocol::none, true, 6882, 1800, nonce);
            BOOST_TEST(mapped.protocol_ == PortMapProtocol::natpmp);
            BOOST_TEST(mapped.udp_);
            BOOST_TEST(mapped.external_port_ == 40001U);
            BOOST_TEST(mapped.lifetime_ == 1800U);

            const auto released = co_await client.map(mapped.protocol_, false, 6882, 0, nonce);
            BOOST_TEST(released.protocol_ == PortMapProtocol::natpmp);
            BOOST_TEST(released.lifetime_ == 0U);
        };

        co_await co::join(serve(), ask());
        BOOST_TEST(saw_pcp);
        BOOST_TEST(natpmp_reqs == 2);
    }

    auto runTimeoutAndCancel() -> co::task<void>
    {
        udp::socket unused(co::this_thread::get_executor(), {asio::ip::address_v4::loopback(), 0});
        const Route route{
            asio::ip::address_v4::loopback(),      asio::ip::address_v4::loopback(),
            {asio::ip::address_v4::loopback(), 0},
                  std::chrono::milliseconds(100),
            unused.local_endpoint().port(),
        };
        PortMapClient client(route);
        bool threw = false;
        try
        {
            static_cast<void>(
                co_await client.map(PortMapProtocol::pcp, false, 6883, 600, generatePcpNonce()));
        }
        catch (const std::runtime_error&)
        {
            threw = true;
        }
        BOOST_TEST(threw);
    }
} // namespace

BOOST_AUTO_TEST_CASE(pcp_codec_validation)
{
    const auto nonce = generatePcpNonce();
    BOOST_TEST(nonce != generatePcpNonce());

    const PcpMapRequest req{
        .client_ip_ = asio::ip::make_address_v4("192.168.1.42"),
        .nonce_ = nonce,
        .udp_ = true,
        .internal_port_ = 6881,
        .external_port_ = 6881,
        .lifetime_ = 3600,
    };
    const auto wire = encodePcpMapRequest(req);
    BOOST_TEST(std::to_integer<int>(wire[0]) == 2);
    BOOST_TEST(std::to_integer<int>(wire[1]) == 1);
    BOOST_TEST(std::to_integer<int>(wire[18]) == 0xff);
    BOOST_TEST(std::to_integer<int>(wire[19]) == 0xff);
    BOOST_TEST(std::to_integer<int>(wire[20]) == 192);
    BOOST_TEST(std::to_integer<int>(wire[23]) == 42);
    BOOST_TEST(std::to_integer<int>(wire[36]) == 17);

    auto good = makePcpReply(wire, 0, 50000, 1200);
    const auto parsed = decodePcpMapResponse(good, req);
    BOOST_REQUIRE(parsed.has_value());
    BOOST_TEST(parsed->protocol_ == PortMapProtocol::pcp);
    BOOST_TEST(parsed->external_port_ == 50000U);
    BOOST_TEST(parsed->lifetime_ == 1200U);

    // Wrong nonce / protocol / internal port must be rejected.
    auto bad_nonce = good;
    bad_nonce[24] ^= std::byte{1};
    BOOST_TEST(!decodePcpMapResponse(bad_nonce, req).has_value());

    auto bad_proto = good;
    bad_proto[36] = std::byte{6};
    BOOST_TEST(!decodePcpMapResponse(bad_proto, req).has_value());

    auto bad_port = good;
    bad_port[41] ^= std::byte{1};
    BOOST_TEST(!decodePcpMapResponse(bad_port, req).has_value());

    // 24-byte UNSUPP_VERSION reply is valid per RFC 6887.
    std::array<std::byte, 24> short_err{};
    short_err[0] = std::byte{2};
    short_err[1] = std::byte{0x81};
    short_err[3] = std::byte{1};
    const auto err_res = decodePcpMapResponse(short_err, req);
    BOOST_REQUIRE(err_res.has_value());
    BOOST_TEST(err_res->result_code_ == 1U);

    // 24-byte success reply is invalid.
    short_err[3] = std::byte{0};
    BOOST_TEST(!decodePcpMapResponse(short_err, req).has_value());
}

BOOST_AUTO_TEST_CASE(natpmp_codec_validation)
{
    const NatPmpMapRequest req{
        .udp_ = false,
        .internal_port_ = 6881,
        .external_port_ = 6881,
        .lifetime_ = 7200,
    };
    const auto wire = encodeNatPmpMapRequest(req);
    BOOST_TEST(std::to_integer<int>(wire[0]) == 0);
    BOOST_TEST(std::to_integer<int>(wire[1]) == 2);

    auto good = makeNatPmpReply(wire, 0, 61234, 3600);
    const auto parsed = decodeNatPmpMapResponse(good, req);
    BOOST_REQUIRE(parsed.has_value());
    BOOST_TEST(parsed->protocol_ == PortMapProtocol::natpmp);
    BOOST_TEST(!parsed->udp_);
    BOOST_TEST(parsed->external_port_ == 61234U);
    BOOST_TEST(parsed->lifetime_ == 3600U);

    auto bad_op = good;
    bad_op[1] = std::byte{129};
    BOOST_TEST(!decodeNatPmpMapResponse(bad_op, req).has_value());

    auto bad_port = good;
    bad_port[9] ^= std::byte{1};
    BOOST_TEST(!decodeNatPmpMapResponse(bad_port, req).has_value());

    BOOST_TEST(!decodeNatPmpMapResponse(std::span(good).first(15), req).has_value());
}

BOOST_AUTO_TEST_CASE(pcp_and_natpmp_loopback)
{
    co::run(runPcpLoopback());
    co::run(runNatPmpFallbackLoopback());
    co::run(runTimeoutAndCancel());
}
