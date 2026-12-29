#define BOOST_TEST_MODULE Aria2NextUtpTests
#include "net/AnyStream.hpp"
#include "net/UtpContext.hpp"
#include "net/UtpPacket.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <limits>
#include <memory>
#include <random>
#include <span>
#include <vector>

#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/join.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/spawn.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>
#include <boost/test/unit_test.hpp>

#include <openssl/evp.h>

namespace
{
    using aria2_next::net::AnyStream;
    using aria2_next::net::decodeUtpPacket;
    using aria2_next::net::encodeUtpHeader;
    using aria2_next::net::encodeUtpPacket;
    using aria2_next::net::utp_ext_none;
    using aria2_next::net::utp_ext_sack;
    using aria2_next::net::utp_header_size;
    using aria2_next::net::utp_version;
    using aria2_next::net::UtpContext;
    using aria2_next::net::UtpHeader;
    using aria2_next::net::UtpOptions;
    using aria2_next::net::UtpPacketType;
    using aria2_next::net::utpSeqDiff;
    using aria2_next::net::utpSeqLess;
    using aria2_next::net::utpSeqLessOrEqual;
    using aria2_next::net::utpTimeDiff;
    using boost::asio::ip::address_v4;
    using boost::asio::ip::udp;

    [[nodiscard]] auto makeDeterministicPayload(std::size_t size, std::uint32_t seed)
        -> std::vector<std::byte>
    {
        std::mt19937 rng(seed);
        std::vector<std::byte> data(size);
        for (std::size_t i = 0; i < size; ++i)
        {
            data[i] = static_cast<std::byte>((rng() ^ (i * 131U)) & 0xFFU);
        }
        return data;
    }

    [[nodiscard]] auto sha256Of(std::span<const std::byte> data) -> std::array<std::byte, 32>
    {
        std::array<std::byte, 32> digest{};
        unsigned int digest_len = 0U;
        const int ok =
            EVP_Digest(data.data(), data.size(), reinterpret_cast<unsigned char*>(digest.data()),
                       &digest_len, EVP_sha256(), nullptr);
        BOOST_REQUIRE_EQUAL(ok, 1);
        BOOST_REQUIRE_EQUAL(digest_len, 32U);
        return digest;
    }

    auto readAllUntilEof(AnyStream& stream, std::size_t max_bytes)
        -> boost::cobalt::promise<std::vector<std::byte>>
    {
        std::vector<std::byte> received;
        std::array<std::byte, 16384> chunk{};
        for (;;)
        {
            const std::size_t n = co_await stream.readSomeOrEof(chunk);
            if (n == 0U)
            {
                break;
            }
            received.insert(received.end(), chunk.begin(),
                            chunk.begin() + static_cast<std::ptrdiff_t>(n));
            BOOST_REQUIRE_LE(received.size(), max_bytes);
        }
        co_return received;
    }

    auto runLoopbackTransferTest(std::size_t payload_size, UtpOptions client_opts,
                                 UtpOptions server_opts) -> boost::cobalt::task<void>
    {
        UtpContext server(server_opts);
        UtpContext client(client_opts);
        server.open();
        client.open();
        BOOST_REQUIRE_NE(server.localPort(), 0U);
        BOOST_REQUIRE_NE(client.localPort(), 0U);

        const auto expected = makeDeterministicPayload(payload_size, 0xA1B2C3D4U);
        const auto expected_hash = sha256Of(expected);

        const udp::endpoint server_ep(address_v4::loopback(), server.localPort());

        auto server_task = [&]() -> boost::cobalt::promise<std::vector<std::byte>>
        {
            auto stream = co_await server.asyncAccept();
            BOOST_REQUIRE(stream.valid());
            auto data = co_await readAllUntilEof(stream, payload_size + 1024U);
            stream.close();
            co_return data;
        };

        auto client_task = [&]() -> boost::cobalt::promise<void>
        {
            auto stream = co_await client.asyncConnect(server_ep);
            BOOST_REQUIRE(stream.valid());
            co_await stream.writeAll(expected);
            stream.close();
        };

        auto [received, write_done] = co_await boost::cobalt::join(server_task(), client_task());
        (void)write_done;
        BOOST_CHECK_EQUAL(received.size(), expected.size());
        BOOST_CHECK(received == expected);
        BOOST_CHECK(sha256Of(received) == expected_hash);

        co_await client.shutdown();
        co_await server.shutdown();

        BOOST_CHECK_EQUAL(client.stats().active_connections_, 0U);
        BOOST_CHECK_EQUAL(server.stats().active_connections_, 0U);
    }

    struct RelayPacket
    {
            std::vector<std::byte> bytes_;
            udp::endpoint dest_;
    };

    auto runLossReorderRelayTest() -> boost::cobalt::task<void>
    {
        auto exec = co_await boost::cobalt::this_coro::executor;

        UtpOptions server_opts;
        server_opts.listen_port_ = 0U;
        server_opts.initial_rto_ms_ = 120U;
        server_opts.min_rto_ms_ = 80U;
        server_opts.max_retransmissions_ = 16U;

        UtpOptions client_opts = server_opts;

        UtpContext server(server_opts);
        UtpContext client(client_opts);
        server.open();
        client.open();

        udp::socket relay_sock(exec, udp::endpoint(address_v4::loopback(), 0U));
        const udp::endpoint server_ep(address_v4::loopback(), server.localPort());
        const udp::endpoint relay_ep(address_v4::loopback(), relay_sock.local_endpoint().port());
        udp::endpoint client_ep;
        bool has_client_ep = false;
        bool stop_relay = false;

        std::mt19937 rng(0x5EED1234U);
        std::uniform_int_distribution<int> pct(0, 99);
        std::deque<RelayPacket> reorder_buf;

        auto relay_loop = [&]() -> boost::cobalt::promise<void>
        {
            std::array<std::byte, 2048> recv_buf{};
            udp::endpoint sender;
            std::uint64_t seen = 0U;

            auto send_one = [&](const RelayPacket& pkt) -> boost::cobalt::promise<void>
            {
                boost::system::error_code ec;
                co_await relay_sock.async_send_to(boost::asio::buffer(pkt.bytes_), pkt.dest_,
                                                  boost::cobalt::use_op);
                (void)ec;
            };

            while (!stop_relay)
            {
                udp::endpoint from;
                std::size_t n = 0U;
                try
                {
                    n = co_await relay_sock.async_receive_from(boost::asio::buffer(recv_buf), from,
                                                               boost::cobalt::use_op);
                }
                catch (const boost::system::system_error&)
                {
                    break;
                }
                (void)sender;
                ++seen;

                const bool from_server = (from == server_ep);
                if (!from_server && !has_client_ep)
                {
                    client_ep = from;
                    has_client_ep = true;
                }
                if (!has_client_ep)
                {
                    continue;
                }
                const udp::endpoint dest = from_server ? client_ep : server_ep;

                // Protect very first SYN packet from being held forever if reorder buf fills once;
                // subsequent packets see ~10% drop, ~5% duplicate, and ~15% reorder.
                const int roll = (seen <= 2U) ? 99 : pct(rng);
                if (roll < 10)
                {
                    continue;
                }

                RelayPacket pkt;
                pkt.bytes_.assign(recv_buf.begin(),
                                  recv_buf.begin() + static_cast<std::ptrdiff_t>(n));
                pkt.dest_ = dest;

                if (roll >= 10 && roll < 25)
                {
                    reorder_buf.push_back(std::move(pkt));
                    if (reorder_buf.size() >= 3U)
                    {
                        std::reverse(reorder_buf.begin(), reorder_buf.end());
                        while (!reorder_buf.empty())
                        {
                            auto out = std::move(reorder_buf.front());
                            reorder_buf.pop_front();
                            try
                            {
                                co_await send_one(out);
                            }
                            catch (const boost::system::system_error&)
                            {
                                co_return;
                            }
                        }
                    }
                    continue;
                }

                try
                {
                    co_await send_one(pkt);
                    if (roll >= 25 && roll < 30)
                    {
                        // Duplicate packet.
                        co_await send_one(pkt);
                    }
                    while (!reorder_buf.empty())
                    {
                        auto out = std::move(reorder_buf.front());
                        reorder_buf.pop_front();
                        co_await send_one(out);
                    }
                }
                catch (const boost::system::system_error&)
                {
                    break;
                }
            }

            while (!reorder_buf.empty())
            {
                auto out = std::move(reorder_buf.front());
                reorder_buf.pop_front();
                boost::system::error_code ec;
                relay_sock.send_to(boost::asio::buffer(out.bytes_), out.dest_, 0, ec);
            }
        };

        constexpr std::size_t payload_size = 128U * 1024U;
        const auto expected = makeDeterministicPayload(payload_size, 0xCAFEBABEU);
        const auto expected_hash = sha256Of(expected);

        auto transfer = [&]() -> boost::cobalt::promise<std::vector<std::byte>>
        {
            auto accept_fut = server.asyncAccept();
            auto connect_fut = client.asyncConnect(relay_ep);
            auto [srv_stream, cli_stream] =
                co_await boost::cobalt::join(std::move(accept_fut), std::move(connect_fut));

            auto read_fut = readAllUntilEof(srv_stream, payload_size + 1024U);
            auto write_fut = [&]() -> boost::cobalt::promise<void>
            {
                co_await cli_stream.writeAll(expected);
                cli_stream.close();
            }();

            auto [received, write_done] =
                co_await boost::cobalt::join(std::move(read_fut), std::move(write_fut));
            (void)write_done;
            srv_stream.close();
            stop_relay = true;
            boost::system::error_code ec;
            relay_sock.cancel(ec);
            co_return received;
        };

        auto [relay_done, received] = co_await boost::cobalt::join(relay_loop(), transfer());
        (void)relay_done;

        BOOST_CHECK_EQUAL(received.size(), expected.size());
        BOOST_CHECK(received == expected);
        BOOST_CHECK(sha256Of(received) == expected_hash);

        const auto cli_stats = client.stats();
        const auto srv_stats = server.stats();
        BOOST_CHECK_GT(cli_stats.retransmissions_ + cli_stats.fast_resends_ +
                           srv_stats.retransmissions_ + srv_stats.fast_resends_,
                       0U);

        boost::system::error_code ec;
        relay_sock.close(ec);
        co_await client.shutdown();
        co_await server.shutdown();
    }

    auto runResetAndCancelShutdownTest() -> boost::cobalt::task<void>
    {
        auto exec = co_await boost::cobalt::this_coro::executor;

        UtpContext server;
        server.open();
        const udp::endpoint server_ep(address_v4::loopback(), server.localPort());

        // 1) Unknown non-SYN packet must trigger ST_RESET.
        udp::socket probe(exec, udp::endpoint(address_v4::loopback(), 0U));
        UtpHeader bogus;
        bogus.type_ = UtpPacketType::data;
        bogus.conn_id_ = 12345U;
        bogus.seq_nr_ = 7U;
        bogus.ack_nr_ = 3U;
        bogus.wnd_size_ = 65536U;
        std::vector<std::byte> wire;
        encodeUtpPacket(bogus, {}, {}, wire);
        co_await probe.async_send_to(boost::asio::buffer(wire), server_ep, boost::cobalt::use_op);

        std::array<std::byte, 256> reply{};
        udp::endpoint from;
        const std::size_t n = co_await probe.async_receive_from(boost::asio::buffer(reply), from,
                                                                boost::cobalt::use_op);
        const auto decoded = decodeUtpPacket(std::span<const std::byte>(reply.data(), n));
        BOOST_REQUIRE(decoded.has_value());
        BOOST_CHECK(decoded->header_.type_ == UtpPacketType::reset);
        BOOST_CHECK_EQUAL(decoded->header_.conn_id_, bogus.conn_id_);
        BOOST_CHECK_GE(server.stats().resets_sent_, 1U);

        // 2) Cancel pending UtpStream::readSomeOrEof.
        UtpContext client;
        client.open();
        auto accept_p = server.asyncAccept();
        auto connect_p = client.asyncConnect(server_ep);
        auto [srv_stream, cli_stream] =
            co_await boost::cobalt::join(std::move(accept_p), std::move(connect_p));

        bool read_aborted = false;
        auto pending_read = [&]() -> boost::cobalt::promise<void>
        {
            std::array<std::byte, 64> buf{};
            try
            {
                (void)co_await srv_stream.readSomeOrEof(buf);
            }
            catch (const boost::system::system_error& ex)
            {
                read_aborted = (ex.code() == boost::asio::error::operation_aborted);
            }
        };

        auto canceller = [&]() -> boost::cobalt::promise<void>
        {
            boost::asio::steady_timer timer(exec, std::chrono::milliseconds(30));
            co_await timer.async_wait(boost::cobalt::use_op);
            srv_stream.cancel();
        };

        co_await boost::cobalt::join(pending_read(), canceller());
        BOOST_CHECK(read_aborted);
        cli_stream.close();
        srv_stream.close();

        // 3) Pending asyncAccept() must abort cleanly on shutdown().
        bool accept_aborted = false;
        auto waiting_accept = [&]() -> boost::cobalt::promise<void>
        {
            try
            {
                (void)co_await server.asyncAccept();
            }
            catch (const boost::system::system_error& ex)
            {
                accept_aborted = (ex.code() == boost::asio::error::operation_aborted);
            }
        };

        auto killer = [&]() -> boost::cobalt::promise<void>
        {
            boost::asio::steady_timer timer(exec, std::chrono::milliseconds(30));
            co_await timer.async_wait(boost::cobalt::use_op);
            co_await server.shutdown();
        };

        co_await boost::cobalt::join(waiting_accept(), killer());
        BOOST_CHECK(accept_aborted);

        co_await client.shutdown();
        boost::system::error_code ec;
        probe.close(ec);
    }
} // namespace

BOOST_AUTO_TEST_CASE(utpPacketCodecAndMalformedTest)
{
    std::vector<std::byte> wire;
    const std::array<std::byte, 4> payload = {std::byte{0xDE}, std::byte{0xAD}, std::byte{0xBE},
                                              std::byte{0xEF}};
    const std::array<std::byte, 3> sack = {std::byte{0b0000'0101}, std::byte{0x80},
                                           std::byte{0x01}};

    for (const auto type : {UtpPacketType::data, UtpPacketType::fin, UtpPacketType::state,
                            UtpPacketType::reset, UtpPacketType::syn})
    {
        UtpHeader hdr;
        hdr.type_ = type;
        hdr.version_ = utp_version;
        hdr.ext_ = utp_ext_none;
        hdr.conn_id_ = 0x1234U;
        hdr.timestamp_us_ = 0x89ABCDEFU;
        hdr.timestamp_diff_us_ = 0x01020304U;
        hdr.wnd_size_ = 0x00100000U;
        hdr.seq_nr_ = 65535U;
        hdr.ack_nr_ = 42U;

        encodeUtpPacket(hdr, {}, payload, wire);
        BOOST_REQUIRE_EQUAL(wire.size(), utp_header_size + payload.size());

        const auto decoded = decodeUtpPacket(wire);
        BOOST_REQUIRE(decoded.has_value());
        BOOST_CHECK(decoded->header_.type_ == type);
        BOOST_CHECK_EQUAL(decoded->header_.version_, utp_version);
        BOOST_CHECK_EQUAL(decoded->header_.conn_id_, hdr.conn_id_);
        BOOST_CHECK_EQUAL(decoded->header_.timestamp_us_, hdr.timestamp_us_);
        BOOST_CHECK_EQUAL(decoded->header_.timestamp_diff_us_, hdr.timestamp_diff_us_);
        BOOST_CHECK_EQUAL(decoded->header_.wnd_size_, hdr.wnd_size_);
        BOOST_CHECK_EQUAL(decoded->header_.seq_nr_, hdr.seq_nr_);
        BOOST_CHECK_EQUAL(decoded->header_.ack_nr_, hdr.ack_nr_);
        BOOST_CHECK(decoded->sack_bits_.empty());
        BOOST_REQUIRE_EQUAL(decoded->payload_.size(), payload.size());
        BOOST_CHECK(
            std::equal(decoded->payload_.begin(), decoded->payload_.end(), payload.begin()));
    }

    // SACK extension: 3 bytes must be padded to 4 bytes on the wire.
    UtpHeader sack_hdr;
    sack_hdr.type_ = UtpPacketType::state;
    sack_hdr.conn_id_ = 77U;
    encodeUtpPacket(sack_hdr, sack, payload, wire);
    BOOST_REQUIRE_EQUAL(wire.size(), utp_header_size + 2U + 4U + payload.size());
    const auto decoded_sack = decodeUtpPacket(wire);
    BOOST_REQUIRE(decoded_sack.has_value());
    BOOST_CHECK_EQUAL(decoded_sack->header_.ext_, utp_ext_sack);
    BOOST_REQUIRE_EQUAL(decoded_sack->sack_bits_.size(), 4U);
    BOOST_CHECK_EQUAL(std::to_integer<unsigned>(decoded_sack->sack_bits_[0]), 0x05U);
    BOOST_CHECK_EQUAL(std::to_integer<unsigned>(decoded_sack->sack_bits_[1]), 0x80U);
    BOOST_CHECK_EQUAL(std::to_integer<unsigned>(decoded_sack->sack_bits_[2]), 0x01U);
    BOOST_CHECK_EQUAL(std::to_integer<unsigned>(decoded_sack->sack_bits_[3]), 0x00U);
    BOOST_REQUIRE_EQUAL(decoded_sack->payload_.size(), payload.size());

    // Skip unknown extension (ext=7, len=2) chained to end.
    UtpHeader ext_hdr;
    ext_hdr.type_ = UtpPacketType::data;
    encodeUtpPacket(ext_hdr, {}, payload, wire);
    wire[1] = std::byte{7U};
    std::vector<std::byte> with_unknown(wire.begin(), wire.begin() + 20);
    with_unknown.push_back(std::byte{utp_ext_none});
    with_unknown.push_back(std::byte{2U});
    with_unknown.push_back(std::byte{0xAAU});
    with_unknown.push_back(std::byte{0xBBU});
    with_unknown.insert(with_unknown.end(), wire.begin() + 20, wire.end());
    const auto decoded_ext = decodeUtpPacket(with_unknown);
    BOOST_REQUIRE(decoded_ext.has_value());
    BOOST_REQUIRE_EQUAL(decoded_ext->payload_.size(), payload.size());

    // Malformed packets: truncated header, bad version, bad type, truncated extension length,
    // extension length exceeding remaining bytes, non-4-byte-aligned SACK.
    BOOST_CHECK(!decodeUtpPacket(std::span<const std::byte>(wire.data(), 19U)).has_value());

    auto bad_ver = wire;
    bad_ver[0] = std::byte{(static_cast<unsigned>(UtpPacketType::data) << 4U) | 2U};
    BOOST_CHECK(!decodeUtpPacket(bad_ver).has_value());

    auto bad_type = wire;
    bad_type[0] = std::byte{(5U << 4U) | utp_version};
    BOOST_CHECK(!decodeUtpPacket(bad_type).has_value());

    std::vector<std::byte> trunc_ext(21U, std::byte{0});
    trunc_ext[0] = std::byte{(static_cast<unsigned>(UtpPacketType::state) << 4U) | utp_version};
    trunc_ext[1] = std::byte{utp_ext_sack};
    BOOST_CHECK(!decodeUtpPacket(trunc_ext).has_value());

    std::vector<std::byte> overrun_ext(22U, std::byte{0});
    overrun_ext[0] = std::byte{(static_cast<unsigned>(UtpPacketType::state) << 4U) | utp_version};
    overrun_ext[1] = std::byte{utp_ext_sack};
    overrun_ext[20] = std::byte{utp_ext_none};
    overrun_ext[21] = std::byte{8U};
    BOOST_CHECK(!decodeUtpPacket(overrun_ext).has_value());

    std::vector<std::byte> unaligned_sack(25U, std::byte{0});
    unaligned_sack[0] =
        std::byte{(static_cast<unsigned>(UtpPacketType::state) << 4U) | utp_version};
    unaligned_sack[1] = std::byte{utp_ext_sack};
    unaligned_sack[20] = std::byte{utp_ext_none};
    unaligned_sack[21] = std::byte{3U};
    BOOST_CHECK(!decodeUtpPacket(unaligned_sack).has_value());
}

BOOST_AUTO_TEST_CASE(utpSeqWrapAndTimeDiffTest)
{
    BOOST_CHECK_EQUAL(utpSeqDiff(0U, 65535U), 1);
    BOOST_CHECK_EQUAL(utpSeqDiff(65535U, 0U), -1);
    BOOST_CHECK(utpSeqLess(65535U, 0U));
    BOOST_CHECK(!utpSeqLess(0U, 65535U));
    BOOST_CHECK(utpSeqLessOrEqual(65535U, 65535U));
    BOOST_CHECK(utpSeqLessOrEqual(65530U, 5U));

    constexpr std::uint32_t max_u32 = std::numeric_limits<std::uint32_t>::max();
    BOOST_CHECK_EQUAL(utpTimeDiff(0U, max_u32), 1);
    BOOST_CHECK_EQUAL(utpTimeDiff(500U, max_u32 - 499U), 1000);
    BOOST_CHECK_EQUAL(utpTimeDiff(max_u32 - 499U, 500U), -1000);
}

BOOST_AUTO_TEST_CASE(utpLoopbackBulkTransferTest)
{
    UtpOptions opts;
    boost::cobalt::run(runLoopbackTransferTest(512U * 1024U, opts, opts));
}

BOOST_AUTO_TEST_CASE(utpSmallWindowBackpressureTest)
{
    UtpOptions opts;
    opts.recv_window_bytes_ = 32U * 1024U;
    opts.max_send_buffer_bytes_ = 32U * 1024U;
    boost::cobalt::run(runLoopbackTransferTest(256U * 1024U, opts, opts));
}

BOOST_AUTO_TEST_CASE(utpLossReorderAndDupRelayTest)
{
    boost::cobalt::run(runLossReorderRelayTest());
}

BOOST_AUTO_TEST_CASE(utpResetAndCancelShutdownTest)
{
    boost::cobalt::run(runResetAndCancelShutdownTest());
}

BOOST_AUTO_TEST_CASE(utpBatch4HeaderDelayedAckAndIdleWakeTest)
{
    UtpHeader hdr;
    hdr.type_ = UtpPacketType::data;
    hdr.version_ = utp_version;
    hdr.conn_id_ = 0x55AAU;
    hdr.timestamp_us_ = 0x11223344U;
    hdr.timestamp_diff_us_ = 0x55667788U;
    hdr.wnd_size_ = 0x00080000U;
    hdr.seq_nr_ = 19U;
    hdr.ack_nr_ = 18U;
    std::vector<std::byte> full_pkt;
    encodeUtpPacket(hdr, {}, {}, full_pkt);
    std::array<std::byte, utp_header_size> hdr_only{};
    encodeUtpHeader(hdr, false, hdr_only);
    BOOST_REQUIRE_EQUAL(full_pkt.size(), utp_header_size);
    BOOST_CHECK(std::equal(hdr_only.begin(), hdr_only.end(), full_pkt.begin()));

    auto run_idle_and_delayed_ack = []() -> boost::cobalt::task<void>
    {
        UtpContext server;
        UtpContext client;
        server.open();
        client.open();
        const udp::endpoint server_ep(address_v4::loopback(), server.localPort());

        // Let both contexts sit idle with empty connection maps, then wake cleanly on SYN.
        boost::asio::steady_timer idle_wait(co_await boost::cobalt::this_coro::executor,
                                            std::chrono::milliseconds(80));
        co_await idle_wait.async_wait(boost::cobalt::use_op);

        auto [srv_stream, cli_stream] =
            co_await boost::cobalt::join(server.asyncAccept(), client.asyncConnect(server_ep));

        const std::uint64_t srv_pkts_before = server.stats().packets_sent_;
        const std::array<std::byte, 64> one_pkt{};
        co_await cli_stream.writeAll(one_pkt);

        std::array<std::byte, 64> recv_buf{};
        std::size_t got = 0U;
        while (got < recv_buf.size())
        {
            got += co_await srv_stream.readSomeOrEof(std::span(recv_buf).subspan(got));
        }
        // Single isolated packet should wait for the 20 ms delayed ACK timer rather than ACK
        // immediately in recvLoop.
        BOOST_CHECK_EQUAL(server.stats().packets_sent_, srv_pkts_before);

        boost::asio::steady_timer ack_wait(co_await boost::cobalt::this_coro::executor,
                                           std::chrono::milliseconds(45));
        co_await ack_wait.async_wait(boost::cobalt::use_op);
        BOOST_CHECK_GT(server.stats().packets_sent_, srv_pkts_before);

        cli_stream.close();
        srv_stream.close();
        co_await client.shutdown();
        co_await server.shutdown();
    };
    boost::cobalt::run(run_idle_and_delayed_ack());
}
