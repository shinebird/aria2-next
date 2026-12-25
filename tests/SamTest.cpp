#define BOOST_TEST_MODULE aria2_next_sam_tests

#include "core/BlockingPool.hpp"
#include "net/SamClient.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"
#include "protocol/bt/native/SwarmDownload.hpp"
#include "protocol/bt/native/TorrentInfo.hpp"
#include "storage/SingleFileDiskAdaptor.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <boost/asio/buffer.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/write.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/test/unit_test.hpp>

using namespace aria2_next::net;
namespace asio = boost::asio;
namespace co = boost::cobalt;

namespace
{
    auto readLine(CobaltTcpSocket& sock) -> co::promise<std::string>
    {
        std::string line;
        char ch = '\0';
        for (;;)
        {
            co_await asio::async_read(sock, asio::buffer(&ch, 1U), co::use_op);
            if (ch == '\n')
                break;
            if (ch != '\r')
                line.push_back(ch);
        }
        co_return line;
    }

    auto writeLine(CobaltTcpSocket& sock, std::string_view line) -> co::promise<void>
    {
        std::string buf(line);
        buf.push_back('\n');
        co_await asio::async_write(sock, asio::buffer(buf), co::use_op);
    }
} // namespace

BOOST_AUTO_TEST_CASE(parseSamEndpointAndReplyLine)
{
    auto e1 = parseSamEndpoint("127.0.0.1:7656");
    BOOST_CHECK_EQUAL(e1.host_, "127.0.0.1");
    BOOST_CHECK_EQUAL(e1.port_, 7656U);

    auto e2 = parseSamEndpoint("sam://localhost");
    BOOST_CHECK_EQUAL(e2.host_, "localhost");
    BOOST_CHECK_EQUAL(e2.port_, 7656U);

    auto e3 = parseSamEndpoint("[::1]:17656");
    BOOST_CHECK_EQUAL(e3.host_, "::1");
    BOOST_CHECK_EQUAL(e3.port_, 17656U);

    BOOST_CHECK_THROW(static_cast<void>(parseSamEndpoint("")), std::invalid_argument);
    BOOST_CHECK_THROW(static_cast<void>(parseSamEndpoint("127.0.0.1:99999")),
                      std::invalid_argument);
    BOOST_CHECK_THROW(static_cast<void>(parseSamEndpoint("[::1")), std::invalid_argument);

    BOOST_CHECK(isI2pHost("tracker2.postman.i2p"));
    BOOST_CHECK(isI2pHost("EXAMPLE.I2P"));
    BOOST_CHECK(!isI2pHost(".i2p"));
    BOOST_CHECK(!isI2pHost("example.com"));

    const auto [verb, kv] =
        parseSamReplyLine(R"(SESSION STATUS RESULT=OK DESTINATION=AAAA MESSAGE="session ready")");
    BOOST_CHECK_EQUAL(verb, "SESSION STATUS");
    BOOST_CHECK_EQUAL(kv.at("RESULT"), "OK");
    BOOST_CHECK_EQUAL(kv.at("DESTINATION"), "AAAA");
    BOOST_CHECK_EQUAL(kv.at("MESSAGE"), "session ready");
}

BOOST_AUTO_TEST_CASE(samClientLoopbackHandshakeLookupAndStream)
{
    const std::string fake_local_dest(516, 'A');
    const std::string fake_remote_dest(516, 'B');

    auto run_test = [&]() -> co::task<void>
    {
        auto exec = co::this_thread::get_executor();
        asio::ip::tcp::acceptor acceptor(exec, {asio::ip::address_v4::loopback(), 0});
        const auto port = acceptor.local_endpoint().port();

        auto mock_server = [&]() -> co::promise<void>
        {
            // 1. Control connection: HELLO -> SESSION CREATE -> NAMING LOOKUP
            CobaltTcpSocket ctrl(exec);
            co_await acceptor.async_accept(ctrl, co::use_op);
            const auto hello = co_await readLine(ctrl);
            BOOST_CHECK(hello.starts_with("HELLO VERSION "));
            co_await writeLine(ctrl, "HELLO REPLY RESULT=OK VERSION=3.1");

            const auto create = co_await readLine(ctrl);
            BOOST_CHECK(create.starts_with("SESSION CREATE STYLE=STREAM ID=test-sid "));
            co_await writeLine(ctrl, "SESSION STATUS RESULT=OK DESTINATION=" + fake_local_dest);

            const auto lookup = co_await readLine(ctrl);
            BOOST_CHECK_EQUAL(lookup, "NAMING LOOKUP NAME=tracker.example.i2p");
            co_await writeLine(ctrl, "NAMING REPLY RESULT=OK NAME=tracker.example.i2p VALUE=" +
                                         fake_remote_dest);

            // 2. Data stream connection: HELLO -> STREAM CONNECT -> bidirectional echo
            CobaltTcpSocket data(exec);
            co_await acceptor.async_accept(data, co::use_op);
            const auto dhello = co_await readLine(data);
            BOOST_CHECK(dhello.starts_with("HELLO VERSION "));
            co_await writeLine(data, "HELLO REPLY RESULT=OK VERSION=3.1");

            const auto connect = co_await readLine(data);
            BOOST_CHECK_EQUAL(connect, "STREAM CONNECT ID=test-sid DESTINATION=" +
                                           fake_remote_dest + " SILENT=false");
            co_await writeLine(data, "STREAM STATUS RESULT=OK");

            std::string payload(5, '\0');
            co_await asio::async_read(data, asio::buffer(payload), co::use_op);
            BOOST_CHECK_EQUAL(payload, "hello");
            co_await asio::async_write(data, asio::buffer(std::string_view("world")), co::use_op);
        };

        auto server_task = mock_server();
        SamClient client({"127.0.0.1", port}, "test-sid");
        auto stream = co_await client.asyncConnectStream("tracker.example.i2p");
        const std::string_view msg = "hello";
        co_await stream.writeSome(std::as_bytes(std::span(msg)));
        std::string reply(5, '\0');
        const auto n = co_await stream.readSome(std::as_writable_bytes(std::span(reply)));
        BOOST_CHECK_EQUAL(n, 5U);
        BOOST_CHECK_EQUAL(reply, "world");
        stream.close();
        client.close();
        co_await server_task;
    };

    co::run(run_test());
}

BOOST_AUTO_TEST_CASE(samClientLoopbackStreamAccept)
{
    const std::string fake_local_dest(516, 'A');
    const std::string fake_remote_dest(516, 'C');

    auto run_test = [&]() -> co::task<void>
    {
        auto exec = co::this_thread::get_executor();
        asio::ip::tcp::acceptor acceptor(exec, {asio::ip::address_v4::loopback(), 0});
        const auto port = acceptor.local_endpoint().port();

        auto mock_server = [&]() -> co::promise<void>
        {
            CobaltTcpSocket ctrl(exec);
            co_await acceptor.async_accept(ctrl, co::use_op);
            static_cast<void>(co_await readLine(ctrl));
            co_await writeLine(ctrl, "HELLO REPLY RESULT=OK VERSION=3.1");
            static_cast<void>(co_await readLine(ctrl));
            co_await writeLine(ctrl, "SESSION STATUS RESULT=OK DESTINATION=" + fake_local_dest);

            CobaltTcpSocket data(exec);
            co_await acceptor.async_accept(data, co::use_op);
            static_cast<void>(co_await readLine(data));
            co_await writeLine(data, "HELLO REPLY RESULT=OK VERSION=3.1");
            const auto accept_cmd = co_await readLine(data);
            BOOST_CHECK_EQUAL(accept_cmd, "STREAM ACCEPT ID=accept-sid SILENT=false");
            co_await writeLine(data, "STREAM STATUS RESULT=OK");
            co_await writeLine(data, fake_remote_dest + " FROM_PORT=1234 TO_PORT=6881");
            co_await asio::async_write(data, asio::buffer(std::string_view("ping")), co::use_op);
        };

        auto server_task = mock_server();
        SamClient client({"127.0.0.1", port}, "accept-sid");
        auto accepted = co_await client.asyncAcceptStream();
        BOOST_CHECK_EQUAL(accepted.remote_destination_, fake_remote_dest);
        std::string buf(4, '\0');
        const auto n = co_await accepted.stream_.readSome(std::as_writable_bytes(std::span(buf)));
        BOOST_CHECK_EQUAL(n, 4U);
        BOOST_CHECK_EQUAL(buf, "ping");
        accepted.stream_.close();
        client.close();
        co_await server_task;
    };

    co::run(run_test());
}

BOOST_AUTO_TEST_CASE(swarmDownloadI2pMockSamLoopback)
{
    namespace bt = aria2_next::bt::native;
    namespace fs = std::filesystem;

    const std::string fake_local_dest(516, 'L');
    const std::string fake_remote_dest(516, 'R');
    std::vector<std::byte> payload_bytes(bt::block_size);
    for (std::size_t i = 0; i < payload_bytes.size(); ++i)
        payload_bytes[i] = static_cast<std::byte>((i * 31U + 7U) & 0xFFU);

    bt::V1Payload file;
    file.piece_size_ = bt::block_size;
    file.length_ = payload_bytes.size();
    file.piece_hashes_.push_back(bt::sha1Digest(payload_bytes));
    file.info_hash_.fill(std::byte{0x61});

    bt::PeerId client_id{}, seed_id{};
    client_id.fill(std::byte{0x21});
    seed_id.fill(std::byte{0x22});

    const auto out_path = fs::temp_directory_path() / "aria2_next_sam_swarm_test.bin";
    std::error_code rm_ec;
    fs::remove(out_path, rm_ec);

    auto run_test = [&]() -> co::task<void>
    {
        auto exec = co::this_thread::get_executor();
        asio::ip::tcp::acceptor acceptor(exec, {asio::ip::address_v4::loopback(), 0});
        const auto port = acceptor.local_endpoint().port();

        auto mock_sam_seed = [&]() -> co::promise<void>
        {
            CobaltTcpSocket ctrl(exec);
            co_await acceptor.async_accept(ctrl, co::use_op);
            static_cast<void>(co_await readLine(ctrl));
            co_await writeLine(ctrl, "HELLO REPLY RESULT=OK VERSION=3.1");
            static_cast<void>(co_await readLine(ctrl));
            co_await writeLine(ctrl, "SESSION STATUS RESULT=OK DESTINATION=" + fake_local_dest);
            const auto lookup = co_await readLine(ctrl);
            BOOST_CHECK_EQUAL(lookup, "NAMING LOOKUP NAME=peer1.i2p");
            co_await writeLine(ctrl,
                               "NAMING REPLY RESULT=OK NAME=peer1.i2p VALUE=" + fake_remote_dest);

            CobaltTcpSocket data(exec);
            co_await acceptor.async_accept(data, co::use_op);
            static_cast<void>(co_await readLine(data));
            co_await writeLine(data, "HELLO REPLY RESULT=OK VERSION=3.1");
            const auto cmd = co_await readLine(data);
            BOOST_CHECK_EQUAL(cmd, "STREAM CONNECT ID=i2p-dl-sid DESTINATION=" + fake_remote_dest +
                                       " SILENT=false");
            co_await writeLine(data, "STREAM STATUS RESULT=OK");

            // Minimal BEP 3 seed over the tunneled SAM stream.
            std::array<std::byte, 68> hs_in{};
            co_await asio::async_read(data, asio::buffer(hs_in), co::use_op);
            bt::Handshake seed_hs;
            seed_hs.info_hash_ = file.info_hash_;
            seed_hs.peer_id_ = seed_id;
            const auto hs_out = bt::encodeHandshake(seed_hs);
            co_await asio::async_write(data, asio::buffer(hs_out), co::use_op);

            // BITFIELD (1 piece: 0x80)
            const std::array<std::byte, 6> bitfield{std::byte{0}, std::byte{0}, std::byte{0},
                                                    std::byte{2}, std::byte{5}, std::byte{0x80}};
            co_await asio::async_write(data, asio::buffer(bitfield), co::use_op);

            // Wait for REQUEST (id=6), ignoring INTERESTED/BITFIELD/EXTENDED frames.
            for (;;)
            {
                std::array<std::byte, 4> len_buf{};
                co_await asio::async_read(data, asio::buffer(len_buf), co::use_op);
                const auto msg_len = (std::uint32_t(std::to_integer<unsigned>(len_buf[0])) << 24) |
                                     (std::uint32_t(std::to_integer<unsigned>(len_buf[1])) << 16) |
                                     (std::uint32_t(std::to_integer<unsigned>(len_buf[2])) << 8) |
                                     std::uint32_t(std::to_integer<unsigned>(len_buf[3]));
                if (!msg_len)
                    continue;
                std::vector<std::byte> body(msg_len);
                co_await asio::async_read(data, asio::buffer(body), co::use_op);
                const auto id = std::to_integer<unsigned>(body[0]);
                if (id == 2U) // INTERESTED -> reply UNCHOKE
                {
                    const std::array<std::byte, 5> unchoke{std::byte{0}, std::byte{0}, std::byte{0},
                                                           std::byte{1}, std::byte{1}};
                    co_await asio::async_write(data, asio::buffer(unchoke), co::use_op);
                }
                else if (id == 6U) // REQUEST
                    break;
            }
            // Send PIECE header (len=9+16384, id=7, piece=0, begin=0) + data
            const std::uint32_t frame_len = 9U + static_cast<std::uint32_t>(payload_bytes.size());
            std::array<std::byte, 13> header{
                static_cast<std::byte>((frame_len >> 24) & 0xFFU),
                static_cast<std::byte>((frame_len >> 16) & 0xFFU),
                static_cast<std::byte>((frame_len >> 8) & 0xFFU),
                static_cast<std::byte>(frame_len & 0xFFU),
                std::byte{7},
                std::byte{0},
                std::byte{0},
                std::byte{0},
                std::byte{0},
                std::byte{0},
                std::byte{0},
                std::byte{0},
                std::byte{0},
            };
            co_await asio::async_write(data, asio::buffer(header), co::use_op);
            co_await asio::async_write(data, asio::buffer(payload_bytes), co::use_op);
        };

        auto server_task = mock_sam_seed();
        SamClient sam({"127.0.0.1", port}, "i2p-dl-sid");
        bt::SessionBudget budget;
        aria2_next::core::BlockingPool pool(1);
        bt::SwarmDownload download(budget, pool);
        bt::SwarmOptions opts;
        opts.peer_id_ = client_id;
        opts.sam_ = &sam;
        opts.i2p_peers_ = {"peer1.i2p"};
        opts.enable_peer_priority_ = false;
        opts.enable_smart_ban_ = false;
        opts.enable_holepunch_ = false;
        opts.enable_tit_for_tat_ = false;
        opts.peer_timeout_ = std::chrono::milliseconds(3000);
        auto disk = aria2_next::storage::SingleFileDiskAdaptor::makeProxy(out_path, pool);
        const auto res = co_await download.run(file, std::move(opts), std::move(disk));
        BOOST_CHECK_EQUAL(res.written_, payload_bytes.size());
        sam.close();
        co_await server_task;
    };

    co::run(run_test());

    std::ifstream in(out_path, std::ios::binary);
    std::vector<std::byte> actual(payload_bytes.size());
    in.read(reinterpret_cast<char*>(actual.data()), static_cast<std::streamsize>(actual.size()));
    in.close();
    fs::remove(out_path, rm_ec);
    BOOST_CHECK(actual == payload_bytes);
}
