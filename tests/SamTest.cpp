#define BOOST_TEST_MODULE aria2_next_sam_tests

#include "net/SamClient.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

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
