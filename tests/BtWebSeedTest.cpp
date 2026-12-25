#define BOOST_TEST_MODULE Aria2NextBtWebSeedTests

#include "core/BlockingPool.hpp"
#include "net/TlsContextFactory.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"
#include "protocol/bt/native/WebSeed.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/test/unit_test.hpp>

namespace
{
    namespace co = boost::cobalt;
    namespace net = aria2_next::net;
    using namespace aria2_next::bt::native;
    using namespace std::chrono_literals;
    constexpr std::size_t length = 131072 + 7;
    constexpr std::string_view name = "original # 100%.bin";

    void check(std::span<const std::byte> bytes, std::size_t first)
    {
        const auto matches =
            std::ranges::all_of(bytes, [&](std::byte b)
                                { return b == static_cast<std::byte>((first++ * 17 + 3) & 255); });
        BOOST_REQUIRE(matches);
    }

    auto exercise(std::string_view mode, std::string_view url, std::string_view ca,
                  std::string_view split, int count) -> co::task<void>
    {
        aria2_next::core::BlockingPool pool(1);
        net::TlsContextOptions config;
        if (ca != "-")
            config.ca_certificate_path_ = ca;
        net::ClientTlsContext tls(pool, std::move(config));
        BtHttpTls options{&tls, true, 64,
                          split == "tcp" ? net::TlsSplitMode::tcp : net::TlsSplitMode::record};
        WebSeed seed(url, mode == "multi", options);
        std::vector<std::byte> data(length);
        std::span out(data);
        if (mode == "read")
        {
            co_await seed.read(name, length, 0, out.first(65536), 6s);
            co_await seed.read(name, length, 65536, out.subspan(65536, 65536), 6s);
            co_await seed.read(name, length, 131072, out.last(7), 6s);
            check(out, 0);
        }
        else if (mode == "multi")
        {
            co_await seed.read("root #/a%2Fb", length, 16380, out.first(19), 6s);
            check(out.first(19), 16380);
            co_await seed.read("root #/sub/two", length, 1, out.first(3), 6s);
            check(out.first(3), 1);
        }
        else if (mode == "whole")
        {
            co_await seed.read(name, length, 0, out, 6s);
            check(out, 0);
        }
        else if (mode == "cancel" || mode == "timeout")
        {
            const auto start = std::chrono::steady_clock::now();
            auto job = seed.read(name, length, 2, out.first(7), mode == "cancel" ? 8s : 600ms);
            const auto overlap = co_await co::as_tuple(seed.read(name, length, 0, out.last(7), 6s));
            BOOST_REQUIRE(overlap);
            if (mode == "cancel")
            {
                boost::asio::steady_timer timer(co::this_thread::get_executor(), 400ms);
                co_await timer.async_wait(co::use_op);
                BOOST_CHECK(!job.ready());
                seed.cancel();
                seed.cancel();
            }
            const auto error = co_await co::as_tuple(job);
            BOOST_CHECK(error);
            BOOST_CHECK(std::chrono::steady_clock::now() - start < 3s);
        }
        else if (mode == "invalid")
        {
            for (auto first : {length, length - 6, std::numeric_limits<std::size_t>::max()})
            {
                const auto err =
                    co_await co::as_tuple(seed.read(name, length, first, out.first(7), 2s));
                BOOST_CHECK(err);
            }
            const auto empty = co_await co::as_tuple(seed.read(name, length, 0, {}, 2s));
            BOOST_CHECK(empty);
        }
        else
        {
            BOOST_REQUIRE(mode == "errors" || mode == "reject");
            for (int i = 0; i < count; ++i)
            {
                const auto error =
                    co_await co::as_tuple(seed.read(name, length, 2, out.first(7), 5s));
                BOOST_CHECK_MESSAGE(error, "Accepted invalid response " << i);
            }
            if (mode == "errors")
            {
                co_await seed.read(name, length, 2, out.first(7), 5s);
                check(out.first(7), 2);
            }
        }
    }
} // namespace

BOOST_AUTO_TEST_CASE(addresses)
{
    WebSeed direct("https://example.org/a%23b?token=t%2F1&v=2", false);
    BOOST_CHECK_EQUAL(direct.target(name), "/a%23b?token=t%2F1&v=2");
    WebSeed folder("http://[::1]:8765/a%20b/", false);
    BOOST_CHECK_EQUAL(folder.target(name), "/a%20b/original%20%23%20100%25.bin");
    BOOST_CHECK_EQUAL(folder.target("\xE7\xA7\x8D?+~"), "/a%20b/%E7%A7%8D%3F%2B~");
    BOOST_CHECK_EQUAL(WebSeed("http://localhost/?k=", false).target(name), "/?k=");
    BOOST_CHECK_EQUAL(WebSeed("http://localhost", false).target(name),
                      "/original%20%23%20100%25.bin");
    WebSeed multi("https://example.org/files?key=A%2Fb", true);
    BOOST_CHECK_EQUAL(multi.target("a #/sub/%.bin"), "/files/a%20%23/sub/%25.bin?key=A%2Fb");
    WebSeed with_fragment("http://host/x#part", false);
    BOOST_CHECK_EQUAL(with_fragment.target(name), "/x");
    BtHttpConnection with_auth("http://user:pass@host/a#frag", BtHttpConnection::Role::web_seed,
                               {});
    BOOST_CHECK_EQUAL(with_auth.authority(), "host");
    BOOST_CHECK_EQUAL(with_auth.path(), "/a");
    BOOST_CHECK_EQUAL(with_auth.basicAuth(), "Basic dXNlcjpwYXNz");
    for (auto url : {"ftp://host/a", "http://", "//host/file", "http://host:0/x",
                     "https://host:65536/x", "http://host/%xx", "http://host%00other/a"})
        BOOST_CHECK_THROW(WebSeed(url, false), ProtocolError);
    for (auto url : {"http://user:pass@host/announce", "http://host/announce#part"})
        BOOST_CHECK_THROW(BtHttpConnection(url, BtHttpConnection::Role::tracker, {}),
                          ProtocolError);
    for (auto path : {"", ".", "..", "a/b", "a\\b"})
        BOOST_CHECK_THROW(static_cast<void>(folder.target(path)), ProtocolError);
    for (auto path : {"single", "a/..", "b/./c", "a//b", "x/", "/x", "a/b\\c"})
        BOOST_CHECK_THROW(static_cast<void>(multi.target(path)), ProtocolError);
}

BOOST_AUTO_TEST_CASE(loopback)
{
    const auto& suite = boost::unit_test::framework::master_test_suite();
    if (suite.argc == 1)
        return;
    BOOST_REQUIRE_EQUAL(suite.argc, 6);
    co::run(exercise(suite.argv[1], suite.argv[2], suite.argv[3], suite.argv[4],
                     std::stoi(suite.argv[5])));
}
