#define BOOST_TEST_MODULE Aria2NextBtLpdTests
#include "protocol/bt/native/LpdSession.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <set>
#include <string>
#include <vector>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/test/unit_test.hpp>

namespace
{
    namespace asio = boost::asio;
    namespace co = boost::cobalt;
    using namespace aria2_next::bt::native;
    using namespace std::chrono_literals;
    using Peer = asio::ip::tcp::endpoint;

    auto id(unsigned value) -> InfoHash
    {
        InfoHash hash;
        hash.fill(static_cast<std::byte>(value));
        return hash;
    }

    const auto a = id(0xaa);
    const auto b = id(0xbb);
    const auto prefix = std::string("BT-SEARCH * HTTP/1.1\r\nHost: 239.192.152.143:6771\r\n");
    const auto field = "Infohash: " + std::string(40, 'a') + "\r\n";
} // namespace

BOOST_AUTO_TEST_CASE(announcements)
{
    // Original aria2c format, including the extra trailing blank line.
    const auto packet = prefix + "Port: 65535\r\n" + field + "\r\n\r\n";
    BOOST_CHECK_EQUAL(encodeLpd({65535, {a}, {}}, false), packet);
    const auto original = decodeLpd(packet, false);
    BOOST_REQUIRE(original);
    BOOST_CHECK(original->hashes_ == std::vector<InfoHash>{a});
    BOOST_CHECK(original->cookie_.empty() && original->port_ == 65535);
    BOOST_CHECK(!decodeLpd(packet, true));
    BOOST_CHECK(!decodeLpd(packet, false, 6000));

    const auto many =
        decodeLpd("BT-SEARCH * HTTP/1.1\r\nhost: [FF15::EFC0:988F]:6771\r\n"
                  "PORT:\t42 \r\nCookie: aB-12\r\nX-Peer: ignored\r\n" +
                      field + field + "iNfOhAsH: " + std::string(40, 'B') + "\r\n\r\n",
                  true);
    BOOST_REQUIRE(many);
    BOOST_CHECK(many->cookie_ == "aB-12" && many->port_ == 42);
    BOOST_CHECK((many->hashes_ == std::vector<InfoHash>{a, b}));
    const auto encoded = encodeLpd(*many, true);
    BOOST_CHECK(encoded.starts_with("BT-SEARCH * HTTP/1.1\r\nHost: [ff15::efc0:988f]:6771\r\n"));
    BOOST_CHECK(encoded.ends_with("cookie: aB-12\r\n\r\n\r\n"));
    const auto roundtrip = decodeLpd(encoded, true);
    BOOST_REQUIRE(roundtrip);
    BOOST_CHECK(roundtrip->hashes_ == many->hashes_);
}

BOOST_AUTO_TEST_CASE(rejectInvalidDatagrams)
{
    const auto base = prefix + "Port: 1\r\n" + field;
    for (const auto* port : {"", "-1", "+3", "0", "65536", "1.0", "1x", "5 1"})
        BOOST_CHECK(!decodeLpd(prefix + "Port: " + port + "\r\n" + field + "\r\n", false));
    for (const auto* extra :
         {"PORT: 1", "host: 239.192.152.143:6771", "cookie: a\r\nCookie: b",
          "Cookie: ", "Infohash: 123", " Port: 4", "Port : 7", "bad", "x: a\nx: b"})
        BOOST_CHECK(!decodeLpd(base + extra + "\r\n\r\n", false));
    for (const auto& bad : {std::string(39, 'a'), std::string(41, 'a'), std::string(39, 'f') + "g"})
        BOOST_CHECK(!decodeLpd(base + "Infohash: " + bad + "\r\n\r\n", false));
    BOOST_CHECK(!decodeLpd(base, false));
    BOOST_CHECK(!decodeLpd(base + "\r\nbody", false));
    BOOST_CHECK(!decodeLpd(base.substr(1) + "\r\n", false));
    BOOST_CHECK(!decodeLpd(prefix + field + "\r\n", false));
    BOOST_CHECK(!decodeLpd(prefix + "Port: 42\r\n\r\n", false));
    const auto padded =
        base + "X: " + std::string(max_lpd_bytes - base.size() - 7, 'x') + "\r\n\r\n";
    BOOST_REQUIRE_EQUAL(padded.size(), max_lpd_bytes);
    BOOST_CHECK(decodeLpd(padded, false));
    BOOST_CHECK(!decodeLpd(padded + "\r\n", false));
    BOOST_CHECK_THROW(static_cast<void>(encodeLpd({0, {a}, {}}, false)), ProtocolError);
    BOOST_CHECK_THROW(static_cast<void>(encodeLpd({1, {}, {}}, false)), ProtocolError);
    BOOST_CHECK_THROW(static_cast<void>(encodeLpd({1, {a}, "a\r\nPort: 2"}, false)), ProtocolError);
    BOOST_CHECK_THROW(static_cast<void>(encodeLpd({1, std::vector<InfoHash>(27, a), {}}, false)),
                      ProtocolError);
}

BOOST_AUTO_TEST_CASE(schedule)
{
    LpdSchedule plan;
    const LpdSchedule::Clock::time_point start{};
    plan.add(a, start);
    plan.add(a, start);
    BOOST_CHECK(plan.take(start) == std::vector<InfoHash>{a});
    BOOST_CHECK(plan.next() == start + 5min);
    plan.remove(a);
    plan.add(b, start + 1s);
    BOOST_CHECK(plan.take(start + 59s).empty());
    BOOST_CHECK(plan.take(start + 1min) == std::vector<InfoHash>{b});
    BOOST_CHECK(plan.take(start + 5min).empty());
    BOOST_CHECK(plan.take(start + 6min) == std::vector<InfoHash>{b});
    plan.remove(b);
    BOOST_CHECK(plan.next() == LpdSchedule::Clock::time_point::max());

    for (const auto count : {5u, 6u, 120u, 125u})
    {
        LpdSchedule rotation;
        for (unsigned i = 0; i < count; ++i)
            rotation.add(id(i), start);
        std::set<InfoHash> seen;
        for (int i = 0; i < (count > 120 ? 6 : 5); ++i)
        {
            const auto when = start + i * 1min;
            const auto batch = rotation.take(when);
            if (batch.empty())
                continue;
            if (count == 5)
                BOOST_CHECK_EQUAL(batch.size(), 1u);
            BOOST_CHECK(encodeLpd({65535, batch, std::string(16, 'a')}, true).size() <=
                        max_lpd_bytes);
            BOOST_CHECK(rotation.take(when + 59s).empty());
            seen.insert(batch.begin(), batch.end());
        }
        BOOST_CHECK_EQUAL(seen.size(), count);
    }
}

BOOST_AUTO_TEST_CASE(hybridSchedule)
{
    LpdSchedule plan;
    const LpdSchedule::Clock::time_point start{};
    plan.add(a, start, b);
    BOOST_CHECK((plan.take(start) == std::vector<InfoHash>{a, b}));
    BOOST_CHECK(plan.next() == start + 5min);
    BOOST_CHECK(plan.take(start + 299s).empty());
    BOOST_CHECK((plan.take(start + 5min) == std::vector<InfoHash>{a, b}));
    plan.remove(a);
    BOOST_CHECK(plan.next() == LpdSchedule::Clock::time_point::max());

    // One field left in a full packet cannot take just half of a hybrid task.
    LpdSchedule mixed;
    for (unsigned i = 0; i < 23; ++i)
        mixed.add(id(i), start);
    mixed.add(id(23), start, id(200));
    for (unsigned i = 24; i < 120; ++i)
        mixed.add(id(i), start);
    BOOST_CHECK_EQUAL(mixed.take(start).size(), 23u);
    BOOST_CHECK(mixed.take(start + 59s).empty());
    const auto next = mixed.take(start + 1min);
    BOOST_REQUIRE_EQUAL(next.size(), 24u);
    BOOST_CHECK(next[0] == id(23) && next[1] == id(200));

    LpdSchedule full;
    for (unsigned i = 0; i < 120; i += 2)
        full.add(id(i), start, id(i + 1));
    for (unsigned i = 0; i < 5; ++i)
    {
        const auto batch = full.take(start + i * 1min);
        BOOST_REQUIRE_EQUAL(batch.size(), 24u);
        for (unsigned j = 0; j < 24; ++j)
            BOOST_CHECK(batch[j] == id(i * 24 + j));
        BOOST_CHECK(encodeLpd({65535, batch, std::string(16, 'a')}, true).size() <= max_lpd_bytes);
    }
    BOOST_CHECK(full.next() == start + 5min);
}

namespace
{
    auto exercise(std::uint16_t groupPort, unsigned index) -> co::task<void>
    {
        const auto v4 = asio::ip::address_v4::loopback();
        const auto v6 = asio::ip::address_v6::loopback();
        asio::steady_timer wake(co::this_thread::get_executor());
        std::vector<Peer> peers;
        unsigned other = 0;
        LpdSession session(
            {
                {v4},
                {v6, index}
        },
            groupPort);
        session.attach(a, {},
                       [&](const InfoHash& hash, Peer peer)
                       {
                           BOOST_CHECK(hash == a);
                           peers.push_back(peer);
                           wake.cancel();
                       });
        // A conflict on the second key must neither displace A nor leak B.
        BOOST_CHECK_THROW(session.attach(b, a), std::logic_error);
        BOOST_CHECK_THROW(session.attach(b, b), std::logic_error);
        session.attach(b, id(0xcc));
        BOOST_CHECK_THROW(session.attach(id(0xcc)), std::logic_error);
        session.detach(id(0xcc));
        session.attach(b, id(0xcc),
                       [&](const InfoHash& hash, Peer)
                       {
                           BOOST_CHECK(hash == b);
                           ++other;
                           session.detach(b);
                           wake.cancel();
                       });
        BOOST_CHECK_THROW(session.attach(a), std::logic_error);
        std::cout << "LPD READY" << std::endl;
        // Before we have a port, accept a real aria2c-style request.
        wake.expires_after(8s);
        while (peers.empty() || !other)
        {
            const auto [ec] = co_await co::as_tuple(wake.async_wait(co::use_op));
            BOOST_REQUIRE(ec == asio::error::operation_aborted);
        }
        BOOST_REQUIRE_EQUAL(peers.size(), 1u);
        BOOST_CHECK(peers.front() == Peer(v4, 48801));
        // A receive-only hash sorting before A must not take the first announce slot.
        session.attach(InfoHash{}, id(0xcc), {}, false);
        session.setPort(4242);
        wake.expires_after(8s);
        while (peers.size() < 3)
        {
            const auto [ec] = co_await co::as_tuple(wake.async_wait(co::use_op));
            BOOST_REQUIRE(ec == asio::error::operation_aborted);
        }
        BOOST_CHECK_EQUAL(other, 1u);
        BOOST_CHECK(std::ranges::count(peers, Peer(v4, 48802)) == 1);
        BOOST_CHECK(std::ranges::count(peers, Peer(v6, 48801)) == 1);
        session.setPort(0);
        session.detach(a);
        session.stop();
        auto draining = session.shutdown();
        draining.cancel();
        co_await draining;
        BOOST_CHECK(!session.error());
        BOOST_CHECK_THROW(session.attach(b), std::logic_error);
        co_await session.shutdown();

        // Reopen immediately, then tear down with pending receives on both families.
        LpdSession again(
            {
                {v4},
                {v6, index}
        },
            groupPort);
        again.attach(b);
        co_await again.shutdown();
        BOOST_CHECK(!again.error());
        std::cout << "LPD DRAINED" << std::endl;
    }
} // namespace

BOOST_AUTO_TEST_CASE(loopback)
{
    const auto& suite = boost::unit_test::framework::master_test_suite();
    if (suite.argc == 1)
        return;
    BOOST_REQUIRE_EQUAL(suite.argc, 3);
    co::run(
        exercise(static_cast<std::uint16_t>(std::stoul(suite.argv[1])), std::stoul(suite.argv[2])));
}
