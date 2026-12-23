#define BOOST_TEST_MODULE Aria2NextBtDhtLookupTests
#include "protocol/bt/native/DhtLookup.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/asio/buffer.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/system_error.hpp>
#include <boost/test/unit_test.hpp>

namespace
{
    namespace asio = boost::asio;
    namespace co = boost::cobalt;
    using namespace aria2_next::bt::native;
    using namespace std::chrono_literals;
    using Udp = asio::ip::udp;
    using Tcp = asio::ip::tcp;
    using Clock = DhtRoutingTable::Clock;
    const auto loop4 = asio::ip::address_v4::loopback();
    const auto loop6 = asio::ip::address_v6::loopback();

    auto id(unsigned first, unsigned last = 0) -> NodeId
    {
        NodeId value{};
        value[0] = static_cast<std::byte>(first);
        value.back() = static_cast<std::byte>(last);
        return value;
    }

    auto node(unsigned first, unsigned last = 0) -> DhtNode
    {
        return {
            id(first, last), {loop4, static_cast<std::uint16_t>(3000 + first * 128 + last)}
        };
    }
} // namespace

BOOST_AUTO_TEST_CASE(distanceAndSplits)
{
    DhtRoutingTable table(node(0));
    const auto now = Clock::now();
    BOOST_CHECK(!table.accepts(node(0)));
    BOOST_CHECK(!table.accepts({id(1), node(0).endpoint_}));
    BOOST_CHECK(!table.accepts({
        id(1), {loop6, 3001}
    }));
    for (unsigned i = 1; i <= 9; ++i)
        BOOST_REQUIRE(table.confirm(node(0, i), now));
    BOOST_CHECK_EQUAL(table.bucketCount(), 158U);
    const auto nearest = table.closest(id(0, 8));
    BOOST_REQUIRE_EQUAL(nearest.size(), 8U);
    BOOST_CHECK(nearest.front().id_ == id(0, 8));
    BOOST_CHECK(nearest[1].id_ == id(0, 9));
    BOOST_CHECK(table.closest(id(0), 0).empty());
    BOOST_CHECK(table.closest(id(0), 64).size() == 9);
    BOOST_CHECK(!table.confirm({id(0, 1), node(0, 2).endpoint_}, now));
    BOOST_CHECK(!table.confirm({id(128), node(0, 1).endpoint_}, now));
    BOOST_CHECK(!table.confirm({id(0, 1), node(1).endpoint_}, now));
    BOOST_CHECK(table.confirm(node(0, 1), now));
    BOOST_CHECK_EQUAL(table.closest(id(0), 64).size(), 9U);
}

BOOST_AUTO_TEST_CASE(idleBuckets)
{
    DhtRoutingTable table(node(0));
    const auto now = Clock::time_point{} + 1h;
    for (unsigned i = 128; i <= 136; ++i)
        BOOST_REQUIRE(table.confirm(node(i), now));
    BOOST_REQUIRE(table.confirm(node(4), now));
    BOOST_CHECK(table.fresh(node(4), now + 14min));
    BOOST_CHECK(!table.fresh(node(4), now + 15min));
    BOOST_CHECK_EQUAL(table.snapshot(now).size(), 9U);
    BOOST_CHECK(table.snapshot(now + 15min).empty());
    BOOST_CHECK(!table.refreshTarget(now + 14min, id(0)));
    const auto first = table.refreshTarget(now + 15min, id(3));
    const auto next = table.refreshTarget(now + 15min, id(255));
    BOOST_REQUIRE(first && next);
    BOOST_CHECK(*first == id(131) && *next == id(127));
    BOOST_CHECK(!table.refreshTarget(now + 15min, id(1)));
    BOOST_REQUIRE(table.confirm(node(128), now + 29min));
    BOOST_CHECK(table.refreshTarget(now + 30min, id(255)) == id(127));
    const auto sender = node(128);
    BOOST_CHECK(table.closest(id(0), 8, &sender, now + 30min).empty());
    const auto other = node(12);
    BOOST_CHECK_EQUAL(table.closest(id(0), 8, &other, now + 30min).size(), 1U);
    BOOST_CHECK(table.closest(id(0), 8).size() == 8);
}

BOOST_AUTO_TEST_CASE(replacements)
{
    const auto start = Clock::time_point{};
    DhtRoutingTable table(node(0));
    for (unsigned i = 128; i < 136; ++i)
        BOOST_REQUIRE(table.confirm(node(i), start));
    BOOST_CHECK(!table.probe(start + 16min));
    for (unsigned i = 136; i < 139; ++i)
        BOOST_REQUIRE(table.confirm(node(i), start + 14min));
    BOOST_CHECK_EQUAL(table.bucketCount(), 2U);
    BOOST_CHECK(!table.probe(start + 15min - 1ms));
    const auto probe = table.probe(start + 15min);
    BOOST_REQUIRE(probe);
    BOOST_CHECK(probe->node_.id_ == id(128));
    BOOST_CHECK(table.confirm(node(128), start + 15min));
    BOOST_CHECK(!table.replace(*probe, start + 15min));
    for (unsigned i = 0; i < 2; ++i)
    {
        const auto next = table.probe(start + 15min);
        BOOST_REQUIRE(next);
        BOOST_CHECK(next->node_.id_ == id(129 + i));
        BOOST_CHECK(table.replace(*next, start + 15min));
        BOOST_CHECK(!table.replace(*next, start + 15min));
        BOOST_CHECK(table.closest(id(138 - i)).front().id_ == id(138 - i));
    }
    BOOST_CHECK(!table.probe(start + 15min));
    BOOST_CHECK(table.confirm(node(139), start + 15min));
    const auto old = table.probe(start + 15min);
    BOOST_REQUIRE(old);
    BOOST_CHECK(!table.replace(*old, start + 30min));
    BOOST_CHECK(!table.probe(start + 30min));
}

BOOST_AUTO_TEST_CASE(referralScope)
{
    const auto ip = [](const char* value) { return asio::ip::make_address(value); };
    BOOST_CHECK(dhtReferralAllowed(loop4, loop6));
    BOOST_CHECK(dhtReferralAllowed(ip("10.1.2.3"), ip("fd00::1")));
    BOOST_CHECK(dhtReferralAllowed(ip("192.0.2.1"), ip("2001:db8::2")));
    for (const auto* bad :
         {"127.0.0.1", "::1", "192.168.1.1", "10.0.0.1", "100.64.0.1", "169.254.2.1", "224.0.0.1",
          "fe80::1", "fc00::1", "::ffff:127.0.0.1", "0.0.0.0", "::", "ff02::1"})
        BOOST_CHECK(!dhtReferralAllowed(ip("192.0.2.1"), ip(bad)));
}

namespace
{
    struct Packet
    {
            Udp::endpoint sender_;
            std::string transaction_;
            std::string data_;
    };

    auto read(Udp::socket& server) -> co::promise<Packet>
    {
        Packet packet;
        std::array<char, 1024> buffer;
        const auto n =
            co_await server.async_receive_from(asio::buffer(buffer), packet.sender_, co::use_op);
        packet.data_.assign(buffer.data(), n);
        constexpr std::string_view marker = "2:roi1e1:t4:";
        const auto pos = packet.data_.rfind(marker);
        BOOST_REQUIRE(pos != std::string::npos);
        packet.transaction_ = packet.data_.substr(pos + marker.size(), 4);
        co_return packet;
    }

    auto answer(Udp::socket& server, const Packet& packet, const NodeId& nodeId,
                std::string extra = {}) -> co::promise<void>
    {
        std::string response = "d1:rd2:id20:";
        response.append(reinterpret_cast<const char*>(nodeId.data()), nodeId.size());
        response += extra + "e1:t4:" + packet.transaction_ + "1:y1:re";
        co_await server.async_send_to(asio::buffer(response), packet.sender_, co::use_op);
    }

    auto verifyAbort(co::promise<DhtLookupResult>& p) -> co::promise<void>
    {
        try
        {
            co_await p;
            BOOST_FAIL("Cancelled lookup completed");
        }
        catch (const boost::system::system_error& e)
        {
            BOOST_CHECK(e.code() == asio::error::operation_aborted);
        }
    }

    auto cancelAndReuse() -> co::task<void>
    {
        Udp::socket server(co::this_thread::get_executor(), {loop4, 0});
        DhtRpc rpc{
            {id(0), {loop4, 0}}
        };
        DhtLookup search(rpc, 2s, 4s);
        const auto ep = server.local_endpoint();
        BOOST_CHECK(!search.routes(Udp::v6()));
        BOOST_REQUIRE(search.routes(Udp::v4())->confirm({id(1), ep}, Clock::now()));
        auto first = search.getPeers(id(10), 12345);
        auto second = search.findNode(id(11));
        auto one = co_await read(server);
        auto two = co_await read(server);
        if (one.data_.contains("9:find_node"))
            std::swap(one, two);
        BOOST_CHECK(one.data_.contains("9:get_peers") && two.data_.contains("9:find_node"));
        BOOST_CHECK(!one.data_.contains("4:want") && !two.data_.contains("4:want"));
        first.cancel();
        co_await verifyAbort(first);
        co_await answer(server, one, id(1), "5:nodes0:5:token1:A");
        co_await answer(server, two, id(1), "5:nodes0:");
        auto result = co_await second;
        BOOST_REQUIRE_EQUAL(result.nodes_.size(), 1U);
        BOOST_CHECK_EQUAL(server.available(), 0U);

        std::vector<co::promise<DhtReply>> filled;
        for (unsigned i = 0; i < 32; ++i)
            filled.push_back(rpc.query(ep, {DhtMethod::ping}, 4s));
        const auto full = co_await search.findNode(id(11));
        BOOST_CHECK(full.rpc_full_ && full.nodes_.empty());
        co_await rpc.shutdown();
        for (auto& job : filled)
        {
            BOOST_CHECK(job.ready());
            BOOST_CHECK_THROW(job.get(), boost::system::system_error);
        }
    }

    auto probeTimeouts(bool refresh) -> co::task<void>
    {
        Udp::socket server(co::this_thread::get_executor(), {loop4, 0});
        DhtRpc rpc{
            {id(0), {loop4, 0}}
        };
        DhtLookup search(rpc, 150ms, 2s);
        auto& routes = *search.routes(Udp::v4());
        const auto now = Clock::now();
        const DhtNode old{id(128), server.local_endpoint()};
        BOOST_REQUIRE(routes.confirm(old, now - 16min));
        for (unsigned i = 129; i <= 136; ++i)
            BOOST_REQUIRE(routes.confirm(node(i), now));
        auto cancelled = search.probeReplacements();
        const auto a = co_await read(server);
        BOOST_CHECK(a.data_.contains("4:ping"));
        cancelled.cancel();
        co_await verifyAbort(cancelled);
        BOOST_REQUIRE(routes.probe(Clock::now()));

        auto probe = search.probeReplacements();
        const auto b = co_await read(server);
        const auto c = co_await read(server);
        BOOST_CHECK(b.transaction_ != c.transaction_);
        if (refresh)
        {
            // Leave the retry unanswered but confirm the very same node via
            // a concurrent, independently matched ping before that retry expires.
            auto current = search.probeReplacements();
            const auto q = co_await read(server);
            BOOST_CHECK(q.transaction_ != c.transaction_);
            co_await answer(server, q, old.id_);
            co_await current;
        }
        co_await probe;
        BOOST_CHECK(!routes.probe(Clock::now()));
        BOOST_CHECK((routes.closest(id(136)).front().id_ == id(136)) == !refresh);
        BOOST_CHECK((routes.closest(id(128)).front().id_ == id(128)) == refresh);
        co_await rpc.shutdown();
    }

    auto tokenOwnership() -> co::task<void>
    {
        Udp::socket server(co::this_thread::get_executor(), {loop4, 0});
        DhtRpc rpc{
            {id(0), {loop4, 0}}
        };
        DhtLookup lookup(rpc, 2s, 4s);
        BOOST_REQUIRE(
            lookup.routes(Udp::v4())->confirm({id(1), server.local_endpoint()}, Clock::now()));
        NodeId a, b;
        a.fill(std::byte{0x41});
        b.fill(std::byte{0x42});
        auto first = lookup.getPeers(a, 5001);
        auto second = lookup.getPeers(b, 5002);
        auto x = co_await read(server);
        auto y = co_await read(server);
        if (x.data_.contains(std::string(20, 'B')))
            std::swap(x, y);
        BOOST_REQUIRE(x.data_.contains(std::string(20, 'A')) &&
                      y.data_.contains(std::string(20, 'B')));
        co_await answer(server, y, id(1), "5:nodes0:5:token1:Y");
        co_await answer(server, x, id(1), "5:nodes0:5:token1:X");
        for (unsigned i = 0; i < 2; ++i)
        {
            const auto ann = co_await read(server);
            const bool isA = ann.data_.contains(std::string(20, 'A'));
            BOOST_CHECK(
                ann.data_.contains(isA ? "4:porti5001e5:token1:X" : "4:porti5002e5:token1:Y"));
            co_await answer(server, ann, id(1));
        }
        const auto r1 = co_await first;
        const auto r2 = co_await second;
        BOOST_CHECK(r1.announced_ == 1 && r2.announced_ == 1);
        co_await rpc.shutdown();
    }

    auto deadline() -> co::task<void>
    {
        Udp::socket server(co::this_thread::get_executor(), {loop4, 0});
        DhtRpc rpc{
            {id(0), {loop4, 0}}
        };
        DhtLookup search(rpc, 3s, 300ms);
        const auto ep = server.local_endpoint();
        BOOST_REQUIRE(search.routes(Udp::v4())->confirm({id(1), ep}, Clock::now()));
        auto op = search.getPeers(id(10), 1234);
        const auto q = co_await read(server);
        using namespace std::string_literals;
        co_await answer(server, q, id(1),
                        "5:token1:X6:valuesl6:\x7f\0\0\x01\x12\x34"
                        "e"s);
        const auto ann = co_await read(server);
        BOOST_CHECK(ann.data_.contains("13:announce_peer"));
        const auto result = co_await op;
        BOOST_CHECK(result.deadline_reached_);
        BOOST_CHECK_EQUAL(result.announced_, 0U);
        BOOST_REQUIRE_EQUAL(result.peers_.size(), 1U);
        BOOST_CHECK(result.peers_.front() == Tcp::endpoint(loop4, 0x1234));
        co_await rpc.shutdown();
    }
} // namespace

BOOST_AUTO_TEST_CASE(cancelOneLookup) { co::run(cancelAndReuse()); }
BOOST_AUTO_TEST_CASE(probeBeforeReplacement)
{
    co::run(probeTimeouts(false));
    co::run(probeTimeouts(true));
}
BOOST_AUTO_TEST_CASE(tokensPerHash) { co::run(tokenOwnership()); }
BOOST_AUTO_TEST_CASE(announceDeadline) { co::run(deadline()); }

namespace
{
    // Independent reference node. In particular a lookup without a listening
    // port must not register the DHT socket as a TCP peer.
    auto reference(Udp::endpoint remote) -> co::task<void>
    {
        const auto host = remote.address();
        DhtRpc rpc{
            {id(250), {host, 0}}
        };
        DhtLookup lookup(rpc, 2s, 6s);
        const auto boot = co_await lookup.bootstrap({remote});
        BOOST_REQUIRE(!boot.nodes_.empty());
        const auto hash = id(88);
        const auto before = co_await lookup.getPeers(hash);
        BOOST_REQUIRE(before.peers_.empty() && before.announced_ == 0);
        const auto udp = rpc.localEndpoint(remote.protocol());
        Tcp::acceptor listener(co::this_thread::get_executor(), {host, 0});
        if (listener.local_endpoint().port() == udp.port())
        {
            Tcp::acceptor another(co::this_thread::get_executor(), {host, 0});
            listener = std::move(another);
        }
        const auto tcp = listener.local_endpoint();
        const auto sent = co_await lookup.getPeers(hash, tcp.port());
        BOOST_REQUIRE_GE(sent.announced_, 1U);
        const auto after = co_await lookup.getPeers(hash);
        BOOST_CHECK(std::ranges::contains(after.peers_, tcp));
        BOOST_CHECK(!std::ranges::contains(after.peers_, Tcp::endpoint(host, udp.port())));
        BOOST_CHECK_EQUAL(after.announced_, 0U);
        std::cout << "DHT " << host << " udp=" << udp.port() << " tcp=" << tcp.port()
                  << " announced=" << sent.announced_ << std::endl;
        co_await rpc.shutdown();
    }

    auto multiHop(Udp::endpoint seed) -> co::task<void>
    {
        DhtRpc rpc{
            {id(250), {loop4, 0}},
            {id(251), {loop6, 0}}
        };
        DhtLookup lookup(rpc, 750ms, 10s);
        const auto boot = co_await lookup.bootstrap({seed, seed, rpc.localEndpoint(Udp::v4())});
        BOOST_REQUIRE_EQUAL(boot.nodes_.size(), 2U);
        for (auto family : {Udp::v4(), Udp::v6()})
        {
            const auto nodes = lookup.routes(family)->closest(id(230));
            BOOST_REQUIRE_EQUAL(nodes.size(), 1U);
            BOOST_CHECK(nodes.front().id_ == id(230) &&
                        nodes.front().endpoint_.protocol() == family);
        }
        const auto found = co_await lookup.getPeers(id(0, 1), 6881);
        BOOST_CHECK(!found.deadline_reached_ && !found.rpc_full_);
        BOOST_REQUIRE_EQUAL(found.nodes_.size(), 16U);
        BOOST_CHECK_EQUAL(found.announced_, 14U);
        BOOST_REQUIRE_EQUAL(found.peers_.size(), 64U);
        for (std::size_t i = 0; i < found.peers_.size(); ++i)
        {
            const auto addr = i % 2 ? asio::ip::address(loop6) : asio::ip::address(loop4);
            BOOST_CHECK(found.peers_[i] ==
                        Tcp::endpoint(addr, static_cast<std::uint16_t>(5000 + i / 2)));
        }
        for (auto family : {Udp::v4(), Udp::v6()})
        {
            // Node 20 did not reply. It must not enter the table via referrals.
            const auto saved = lookup.routes(family)->closest(id(20), 64);
            BOOST_CHECK(
                std::ranges::none_of(saved, [](const DhtNode& n) { return n.id_ == id(20); }));
            unsigned rank = 0;
            for (const auto& n : found.nodes_)
                if (n.endpoint_.protocol() == family)
                {
                    ++rank;
                    BOOST_CHECK(n.id_ == id(rank == 1 ? 10 : 10 * (rank + 1)));
                }
            BOOST_CHECK_EQUAL(rank, 8U);
        }
        co_await rpc.shutdown();
    }

    auto bounded(Udp::endpoint seed) -> co::task<void>
    {
        DhtRpc rpc{
            {id(250), {loop4, 0}}
        };
        DhtLookup lookup(rpc, 1s, 6s);
        BOOST_REQUIRE(lookup.routes(Udp::v4())->confirm({id(230), seed}, Clock::now()));
        const auto result = co_await lookup.getPeers(id(0, 1));
        BOOST_CHECK(!result.rpc_full_ && !result.deadline_reached_);
        BOOST_REQUIRE_EQUAL(result.nodes_.size(), 1U);
        BOOST_CHECK(result.nodes_.front().id_ == id(230));
        BOOST_CHECK_EQUAL(result.announced_, 0U);
        co_await rpc.shutdown();
    }
} // namespace

BOOST_AUTO_TEST_CASE(lookupPeer)
{
    const auto& suite = boost::unit_test::framework::master_test_suite();
    if (suite.argc == 1)
        return;
    BOOST_REQUIRE_EQUAL(suite.argc, 3);
    const auto port = static_cast<std::uint16_t>(std::stoul(suite.argv[2]));
    if (std::string_view(suite.argv[1]) == "multi")
        co::run(multiHop({loop4, port}));
    else
        co::run(bounded({loop4, port}));
}

BOOST_AUTO_TEST_CASE(aria2Peer)
{
    const auto& suite = boost::unit_test::framework::master_test_suite();
    if (suite.argc == 1)
        return;
    BOOST_REQUIRE_EQUAL(suite.argc, 3);
    const auto host = asio::ip::make_address(suite.argv[1]);
    BOOST_REQUIRE(host.is_loopback());
    co::run(reference({host, static_cast<std::uint16_t>(std::stoul(suite.argv[2]))}));
}
