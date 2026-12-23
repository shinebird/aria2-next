#define BOOST_TEST_MODULE Aria2NextBtDhtSessionTests
#include "core/BlockingPool.hpp"
#include "option/OptionStore.hpp"
#include "protocol/bt/native/DhtResponder.hpp"
#include "protocol/bt/native/DhtRoutingFile.hpp"
#include "protocol/bt/native/DhtSession.hpp"
#include "protocol/bt/native/NativeDht.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <random>
#include <string>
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
    namespace fs = std::filesystem;
    using namespace aria2_next::bt::native;
    using namespace std::chrono_literals;
    using aria2_next::core::BlockingPool;
    using Udp = asio::ip::udp;
    using Clock = DhtRoutingTable::Clock;
    const auto loop4 = asio::ip::address_v4::loopback();
    const auto loop6 = asio::ip::address_v6::loopback();

    auto id(char ch) -> NodeId
    {
        NodeId value;
        value.fill(static_cast<std::byte>(ch));
        return value;
    }

    auto sleepFor(std::chrono::milliseconds delay) -> co::promise<void>
    {
        asio::steady_timer timer(co::this_thread::get_executor(), delay);
        co_await timer.async_wait(co::use_op);
    }

    struct Files
    {
            fs::path path_ = fs::temp_directory_path() /
                             ("aria2-next-dht-" + std::to_string(std::random_device{}()));
            fs::path v4_ = path_ / "dht.dat", v6_ = path_ / "dht6.dat";
            Files() { BOOST_REQUIRE(fs::create_directory(path_)); }
            ~Files()
            {
                std::error_code ec;
                fs::remove(v4_, ec);
                fs::remove(v6_, ec);
                fs::remove(path_, ec);
            }
    };

    auto contents(const fs::path& path) -> std::string
    {
        std::ifstream in(path, std::ios::binary);
        return {std::istreambuf_iterator<char>(in), {}};
    }

    auto responder() -> co::task<void>
    {
        DhtRpc rpc{
            {id('4'), {loop4, 0}},
            {id('6'), {loop6, 0}}
        };
        DhtLookup lookup(rpc);
        DhtResponder server(lookup);
        const auto start = Clock::time_point{} + 1h;
        const Udp::endpoint a{loop4, 37001}, b{loop6, 37001}, c{loop4, 37002};
        DhtRequest req;
        req.transaction_ = std::string("x\0y", 3);
        req.id_ = id('P');
        req.read_only_ = true;
        req.query_ = {DhtMethod::get_peers, id('H')};
        const auto get = req;
        const auto ask = [&](const Udp::endpoint& ep, Clock::duration delta)
        { return decodeDhtReply(server.answer(ep, req, start + delta)); };
        BOOST_REQUIRE(lookup.routes(Udp::v4())->confirm({id('A'), c}, start));
        BOOST_REQUIRE(lookup.routes(Udp::v6())->confirm(
            {
                id('B'), {loop6, 37002}
        },
            start));
        const auto first = ask(a, 0s);
        BOOST_CHECK(first.id_ == id('4') && first.has_nodes_ && !first.has_values_);
        BOOST_REQUIRE_EQUAL(first.nodes_.size(), 1U);
        BOOST_CHECK(first.nodes_.front().endpoint_ == c);
        BOOST_CHECK(!server.pending());
        req.want4_ = req.want6_ = true;
        BOOST_CHECK_EQUAL(ask(b, 0s).nodes_.size(), 2U);
        req.query_ = {DhtMethod::announce_peer, id('H'), 6881, first.token_};
        BOOST_CHECK(ask(c, 0s).error_ && ask(b, 0s).error_);
        req.query_.target_ = id('Z');
        BOOST_CHECK(ask(a, 0s).error_);
        req = get;
        BOOST_CHECK(ask(a, 0s).peers_.empty());
        req.query_ = {DhtMethod::announce_peer, id('H'), 6881, first.token_};
        BOOST_CHECK(!ask(a, 0s).error_);
        BOOST_CHECK(!ask(a, 10min).error_);
        req.implied_port_ = true;
        BOOST_CHECK(!ask(a, 19min).error_);
        BOOST_CHECK(ask(a, 20min).error_);
        req = get;
        const auto peers = ask(a, 20min);
        BOOST_REQUIRE_EQUAL(peers.peers_.size(), 2U);
        BOOST_CHECK(peers.peers_[0].port() == 6881 && peers.peers_[1].port() == a.port());
        BOOST_CHECK(ask(b, 20min).peers_.empty());
        BOOST_CHECK_EQUAL(ask(a, 40min).peers_.size(), 1U);
        server.expire(start + 49min);
        BOOST_CHECK(ask(a, 49min).peers_.empty());
        req.read_only_ = false;
        req.query_ = {DhtMethod::ping};
        BOOST_CHECK(ask(a, 50min).matches(DhtMethod::ping));
        BOOST_CHECK(ask(a, 50min).matches(DhtMethod::ping));
        BOOST_REQUIRE(server.pending());
        BOOST_CHECK(server.pending()->endpoint_ == a);
        server.completed();
        BOOST_CHECK(!server.pending());
        req.unknown_ = true;
        BOOST_CHECK(ask(a, 50min).error_->code_ == 204);
        req = get;
        for (unsigned i = 0; i < 16; ++i)
            BOOST_CHECK(!server.answer(a, req, start + 51min).empty());
        BOOST_CHECK(server.answer(c, req, start + 51min).empty());
        BOOST_CHECK(!server.answer(a, req, start + 51min + 1s).empty());
        for (unsigned i = 1; i <= 128; ++i)
            BOOST_CHECK(
                !server.answer({asio::ip::address_v4(0x7f000000 + i), 38001}, req, start + 52min)
                     .empty());
        BOOST_CHECK(server.answer(b, req, start + 52min).empty());
        // A burst for one hash cannot fill the global cache. Expiry releases both limits.
        for (unsigned i = 0; i <= 16; ++i)
        {
            req = get;
            const auto hash = id(static_cast<char>('a' + i));
            req.query_.target_ = hash;
            auto when = 53min + 10s * i;
            const auto token = ask(a, when).token_;
            for (std::uint16_t j = 1; j <= 65; ++j)
            {
                req.query_ = {DhtMethod::announce_peer, hash, j, token};
                const auto announced = ask(a, when + 1s * (j / 12));
                BOOST_REQUIRE(!announced.error_);
            }
            req = get;
            req.query_.target_ = hash;
            BOOST_CHECK_EQUAL(ask(a, when + 6s).peers_.size(), i < 16 ? 64U : 0U);
        }
        server.expire(start + 90min);
        const auto freshToken = ask(a, 90min).token_;
        const auto hash = req.query_.target_;
        req.query_ = {DhtMethod::announce_peer, hash, 1, freshToken};
        BOOST_REQUIRE(!ask(a, 90min).error_);
        req.query_ = {DhtMethod::get_peers, hash};
        BOOST_CHECK_EQUAL(ask(a, 90min).peers_.size(), 1U);
        co_await rpc.shutdown();
    }

    auto waitForNode(const DhtSession& session, const DhtNode& node) -> co::promise<void>
    {
        auto* routes = session.routes(node.endpoint_.protocol());
        const auto end = Clock::now() + 3s;
        while (!routes->fresh(node, Clock::now()) && Clock::now() < end)
            co_await sleepFor(10ms);
        BOOST_REQUIRE(routes->fresh(node, Clock::now()));
    }

    auto bindRange() -> co::task<void>
    {
        BlockingPool pool(1);
        const auto exec = co::this_thread::get_executor();
        Udp::socket busy(exec, {loop4, 0}), spare(exec, {loop4, 0});
        const auto used = busy.local_endpoint().port(), free = spare.local_endpoint().port();
        spare.close();
        auto session = co_await DhtSession::open(pool, {{{loop4, 0}}}, {}, {used, free});
        BOOST_CHECK_EQUAL(session->routes(Udp::v4())->local().endpoint_.port(), free);
        co_await session->waitForRoutes();
        co_await session->shutdown();
        Udp::socket rebound(exec, {loop4, free});
        auto blocked = DhtSession::open(pool, {{{loop4, 0}}}, {}, {used, free});
        const auto [error, unused] = co_await co::as_tuple(blocked);
        BOOST_CHECK(error && !unused);
    }

    auto sessions() -> co::task<void>
    {
        Files files;
        BlockingPool pool(1);
        const std::vector<DhtBinding> bindings{
            {{loop4, 0}, files.v4_},
            {{loop6, 0}, files.v6_}
        };
        const DhtTiming timing{300ms, 40ms, 120ms};
        auto seed = co_await DhtSession::open(pool, {{{loop4, 0}}, {{loop6, 0}}}, timing);
        auto client = co_await DhtSession::open(pool, bindings, timing);
        const auto s4 = seed->routes(Udp::v4())->local(), s6 = seed->routes(Udp::v6())->local();
        const auto c4 = client->routes(Udp::v4())->local(), c6 = client->routes(Udp::v6())->local();
        DhtRpc ro{
            {id('r'), {loop4, 0}}
        };
        const auto pong = co_await ro.query(c4.endpoint_, {DhtMethod::ping}, 1s);
        BOOST_CHECK(pong.id_ == c4.id_);
        BOOST_CHECK(client->routes(Udp::v4())->closest({}).empty());
        const auto initial = co_await client->bootstrap({s4.endpoint_, s6.endpoint_});
        BOOST_REQUIRE_EQUAL(initial.nodes_.size(), 2U);
        co_await waitForNode(*seed, c4);
        co_await waitForNode(*seed, c6);
        const auto result = co_await client->getPeers(id('H'), 6881);
        BOOST_CHECK_EQUAL(result.announced_, 2U);
        const auto peers = co_await client->getPeers(id('H'));
        BOOST_REQUIRE_EQUAL(peers.peers_.size(), 2U);
        BOOST_CHECK(peers.peers_.front().port() == 6881);
        const auto deadline = Clock::now() + 3s;
        while ((!fs::exists(files.v4_) || !fs::exists(files.v6_)) && Clock::now() < deadline)
            co_await sleepFor(10ms);
        BOOST_REQUIRE(fs::exists(files.v4_) && fs::exists(files.v6_));
        BOOST_CHECK(!client->error());
        co_await client->shutdown();
        BOOST_CHECK(!client->error());
        for (const auto& [file, family] : {
                 std::pair{files.v4_, Udp::v4()},
                 std::pair{files.v6_, Udp::v6()}
        })
        {
            auto data = DhtRoutingFile::read(file, family);
            BOOST_REQUIRE(data);
            BOOST_CHECK(data->id_ == client->routes(family)->local().id_);
            BOOST_REQUIRE_EQUAL(data->nodes_.size(), 1U);
            BOOST_CHECK(data->nodes_.front().id_ == seed->routes(family)->local().id_);
        }
        auto restored = co_await DhtSession::open(pool, bindings, timing);
        BOOST_CHECK(restored->routes(Udp::v4())->local().id_ == c4.id_);
        BOOST_CHECK(restored->routes(Udp::v6())->local().id_ == c6.id_);
        co_await waitForNode(*restored, s4);
        co_await waitForNode(*restored, s6);
        co_await restored->shutdown();
        co_await ro.shutdown();
        co_await seed->shutdown();
        auto wrong = *DhtRoutingFile::read(files.v4_, Udp::v4());
        wrong.nodes_.front().id_ = id('W');
        wrong.save(files.v4_, Udp::v4());
        // Reply to the cache ping under a different ID, without initiating any query.
        Udp::socket peer(co::this_thread::get_executor(), s4.endpoint_);
        auto changed = co_await DhtSession::open(pool, {bindings.front()}, timing);
        std::array<char, 1024> packet;
        Udp::endpoint sender;
        const auto size =
            co_await peer.async_receive_from(asio::buffer(packet), sender, co::use_op);
        const auto ping = std::get<DhtRequest>(decodeDhtPacket({packet.data(), size}));
        BOOST_REQUIRE(ping.query_.method_ == DhtMethod::ping && !ping.read_only_);
        BOOST_CHECK(changed->routes(Udp::v4())->closest({}).empty());
        DhtReply reply;
        reply.transaction_ = ping.transaction_;
        reply.id_ = id('X');
        const auto bytes = encodeDhtReply(reply);
        co_await peer.async_send_to(asio::buffer(bytes), sender, co::use_op);
        co_await sleepFor(450ms);
        BOOST_CHECK(changed->routes(Udp::v4())->closest({}).empty());
        co_await changed->shutdown();
        BOOST_CHECK(DhtRoutingFile::read(files.v4_, Udp::v4())->nodes_.empty());
        peer.close();

        // A different ID may join later via its own separately validated inbound query.
        auto newSeed = co_await DhtSession::open(pool, {{s4.endpoint_}}, timing);
        auto fresh = co_await DhtSession::open(pool, {bindings.front()}, timing);
        const auto ep = fresh->routes(Udp::v4())->local().endpoint_;
        co_await newSeed->bootstrap({ep});
        co_await waitForNode(*fresh, newSeed->routes(Udp::v4())->local());
        co_await fresh->shutdown();
        co_await newSeed->shutdown();
    }

    auto failures() -> co::task<void>
    {
        Files files;
        BlockingPool pool(1);
        const std::string malformed = "other routing format";
        std::ofstream(files.v4_, std::ios::binary) << malformed;
        auto s =
            co_await DhtSession::open(pool, {
                                                {{loop4, 0}, files.v4_},
                                                {{loop6, 0}, files.v6_}
        });
        BOOST_CHECK(s->error() != nullptr);
        const auto local = s->routes(Udp::v4())->local();
        Udp::socket silent(co::this_thread::get_executor(), {loop4, 0});
        auto active = s->bootstrap({silent.local_endpoint()});
        co_await sleepFor(20ms);
        BOOST_REQUIRE(!active.ready());
        auto shutdown = s->shutdown();
        co_await s->shutdown();
        co_await shutdown;
        BOOST_CHECK(active.ready());
        BOOST_CHECK_THROW(active.get(), boost::system::system_error);
        Udp::socket reuse(co::this_thread::get_executor(), local.endpoint_);
        BOOST_CHECK_EQUAL(contents(files.v4_), malformed);
        BOOST_CHECK_EQUAL(contents(files.v6_).size(), 56U);
        auto fail =
            co_await DhtSession::open(pool, {
                                                {{loop4, 0}, files.path_ / "absent" / "test.dat"}
        });
        BOOST_CHECK(!fail->error());
        co_await fail->shutdown();
        BOOST_CHECK(fail->error() != nullptr);
    }

    auto mixedPorts() -> co::task<void>
    {
        using aria2_next::option::OptionStore;
        using aria2_next::option::PrefId;
        BlockingPool pool(1);
        Files files;
        auto ex = co::this_thread::get_executor();
        Udp::socket probe(ex, {Udp::v4(), 0});
        const auto port = probe.local_endpoint().port();
        probe.close();
        OptionStore opts;
        opts.put(PrefId::enable_dht, "true");
        opts.put(PrefId::dht_listen_port, std::to_string(port));
        opts.put(PrefId::dht_message_timeout, "1");
        opts.put(PrefId::dht_file_path, files.v4_.string());
        const auto lower = std::to_string(port - 1);
        opts.put(PrefId::listen_port, lower + "-" + std::to_string(port));
        NativeDht native;
        native.start(pool, opts);
        co_await native.reserveLegacy(opts);
        BOOST_CHECK_EQUAL(opts.getView(PrefId::listen_port), lower + "-" + lower);
        const Udp::endpoint wildcard{Udp::v4(), port};
        BOOST_CHECK_THROW((Udp::socket{ex, wildcard}), boost::system::system_error);
        opts.put(PrefId::listen_port, std::to_string(port));
        co_await native.reserveLegacy(opts);
        Udp::socket legacy(ex, wildcard);
        BOOST_CHECK_EQUAL(contents(files.v4_).size(), 56U);
        co_await native.shutdown();

        NativeDht second;
        co_await second.reserveLegacy(opts);
        opts.put(PrefId::dht_file_path, files.v6_.string());
        second.start(pool, opts);
        co_await second.reserveLegacy(opts);
        co_await second.shutdown();
        BOOST_CHECK(!fs::exists(files.v6_));
    }

    auto serve(Udp::endpoint ep, const fs::path& path) -> co::task<void>
    {
        BlockingPool pool(1);
        auto session = co_await DhtSession::open(pool,
                                                 {
                                                     {ep, path}
        },
                                                 {500ms, 5min, 30min});
        BOOST_REQUIRE(!session->error());
        const auto end = Clock::now() + 16s;
        while (!fs::exists("finish") && Clock::now() < end)
            co_await sleepFor(25ms);
        co_await session->shutdown();
        BOOST_REQUIRE(!session->error());
        BOOST_CHECK(fs::exists("finish"));
    }
} // namespace

BOOST_AUTO_TEST_CASE(tokensPeersAndRateLimits) { co::run(responder()); }
BOOST_AUTO_TEST_CASE(mixedBackendPorts) { co::run(mixedPorts()); }
BOOST_AUTO_TEST_CASE(portRange) { co::run(bindRange()); }
BOOST_AUTO_TEST_CASE(loopbackAndRecovery) { co::run(sessions()); }
BOOST_AUTO_TEST_CASE(shutdownAndFileErrors) { co::run(failures()); }

BOOST_AUTO_TEST_CASE(routingFiles)
{
    Files files;
    const auto family = Udp::v4();
    DhtRoutingFile a{id('A'), {{id('P'), {loop4, 5001}}}};
    BOOST_CHECK(!DhtRoutingFile::read(files.v4_, family));
    a.save(files.v4_, family);
    auto raw = contents(files.v4_);
    BOOST_REQUIRE_EQUAL(raw.size(), 112U);
    BOOST_CHECK(raw.substr(0, 8) == std::string("\xa1\xa2\x02\0\0\0\0\x03", 8));
    BOOST_CHECK(raw.substr(24, 20) == std::string(20, 'A') && raw[51] == 1 && raw[56] == 6);
    BOOST_CHECK(raw.substr(64, 6) == std::string("\x7f\0\0\x01\x13\x89", 6));
    BOOST_CHECK(raw.substr(88, 20) == std::string(20, 'P'));
    BOOST_CHECK_THROW(DhtRoutingFile::read(files.v4_, Udp::v6()), std::runtime_error);
    raw[7] = 2;
    std::ofstream(files.v4_, std::ios::binary) << raw;
    auto v2 = DhtRoutingFile::read(files.v4_, family);
    BOOST_REQUIRE(v2 && v2->id_ == a.id_);
    v2->save(files.v4_, family);
    BOOST_CHECK(contents(files.v4_)[7] == 3);
    a.id_ = id('X');
    BOOST_CHECK_THROW(a.save(files.v4_, family), std::runtime_error);
    a.id_ = id('A');
    for (auto index : {0, 7, 48, 56, 64})
    {
        auto bad = raw;
        bad[index] = static_cast<char>(255);
        std::ofstream(files.v4_, std::ios::binary) << bad;
        BOOST_CHECK_THROW(a.save(files.v4_, family), std::runtime_error);
        BOOST_CHECK_EQUAL(contents(files.v4_), bad);
    }
    for (auto bad : {raw.substr(0, 55), raw.substr(0, 111), raw + "x"})
    {
        std::ofstream(files.v4_, std::ios::binary) << bad;
        BOOST_CHECK_THROW(DhtRoutingFile::read(files.v4_, family), std::runtime_error);
    }
    BOOST_CHECK_EQUAL(std::distance(fs::directory_iterator(files.path_), fs::directory_iterator{}),
                      1);
}

BOOST_AUTO_TEST_CASE(aria2Peer)
{
    const auto& suite = boost::unit_test::framework::master_test_suite();
    if (suite.argc == 1)
        return;
    BOOST_REQUIRE_EQUAL(suite.argc, 4);
    const auto address = asio::ip::make_address(suite.argv[1]);
    BOOST_REQUIRE(address.is_loopback());
    co::run(serve({address, static_cast<std::uint16_t>(std::stoul(suite.argv[2]))}, suite.argv[3]));
}
