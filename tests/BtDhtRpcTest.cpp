#define BOOST_TEST_MODULE Aria2NextBtDhtRpcTests
#include "protocol/bt/native/DhtRpc.hpp"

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
    using namespace std::string_literals;
    using Udp = asio::ip::udp;
    using Tcp = asio::ip::tcp;
    const auto loop4 = asio::ip::address_v4::loopback();
    const auto loop6 = asio::ip::address_v6::loopback();

    auto id(char ch) -> NodeId
    {
        NodeId value;
        value.fill(static_cast<std::byte>(ch));
        return value;
    }

    auto response(const std::string& transaction, char ch = 'N', const std::string& extra = {})
        -> std::string
    {
        return "d1:rd2:id20:" + std::string(20, ch) + extra + "e1:t" +
               std::to_string(transaction.size()) + ":" + transaction + "1:y1:re";
    }
} // namespace

BOOST_AUTO_TEST_CASE(krpcQueries)
{
    const auto tx = "a\0b\xff"s;
    const auto local = id('L');
    const auto target = id('X');
    const auto token = "b\0t"s;
    const std::string prefix = "d1:ad2:id20:" + std::string(20, 'L');
    const std::string suffix = "2:roi1e1:t4:" + tx + "1:y1:qe";
    BOOST_CHECK_EQUAL(encodeDhtQuery({DhtMethod::ping}, local, tx), prefix + "e1:q4:ping" + suffix);
    BOOST_CHECK_EQUAL(encodeDhtQuery({DhtMethod::find_node, target}, local, tx),
                      prefix + "6:target20:" + std::string(20, 'X') +
                          "4:wantl2:n42:n6ee1:q9:find_node" + suffix);
    BOOST_CHECK_EQUAL(encodeDhtQuery({DhtMethod::get_peers, target}, local, tx),
                      prefix + "9:info_hash20:" + std::string(20, 'X') +
                          "4:wantl2:n42:n6ee1:q9:get_peers" + suffix);
    for (auto method : {DhtMethod::find_node, DhtMethod::get_peers})
    {
        DhtQuery lookup{method, target};
        lookup.want_both_ = false;
        const auto encoded = encodeDhtQuery(lookup, local, tx);
        BOOST_CHECK(!encoded.contains("4:want"));
        BOOST_CHECK(encoded.ends_with(suffix));
    }
    DhtQuery announce{DhtMethod::announce_peer, target, 4567, token};
    BOOST_CHECK_EQUAL(encodeDhtQuery(announce, local, tx),
                      prefix + "12:implied_porti0e9:info_hash20:" + std::string(20, 'X') +
                          "4:porti4567e5:token3:" + token + "e1:q13:announce_peer" + suffix);
    announce.port_ = 0;
    BOOST_CHECK_THROW(encodeDhtQuery(announce, local, tx), ProtocolError);
    announce.port_ = 1;
    announce.token_.clear();
    BOOST_CHECK_THROW(encodeDhtQuery(announce, local, tx), ProtocolError);
    announce.token_.resize(257);
    BOOST_CHECK_THROW(encodeDhtQuery(announce, local, tx), ProtocolError);
    BOOST_CHECK_THROW(encodeDhtQuery({DhtMethod::ping}, local, ""), ProtocolError);
    BOOST_CHECK_THROW(encodeDhtQuery({DhtMethod::ping}, local, std::string(33, 't')),
                      ProtocolError);
}

BOOST_AUTO_TEST_CASE(incomingQueries)
{
    const auto tx = "x\0y"s;
    auto raw = encodeDhtQuery({DhtMethod::get_peers, id('X')}, id('L'), tx, false);
    const auto request = std::get<DhtRequest>(decodeDhtPacket(raw));
    BOOST_CHECK(request.transaction_ == tx && request.id_ == id('L') &&
                request.query_.target_ == id('X'));
    BOOST_CHECK(!request.read_only_ && request.want4_ && request.want6_);
    BOOST_CHECK_THROW(decodeDhtReply(raw), ProtocolError);
    raw.replace(raw.find("l2:n42:n6e"), 10, "l2:n6e");
    const auto v6 = std::get<DhtRequest>(decodeDhtPacket(raw));
    BOOST_CHECK(!v6.want4_ && v6.want6_);
    raw.replace(raw.find("l2:n6e"), 6, "i1e");
    BOOST_CHECK_THROW(decodeDhtPacket(raw), ProtocolError);
    raw = encodeDhtQuery({DhtMethod::announce_peer, id('Y'), 6881, "a\0b"s}, id('L'), tx);
    const auto explicitPort = std::get<DhtRequest>(decodeDhtPacket(raw));
    BOOST_CHECK(explicitPort.read_only_ && !explicitPort.implied_port_ &&
                explicitPort.query_.port_ == 6881);
    BOOST_CHECK(explicitPort.query_.token_ == "a\0b"s);
    raw.replace(raw.find("i6881e"), 6, "i65536e");
    BOOST_CHECK_THROW(decodeDhtPacket(raw), ProtocolError);
    raw.replace(raw.find("porti0e"), 7, "porti1e");
    BOOST_CHECK(std::get<DhtRequest>(decodeDhtPacket(raw)).implied_port_);
    raw.replace(raw.find("i65536e"), 7, "i0e");
    raw.replace(raw.find("porti1e"), 7, "porti0e");
    BOOST_CHECK_THROW(decodeDhtPacket(raw), ProtocolError);
    raw = encodeDhtQuery({DhtMethod::ping}, id('L'), tx);
    raw.replace(raw.find("ping"), 4, "noop");
    BOOST_CHECK(std::get<DhtRequest>(decodeDhtPacket(raw)).unknown_);
    raw.insert(raw.find("2:id"), "2:id1:x");
    BOOST_CHECK_THROW(decodeDhtPacket(raw), ProtocolError);
    DhtReply reply;
    reply.transaction_ = tx;
    reply.id_ = id('N');
    reply.token_ = "f\0g"s;
    for (unsigned short i = 1; i <= 64; ++i)
        reply.peers_.emplace_back(loop6, i);
    for (unsigned short i = 1; i <= 8; ++i)
    {
        reply.nodes_.push_back({
            id('4'), {loop4, i}
        });
        reply.nodes_.push_back({
            id('6'), {loop6, i}
        });
    }
    const auto packet = encodeDhtReply(reply, true, true);
    BOOST_CHECK_LE(packet.size(), 1024U);
    const auto back = decodeDhtReply(packet);
    BOOST_CHECK_EQUAL(back.nodes_.size(), 16U);
    BOOST_CHECK(!back.peers_.empty() && back.peers_.size() < 64);
    BOOST_CHECK(back.token_ == reply.token_ && back.transaction_ == tx &&
                back.matches(DhtMethod::get_peers));
    reply.error_ = DhtError{203, "Bad token"};
    BOOST_CHECK_EQUAL(decodeDhtReply(encodeDhtReply(reply)).error_->code_, 203);
}

BOOST_AUTO_TEST_CASE(krpcReplies)
{
    const auto v4 = "\x7f\0\0\x01\x1a\xe1"s;
    const auto v6 = std::string(15, '\0') + "\x01\x1a\xe2";
    const auto tx = "\0a\0b"s;
    const auto token = "\0\xff\0"s;
    const auto extra = "5:nodes26:" + std::string(20, '4') + v4 +
                       "6:nodes638:" + std::string(20, '6') + v6 + "5:token3:" + token +
                       "6:valuesl18:" + v6 + "6:" + v4 + "e";
    const auto reply = decodeDhtReply(response(tx, 'N', extra));
    BOOST_CHECK(reply.matches(DhtMethod::get_peers));
    BOOST_CHECK(!reply.matches(DhtMethod::find_node));
    BOOST_CHECK(!reply.matches(DhtMethod::ping));
    BOOST_CHECK(reply.transaction_ == tx && reply.token_ == token && reply.id_ == id('N'));
    BOOST_REQUIRE_EQUAL(reply.nodes_.size(), 2U);
    BOOST_REQUIRE_EQUAL(reply.peers_.size(), 2U);
    BOOST_CHECK(reply.nodes_[0].endpoint_ == Udp::endpoint(loop4, 6881));
    BOOST_CHECK(reply.nodes_[1].endpoint_ == Udp::endpoint(loop6, 6882));
    BOOST_CHECK(reply.nodes_[0].id_ == id('4') && reply.nodes_[1].id_ == id('6'));
    BOOST_CHECK(reply.peers_[0] == Tcp::endpoint(loop6, 6882));
    BOOST_CHECK(reply.peers_[1] == Tcp::endpoint(loop4, 6881));
    BOOST_CHECK(decodeDhtReply(response(tx, 'N', "5:nodes0:")).matches(DhtMethod::find_node));
    BOOST_CHECK(!decodeDhtReply(response(tx, 'N', "5:nodes0:")).matches(DhtMethod::get_peers));
    BOOST_CHECK(
        decodeDhtReply(response(tx, 'N', "5:token1:X6:valuesle")).matches(DhtMethod::get_peers));

    for (const auto& field :
         {"5:nodes1:x"s, "6:nodes61:x"s, "5:nodesi1e"s, "5:nodes0:5:nodes0:"s,
          "2:id20:" + std::string(20, 'x'), "5:token0:"s, "5:token257:" + std::string(257, 'x'),
          "6:valuesi2e"s, "6:valuesl7:1234567e"s, "6:valuesl6:\x7f\0\0\x01\0\0e"s,
          "6:valuesl6:\0\0\0\0\x01\x01"
          "e"s,
          "6:valuesl6:\xe0\0\0\x01\0\x01"
          "e"s,
          "1:alllllllllllleeeeeeeeeeee"s})
        BOOST_CHECK_THROW(decodeDhtReply(response(tx, 'N', field)), ProtocolError);

    std::string many, contacts;
    for (unsigned i = 0; i < 65; ++i)
    {
        many += "6:" + v4;
        contacts += std::string(20, 'N') + v4;
    }
    BOOST_CHECK_THROW(decodeDhtReply(response(tx, 'N', "6:valuesl" + many + "e")), ProtocolError);
    BOOST_CHECK_THROW(decodeDhtReply(response(tx, 'N', "5:nodes1690:" + contacts)), ProtocolError);
    for (const auto& malformed :
         {""s, "de"s, response(tx) + "x", response(""), response(std::string(33, 'x')),
          response(tx, 'N', "1:x4096:" + std::string(4096, 'x')), "d1:rd2:id1:xe1:t1:x1:y1:re"s,
          "d1:eli203ee1:t1:x1:y1:ee"s, "d1:eli203e3:bade1:t1:x1:t1:y1:y1:ee"s,
          "d1:eli203e3:bade1:rde1:t1:x1:y1:ee"s, "d1:eli9999999999e3:bade1:t1:x1:y1:ee"s})
        BOOST_CHECK_THROW(decodeDhtReply(malformed), ProtocolError);
}

namespace
{
    struct Datagram
    {
            Udp::endpoint sender_;
            std::string transaction_;
            std::string packet_;
    };

    auto readQuery(Udp::socket& server) -> co::promise<Datagram>
    {
        Datagram d;
        std::array<char, 1025> buffer;
        const auto count =
            co_await server.async_receive_from(asio::buffer(buffer), d.sender_, co::use_op);
        BOOST_REQUIRE_LE(count, 1024U);
        d.packet_.assign(buffer.data(), count);
        constexpr std::string_view marker = "2:roi1e1:t4:";
        const auto at = d.packet_.rfind(marker);
        BOOST_REQUIRE_NE(at, std::string::npos);
        d.transaction_ = d.packet_.substr(at + marker.size(), 4);
        BOOST_CHECK(d.packet_.ends_with("1:y1:qe"));
        co_return d;
    }

    auto send(Udp::socket& server, const Datagram& query, std::string packet) -> co::promise<void>
    {
        const auto n =
            co_await server.async_send_to(asio::buffer(packet), query.sender_, co::use_op);
        BOOST_CHECK_EQUAL(n, packet.size());
    }

    auto expectFailure(co::promise<DhtReply>& op, boost::system::error_code code)
        -> co::promise<void>
    {
        try
        {
            co_await op;
            BOOST_FAIL("DHT query succeeded unexpectedly");
        }
        catch (const boost::system::system_error& e)
        {
            BOOST_CHECK_EQUAL(e.code(), code);
        }
    }

    auto concurrent() -> co::task<void>
    {
        const auto ex = co::this_thread::get_executor();
        Udp::socket a(ex, {loop4, 0}), b(ex, {loop6, a.local_endpoint().port()}),
            wrong(ex, {loop4, 0});
        DhtRpc client{
            {id('4'), {loop4, 0}},
            {id('6'), {loop6, 0}}
        };
        const auto v4 = client.localEndpoint(Udp::v4()), v6 = client.localEndpoint(Udp::v6());
        auto first = client.query(a.local_endpoint(), {DhtMethod::ping}, 3s, id('A'));
        auto second =
            client.query(a.local_endpoint(), {DhtMethod::find_node, id('T')}, 3s, id('A'));
        auto third = client.query(b.local_endpoint(), {DhtMethod::ping}, 3s, id('B'));
        auto x = co_await readQuery(a);
        auto y = co_await readQuery(a);
        auto z = co_await readQuery(b);
        if (y.packet_.contains("4:ping"))
            std::swap(x, y);
        BOOST_CHECK(x.sender_ == v4 && y.sender_ == v4 && z.sender_ == v6);
        BOOST_CHECK(x.packet_.contains(std::string(20, '4')) &&
                    z.packet_.contains(std::string(20, '6')));
        BOOST_CHECK(x.transaction_ != y.transaction_ && y.transaction_ != z.transaction_);

        // Same port and transaction but a different source address.
        co_await send(b, z, response(x.transaction_, 'A'));
        co_await send(b, z, response(z.transaction_, 'B'));
        co_await send(wrong, x, response(x.transaction_, 'A'));
        co_await send(a, x, response("wrong", 'A'));
        co_await send(a, x, response(x.transaction_, 'Z'));
        co_await send(a, x, response(x.transaction_, 'A', "5:nodes0:"));
        co_await send(a, x, x.packet_);
        co_await send(a, x, response(x.transaction_, 'A') + "trailing");
        co_await send(a, x, std::string(8192, 'x'));
        co_await send(a, y, response(y.transaction_, 'A'));
        co_await send(a, y, response(y.transaction_, 'A', "5:nodes0:"));
        co_await send(a, y, response(y.transaction_, 'A', "5:nodes0:"));
        const auto r3 = co_await third;
        const auto r2 = co_await second;
        BOOST_CHECK(r3.id_ == id('B') && r2.has_nodes_);
        BOOST_CHECK(!first.ready());
        co_await send(a, x, response(x.transaction_, 'A'));
        const auto r1 = co_await first;
        BOOST_CHECK(r1.id_ == id('A'));
        BOOST_CHECK_EQUAL(a.available(), 0U);

        auto error = client.query(a.local_endpoint(), {DhtMethod::get_peers, id('H')}, 3s, id('A'));
        auto req = co_await readQuery(a);
        BOOST_CHECK(req.sender_ == v4);
        co_await send(a, req, "d1:eli203e3:bade1:t4:" + req.transaction_ + "1:y1:ee");
        const auto failed = co_await error;
        BOOST_REQUIRE(failed.error_);
        BOOST_CHECK_EQUAL(failed.error_->code_, 203);
        BOOST_CHECK_EQUAL(failed.error_->message_, "bad");
        co_await client.shutdown();
        co_await client.shutdown();
        Udp::socket reuse4(ex, v4), reuse6(ex, v6);
        auto closed = client.query(a.local_endpoint(), {DhtMethod::ping}, 1s);
        co_await expectFailure(closed, asio::error::operation_aborted);
    }

    auto lifetime() -> co::task<void>
    {
        const auto ex = co::this_thread::get_executor();
        Udp::socket server(ex, {loop4, 0}), other(ex, {loop6, 0});
        const auto remote = server.local_endpoint();
        DhtRpc client{
            {id('4'), {loop4, 0}},
            {id('6'), {loop6, 0}}
        };
        auto expired = client.query(remote, {DhtMethod::ping}, 0ms);
        co_await expectFailure(expired, asio::error::timed_out);
        BOOST_CHECK_EQUAL(server.available(), 0U);
        auto cancel = client.query(remote, {DhtMethod::ping}, 3s);
        auto keep = client.query(remote, {DhtMethod::find_node, id('T')}, 3s);
        auto old = co_await readQuery(server);
        auto next = co_await readQuery(server);
        if (next.packet_.contains("4:ping"))
            std::swap(old, next);
        cancel.cancel();
        co_await expectFailure(cancel, asio::error::operation_aborted);
        co_await send(server, old, response(old.transaction_));
        co_await send(server, next, response(next.transaction_, 'N', "5:nodes0:"));
        const auto kept = co_await keep;
        BOOST_CHECK(kept.has_nodes_);

        auto timeout = client.query(remote, {DhtMethod::ping}, 150ms);
        auto stale = co_await readQuery(server);
        asio::steady_timer delay(ex);
        // Bad packets keep arriving more frequently than the timeout.
        for (unsigned i = 0; i < 30 && !timeout.ready(); ++i)
        {
            co_await send(server, stale, response(stale.transaction_) + "!");
            delay.expires_after(20ms);
            co_await delay.async_wait(co::use_op);
        }
        BOOST_CHECK(timeout.ready());
        co_await expectFailure(timeout, asio::error::timed_out);
        auto fresh = client.query(remote, {DhtMethod::ping}, 3s);
        auto req = co_await readQuery(server);
        BOOST_CHECK(req.sender_ == stale.sender_ && req.transaction_ != stale.transaction_);
        co_await send(server, stale, response(stale.transaction_, 'L'));
        co_await send(server, req, response(req.transaction_, 'R'));
        const auto current = co_await fresh;
        BOOST_CHECK(current.id_ == id('R'));

        std::vector<co::promise<DhtReply>> batch;
        for (unsigned i = 0; i < 32; ++i)
            batch.push_back(
                client.query(i % 2 ? remote : other.local_endpoint(), {DhtMethod::ping}, 5s));
        try
        {
            co_await client.query(remote, {DhtMethod::ping}, 5s);
            BOOST_FAIL("Accepted 33 outstanding queries");
        }
        catch (const std::length_error&)
        {
        }
        batch.back().cancel();
        co_await expectFailure(batch.back(), asio::error::operation_aborted);
        batch.back() = client.query(remote, {DhtMethod::ping}, 5s);
        auto closing = client.shutdown();
        auto concurrentClose = client.shutdown();
        co_await closing;
        co_await concurrentClose;
        for (auto& op : batch)
        {
            BOOST_CHECK(op.ready());
            co_await expectFailure(op, asio::error::operation_aborted);
        }
        // Destruction before a send has completed must leave the coroutine state alive.
        std::optional<DhtRpc> temporary;
        temporary.emplace(std::initializer_list<DhtNode>{
            {id('L'), {loop4, 0}}
        });
        auto outstanding = temporary->query(remote, {DhtMethod::ping}, 3s);
        temporary.reset();
        co_await expectFailure(outstanding, asio::error::operation_aborted);
    }

    auto reference(Udp::endpoint remote) -> co::task<void>
    {
        const auto local = remote.address();
        DhtRpc client{
            {id('L'), {local, 0}}
        };
        const auto here = client.localEndpoint(remote.protocol());
        Tcp::acceptor listener(co::this_thread::get_executor(), {local, 0});
        if (listener.local_endpoint().port() == here.port())
        {
            Tcp::acceptor another(co::this_thread::get_executor(), {local, 0});
            listener = std::move(another);
        }
        const auto tcp = listener.local_endpoint();
        const auto hash = id('X');
        const auto ping = co_await client.query(remote, {DhtMethod::ping}, 4s);
        BOOST_REQUIRE(!ping.error_);
        const auto find =
            co_await client.query(remote, {DhtMethod::find_node, id('Z')}, 4s, ping.id_);
        BOOST_REQUIRE(!find.error_ && find.has_nodes_);
        const DhtQuery get{DhtMethod::get_peers, hash};
        const auto first = co_await client.query(remote, get, 4s, ping.id_);
        BOOST_REQUIRE(!first.error_ && !first.token_.empty() && first.peers_.empty());
        const DhtQuery announce{DhtMethod::announce_peer, hash, tcp.port(), first.token_};
        const auto ack = co_await client.query(remote, announce, 4s, ping.id_);
        BOOST_REQUIRE(!ack.error_);
        const auto last = co_await client.query(remote, get, 4s, ping.id_);
        BOOST_REQUIRE(!last.error_);
        BOOST_CHECK(std::ranges::find(last.peers_, tcp) != last.peers_.end());
        BOOST_CHECK(std::ranges::find(last.peers_, Tcp::endpoint(local, here.port())) ==
                    last.peers_.end());
        BOOST_CHECK(client.localEndpoint(remote.protocol()) == here);
        std::cout << "DHT " << local << " udp=" << here.port() << " tcp=" << tcp.port()
                  << " nodes=" << last.nodes_.size() << " peers=" << last.peers_.size()
                  << std::endl;
        co_await client.shutdown();
    }
} // namespace

BOOST_AUTO_TEST_CASE(dualStack) { co::run(concurrent()); }
BOOST_AUTO_TEST_CASE(cancellationAndLimits) { co::run(lifetime()); }

BOOST_AUTO_TEST_CASE(aria2Peer)
{
    const auto& suite = boost::unit_test::framework::master_test_suite();
    if (suite.argc == 1)
        return;
    BOOST_REQUIRE_EQUAL(suite.argc, 3);
    const auto addr = asio::ip::make_address(suite.argv[1]);
    BOOST_REQUIRE(addr.is_loopback());
    co::run(reference({addr, static_cast<std::uint16_t>(std::stoul(suite.argv[2]))}));
}
