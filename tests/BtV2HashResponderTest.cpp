#define BOOST_TEST_MODULE Aria2NextBtV2HashResponderTests
#include "core/BlockingPool.hpp"
#include "protocol/bt/BtSession.hpp"
#include "protocol/bt/native/PeerWire.hpp"
#include "protocol/bt/native/V2HashResponder.hpp"
#include "protocol/bt/native/V2Payload.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/asio/ip/tcp.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/test/unit_test.hpp>

namespace
{
    using namespace aria2_next::bt::native;
    using aria2_next::bt::File;
    using aria2_next::core::BlockingPool;
    using aria2_next::net::CobaltTcpSocket;
    using aria2_next::net::wrapTcpSocket;
    namespace co = boost::cobalt;
    using boost::asio::ip::tcp;

    auto parse(std::string_view data) -> V2Payload
    {
        return V2Payload(std::as_bytes(std::span(data)));
    }
} // namespace

BOOST_AUTO_TEST_CASE(singleLeafAndSlotBinding)
{
    using namespace std::string_literals;
    const auto payload = parse("d4:infod9:file treed1:xd0:d6:lengthi3e11:pieces root32:"
                               "\xba\x78\x16\xbf\x8f\x01\xcf\xea\x41\x41\x40\xde\x5d\xae\x22\x23"
                               "\xb0\x03\x61\xa3\x96\x17\x7a\x9c\xb4\x10\xff\x61\xf2\x00\x15\xad"
                               "eee12:meta versioni2e4:name1:x12:piece lengthi65536eee"s);
    const auto data = std::as_bytes(std::span("abc", 3));
    std::array<V2Hash, 2> nodes{};
    BOOST_REQUIRE(payload.checkPiece(0, data, nodes) == V2Payload::Check::valid);
    BOOST_CHECK(nodes[1] == payload.files()[0].root_);
    BOOST_CHECK(payload.pieceLayer(0)[0] == nodes[1]);
    BOOST_CHECK_THROW((void)payload.checkPiece(0, data, std::span(nodes).first(1)), ProtocolError);
    std::array<File, 1> files{
        File{0, "renamed", 3, 0, true}
    };
    BOOST_CHECK_NO_THROW(V2HashSource(payload, ".", files, true));
    files[0].slot_ = 2;
    BOOST_CHECK_THROW(V2HashSource(payload, ".", files, true), ProtocolError);
    files[0].slot_ = 0;
    files[0].length_ = 1;
    BOOST_CHECK_THROW(V2HashSource(payload, ".", files, true), ProtocolError);
    BOOST_CHECK_THROW(V2HashSource(payload, ".", {}, true), ProtocolError);
}

BOOST_AUTO_TEST_CASE(paddingAtPieceLayer)
{
    std::array<V2Hash, 3> leaves{};
    std::array<V2Hash, 4> parents{};
    V2Payload::buildParents(leaves, 2, parents);
    BOOST_CHECK(parents[0] != V2Hash{});
    BOOST_CHECK(parents[2] != parents[3]);
    const HashRequest req{parents[1], 2, 2, 2, 1};
    const std::array proof{leaves[2], parents[0], parents[2]};
    BOOST_CHECK(verifyHashProof(req, {parents[1], 4, 0}, std::as_bytes(std::span(proof))));
    BOOST_CHECK_THROW(V2Payload::buildParents(leaves, 2, std::span(parents).first(3)),
                      ProtocolError);
}

namespace
{
    auto serve(const V2Payload& payload, const V2HashSource& source, std::uint16_t port,
               std::string_view available, bool cancel) -> co::task<void>
    {
        const auto ex = co::this_thread::get_executor();
        BlockingPool pool(1);
        tcp::acceptor listener(ex, {boost::asio::ip::address_v4::loopback(), port});
        CobaltTcpSocket socket(ex);
        co_await listener.async_accept(socket, co::use_op);
        PeerWire wire(wrapTcpSocket(std::move(socket)));
        const V2Identity id{payload.infoHash(), payload.v1Hash()};
        PeerId local;
        local.fill(std::byte{0x35});
        const auto remote = co_await wire.readHandshake();
        co_await wire.acceptV2(id, local, remote, true);
        BOOST_REQUIRE(wire.isV2());
        V2HashResponder responder(source, pool,
                                  [&](std::uint32_t index) { return available.at(index) == '1'; });
        bool stopping = false;
        // The independent client requests hashes before expressing interest.
        for (;;)
        {
            const auto msg = co_await wire.readMessage();
            if (msg.id_ == MessageId::not_interested)
                break;
            BOOST_REQUIRE(msg.id_ == MessageId::hash_request);
            const auto request = decodeHashRequest(msg);
            if (cancel)
            {
                auto pending = responder.answer(wire, request, stopping);
                BOOST_CHECK_THROW(co_await responder.answer(wire, request, stopping),
                                  std::logic_error);
                stopping = true;
                wire.cancel();
                co_await pending;
                co_return;
            }
            try
            {
                co_await responder.answer(wire, request, stopping);
            }
            catch (const ProtocolError& error)
            {
                std::cout << "disk error " << error.what() << std::endl;
            }
        }
    }
} // namespace

BOOST_AUTO_TEST_CASE(fixture)
{
    const auto& suite = boost::unit_test::framework::master_test_suite();
    if (suite.argc == 1)
        return;
    BOOST_REQUIRE_EQUAL(suite.argc, 5);
    std::ifstream in("fixture.torrent", std::ios::binary);
    BOOST_REQUIRE(in);
    const auto payload = parse(std::string(std::istreambuf_iterator<char>(in), {}));
    const std::string_view selected(suite.argv[2]), available(suite.argv[3]), mode(suite.argv[4]);
    BOOST_REQUIRE_EQUAL(payload.files().size(), selected.size());
    BOOST_REQUIRE_EQUAL(payload.pieceCount(), available.size());
    std::vector<File> files;
    for (const auto& member : payload.files())
    {
        const auto path = "local-" + std::to_string(files.size()) + ".bin";
        files.push_back({static_cast<int>(member.slot_), path,
                         static_cast<std::int64_t>(member.length_), 0,
                         selected[files.size()] == '1'});
    }
    V2HashSource source(payload, ".", files, mode != "growing");
    co::run(serve(payload, source, static_cast<std::uint16_t>(std::stoul(suite.argv[1])), available,
                  mode == "cancel"));
}
