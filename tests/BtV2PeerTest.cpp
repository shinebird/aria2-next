#define BOOST_TEST_MODULE Aria2NextBtV2PeerTests
#include "core/BlockingPool.hpp"
#include "protocol/bt/native/PeerWire.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include <boost/asio/ip/tcp.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/system_error.hpp>
#include <boost/test/unit_test.hpp>

namespace
{
    using namespace aria2_next::bt::native;
    namespace co = boost::cobalt;
    namespace asio = boost::asio;
    using aria2_next::core::BlockingPool;
    using aria2_next::net::CobaltTcpSocket;
    using aria2_next::net::wrapTcpSocket;

    void decode(const std::string& hex, std::span<std::byte> bytes)
    {
        BOOST_REQUIRE_EQUAL(hex.size(), 2 * bytes.size());
        for (std::size_t i = 0; i < bytes.size(); ++i)
            bytes[i] = static_cast<std::byte>(std::stoul(hex.substr(2 * i, 2), nullptr, 16));
    }
} // namespace

BOOST_AUTO_TEST_CASE(identities)
{
    V2Identity id{};
    id.hash_.fill(std::byte{3});
    PeerId a{}, b{};
    b[3] = std::byte{1};
    const auto first = id.initiate(a, V2Mode::direct);
    BOOST_CHECK(!first.offersV2() && first.supportsExtensions());
    const auto direct = id.accept(b, first, false);
    BOOST_CHECK(id.confirm(a, V2Mode::direct, direct));
    BOOST_CHECK_THROW((void)id.initiate(a, V2Mode::offer_upgrade), ProtocolError);
    BOOST_CHECK_THROW((void)id.accept(a, first, true), ProtocolError);
    BOOST_CHECK_THROW((void)id.confirm(b, V2Mode::direct, direct), ProtocolError);
    auto other = direct;
    other.info_hash_[19] ^= std::byte{1};
    BOOST_CHECK_THROW((void)id.confirm(a, V2Mode::direct, other), ProtocolError);
    BOOST_CHECK_THROW((void)id.accept(a, other, true), ProtocolError);
    id.v1_.emplace().fill(std::byte{2});
    const auto offer = id.initiate(a, V2Mode::offer_upgrade);
    BOOST_CHECK(offer.offersV2() && offer.info_hash_ == *id.v1_);
    const auto declined = id.accept(b, offer, false);
    BOOST_CHECK(!id.confirm(a, V2Mode::offer_upgrade, declined));
    BOOST_CHECK_THROW((void)id.confirm(a, V2Mode::direct, declined), ProtocolError);
    BOOST_CHECK_THROW((void)id.confirm(a, V2Mode::offer_upgrade, other), ProtocolError);
    const auto accepted = id.accept(b, offer, true);
    BOOST_CHECK(id.confirm(a, V2Mode::offer_upgrade, accepted));
    const Handshake plain{{}, *id.v1_, a};
    BOOST_CHECK(id.accept(b, plain, true).info_hash_ == *id.v1_);
    id.v1_ = id.prefix();
    BOOST_CHECK_THROW((void)id.initiate(a, V2Mode::direct), ProtocolError);
}

BOOST_AUTO_TEST_CASE(hashRangesAndFraming)
{
    const auto max = std::numeric_limits<std::uint32_t>::max();
    const HashRequest invalid[] = {
        {{},  0,       0,    0,   0},
        {{},  0,       0,    1,   0},
        {{},  0,       0,    3,   0},
        {{},  0,       1,    2,   0},
        {{},  0,       0, 2048,   0},
        {{},  2,       0, 1024,   0},
        {{},  0, max - 1,    2,   0},
        {{},  0,       0,    2, max},
        {{}, 30,       0,    2,   0},
        {{}, 29,       0,    4,   0},
        {{}, 29,       0,    2,   1}
    };
    for (const auto& r : invalid)
    {
        BOOST_CHECK(!r.valid());
        BOOST_CHECK_THROW((void)r.responseCount(), ProtocolError);
        BOOST_CHECK_THROW((void)encodeHashHeader(MessageId::hash_request, r), ProtocolError);
        BOOST_CHECK_THROW((void)encodeHashHeader(MessageId::hashes, r), ProtocolError);
    }
    const HashRequest large{{}, 0, 0, 1024, 9};
    BOOST_CHECK(large.responseCount() == 1024);
    BOOST_CHECK_THROW((void)encodeHashHeader(MessageId::hash_request, large), ProtocolError);
    const HashRequest last{{}, 0, (1U << 30) - 512, 512, 29};
    BOOST_CHECK(last.responseCount() == 533);
    const auto header = encodeHashHeader(MessageId::hash_request, last);
    for (std::size_t n = 0; n < header.size(); ++n)
        BOOST_CHECK(std::get<std::size_t>(decodeMessage(std::span(header).first(n), true)) > n);
    BOOST_CHECK(decodeHashRequest(std::get<MessageView>(decodeMessage(header, true))) == last);
    const auto reject = encodeRequest(MessageId::reject, {1, 0, 7});
    BOOST_CHECK_THROW(decodeMessage(reject), ProtocolError);
    for (auto type : {MessageId::hash_request, MessageId::hashes, MessageId::hash_reject})
    {
        auto frame = encodeHashHeader(type, last);
        BOOST_CHECK_THROW(decodeMessage(frame), ProtocolError);
        frame[3] ^= std::byte{1};
        BOOST_CHECK_THROW(decodeMessage(frame, true), ProtocolError);
    }
}

BOOST_AUTO_TEST_CASE(trustedPosition)
{
    V2Hash digest;
    decode("f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b", digest);
    const HashRequest request{{}, 0, 6, 2, 0};
    const HashAnchor anchor{digest, 1, 3};
    std::array<std::byte, 64> data{};
    BOOST_CHECK(verifyHashProof(request, anchor, data));
    BOOST_CHECK(!verifyHashProof(request, {digest, 1, 0}, data));
    BOOST_CHECK(!verifyHashProof(request, {digest, 2, 3}, data));
    BOOST_CHECK(!verifyHashProof(request, anchor, std::span(data).first(63)));
    data[0] = std::byte{1};
    BOOST_CHECK(!verifyHashProof(request, anchor, data));
}

namespace
{
    // The reference backend may send its extension handshake and unchoke at any time.
    auto next(PeerWire& wire, MessageId expected) -> co::promise<MessageView>
    {
        for (;;)
        {
            auto msg = co_await wire.readMessage();
            if (msg.id_ == expected)
                co_return msg;
            if (!msg.keepAlive() && msg.id_ != MessageId::extended && msg.id_ != MessageId::unchoke)
                throw ProtocolError("Unexpected fixture message");
        }
    }

    auto probe(std::uint16_t port, V2Identity id, V2Hash root, V2Hash lastPiece,
               std::string_view mode) -> co::task<void>
    {
        BlockingPool pool(1);
        CobaltTcpSocket socket(co::this_thread::get_executor());
        co_await socket.async_connect(
            asio::ip::tcp::endpoint(asio::ip::address_v4::loopback(), port), co::use_op);
        PeerWire wire(wrapTcpSocket(std::move(socket)));
        PeerId local;
        local.fill(std::byte{0x31});
        const auto how = mode == "upgrade" ? V2Mode::offer_upgrade : V2Mode::direct;
        co_await wire.initiateV2(id, local, how);
        BOOST_REQUIRE(wire.isV2());
        const auto bits = co_await next(wire, MessageId::bitfield);
        BOOST_REQUIRE(bits.payload_.size() == 1 && bits.payload_.front() == std::byte{0xff});
        const HashAnchor file{root, 5, 0};
        const HashRequest pieces{root, 2, 6, 2, 2};
        if (mode == "unsolicited")
        {
            BOOST_CHECK_THROW(co_await wire.readMessage(), ProtocolError);
            co_return;
        }
        co_await wire.writeHashRequest(pieces, file, pool);
        BOOST_CHECK_THROW(co_await wire.writeHashRequest(pieces, file, pool), ProtocolError);
        if (mode == "cancel")
        {
            auto read = wire.readMessage();
            wire.cancel();
            BOOST_CHECK_THROW(co_await read, boost::system::system_error);
            co_return;
        }
        if (mode == "invalid")
        {
            BOOST_CHECK_THROW(co_await wire.readMessage(), ProtocolError);
            co_return;
        }
        const auto reply = co_await next(wire, MessageId::hashes);
        BOOST_CHECK(decodeHashRequest(reply) == pieces);
        if (mode == "duplicate")
        {
            BOOST_CHECK_THROW(co_await wire.readMessage(), ProtocolError);
            co_return;
        }

        const HashRequest blocks{root, 0, 12, 4, 4};
        co_await wire.writeHashRequest(blocks, file, pool);
        BOOST_CHECK(decodeHashRequest(co_await next(wire, MessageId::hashes)) == blocks);
        const HashRequest tail{root, 0, 28, 4, 1};
        co_await wire.writeHashRequest(tail, {lastPiece, 2, 7}, pool);
        BOOST_CHECK(decodeHashRequest(co_await next(wire, MessageId::hashes)) == tail);
        auto unknown = pieces;
        unknown.root_[0] ^= std::byte{1};
        co_await wire.writeHashRequest(unknown, {unknown.root_, 5, 0}, pool);
        BOOST_CHECK(decodeHashRequest(co_await next(wire, MessageId::hash_reject)) == unknown);
        co_await wire.writeHashRequest(pieces, file, pool);
        co_await next(wire, MessageId::hashes);
        co_await wire.writeControl(MessageId::interested);
        co_await next(wire, MessageId::unchoke);
        const BlockRequest request{7, 3 * block_size, 7};
        co_await wire.writeRequest(request);
        const auto data = (co_await next(wire, MessageId::piece)).pieceData(request);
        BOOST_CHECK(std::string_view(reinterpret_cast<const char*>(data.data()), data.size()) ==
                    "the-end");
    }
} // namespace

BOOST_AUTO_TEST_CASE(fixture)
{
    const auto& suite = boost::unit_test::framework::master_test_suite();
    if (suite.argc == 1)
        return;
    BOOST_REQUIRE_EQUAL(suite.argc, 7);
    V2Identity identity{};
    V2Hash root, last;
    decode(suite.argv[2], identity.hash_);
    if (std::string_view(suite.argv[3]) != "-")
        decode(suite.argv[3], identity.v1_.emplace());
    decode(suite.argv[4], root);
    decode(suite.argv[5], last);
    co::run(probe(static_cast<std::uint16_t>(std::stoul(suite.argv[1])), identity, root, last,
                  suite.argv[6]));
}
