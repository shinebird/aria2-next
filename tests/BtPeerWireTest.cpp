#define BOOST_TEST_MODULE Aria2NextBtPeerWireTests
#include "protocol/bt/native/PeerWire.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/asio/buffer.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/write.hpp>
#include <boost/cobalt/join.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/system_error.hpp>
#include <boost/test/unit_test.hpp>

namespace
{
    namespace co = boost::cobalt;
    namespace asio = boost::asio;
    using aria2_next::net::CobaltTcpSocket;
    using aria2_next::net::wrapTcpSocket;
    using asio::ip::tcp;
    using namespace aria2_next::bt::native;

    using Bytes = std::vector<std::byte>;
    using View = std::span<const std::byte>;

    auto raw(std::initializer_list<unsigned char> bytes) -> Bytes
    {
        const auto view = std::as_bytes(std::span(bytes));
        return {view.begin(), view.end()};
    }

    auto hello(std::byte id) -> Handshake
    {
        Handshake h;
        h.info_hash_.fill(std::byte{0xab});
        h.peer_id_.fill(id);
        return h;
    }

    // Independent wire image. The raw peer never uses the production codec.
    auto rawHello(std::byte id) -> Bytes
    {
        constexpr std::string_view protocol = "BitTorrent protocol";
        auto bytes = raw({19});
        bytes.append_range(std::as_bytes(std::span(protocol)));
        bytes.resize(28);
        bytes.resize(48, std::byte{0xab});
        bytes.resize(68, id);
        return bytes;
    }

    constexpr auto clientId = std::byte{0x21};
    constexpr auto seedId = std::byte{0xff};
} // namespace

BOOST_AUTO_TEST_CASE(handshakeAndIdentity)
{
    auto local = hello(clientId);
    auto remote = hello(seedId);
    remote.reserved_[5] = std::byte{0x10};
    auto wire = encodeHandshake(remote);
    auto expected = rawHello(seedId);
    expected[25] = std::byte{0x10};
    BOOST_CHECK(std::ranges::equal(wire, expected));
    const auto decoded = decodeHandshake(wire);
    BOOST_CHECK(decoded.reserved_ == remote.reserved_);
    validateHandshake(decoded, local.info_hash_, local.peer_id_);
    BOOST_CHECK_THROW(validateHandshake(decoded, local.info_hash_, remote.peer_id_), ProtocolError);
    local.info_hash_[0] = std::byte{};
    BOOST_CHECK_THROW(validateHandshake(decoded, local.info_hash_, local.peer_id_), ProtocolError);
    wire[0] = std::byte{18};
    BOOST_CHECK_THROW(decodeHandshake(wire), ProtocolError);
    wire[0] = std::byte{19};
    wire[10] = std::byte{};
    BOOST_CHECK_THROW(decodeHandshake(wire), ProtocolError);
}

namespace
{
    auto octets(std::string_view bytes) -> View { return std::as_bytes(std::span(bytes)); }

    auto extended(std::uint8_t id, std::string_view body) -> Bytes
    {
        const auto length = body.size() + 2;
        auto packet = raw({0, 0, static_cast<unsigned char>(length >> 8),
                           static_cast<unsigned char>(length), 20, id});
        packet.append_range(octets(body));
        return packet;
    }
} // namespace

BOOST_AUTO_TEST_CASE(extensionFraming)
{
    auto h = hello(seedId);
    h.reserved_[5] = std::byte{0x81};
    BOOST_CHECK(!h.supportsExtensions());
    h.enableExtensions();
    BOOST_CHECK(h.supportsExtensions());
    BOOST_CHECK(h.reserved_[5] == std::byte{0x91});

    const auto packet = extended(0, "d1:mdee");
    for (std::size_t i = 0; i < packet.size(); ++i)
    {
        const auto parsed = decodeMessage(View(packet).first(i));
        BOOST_REQUIRE(std::holds_alternative<std::size_t>(parsed));
        BOOST_CHECK_GT(std::get<std::size_t>(parsed), i);
    }
    const auto handshake = std::get<MessageView>(decodeMessage(packet)).extension();
    BOOST_CHECK(handshake.id_ == 0);
    BOOST_CHECK(handshake.body_.data() == packet.data() + 6);
    BOOST_CHECK(std::ranges::equal(handshake.body_, octets("d1:mdee")));

    const auto full = extended(255, std::string(32768, 'x'));
    BOOST_CHECK(
        std::ranges::equal(encodeExtensionHeader(255, max_extension_bytes), View(full).first(6)));
    const auto data = std::get<MessageView>(decodeMessage(full)).extension();
    BOOST_CHECK(data.id_ == 255 && data.body_.size() == max_extension_bytes);
    BOOST_CHECK_THROW(encodeExtensionHeader(0, max_extension_bytes + 1), ProtocolError);
    BOOST_CHECK_THROW(decodeMessage(raw({0, 0, 128, 3, 20})), ProtocolError);
    BOOST_CHECK_THROW(decodeMessage(raw({0, 0, 0, 1, 20})), ProtocolError);
    BOOST_CHECK_THROW(encodeControl(MessageId::extended), ProtocolError);
    BOOST_CHECK_THROW((void)MessageView{}.extension(), ProtocolError);
}

BOOST_AUTO_TEST_CASE(pexMappingAndPortAreIndependentOfMetadata)
{
    PeerExtensions a{1};
    a.local_pex_ = 2;
    const auto update = [&](std::string_view body) { return a.receive({0, octets(body)}); };
    BOOST_CHECK(update("d1:md11:ut_metadatai9e6:ut_pexi8ee1:pi6881ee"));
    BOOST_CHECK(a.receive({2, {}}) && !a.receive({8, {}}));
    BOOST_CHECK(update("d1:md6:ut_pexi12eee"));
    BOOST_CHECK(a.remote_pex_ == 12 && a.remote_metadata_ == 9 && a.listen_port_ == 6881);
    for (const auto* bad : {"d1:md6:ut_pexi9ee1:pi1ee", "d1:md6:ut_pexi-1eee",
                            "d1:md6:ut_pexi256eee", "d1:md6:ut_pexi2e6:ut_pexi3eee",
                            "d1:md6:ut_pexi4ee1:pi65536ee", "d1:pi1e1:pi2ee", "d1:pi-1ee"})
    {
        BOOST_CHECK_THROW((void)update(bad), ProtocolError);
        BOOST_CHECK(a.remote_pex_ == 12 && a.remote_metadata_ == 9 && a.listen_port_ == 6881);
    }
    BOOST_CHECK(update("d1:md11:ut_metadatai12e6:ut_pexi9eee"));
    BOOST_CHECK(a.remote_pex_ == 9 && a.remote_metadata_ == 12);
    BOOST_CHECK(update("d1:md6:ut_pexi0ee1:pi0ee"));
    BOOST_CHECK(!a.remote_pex_ && !a.listen_port_ && a.remote_metadata_ == 12);
}

BOOST_AUTO_TEST_CASE(extensionMappingIsPerPeer)
{
    PeerExtensions a{7}, b{42};
    const auto update = [](PeerExtensions& peer, std::string_view body)
    { return peer.receive({0, octets(body)}); };
    BOOST_CHECK(update(a, "d1:md11:ut_metadatai42eee"));
    BOOST_CHECK(update(b, "d1:md11:ut_metadatai255eee"));
    BOOST_CHECK(update(a, "d1:md6:ut_pexi5ee1:v4:teste"));
    BOOST_CHECK(update(a, "de"));
    BOOST_CHECK(a.remote_metadata_ == 42 && b.remote_metadata_ == 255);
    BOOST_CHECK(a.receive({7, {}}) && !a.receive({42, {}}));
    BOOST_CHECK(b.receive({42, {}}) && !b.receive({7, {}}));
    for (const auto* bad :
         {"", "le", "deX", "d1:mi1ee", "d1:mde1:mdee", "d1:md11:ut_metadatai-1eee",
          "d1:md11:ut_metadatai256eee", "d1:md11:ut_metadata1:1ee", "d1:md11:ut_metadatai1ee",
          "d1:md11:ut_metadatai0e11:ut_metadatai3eee"})
    {
        BOOST_CHECK_THROW(update(a, bad), ProtocolError);
        BOOST_CHECK(a.remote_metadata_ == 42);
    }
    BOOST_CHECK(update(a, "d1:md11:ut_metadatai0eee"));
    BOOST_CHECK(a.remote_metadata_ == 0 && b.remote_metadata_ == 255);
}

BOOST_AUTO_TEST_CASE(requestFieldsAndFragments)
{
    const BlockRequest request{0x81234567U, 16384, 8191};
    auto packet = raw({0, 0, 0, 13, 6, 0x81, 0x23, 0x45, 0x67, 0, 0, 64, 0, 0, 0, 31, 255});
    BOOST_CHECK(std::ranges::equal(encodeRequest(MessageId::request, request), packet));
    for (std::size_t n = 0; n < packet.size(); ++n)
    {
        auto partial = decodeMessage(View(packet).first(n));
        BOOST_REQUIRE(std::holds_alternative<std::size_t>(partial));
        BOOST_CHECK_GT(std::get<std::size_t>(partial), n);
    }
    auto decoded = std::get<MessageView>(decodeMessage(packet));
    BOOST_CHECK(decoded.id_ == MessageId::request);
    BOOST_CHECK(decoded.request() == request);
    packet[4] = std::byte{8};
    BOOST_CHECK(std::ranges::equal(encodeRequest(MessageId::cancel, request), packet));
    decoded = std::get<MessageView>(decodeMessage(packet));
    BOOST_CHECK(decoded.id_ == MessageId::cancel);
    BOOST_CHECK(decoded.request() == request);
    BOOST_CHECK(validRequest(request, 24575));
    BOOST_CHECK(!validRequest(request, 24574));
    BOOST_CHECK(!validRequest({0, 0, 0}, block_size));
    BOOST_CHECK(!validRequest({0, 0, block_size + 1}, 2 * block_size));
    BOOST_CHECK(!validRequest({0, 0xffffffffU, 2}, 0xffffffffU));
    BOOST_CHECK(!validRequest({0, 16, 1}, 15));
}

BOOST_AUTO_TEST_CASE(rejectMalformedFrames)
{
    const Bytes invalid[] = {raw({0xff, 0xff, 0xff, 0xff}), // over the global limit
                             raw({0, 16, 0, 2, 5}),         // bitfield over the cap
                             raw({0, 0, 0, 1, 5}),
                             raw({0, 0, 0, 1, 9}),
                             raw({0, 0, 0, 2, 0}),
                             raw({0, 0, 0, 4, 4}),
                             raw({0, 0, 0, 12, 6}),
                             raw({0, 0, 0, 14, 8}),
                             raw({0, 0, 0, 9, 7}),
                             raw({0, 0, 64, 10, 7}),
                             raw({0, 0, 0, 13, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}),
                             raw({0, 0, 0, 13, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 64, 1}),
                             raw({0, 0, 0, 13, 6, 0, 0, 0, 0, 255, 255, 255, 255, 0, 0, 0, 2})};
    for (const auto& bytes : invalid)
        BOOST_CHECK_THROW(decodeMessage(bytes), ProtocolError);
    BOOST_CHECK_THROW(encodeControl(MessageId::request), ProtocolError);
    BOOST_CHECK_THROW(encodeRequest(MessageId::piece, {1, 0, 2}), ProtocolError);
    BOOST_CHECK_THROW(encodeBitfieldHeader(max_bitfield_bytes + 1), ProtocolError);
    BOOST_CHECK_THROW(encodePieceHeader({0, 0, 4}, 3), ProtocolError);

    const auto data = raw({0, 0, 0, 10, 7, 0, 0, 0, 2, 0, 0, 0, 4, 0x80});
    const auto piece = std::get<MessageView>(decodeMessage(data));
    BOOST_CHECK(piece.pieceData({2, 4, 1}).data() == data.data() + 13);
    BOOST_CHECK_THROW((void)piece.pieceData({3, 4, 1}), ProtocolError);
    BOOST_CHECK_THROW((void)piece.pieceData({2, 3, 1}), ProtocolError);
    BOOST_CHECK_THROW((void)piece.pieceData({2, 4, 2}), ProtocolError);
    BOOST_CHECK_THROW((void)piece.request(), ProtocolError);
    BOOST_CHECK_THROW((void)piece.haveIndex(), ProtocolError);
}

namespace
{
    struct Loopback
    {
            CobaltTcpSocket client{co::this_thread::get_executor()};
            CobaltTcpSocket server{co::this_thread::get_executor()};

            auto connect() -> co::promise<void>
            {
                tcp::acceptor listener(co::this_thread::get_executor(),
                                       {asio::ip::address_v4::loopback(), 0});
                co_await client.async_connect(listener.local_endpoint(), co::use_op);
                co_await listener.async_accept(server, co::use_op);
            }
    };

    auto sendBytes(CobaltTcpSocket& socket, View bytes) -> co::promise<void>
    {
        co_await asio::async_write(socket, asio::buffer(bytes.data(), bytes.size()), co::use_op);
    }

    auto expectBytes(CobaltTcpSocket& socket, View expected) -> co::promise<void>
    {
        Bytes received(expected.size());
        co_await asio::async_read(socket, asio::buffer(received), co::use_op);
        BOOST_REQUIRE(std::ranges::equal(received, expected));
    }

    auto negotiatedExtensions() -> co::task<void>
    {
        Loopback link;
        co_await link.connect();
        PeerWire wire(wrapTcpSocket(std::move(link.client)));
        auto& seed = link.server;
        const auto local = hello(clientId);
        co_await wire.writeHandshake(local.info_hash_, local.peer_id_);
        auto ours = rawHello(clientId);
        ours[25] = std::byte{0x10};
        co_await expectBytes(seed, ours);
        BOOST_CHECK(!wire.extensionsNegotiated());
        auto reply = rawHello(seedId);
        reply[25] = std::byte{0x10};
        const auto mapping = extended(0, "d1:md11:ut_metadatai249eee");
        reply.append_range(View(mapping).first(7));
        co_await sendBytes(seed, reply);
        validateHandshake(co_await wire.readHandshake(), local.info_hash_, local.peer_id_);
        BOOST_REQUIRE(wire.extensionsNegotiated());
        BOOST_CHECK_THROW(co_await wire.startExtensions(0, 16385), ProtocolError);
        co_await wire.startExtensions(7, 16385);
        co_await expectBytes(seed, extended(0, "d1:md11:ut_metadatai7ee13:metadata_sizei16385ee"));
        BOOST_CHECK_THROW(co_await wire.writeMetadataMessage(octets("test")), ProtocolError);

        auto incoming = wire.readMessage();
        co_await sendBytes(seed, View(mapping).subspan(7));
        const auto handshake = co_await incoming;
        BOOST_CHECK(handshake.extension().id_ == 0 && wire.remoteMetadataId() == 249);
        co_await wire.writeMetadataMessage(octets("test"));
        co_await expectBytes(seed, extended(249, "test"));
        co_await wire.writeMetadataMessage(octets("header"), octets("block"));
        co_await expectBytes(seed, extended(249, "headerblock"));
        const Bytes large(block_size + 1);
        BOOST_CHECK_THROW(co_await wire.writeMetadataMessage(octets("header"), large),
                          ProtocolError);
        BOOST_CHECK_THROW(co_await wire.writeMetadataMessage(large, octets("block")),
                          ProtocolError);

        // The remote ID is for sending only. Unknown extensions do not consume the next frame.
        auto messages = extended(249, "ignored");
        messages.append_range(extended(7, "accepted"));
        messages.append_range(extended(0, "d1:md11:ut_metadatai3eee"));
        messages.append_range(extended(0, "d1:md11:ut_metadatai0eee"));
        messages.append_range(raw({0, 0, 0, 5, 4, 0, 0, 0, 9}));
        co_await sendBytes(seed, messages);
        const auto payload = (co_await wire.readMessage()).extension();
        BOOST_REQUIRE(payload.id_ == 7);
        BOOST_CHECK(std::ranges::equal(payload.body_, octets("accepted")));
        BOOST_CHECK((co_await wire.readMessage()).extension().id_ == 0);
        co_await wire.writeMetadataMessage(octets("remapped"));
        co_await expectBytes(seed, extended(3, "remapped"));
        BOOST_CHECK((co_await wire.readMessage()).extension().id_ == 0);
        BOOST_CHECK(wire.remoteMetadataId() == 0);
        BOOST_CHECK_THROW(co_await wire.writeMetadataMessage(octets("disabled")), ProtocolError);
        BOOST_CHECK_EQUAL((co_await wire.readMessage()).haveIndex(), 9U);

        co_await wire.startExtensions(255);
        co_await expectBytes(seed, extended(0, "d1:md11:ut_metadatai255eee"));
        auto update = extended(7, "old");
        update.append_range(extended(255, "new"));
        co_await sendBytes(seed, update);
        BOOST_CHECK((co_await wire.readMessage()).extension().id_ == 255);
        co_await wire.startExtensions(0);
        const auto disabled = extended(0, "d1:md11:ut_metadatai0eee");
        co_await expectBytes(seed, View(disabled).first(6));
        co_await expectBytes(seed, View(disabled).subspan(6));
        update = extended(255, "disabled");
        update.append_range(raw({0, 0, 0, 0}));
        co_await sendBytes(seed, update);
        BOOST_CHECK((co_await wire.readMessage()).keepAlive());

        BOOST_CHECK_THROW(co_await wire.startExtensions(1, 0, 1), ProtocolError);
        co_await wire.startExtensions(1, 0, 2, 6881);
        co_await expectBytes(seed, extended(0, "d1:md11:ut_metadatai1e6:ut_pexi2ee1:pi6881ee"));
        co_await wire.startExtensions(1, 0, 2, 6881, "aria2-next/0.1.0");
        co_await expectBytes(
            seed,
            extended(0, "d1:md11:ut_metadatai1e6:ut_pexi2ee1:pi6881e1:v16:aria2-next/0.1.0e"));
        BOOST_CHECK_THROW(co_await wire.writePex("de"), ProtocolError);
        auto pex = extended(0, "d1:md6:ut_pexi17ee1:pi6882ee");
        pex.append_range(extended(2, "local"));
        co_await sendBytes(seed, pex);
        BOOST_CHECK((co_await wire.readMessage()).extension().id_ == 0);
        BOOST_CHECK(wire.remotePexId() == 17 && wire.remotePort() == 6882);
        BOOST_CHECK(wire.isPex((co_await wire.readMessage()).extension()));
        co_await wire.writePex("remote");
        co_await expectBytes(seed, extended(17, "remote"));

        auto pending = wire.readMessage();
        co_await sendBytes(seed, View(mapping).first(8));
        wire.cancel();
        BOOST_CHECK_THROW(co_await pending, boost::system::system_error);
    }

    auto extensionErrors() -> co::task<void>
    {
        for (const bool supported : {false, true})
        {
            Loopback link;
            co_await link.connect();
            PeerWire wire(wrapTcpSocket(std::move(link.server)));
            auto remote = rawHello(clientId);
            if (supported)
                remote[25] = std::byte{0x10};
            co_await sendBytes(link.client, remote);
            const auto local = hello(seedId);
            validateHandshake(co_await wire.readHandshake(), local.info_hash_, local.peer_id_);
            co_await wire.writeHandshake(local.info_hash_, local.peer_id_);
            BOOST_CHECK(wire.extensionsNegotiated() == supported);
            if (supported)
                co_await wire.startExtensions();
            else
                BOOST_CHECK_THROW(co_await wire.startExtensions(), ProtocolError);
            co_await sendBytes(link.client, extended(0, supported ? "bad" : "de"));
            BOOST_CHECK_THROW(co_await wire.readMessage(), ProtocolError);
            BOOST_CHECK_THROW(co_await wire.writeKeepAlive(), boost::system::system_error);
        }
    }

    auto downloadBlock() -> co::task<void>
    {
        Loopback link;
        co_await link.connect();
        PeerWire client(wrapTcpSocket(std::move(link.client)));
        auto& seed = link.server;
        const auto local = hello(clientId);
        co_await client.writeHandshake(local);
        co_await expectBytes(seed, rawHello(clientId));

        auto reply = rawHello(seedId);
        reply.append_range(raw({0, 0, 0, 0, 0, 0, 0, 2, 5, 0xc0, 0, 0, 0, 5, 4, 0, 0, 0, 1}));
        auto pending = client.readHandshake();
        co_await sendBytes(seed, View(reply).first(15));
        co_await sendBytes(seed, View(reply).subspan(15));
        const auto remote = co_await pending;
        validateHandshake(remote, local.info_hash_, local.peer_id_);
        const auto ping = co_await client.readMessage();
        BOOST_CHECK(ping.keepAlive());
        const auto bits = co_await client.readMessage();
        BOOST_REQUIRE(bits.id_ == MessageId::bitfield);
        BOOST_REQUIRE_EQUAL(bits.payload_.size(), 1U);
        BOOST_CHECK(bits.payload_[0] == std::byte{0xc0});
        const auto have = co_await client.readMessage();
        BOOST_CHECK_EQUAL(have.haveIndex(), 1U);

        co_await client.writeControl(MessageId::interested);
        co_await expectBytes(seed, raw({0, 0, 0, 1, 2}));
        co_await sendBytes(seed, raw({0, 0, 0, 1, 1}));
        const auto ready = co_await client.readMessage();
        BOOST_REQUIRE(ready.id_ == MessageId::unchoke);

        constexpr BlockRequest request{1, 16384, block_size};
        co_await client.writeRequest(request);
        co_await expectBytes(seed, raw({0, 0, 0, 13, 6, 0, 0, 0, 1, 0, 0, 64, 0, 0, 0, 64, 0}));
        Bytes data(block_size);
        for (std::size_t i = 0; i < data.size(); ++i)
            data[i] = static_cast<std::byte>(i);
        auto piece = client.readMessage();
        co_await sendBytes(seed, raw({0, 0, 64}));
        co_await sendBytes(seed, raw({9, 7, 0, 0, 0, 1, 0, 0, 64, 0}));
        co_await sendBytes(seed, View(data).first(17));
        co_await sendBytes(seed, View(data).subspan(17));
        const auto block = co_await piece;
        BOOST_CHECK(std::ranges::equal(block.pieceData(request), data));

        co_await client.writeCancel(request);
        co_await client.writeControl(MessageId::not_interested);
        co_await expectBytes(
            seed, raw({0, 0, 0, 13, 8, 0, 0, 0, 1, 0, 0, 64, 0, 0, 0, 64, 0, 0, 0, 0, 1, 3}));
    }

    auto uploadTail() -> co::task<void>
    {
        Loopback link;
        co_await link.connect();
        PeerWire seed(wrapTcpSocket(std::move(link.server)));
        auto& client = link.client;
        const auto local = hello(seedId);
        co_await sendBytes(client, rawHello(clientId));
        const auto peer = co_await seed.readHandshake();
        validateHandshake(peer, local.info_hash_, local.peer_id_);
        co_await seed.writeHandshake(local);
        co_await expectBytes(client, rawHello(seedId));
        const auto bits = raw({0xe0});
        co_await seed.writeBitfield(bits);
        co_await seed.writeHave(2);
        co_await expectBytes(client, raw({0, 0, 0, 2, 5, 0xe0, 0, 0, 0, 5, 4, 0, 0, 0, 2}));
        co_await sendBytes(client, raw({0, 0, 0, 1, 2}));
        const auto interested = co_await seed.readMessage();
        BOOST_REQUIRE(interested.id_ == MessageId::interested);
        co_await seed.writeControl(MessageId::unchoke);
        co_await expectBytes(client, raw({0, 0, 0, 1, 1}));

        co_await sendBytes(client, raw({0, 0, 0, 13, 6, 0, 0, 0, 2, 0, 0, 64, 0, 0, 0, 0, 3}));
        const auto frame = co_await seed.readMessage();
        BOOST_REQUIRE(frame.id_ == MessageId::request);
        const auto request = frame.request();
        BOOST_REQUIRE_EQUAL(request.piece_, 2U);
        BOOST_REQUIRE(validRequest(request, 16387));
        const auto tail = raw({0x80, 0, 0xff});
        co_await seed.writePiece(request, tail);
        co_await seed.writeControl(MessageId::choke);
        co_await expectBytes(
            client, raw({0, 0, 0, 12, 7, 0, 0, 0, 2, 0, 0, 64, 0, 0x80, 0, 0xff, 0, 0, 0, 1, 0}));
    }

    auto fullDuplex() -> co::task<void>
    {
        Loopback link;
        co_await link.connect();
        PeerWire first(wrapTcpSocket(std::move(link.client)));
        PeerWire second(wrapTcpSocket(std::move(link.server)));

        // Keep a read outstanding on both ends, then write on both connections.
        auto read1 = first.readMessage();
        auto read2 = second.readMessage();
        BOOST_CHECK_THROW(co_await first.readMessage(), std::logic_error);
        auto write1 = first.writeKeepAlive();
        const Bytes bits(max_bitfield_bytes, std::byte{0xa5});
        auto write2 = second.writeBitfield(bits);
        BOOST_CHECK_THROW(co_await second.writeControl(MessageId::choke), std::logic_error);
        co_await co::join(std::move(write1), std::move(write2));
        const auto bitfield = co_await read1;
        const auto ping = co_await read2;
        BOOST_REQUIRE(bitfield.id_ == MessageId::bitfield);
        BOOST_CHECK(std::ranges::equal(bitfield.payload_, bits));
        BOOST_CHECK(ping.keepAlive());

        // Five back-to-back blocks exercise compaction across the initial 64 KiB buffer.
        const Bytes data(block_size, std::byte{0x47});
        auto writeBlocks = [&]() -> co::promise<void>
        {
            for (std::uint32_t i = 0; i != 5; ++i)
                co_await first.writePiece({i, 0, block_size}, data);
        };
        auto sending = writeBlocks();
        for (std::uint32_t i = 0; i != 5; ++i)
        {
            const auto frame = co_await second.readMessage();
            BOOST_CHECK(std::ranges::equal(frame.pieceData({i, 0, block_size}), data));
        }
        co_await sending;
    }

    auto independentUploads() -> co::task<void>
    {
        Loopback slow;
        Loopback fast;
        co_await slow.connect();
        co_await fast.connect();
        PeerWire first(wrapTcpSocket(std::move(slow.server)));
        PeerWire second(wrapTcpSocket(std::move(fast.server)));

        // The first peer leaves a request incomplete while another finishes a block.
        auto pending = first.readMessage();
        co_await sendBytes(slow.client, raw({0, 0, 0, 13, 6, 0, 0}));
        co_await sendBytes(fast.client, raw({0, 0, 0, 13, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 64, 0}));
        const auto message = co_await second.readMessage();
        const auto request = message.request();
        BOOST_REQUIRE(message.id_ == MessageId::request);
        BOOST_REQUIRE(validRequest(request, block_size));
        const Bytes block(block_size, std::byte{0x72});
        co_await second.writePiece(request, block);
        co_await expectBytes(fast.client, raw({0, 0, 64, 9, 7, 0, 0, 0, 0, 0, 0, 0, 0}));
        co_await expectBytes(fast.client, block);

        first.cancel();
        BOOST_CHECK_THROW(co_await pending, boost::system::system_error);
        co_await second.writeKeepAlive();
        co_await expectBytes(fast.client, raw({0, 0, 0, 0}));
    }

    auto errors() -> co::task<void>
    {
        {
            Loopback link;
            co_await link.connect();
            PeerWire peer(wrapTcpSocket(std::move(link.server)));
            co_await sendBytes(link.client, raw({0, 0, 1, 0, 1}));
            BOOST_CHECK_THROW(co_await peer.readMessage(), ProtocolError);
            BOOST_CHECK_THROW(co_await peer.writeKeepAlive(), boost::system::system_error);
        }
        {
            Loopback link;
            co_await link.connect();
            PeerWire peer(wrapTcpSocket(std::move(link.server)));
            auto frame = peer.readMessage();
            co_await sendBytes(link.client, raw({0, 0, 0, 5, 4, 0}));
            link.client.shutdown(tcp::socket::shutdown_send);
            BOOST_CHECK_THROW(co_await frame, boost::system::system_error);
        }
        {
            Loopback link;
            co_await link.connect();
            PeerWire peer(wrapTcpSocket(std::move(link.server)));
            auto hs = peer.readHandshake();
            peer.cancel();
            BOOST_CHECK_THROW(co_await hs, boost::system::system_error);
            BOOST_CHECK_THROW(co_await peer.readMessage(), boost::system::system_error);
            peer.close();
        }
        {
            Loopback link;
            co_await link.connect();
            PeerWire peer(wrapTcpSocket(std::move(link.server)));
            auto pending = peer.readMessage();
            peer.close();
            BOOST_CHECK_THROW(co_await pending, boost::system::system_error);
        }
    }
} // namespace

BOOST_AUTO_TEST_CASE(extendedLoopback) { co::run(negotiatedExtensions()); }
BOOST_AUTO_TEST_CASE(rejectUnexpectedExtensions) { co::run(extensionErrors()); }
BOOST_AUTO_TEST_CASE(downloadFromRawSeed) { co::run(downloadBlock()); }
BOOST_AUTO_TEST_CASE(uploadToRawPeer) { co::run(uploadTail()); }
BOOST_AUTO_TEST_CASE(concurrentReadAndWrite) { co::run(fullDuplex()); }
BOOST_AUTO_TEST_CASE(slowPeerAndCancelDoNotBlockAnotherUpload) { co::run(independentUploads()); }
BOOST_AUTO_TEST_CASE(invalidFrameEofAndCancellation) { co::run(errors()); }

namespace
{
    auto incomingV2() -> co::task<void>
    {
        Loopback link;
        co_await link.connect();
        PeerWire wire(wrapTcpSocket(std::move(link.server)));
        auto& client = link.client;
        const auto local = hello(seedId);
        V2Identity identity{{}, local.info_hash_};
        identity.hash_.fill(std::byte{0x42});
        auto incoming = rawHello(clientId);
        incoming[27] = std::byte{0x10};
        auto response = rawHello(seedId);
        std::fill_n(response.begin() + 28, 20, std::byte{0x42});
        auto request = raw({0, 0, 0, 49, 21});
        request.resize(37, std::byte{0x91});
        request.append_range(raw({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 9}));
        incoming.append_range(View(request).first(11));
        co_await sendBytes(client, incoming);
        auto remote = co_await wire.readHandshake();
        co_await wire.acceptV2(identity, local.peer_id_, remote, true);
        co_await expectBytes(client, response);
        BOOST_REQUIRE(wire.isV2());
        BOOST_CHECK(!wire.extensionsNegotiated());
        auto read = wire.readMessage();
        co_await sendBytes(client, View(request).subspan(11));
        const auto query = decodeHashRequest(co_await read);
        BOOST_REQUIRE(query.valid() && query.count_ == 1024);
        const Bytes hashes(1024 * 32, std::byte{0x57});
        BOOST_CHECK_THROW(co_await wire.writeHashes(query, View(hashes).first(32)), ProtocolError);
        auto packet = request;
        packet[2] = std::byte{0x80};
        packet[4] = std::byte{22};
        packet.append_range(hashes);
        auto write = wire.writeHashes(query, hashes);
        co_await expectBytes(client, packet);
        co_await write;

        // Even a range that cannot be served can be rejected without allocating its payload.
        request[45] = std::byte{0xff};
        co_await sendBytes(client, request);
        const auto unsupported = decodeHashRequest(co_await wire.readMessage());
        BOOST_CHECK(!unsupported.valid());
        co_await wire.writeHashReject(unsupported);
        request[4] = std::byte{23};
        co_await expectBytes(client, request);
        const BlockRequest last{7, 49152, 7};
        auto rejected = raw({0, 0, 0, 13, 16, 0, 0, 0, 7, 0, 0, 192, 0, 0, 0, 0, 7});
        co_await wire.writeReject(last);
        co_await expectBytes(client, rejected);
        co_await sendBytes(client, rejected);
        const auto msg = co_await wire.readMessage();
        BOOST_CHECK(msg.id_ == MessageId::reject && msg.request() == last);
    }

    auto noUpgrade() -> co::task<void>
    {
        Loopback link;
        co_await link.connect();
        PeerWire wire(wrapTcpSocket(std::move(link.client)));
        const auto local = hello(clientId);
        const V2Identity identity{{}, local.info_hash_};
        auto opening = wire.initiateV2(identity, local.peer_id_, V2Mode::offer_upgrade);
        auto expected = rawHello(clientId);
        expected[25] = expected[27] = std::byte{0x10};
        co_await expectBytes(link.server, expected);
        auto reply = rawHello(seedId);
        reply[27] = std::byte{0x10};
        reply.append_range(raw({0, 0, 0, 49, 21}));
        co_await sendBytes(link.server, reply);
        co_await opening;
        BOOST_REQUIRE(!wire.isV2());
        BOOST_CHECK_THROW(co_await wire.writeReject({0, 0, 7}), ProtocolError);
        BOOST_CHECK_THROW(co_await wire.writeHashReject({}), ProtocolError);
        BOOST_CHECK_THROW(co_await wire.readMessage(), ProtocolError);
    }
} // namespace

BOOST_AUTO_TEST_CASE(acceptV2UpgradeAndServe) { co::run(incomingV2()); }
BOOST_AUTO_TEST_CASE(v1ReplyWithCapabilityStaysV1) { co::run(noUpgrade()); }
