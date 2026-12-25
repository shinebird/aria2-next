#define BOOST_TEST_MODULE aria2_next_holepunch_tests

#include "protocol/bt/native/HolePunch.hpp"
#include "core/BlockingPool.hpp"
#include "protocol/bt/native/BtHttpConnection.hpp"
#include "protocol/bt/native/PeerExtensions.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"
#include "protocol/bt/native/PeerWire.hpp"
#include "protocol/bt/native/SeedListener.hpp"
#include "protocol/bt/native/SeedSession.hpp"
#include "protocol/bt/native/SeedSource.hpp"
#include "protocol/bt/native/VerifiedPieces.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/test/unit_test.hpp>

using namespace aria2_next::bt::native;
namespace ip = boost::asio::ip;
namespace co = boost::cobalt;

namespace
{
    auto asBytes(std::string_view text) -> std::span<const std::byte>
    {
        return std::as_bytes(std::span(text));
    }
} // namespace

BOOST_AUTO_TEST_CASE(holePunchEncodeDecodeRoundTrip)
{
    const ip::tcp::endpoint v4_ep(ip::make_address("203.0.113.7"), 51413);
    for (auto type :
         {HolePunchMsgType::rendezvous, HolePunchMsgType::connect, HolePunchMsgType::error})
    {
        const std::uint32_t code = (type == HolePunchMsgType::error)
                                       ? static_cast<std::uint32_t>(HolePunchError::no_support)
                                       : 0U;
        const std::string wire = encodeHolePunch({type, v4_ep, code});
        BOOST_REQUIRE_EQUAL(wire.size(), 12U);
        const auto decoded = decodeHolePunch(asBytes(wire));
        BOOST_CHECK(decoded.type_ == type);
        BOOST_CHECK_EQUAL(decoded.endpoint_, v4_ep);
        BOOST_CHECK_EQUAL(decoded.error_code_, code);
    }

    const ip::tcp::endpoint v6_ep(ip::make_address("2001:db8::42"), 6881);
    const std::string wire6 =
        encodeHolePunch({HolePunchMsgType::connect, v6_ep, 99U /* ignored for non-error */});
    BOOST_REQUIRE_EQUAL(wire6.size(), 24U);
    const auto decoded6 = decodeHolePunch(asBytes(wire6));
    BOOST_CHECK(decoded6.type_ == HolePunchMsgType::connect);
    BOOST_CHECK_EQUAL(decoded6.endpoint_, v6_ep);
    BOOST_CHECK_EQUAL(decoded6.error_code_, 0U);

    // IPv4-mapped IPv6 normalizes to compact IPv4 wire format.
    const ip::tcp::endpoint mapped(ip::make_address("::ffff:198.51.100.1"), 9000);
    const std::string mapped_wire = encodeHolePunch({HolePunchMsgType::rendezvous, mapped, 0U});
    BOOST_REQUIRE_EQUAL(mapped_wire.size(), 12U);
    const auto decoded_mapped = decodeHolePunch(asBytes(mapped_wire));
    BOOST_CHECK(decoded_mapped.endpoint_.address().is_v4());
    BOOST_CHECK_EQUAL(decoded_mapped.endpoint_.address().to_string(), "198.51.100.1");
    BOOST_CHECK_EQUAL(decoded_mapped.endpoint_.port(), 9000U);
}

BOOST_AUTO_TEST_CASE(holePunchRejectsMalformedMessages)
{
    const std::string too_short(11, '\0');
    BOOST_CHECK_THROW(static_cast<void>(decodeHolePunch(asBytes(too_short))), ProtocolError);

    std::string bad_type = encodeHolePunch({
        HolePunchMsgType::rendezvous, {ip::make_address("203.0.113.1"), 1234},
         0
    });
    bad_type[0] = 9;
    BOOST_CHECK_THROW(static_cast<void>(decodeHolePunch(asBytes(bad_type))), ProtocolError);

    std::string bad_addr_type = encodeHolePunch({
        HolePunchMsgType::rendezvous, {ip::make_address("203.0.113.1"), 1234},
         0
    });
    bad_addr_type[1] = 1; // Claims IPv6 in a 12-byte buffer.
    BOOST_CHECK_THROW(static_cast<void>(decodeHolePunch(asBytes(bad_addr_type))), ProtocolError);

    BOOST_CHECK_THROW(static_cast<void>(encodeHolePunch({
                          HolePunchMsgType::rendezvous, {ip::make_address("0.0.0.0"), 1234},
                           0
    })),
                      ProtocolError);
    BOOST_CHECK_THROW(static_cast<void>(encodeHolePunch({
                          HolePunchMsgType::rendezvous, {ip::make_address("203.0.113.1"), 0},
                           0
    })),
                      ProtocolError);
}

BOOST_AUTO_TEST_CASE(holePunchStateRelayCooldownAndRateLimit)
{
    const ip::tcp::endpoint a(ip::make_address("198.51.100.10"), 4000);
    const ip::tcp::endpoint b(ip::make_address("198.51.100.20"), 5000);

    auto self_dec = HolePunchState::decideRelay(a, a, true, true);
    BOOST_CHECK(!self_dec.relay_);
    BOOST_CHECK(self_dec.error_ == HolePunchError::no_self);

    auto missing_dec = HolePunchState::decideRelay(a, b, false, false);
    BOOST_CHECK(!missing_dec.relay_);
    BOOST_CHECK(missing_dec.error_ == HolePunchError::no_such_peer);

    auto nosup_dec = HolePunchState::decideRelay(a, b, true, false);
    BOOST_CHECK(!nosup_dec.relay_);
    BOOST_CHECK(nosup_dec.error_ == HolePunchError::no_support);

    auto ok_dec = HolePunchState::decideRelay(a, b, true, true);
    BOOST_CHECK(ok_dec.relay_);
    BOOST_CHECK(ok_dec.error_ == HolePunchError::none);

    HolePunchState state;
    const auto t0 = HolePunchState::Clock::now();
    BOOST_CHECK(state.canRequestRendezvous(b, t0));
    state.recordRendezvous(b, t0);
    BOOST_CHECK(!state.canRequestRendezvous(b, t0 + std::chrono::seconds(10)));
    BOOST_CHECK(state.canRequestRendezvous(b, t0 + HolePunchState::retry_cooldown));
    state.clearTarget(b);
    BOOST_CHECK(state.canRequestRendezvous(b, t0 + std::chrono::seconds(1)));

    BOOST_CHECK(state.allowRelay(0, t0));
    BOOST_CHECK(!state.allowRelay(0, t0 + std::chrono::milliseconds(100)));
    BOOST_CHECK(state.allowRelay(0, t0 + HolePunchState::relay_interval));
}

BOOST_AUTO_TEST_CASE(peerExtensionsNegotiatesHolePunchAndRejectsConflicts)
{
    PeerExtensions ext;
    ext.local_metadata_ = 1;
    ext.local_pex_ = 2;
    ext.local_holepunch_ = HolePunchState::local_id;

    const std::string handshake = "d1:md12:ut_holepunchi7e11:ut_metadatai4e6:ut_pexi5eee";
    BOOST_CHECK(ext.receive({0, asBytes(handshake)}));
    BOOST_CHECK_EQUAL(ext.remote_metadata_, 4U);
    BOOST_CHECK_EQUAL(ext.remote_pex_, 5U);
    BOOST_CHECK_EQUAL(ext.remote_holepunch_, 7U);
    BOOST_CHECK(ext.receive({HolePunchState::local_id, {}}));

    const std::string conflict = "d1:md12:ut_holepunchi5eee";
    BOOST_CHECK_THROW(static_cast<void>(ext.receive({0, asBytes(conflict)})), ProtocolError);
}

BOOST_AUTO_TEST_CASE(anonymousModeBlocksDirectConnections)
{
    auto net = std::make_shared<BtNetworkOptions>();
    net->anonymous_mode_ = true;
    net->no_proxy_ = "127.0.0.1";

    // Tracker without proxy fails closed even if host matches no_proxy.
    BtHttpTls tls;
    tls.network_ = net;
    BtHttpConnection tracker("http://127.0.0.1:8080/announce", BtHttpConnection::Role::tracker,
                             tls);
    auto run_tracker = [&]() -> co::task<void>
    {
        tracker.begin(std::chrono::seconds(2));
        bool threw = false;
        try
        {
            static_cast<void>(co_await tracker.connect());
        }
        catch (const ProtocolError&)
        {
            threw = true;
        }
        co_await tracker.finish(false);
        BOOST_CHECK(threw);
    };
    co::run(run_tracker());

    // Direct peer connection without proxy fails closed in anonymous mode.
    auto run_peer = [&]() -> co::task<void>
    {
        aria2_next::net::CobaltTcpSocket sock(co::this_thread::get_executor());
        const ip::tcp::endpoint ep(ip::make_address("127.0.0.1"), 6881);
        bool threw = false;
        try
        {
            static_cast<void>(co_await connectBtPeerStream(sock, ep, net.get(), 0, nullptr, nullptr,
                                                           true, false));
        }
        catch (const ProtocolError&)
        {
            threw = true;
        }
        BOOST_CHECK(threw);
    };
    co::run(run_peer());
}

BOOST_AUTO_TEST_CASE(seedSessionRelaysHolePunchMessages)
{
    namespace fs = std::filesystem;
    namespace asio = boost::asio;

    const auto tmp_dir = fs::temp_directory_path() / "aria2_next_seed_hp_test";
    fs::create_directories(tmp_dir);
    struct Cleanup
    {
            fs::path dir_;
            ~Cleanup()
            {
                std::error_code ec;
                fs::remove_all(dir_, ec);
            }
    } cleanup{tmp_dir};

    constexpr std::uint64_t data_len = 16384;
    {
        std::ofstream out(tmp_dir / "payload.bin", std::ios::binary);
        const std::string zeros(data_len, '\0');
        out.write(zeros.data(), static_cast<std::streamsize>(zeros.size()));
    }

    V1Payload payload;
    payload.info_hash_.fill(std::byte{0x42});
    payload.length_ = data_len;
    payload.piece_size_ = static_cast<std::uint32_t>(data_len);
    payload.piece_hashes_.emplace_back();
    const std::vector<aria2_next::bt::File> files{
        {.slot_ = 0,
         .path_ = "payload.bin",
         .length_ = static_cast<std::int64_t>(data_len),
         .selected_ = true}
    };

    auto run_test = [&]() -> co::task<void>
    {
        auto exec = co::this_thread::get_executor();
        aria2_next::core::BlockingPool pool(1);
        SeedSource source(tmp_dir, files, payload, pool);
        VerifiedPieces verified(payload);
        verified.mark(0);

        std::uint16_t port = 0;
        {
            ip::tcp::acceptor probe(exec, {ip::address_v4::loopback(), 0});
            port = probe.local_endpoint().port();
        }

        SeedOptions opts;
        opts.address_ = ip::address_v4::loopback();
        opts.port_ = port;
        opts.last_port_ = port;
        opts.enable_utp_ = false;
        opts.holepunch_ = true;
        opts.incoming_only_ = true;
        opts.max_peers_ = 4;
        opts.peer_id_.fill(std::byte{'S'});

        SeedListener listener;
        listener.open(opts);
        SeedSession session(source, opts);
        auto seed_task = session.runCommitted(listener, {}, verified);

        auto connect_peer = [&](std::byte id_byte, std::uint8_t local_hp_id)
            -> co::promise<std::pair<std::unique_ptr<PeerWire>, ip::tcp::endpoint>>
        {
            aria2_next::net::CobaltTcpSocket sock(exec);
            co_await sock.async_connect({ip::address_v4::loopback(), port}, co::use_op);
            const auto local_ep = sock.local_endpoint();
            auto wire = std::make_unique<PeerWire>(aria2_next::net::wrapTcpSocket(std::move(sock)));
            PeerId pid{};
            pid.fill(id_byte);
            co_await wire->writeHandshake(payload.info_hash_, pid);
            static_cast<void>(co_await wire->readHandshake());
            BOOST_REQUIRE(wire->extensionsNegotiated());
            co_await wire->startExtensions(0, 0, 0, 0, {}, local_hp_id);
            for (;;)
            {
                const auto msg = co_await wire->readMessage();
                if (!msg.keepAlive() && msg.id_ == MessageId::extended && msg.extension().id_ == 0)
                    break;
            }
            if (local_hp_id)
                BOOST_REQUIRE_EQUAL(wire->remoteHolePunchId(), HolePunchState::local_id);
            co_return std::pair{std::move(wire), local_ep};
        };

        auto read_hp = [](PeerWire& wire) -> co::promise<HolePunchMessage>
        {
            for (;;)
            {
                const auto msg = co_await wire.readMessage();
                if (!msg.keepAlive() && msg.id_ == MessageId::extended &&
                    wire.isHolePunch(msg.extension()))
                    co_return decodeHolePunch(msg.extension().body_);
            }
        };

        auto sleep_ms = [&](int ms) -> co::promise<void>
        {
            asio::steady_timer t(exec);
            t.expires_after(std::chrono::milliseconds(ms));
            co_await co::as_tuple(t.async_wait(co::use_op));
        };

        auto [peer_a, ep_a] = co_await connect_peer(std::byte{'A'}, 7);
        auto [peer_b, ep_b] = co_await connect_peer(std::byte{'B'}, 0); // no ut_holepunch
        auto [peer_c, ep_c] = co_await connect_peer(std::byte{'C'}, 9);

        co_await sleep_ms(50);

        // 1. Rendezvous to self -> no_self.
        co_await peer_a->writeHolePunch(encodeHolePunch({HolePunchMsgType::rendezvous, ep_a, 0}));
        const auto err_self = co_await read_hp(*peer_a);
        BOOST_CHECK(err_self.type_ == HolePunchMsgType::error);
        BOOST_CHECK_EQUAL(err_self.error_code_,
                          static_cast<std::uint32_t>(HolePunchError::no_self));

        co_await sleep_ms(550);

        // 2. Rendezvous to unknown peer -> no_such_peer.
        const ip::tcp::endpoint unknown(ip::make_address("198.51.100.99"), 9999);
        co_await peer_a->writeHolePunch(
            encodeHolePunch({HolePunchMsgType::rendezvous, unknown, 0}));
        const auto err_missing = co_await read_hp(*peer_a);
        BOOST_CHECK(err_missing.type_ == HolePunchMsgType::error);
        BOOST_CHECK_EQUAL(err_missing.error_code_,
                          static_cast<std::uint32_t>(HolePunchError::no_such_peer));

        co_await sleep_ms(550);

        // 3. Rendezvous to peer B (no ut_holepunch) -> no_support.
        co_await peer_a->writeHolePunch(encodeHolePunch({HolePunchMsgType::rendezvous, ep_b, 0}));
        const auto err_nosup = co_await read_hp(*peer_a);
        BOOST_CHECK(err_nosup.type_ == HolePunchMsgType::error);
        BOOST_CHECK_EQUAL(err_nosup.error_code_,
                          static_cast<std::uint32_t>(HolePunchError::no_support));

        co_await sleep_ms(550);

        // 4. Rendezvous to peer C (supports ut_holepunch) -> connect sent to both A and C.
        co_await peer_a->writeHolePunch(encodeHolePunch({HolePunchMsgType::rendezvous, ep_c, 0}));
        const auto conn_a = co_await read_hp(*peer_a);
        const auto conn_c = co_await read_hp(*peer_c);
        BOOST_CHECK(conn_a.type_ == HolePunchMsgType::connect);
        BOOST_CHECK_EQUAL(conn_a.endpoint_, ep_c);
        BOOST_CHECK(conn_c.type_ == HolePunchMsgType::connect);
        BOOST_CHECK_EQUAL(conn_c.endpoint_, ep_a);

        session.cancel();
        peer_a->close();
        peer_b->close();
        peer_c->close();
        static_cast<void>(co_await seed_task);
        co_await listener.close();
    };
    co::run(run_test());
}
