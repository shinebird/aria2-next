#define BOOST_TEST_MODULE aria2_next_bt_ext_v2_tests

#include "protocol/bt/native/DhtRoutingTable.hpp"
#include "protocol/bt/native/PeerExtensions.hpp"
#include "protocol/bt/native/PeerPriority.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/test/unit_test.hpp>

using namespace aria2_next::bt::native;
namespace ip = boost::asio::ip;

namespace
{
    auto asBytes(std::string_view text) -> std::span<const std::byte>
    {
        return std::as_bytes(std::span(text));
    }
} // namespace

BOOST_AUTO_TEST_CASE(fastExtensionMessagesAndAllowedFastSet)
{
    Handshake h;
    BOOST_CHECK(!h.supportsFast());
    h.enableFast();
    BOOST_CHECK(h.supportsFast());
    const auto wire = encodeHandshake(h);
    BOOST_CHECK(decodeHandshake(wire).supportsFast());

    const auto have_all = encodeControl(MessageId::have_all);
    const auto parsed_all = decodeMessage(have_all, false, true);
    BOOST_REQUIRE(std::holds_alternative<MessageView>(parsed_all));
    BOOST_CHECK(std::get<MessageView>(parsed_all).id_ == MessageId::have_all);
    BOOST_CHECK_THROW(static_cast<void>(decodeMessage(have_all, false, false)), ProtocolError);

    const auto have_none = encodeControl(MessageId::have_none);
    const auto parsed_none = decodeMessage(have_none, false, true);
    BOOST_REQUIRE(std::holds_alternative<MessageView>(parsed_none));
    BOOST_CHECK(std::get<MessageView>(parsed_none).id_ == MessageId::have_none);

    const auto suggest = encodePieceIndex(MessageId::suggest_piece, 42);
    const auto parsed_suggest = decodeMessage(suggest, false, true);
    BOOST_REQUIRE(std::holds_alternative<MessageView>(parsed_suggest));
    BOOST_CHECK_EQUAL(std::get<MessageView>(parsed_suggest).haveIndex(), 42U);

    const auto fast = encodePieceIndex(MessageId::allowed_fast, 99);
    const auto parsed_fast = decodeMessage(fast, false, true);
    BOOST_REQUIRE(std::holds_alternative<MessageView>(parsed_fast));
    BOOST_CHECK_EQUAL(std::get<MessageView>(parsed_fast).haveIndex(), 99U);

    InfoHash ih{};
    ih.fill(std::byte{0xaa});
    const auto ip1 = ip::make_address("203.0.113.10");
    const auto ip2 = ip::make_address("203.0.113.250"); // same /24
    const auto set1 = allowedFastSet(ip1, ih, 1000, 10);
    const auto set2 = allowedFastSet(ip2, ih, 1000, 10);
    BOOST_REQUIRE_EQUAL(set1.size(), 10U);
    BOOST_CHECK(set1 == set2);
    for (const auto p : set1)
        BOOST_CHECK_LT(p, 1000U);
}

BOOST_AUTO_TEST_CASE(chokeSchedulerTitForTatOptimisticAndAntiSnubbing)
{
    ChokeScheduler sched(2);
    const auto t0 = ChokeScheduler::Clock::now();
    std::vector<ChokeScheduler::PeerMetrics> peers{
        {.slot_ = 0,  .interested_ = true, .snubbed_ = false,  .recent_bytes_ = 100},
        {.slot_ = 1,  .interested_ = true, .snubbed_ = false,  .recent_bytes_ = 500},
        {.slot_ = 2,  .interested_ = true, .snubbed_ = false,  .recent_bytes_ = 300},
        {.slot_ = 3,  .interested_ = true,  .snubbed_ = true, .recent_bytes_ = 9999},
        {.slot_ = 4, .interested_ = false, .snubbed_ = false, .recent_bytes_ = 9999},
    };
    const auto r1 = sched.evaluate(peers, t0);
    // Top 2 non-snubbed interested: slots 1 (500) and 2 (300); optimistic picks slot 0 or 3.
    BOOST_CHECK(std::ranges::find(r1, 1) != r1.end());
    BOOST_CHECK(std::ranges::find(r1, 2) != r1.end());
    BOOST_CHECK(std::ranges::find(r1, 4) == r1.end());
    BOOST_REQUIRE(sched.optimisticSlot().has_value());
    const auto first_opt = *sched.optimisticSlot();
    BOOST_CHECK(first_opt == 0 || first_opt == 3);

    // Before 30 s, optimistic slot stays pinned.
    const auto r2 = sched.evaluate(peers, t0 + std::chrono::seconds(10));
    BOOST_CHECK_EQUAL(*sched.optimisticSlot(), first_opt);
    BOOST_CHECK_EQUAL(r2.size(), 3U);

    // After 30 s, optimistic slot rotates to the other choked interested peer.
    static_cast<void>(sched.evaluate(peers, t0 + ChokeScheduler::kOptimisticInterval));
    BOOST_CHECK_NE(*sched.optimisticSlot(), first_opt);
}

BOOST_AUTO_TEST_CASE(bep42NodeIdValidationAndGeneration)
{
    const auto public_v4 = ip::make_address("124.31.75.21");
    const auto valid_v4 = generateBep42NodeId(public_v4, 1);
    BOOST_CHECK(bep42NodeIdValid(valid_v4, public_v4));

    auto forged_v4 = valid_v4;
    forged_v4[0] ^= std::byte{0xff};
    BOOST_CHECK(!bep42NodeIdValid(forged_v4, public_v4));

    // Loopback and private addresses bypass BEP 42.
    NodeId arbitrary{};
    arbitrary.fill(std::byte{0x12});
    BOOST_CHECK(bep42NodeIdValid(arbitrary, ip::make_address("127.0.0.1")));
    BOOST_CHECK(bep42NodeIdValid(arbitrary, ip::make_address("192.168.1.5")));

    const auto public_v6 = ip::make_address("2001:db8:1234::1");
    const auto valid_v6 = generateBep42NodeId(public_v6, 0x55);
    BOOST_CHECK(bep42NodeIdValid(valid_v6, public_v6));
    auto forged_v6 = valid_v6;
    forged_v6[1] ^= std::byte{0x40};
    BOOST_CHECK(!bep42NodeIdValid(forged_v6, public_v6));

    // DhtRoutingTable honors setEnforceBep42().
    DhtNode local;
    local.id_.fill(std::byte{0x01});
    local.endpoint_ = {ip::address_v4::loopback(), 6881};
    DhtRoutingTable table(local);
    DhtNode bad_remote{
        forged_v4, {public_v4, 6882}
    };
    BOOST_CHECK(table.accepts(bad_remote));
    table.setEnforceBep42(true);
    BOOST_CHECK(!table.accepts(bad_remote));
    DhtNode good_remote{
        valid_v4, {public_v4, 6882}
    };
    BOOST_CHECK(table.accepts(good_remote));
}

BOOST_AUTO_TEST_CASE(peerExtensionsParsesYourIpAndRejectsInvalidLength)
{
    PeerExtensions ext;
    const std::string hs_v4 = std::string("d6:yourip4:") + std::string("\xcb\x00\x71\x07", 4) + "e";
    BOOST_CHECK(ext.receive({0, asBytes(hs_v4)}));
    BOOST_REQUIRE(ext.your_ip_.has_value());
    BOOST_CHECK_EQUAL(ext.your_ip_->to_string(), "203.0.113.7");

    const std::string bad_len = "d6:yourip3:abce";
    BOOST_CHECK_THROW(static_cast<void>(ext.receive({0, asBytes(bad_len)})), ProtocolError);
}
