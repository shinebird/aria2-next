#define BOOST_TEST_MODULE Aria2NextBtSchedulingTests

#include "protocol/bt/native/PeerPriority.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>
#include <vector>

#include <boost/asio/ip/address.hpp>
#include <boost/test/unit_test.hpp>

namespace
{
    using namespace aria2_next::bt::native;
    namespace ip = boost::asio::ip;
} // namespace

BOOST_AUTO_TEST_CASE(crc32c_standard_vector)
{
    constexpr std::string_view input = "123456789";
    const auto value = crc32c(std::as_bytes(std::span(input)));
    BOOST_TEST(value == 0xE3069283U);
}

BOOST_AUTO_TEST_CASE(bep40_canonical_peer_priority)
{
    const auto a = ip::make_address("198.51.100.1");
    const auto b = ip::make_address("203.0.113.2");
    const auto b_same_16 = ip::make_address("203.0.99.99");
    const auto a_same_24 = ip::make_address("198.51.100.200");
    const auto v4_mapped = ip::make_address("::ffff:203.0.113.2");
    const auto v6_a = ip::make_address("2001:db8:1::1");
    const auto v6_b = ip::make_address("2001:db8:2::1");
    const auto v6_b_same_48 = ip::make_address("2001:db8:2:abcd::99");

    // Symmetric for both IPv4 and IPv6.
    BOOST_TEST(canonicalPeerPriority(a, b) == canonicalPeerPriority(b, a));
    BOOST_TEST(canonicalPeerPriority(v6_a, v6_b) == canonicalPeerPriority(v6_b, v6_a));

    // /16 masking for distinct IPv4 /16s.
    BOOST_TEST(canonicalPeerPriority(a, b) == canonicalPeerPriority(a, b_same_16));
    // Same /24 uses full /32 so different hosts differ.
    BOOST_TEST(canonicalPeerPriority(a, a_same_24) != canonicalPeerPriority(a, a));
    // IPv4-mapped IPv6 normalizes to IPv4.
    BOOST_TEST(canonicalPeerPriority(a, b) == canonicalPeerPriority(a, v4_mapped));
    // IPv6 /48 masking for distinct /48s.
    BOOST_TEST(canonicalPeerPriority(v6_a, v6_b) == canonicalPeerPriority(v6_a, v6_b_same_48));
    // Cross-family returns lowest priority.
    BOOST_TEST(canonicalPeerPriority(a, v6_a) == std::numeric_limits<std::uint32_t>::max());
}

BOOST_AUTO_TEST_CASE(smart_ban_blames_only_bad_blocks)
{
    SmartBan ban;
    const auto good_ip = ip::make_address("192.0.2.10");
    const auto bad_ip = ip::make_address("192.0.2.99");
    const auto bad_mapped = ip::make_address("::ffff:192.0.2.99");

    std::vector<std::byte> good_piece(32, std::byte{0x41});
    std::vector<std::byte> bad_piece = good_piece;
    bad_piece[20] = std::byte{0xFF}; // Corrupt only block 1 (offset 16..31).

    const std::array<ip::address, 2> contributors{good_ip, bad_ip};
    // First corrupt piece: 1 strike for bad_ip, 0 for good_ip.
    ban.recordFailedPiece(0, bad_piece, 16, contributors);
    const auto first = ban.recordGoodPiece(0, good_piece, 16);
    BOOST_TEST(first.empty());
    BOOST_TEST(!ban.isBanned(good_ip));
    BOOST_TEST(!ban.isBanned(bad_ip));

    // Second corrupt piece: bad_ip reaches kBanStrikes (2) and is banned.
    ban.recordFailedPiece(1, bad_piece, 16, contributors);
    const auto second = ban.recordGoodPiece(1, good_piece, 16);
    BOOST_REQUIRE_EQUAL(second.size(), 1U);
    BOOST_TEST(second[0] == bad_ip);
    BOOST_TEST(ban.isBanned(bad_ip));
    BOOST_TEST(ban.isBanned(bad_mapped));
    BOOST_TEST(!ban.isBanned(good_ip));
}

BOOST_AUTO_TEST_CASE(super_seeder_propagation_and_completion)
{
    SuperSeeder seeder(3, 4);

    const auto p0 = seeder.assignNext(0);
    const auto p1 = seeder.assignNext(1);
    BOOST_REQUIRE(p0.has_value());
    BOOST_REQUIRE(p1.has_value());
    BOOST_TEST(*p0 != *p1);
    BOOST_TEST(seeder.isAllowed(0, *p0));
    BOOST_TEST(!seeder.isAllowed(0, *p1));

    // Same slot reporting its own offered piece must not confirm propagation.
    BOOST_TEST(seeder.onPeerHave(0, *p0).empty());
    BOOST_TEST(!seeder.allPropagated());

    // Another slot reporting p0 confirms propagation and wakes slot 0.
    const auto woke = seeder.onPeerHave(2, *p0);
    BOOST_REQUIRE_EQUAL(woke.size(), 1U);
    BOOST_TEST(woke[0] == 0U);

    // Propagate remaining pieces -> allPropagated() becomes true and all pieces allowed.
    BOOST_TEST(!seeder.onPeerHave(2, *p1).empty());
    const auto p2 = seeder.assignNext(0);
    BOOST_REQUIRE(p2.has_value());
    BOOST_TEST(!seeder.onPeerHave(1, *p2).empty());
    BOOST_TEST(seeder.allPropagated());
    BOOST_TEST(seeder.isAllowed(3, 0));
    BOOST_TEST(seeder.isAllowed(3, 1));
    BOOST_TEST(seeder.isAllowed(3, 2));

    seeder.disconnect(0);
    BOOST_TEST(!seeder.assignNext(0).has_value());
}
