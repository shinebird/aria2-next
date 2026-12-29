#define BOOST_TEST_MODULE aria2_next_bt_ext_v2_tests

#include "protocol/bt/native/DhtLookup.hpp"
#include "protocol/bt/native/DhtProtocol.hpp"
#include "protocol/bt/native/DhtRoutingTable.hpp"
#include "protocol/bt/native/DhtRpc.hpp"
#include "protocol/bt/native/IpFilter.hpp"
#include "protocol/bt/native/PeerExtensions.hpp"
#include "protocol/bt/native/PeerPriority.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"
#include "protocol/bt/native/PieceWindow.hpp"
#include "protocol/bt/native/SeedListener.hpp"
#include "protocol/bt/native/SeedPeer.hpp"
#include "protocol/bt/native/SeedSource.hpp"
#include "protocol/bt/native/TorrentCreator.hpp"
#include "protocol/bt/native/TorrentInfo.hpp"
#include "protocol/bt/native/TrackerReply.hpp"
#include "protocol/bt/native/TrackerSession.hpp"
#include "protocol/bt/native/V1Payload.hpp"
#include "protocol/bt/native/VerifiedPieces.hpp"
#include "protocol/bt/native/WebSeed.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <boost/asio/buffer.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/write.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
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

BOOST_AUTO_TEST_CASE(pieceWindowRarestFirstPromoteReadyEndgameAndBep6Hints)
{
    auto make_piece_msg = [](std::uint32_t piece, std::uint32_t offset,
                             std::uint32_t len) -> std::vector<std::byte>
    {
        std::vector<std::byte> payload(8 + len, std::byte{0x5a});
        payload[0] = static_cast<std::byte>((piece >> 24) & 0xffU);
        payload[1] = static_cast<std::byte>((piece >> 16) & 0xffU);
        payload[2] = static_cast<std::byte>((piece >> 8) & 0xffU);
        payload[3] = static_cast<std::byte>(piece & 0xffU);
        payload[4] = static_cast<std::byte>((offset >> 24) & 0xffU);
        payload[5] = static_cast<std::byte>((offset >> 16) & 0xffU);
        payload[6] = static_cast<std::byte>((offset >> 8) & 0xffU);
        payload[7] = static_cast<std::byte>(offset & 0xffU);
        return payload;
    };

    // 1. Rarest-first picks lowest non-zero availability piece, and promoteReady avoids HOL block.
    V1Payload file;
    file.piece_size_ = block_size;
    file.length_ = block_size * 4;
    file.piece_hashes_.resize(4);
    VerifiedPieces verified(file);

    PieceWindow pw(file, block_size * 2); // 2-slot window
    pw.setRarestFirst(true);
    const std::array<std::uint16_t, 4> avail{10, 5, 1, 2}; // rarest: piece 2, then 3
    pw.updateAvailability(avail);
    pw.allocate(verified);

    const std::array<std::byte, 1> all_bits{std::byte{0xf0}};
    auto r1 = pw.pick(0, all_bits);
    BOOST_REQUIRE(r1.has_value());
    BOOST_CHECK_EQUAL(r1->piece_, 2U); // rarest first!
    auto r2 = pw.pick(1, all_bits);
    BOOST_REQUIRE(r2.has_value());
    BOOST_CHECK_EQUAL(r2->piece_, 3U); // second rarest!

    // Complete slot 1 (piece 3) while slot 0 (piece 2) is still waiting.
    const auto p3 = make_piece_msg(3, 0, block_size);
    BOOST_CHECK_EQUAL(pw.accept(1, {MessageId::piece, p3}), block_size);
    BOOST_CHECK(pw.front().empty());
    BOOST_CHECK(pw.promoteReady());
    BOOST_CHECK_EQUAL(pw.index(), 3U);
    BOOST_CHECK(!pw.front().empty());

    // 2. Endgame detection, pickEndgame, and prev_owner handoff on duplicate accept.
    V1Payload small;
    small.piece_size_ = block_size;
    small.length_ = block_size;
    small.piece_hashes_.resize(1);
    VerifiedPieces sv(small);
    PieceWindow ew(small, block_size);
    ew.allocate(sv);
    const std::array<std::byte, 1> one_bit{std::byte{0x80}};
    const auto first = ew.pick(0, one_bit);
    BOOST_REQUIRE(first.has_value());
    BOOST_CHECK(ew.isEndgame());

    // Primary owner cannot pick its own block in endgame.
    BOOST_CHECK(!ew.pickEndgame(0, one_bit, {}));
    const auto dup = ew.pickEndgame(1, one_bit, {});
    BOOST_REQUIRE(dup.has_value());
    BOOST_CHECK(*dup == *first);
    // Already-sent blocks are skipped.
    const std::array<BlockRequest, 1> sent{*dup};
    BOOST_CHECK(!ew.pickEndgame(1, one_bit, sent));

    // Winner (peer 1) finishes first -> prev_owner reports primary owner (peer 0).
    const auto p0 = make_piece_msg(0, 0, block_size);
    std::uint8_t prev = 255;
    BOOST_CHECK_EQUAL(ew.accept(1, {MessageId::piece, p0}, nullptr, 0, true, &prev), block_size);
    BOOST_CHECK_EQUAL(prev, 0U);
    // Subsequent duplicate is ignored.
    BOOST_CHECK_EQUAL(ew.accept(0, {MessageId::piece, p0}, nullptr, 0, true, &prev), 0U);

    // 3. BEP 6 allowed_pieces filters and suggested_pieces prioritizes.
    V1Payload bf;
    bf.piece_size_ = block_size;
    bf.length_ = block_size * 3;
    bf.piece_hashes_.resize(3);
    VerifiedPieces bv(bf);
    PieceWindow bw(bf, block_size * 3);
    bw.allocate(bv);
    const std::array<std::byte, 1> three_bits{std::byte{0xe0}};
    const std::array<std::uint32_t, 1> allowed{2};
    const auto fast_pick = bw.pick(0, three_bits, allowed);
    BOOST_REQUIRE(fast_pick.has_value());
    BOOST_CHECK_EQUAL(fast_pick->piece_, 2U);
    const std::array<std::uint32_t, 1> suggested{1};
    const auto hint_pick = bw.pick(0, three_bits, {}, suggested);
    BOOST_REQUIRE(hint_pick.has_value());
    BOOST_CHECK_EQUAL(hint_pick->piece_, 1U);

    // 4. Incremental isEndgame() + setEndgameEnabled() + O(1) availability mutators.
    PieceWindow inc(bf, block_size * 3);
    inc.setRarestFirst(true);
    inc.initAvailability(3);
    inc.incrementAvailability(0);
    inc.incrementAvailability(0);
    inc.incrementAvailability(1);
    inc.incrementAvailability(1);
    inc.incrementAvailability(2);
    // Piece 2 is rarest (count=1); decrement piece 0 -> count=1, drop bits for piece 2 -> 0.
    inc.decrementAvailability(0);
    const std::array<std::byte, 1> drop_bits{std::byte{0x20}}; // piece 2 (MSB-first)
    inc.decrementAvailabilityBits(drop_bits);
    inc.allocate(bv);
    // All 3 pieces placed; pick 2 blocks -> not endgame yet.
    BOOST_REQUIRE(inc.pick(0, three_bits).has_value());
    BOOST_REQUIRE(inc.pick(0, three_bits).has_value());
    BOOST_CHECK(!inc.isEndgame());
    const auto last_b = inc.pick(1, three_bits);
    BOOST_REQUIRE(last_b.has_value());
    BOOST_CHECK(inc.isEndgame());
    inc.setEndgameEnabled(false);
    BOOST_CHECK(!inc.isEndgame());
    inc.setEndgameEnabled(true);
    BOOST_CHECK(inc.isEndgame());
    BOOST_REQUIRE(inc.release(1, *last_b));
    BOOST_CHECK(!inc.isEndgame());
    const auto repicked = inc.pick(2, three_bits);
    BOOST_REQUIRE(repicked.has_value());
    BOOST_CHECK(inc.isEndgame());
    const auto done_msg = make_piece_msg(repicked->piece_, repicked->offset_, block_size);
    BOOST_CHECK_EQUAL(inc.accept(2, {MessageId::piece, done_msg}), block_size);
    BOOST_CHECK(inc.isEndgame()); // 2 blocks still inflight
}

BOOST_AUTO_TEST_CASE(trackerScrapeDerivationAndDecoding)
{
    BOOST_CHECK_EQUAL(*deriveScrapeUrl("http://tracker.example/announce"),
                      "http://tracker.example/scrape");
    BOOST_CHECK_EQUAL(*deriveScrapeUrl("https://tracker.example:443/sub/announce.php?passkey=abc"),
                      "https://tracker.example:443/sub/scrape.php?passkey=abc");
    BOOST_CHECK(!deriveScrapeUrl("http://tracker.example/other/path"));
    BOOST_CHECK(!deriveScrapeUrl("http://tracker.example/announce/foo"));

    InfoHash ih{};
    ih.fill(std::byte{0x33});
    const std::string key(reinterpret_cast<const char*>(ih.data()), ih.size());
    const std::string body =
        "d5:filesd20:" + key + "d8:completei12e10:downloadedi99e10:incompletei5eeee";
    const auto res = decodeScrapeReply(body, ih);
    BOOST_CHECK(res.valid_);
    BOOST_CHECK_EQUAL(res.complete_, 12U);
    BOOST_CHECK_EQUAL(res.downloaded_, 99U);
    BOOST_CHECK_EQUAL(res.incomplete_, 5U);

    // UDP BEP 15 scrape reply (action=2, tx=0x12345678, seeders=7, completed=42, leechers=3)
    const std::array<unsigned char, 20> udp_pkt{
        0x00, 0x00, 0x00, 0x02, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00,
        0x00, 0x07, 0x00, 0x00, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x03,
    };
    const auto ures = decodeUdpScrapeReply(udp_pkt, 0x12345678U);
    BOOST_CHECK(ures.valid_);
    BOOST_CHECK_EQUAL(ures.complete_, 7U);
    BOOST_CHECK_EQUAL(ures.downloaded_, 42U);
    BOOST_CHECK_EQUAL(ures.incomplete_, 3U);
    BOOST_CHECK_THROW(static_cast<void>(decodeUdpScrapeReply(udp_pkt, 0xdeadbeefU)), ProtocolError);
}

BOOST_AUTO_TEST_CASE(filePrioritiesAndGlobalUnchokeAndAdaptiveWatermark)
{
    const auto fp = parseFilePriorities("1=top,2=low,4=high", 4);
    BOOST_REQUIRE_EQUAL(fp.size(), 4U);
    BOOST_CHECK_EQUAL(fp[0], 3U);
    BOOST_CHECK_EQUAL(fp[1], 0U);
    BOOST_CHECK_EQUAL(fp[2], 1U); // default normal
    BOOST_CHECK_EQUAL(fp[3], 2U);
    BOOST_CHECK_THROW(static_cast<void>(parseFilePriorities("5=top", 4)), std::invalid_argument);
    BOOST_CHECK_THROW(static_cast<void>(parseFilePriorities("1=urgent", 4)), std::invalid_argument);

    // PieceWindow chooses highest weight first (top -> high -> normal -> low).
    V1Payload file;
    file.piece_size_ = block_size;
    file.length_ = block_size * 4;
    file.piece_hashes_.resize(4);
    VerifiedPieces verified(file);
    PieceWindow pw(file, block_size);
    const std::array<std::uint8_t, 4> weights{0, 2, 1, 3}; // piece 3 is top, piece 1 is high
    pw.setPiecePriorities(weights);
    pw.allocate(verified);
    const std::array<std::byte, 1> all_bits{std::byte{0xf0}};
    auto first = pw.pick(0, all_bits);
    BOOST_REQUIRE(first.has_value());
    BOOST_CHECK_EQUAL(first->piece_, 3U);

    // Global cross-task unchoke quota.
    UploadBudget budget;
    budget.max_global_unchoked_ = 2;
    BOOST_CHECK(budget.tryAcquireUnchoke());
    BOOST_CHECK(budget.tryAcquireUnchoke());
    BOOST_CHECK(!budget.tryAcquireUnchoke());
    budget.releaseUnchoke();
    BOOST_CHECK(budget.tryAcquireUnchoke());
    budget.max_global_unchoked_ = 0; // unlimited
    BOOST_CHECK(budget.tryAcquireUnchoke());

    // Adaptive send watermark clamps to [64 KiB, 2 MiB].
    BOOST_CHECK_EQUAL(UploadBudget::adaptiveSendWatermark(0, std::chrono::milliseconds(50)),
                      64U * 1024U);
    BOOST_CHECK_EQUAL(
        UploadBudget::adaptiveSendWatermark(100'000'000, std::chrono::milliseconds(200)),
        2U * 1024U * 1024U);
    const auto mid = UploadBudget::adaptiveSendWatermark(2'000'000, std::chrono::milliseconds(100));
    BOOST_CHECK_EQUAL(mid, 300'000U); // 2 MB/s * 0.1 s * 1.5
}

BOOST_AUTO_TEST_CASE(trackerSessionScrapeLoopback)
{
    namespace asio = boost::asio;
    namespace co = boost::cobalt;
    InfoHash ih{};
    ih.fill(std::byte{0x44});
    PeerId pid{};
    pid.fill(std::byte{0x55});

    auto run_test = [&]() -> co::task<void>
    {
        auto exec = co::this_thread::get_executor();
        asio::ip::tcp::acceptor acceptor(exec, {asio::ip::address_v4::loopback(), 0});
        const auto port = acceptor.local_endpoint().port();

        auto server = [&]() -> co::promise<void>
        {
            const std::string key(reinterpret_cast<const char*>(ih.data()), ih.size());
            const std::string ann_body = "d8:intervali120e5:peers0:e";
            const std::string scr_body =
                "d5:filesd20:" + key + "d8:completei11e10:downloadedi88e10:incompletei4eeee";
            for (int i = 0; i < 2; ++i)
            {
                asio::ip::tcp::socket sock(exec);
                co_await acceptor.async_accept(sock, co::use_op);
                std::string req;
                co_await asio::async_read_until(sock, asio::dynamic_buffer(req), "\r\n\r\n",
                                                co::use_op);
                const bool is_scrape = req.starts_with("GET /scrape?");
                const auto& body = is_scrape ? scr_body : ann_body;
                if (i == 0)
                    BOOST_CHECK(req.starts_with("GET /announce?"));
                else
                    BOOST_CHECK(is_scrape);
                const std::string resp =
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " +
                    std::to_string(body.size()) + "\r\n\r\n" + body;
                co_await asio::async_write(sock, asio::buffer(resp), co::use_op);
            }
        };

        auto server_task = server();
        const std::string url = "http://127.0.0.1:" + std::to_string(port) + "/announce";
        const std::array<TrackerUrl, 1> urls{
            TrackerUrl{url, 0}
        };
        TrackerSession session(urls, ih, pid, 6881, std::chrono::milliseconds(3000));
        BOOST_CHECK(session.nextScrape() == TrackerSession::Clock::time_point::max());
        static_cast<void>(co_await session.announce({0, 1024, 0}));
        BOOST_CHECK(session.nextScrape() < TrackerSession::Clock::time_point::max());
        const auto scr = co_await session.scrape();
        BOOST_CHECK(scr.valid_);
        BOOST_CHECK_EQUAL(scr.complete_, 11U);
        BOOST_CHECK_EQUAL(scr.downloaded_, 88U);
        BOOST_CHECK_EQUAL(scr.incomplete_, 4U);
        co_await server_task;
    };

    co::run(run_test());
}

BOOST_AUTO_TEST_CASE(uploadQueueAdaptiveCapacity)
{
    auto run_test = [&]() -> boost::cobalt::task<void>
    {
        aria2_next::core::BlockingPool pool(1);
        V1Payload payload;
        payload.piece_size_ = block_size;
        payload.length_ = block_size;
        payload.piece_hashes_.resize(1);
        const std::array<aria2_next::bt::File, 1> files{
            aria2_next::bt::File{.slot_ = 1,
                                 .path_ = "test.bin",
                                 .length_ = static_cast<std::int64_t>(payload.length_),
                                 .selected_ = true}
        };
        SeedSource source({}, files, payload, pool);
        SeedOptions opts;
        SeedSwarm swarm{.source_ = source, .options_ = opts, .fail_ = {}, .changed_ = {}};
        UploadQueue queue(swarm);

        // Before sampling, keep the full default pipeline depth.
        BOOST_CHECK_EQUAL(queue.effectiveCapacity(), UploadQueue::capacity);
        // Low throughput + high RTT tightens to minimum 4 blocks.
        queue.recordWatermarkSample(10'000, 100);
        BOOST_CHECK_EQUAL(queue.effectiveCapacity(), 4U);
        // High throughput widens back to capacity (64 blocks = 1 MiB / 16 KiB).
        queue.recordWatermarkSample(50'000'000, 100);
        BOOST_CHECK_EQUAL(queue.effectiveCapacity(), UploadQueue::capacity);
        // Mid-range: 2 MB/s * 0.1 s * 1.5 = 300,000 B -> ceil(300000 / 16384) = 19 blocks.
        queue.recordWatermarkSample(2'000'000, 100);
        BOOST_CHECK_EQUAL(queue.effectiveCapacity(), 19U);
        co_return;
    };

    boost::cobalt::run(run_test());
}

BOOST_AUTO_TEST_CASE(ipFilterCidrAndRangeAndEmuleFile)
{
    IpFilter filter;
    filter.addSpec("192.0.2.0/24, 198.51.100.10-198.51.100.20, 2001:db8::/32");
    BOOST_CHECK(!filter.empty());
    BOOST_CHECK(filter.isBlocked(ip::make_address("192.0.2.42")));
    BOOST_CHECK(filter.isBlocked(ip::make_address("::ffff:192.0.2.1"))); // v4-mapped v6
    BOOST_CHECK(!filter.isBlocked(ip::make_address("192.0.3.1")));
    BOOST_CHECK(filter.isBlocked(ip::make_address("198.51.100.15")));
    BOOST_CHECK(!filter.isBlocked(ip::make_address("198.51.100.21")));
    BOOST_CHECK(filter.isBlocked(ip::make_address("2001:db8::1234")));
    BOOST_CHECK(!filter.isBlocked(ip::make_address("2001:db9::1")));

    // eMule ipfilter.dat format (level < 128 blocks, level >= 128 allows).
    const auto path = std::filesystem::temp_directory_path() / "aria2_next_ipfilter_test.dat";
    {
        std::ofstream out(path);
        out << "# comment line\n";
        out << "10.0.0.1 - 10.0.0.50 , 000 , blocked range\n";
        out << "10.0.1.1 - 10.0.1.50 , 128 , allowed range\n";
    }
    IpFilter file_filter;
    file_filter.loadFile(path);
    std::error_code ec;
    std::filesystem::remove(path, ec);
    BOOST_CHECK(file_filter.isBlocked(ip::make_address("10.0.0.25")));
    BOOST_CHECK(!file_filter.isBlocked(ip::make_address("10.0.1.25")));
}

BOOST_AUTO_TEST_CASE(peerExtensionsDontHave)
{
    PeerExtensions ext;
    ext.local_metadata_ = 1;
    ext.local_donthave_ = 4;
    BOOST_CHECK(ext.receive({0, asBytes("d1:md11:lt_donthavei7e11:ut_metadatai2eee")}));
    BOOST_CHECK_EQUAL(ext.remote_donthave_, 7U);
    BOOST_CHECK(ext.receive({4, asBytes("\x00\x00\x00\x05")}));
    // Conflicting extension IDs must be rejected.
    BOOST_CHECK_THROW(static_cast<void>(ext.receive({0, asBytes("d1:md11:lt_donthavei2eee")})),
                      ProtocolError);
}

BOOST_AUTO_TEST_CASE(dhtScrapeBep33BloomAndQuery)
{
    NodeId local{};
    local.fill(std::byte{0x11});
    DhtQuery q;
    q.method_ = DhtMethod::get_peers;
    q.target_.fill(std::byte{0x22});
    q.scrape_ = true;
    q.want_both_ = false;
    const auto encoded = encodeDhtQuery(q, local, "ab", true);
    BOOST_CHECK(encoded.contains("6:scrapei1e"));

    // All-zero bloom filter -> 0 peers; a few bits set -> small positive count.
    std::array<std::byte, 256> bloom{};
    BOOST_CHECK_EQUAL(estimateDhtBloomCount(bloom), 0U);
    bloom[0] = std::byte{0x03}; // 2 bits set ~ 1 peer
    BOOST_CHECK_EQUAL(estimateDhtBloomCount(bloom), 1U);
    std::string bf_str(reinterpret_cast<const char*>(bloom.data()), bloom.size());
    const std::string reply_pkt = "d1:rd4:BFpe256:" + bf_str + "4:BFsd256:" + bf_str +
                                  "2:id20:" + std::string(20, 'A') + "e1:t2:ab1:y1:re";
    const auto decoded = decodeDhtReply(reply_pkt);
    BOOST_REQUIRE(decoded.seeders_.has_value());
    BOOST_REQUIRE(decoded.leechers_.has_value());
    BOOST_CHECK_EQUAL(*decoded.seeders_, 1U);
    BOOST_CHECK_EQUAL(*decoded.leechers_, 1U);
}

BOOST_AUTO_TEST_CASE(seedSourceSharedLruCache)
{
    namespace fs = std::filesystem;
    const auto tmp = fs::temp_directory_path() / "aria2_next_seed_lru_test.bin";
    std::vector<std::byte> data(block_size * 3);
    for (std::size_t i = 0; i < data.size(); ++i)
        data[i] = static_cast<std::byte>(i & 0xFFU);
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    }
    V1Payload payload;
    payload.piece_size_ = block_size;
    payload.length_ = data.size();
    for (std::size_t p = 0; p < 3; ++p)
        payload.piece_hashes_.push_back(
            sha1Digest(std::span(data).subspan(p * block_size, block_size)));

    auto run_test = [&]() -> boost::cobalt::task<void>
    {
        aria2_next::core::BlockingPool pool(1);
        const std::array<aria2_next::bt::File, 1> files{
            aria2_next::bt::File{.slot_ = 1,
                                 .path_ = tmp.filename().string(),
                                 .length_ = static_cast<std::int64_t>(data.size()),
                                 .selected_ = true}
        };
        SeedSource source(tmp.parent_path(), files, payload, pool);
        // Room for exactly 2 pieces (each piece == block_size == budget / 2).
        source.setCacheBudget(block_size * 2);
        std::vector<std::byte> buf(block_size);
        co_await source.readVerified(0, buf);
        co_await source.readVerified(0, buf); // hit
        BOOST_CHECK_EQUAL(source.cacheMisses(), 1U);
        BOOST_CHECK_EQUAL(source.cacheHits(), 1U);
        co_await source.readVerified(1, buf);
        co_await source.readVerified(2, buf); // evicts piece 0
        BOOST_CHECK_EQUAL(source.cacheBytes(), block_size * 2);
        co_await source.readVerified(0, buf); // miss again
        BOOST_CHECK_EQUAL(source.cacheMisses(), 4U);
        source.setCacheBudget(0);
        BOOST_CHECK_EQUAL(source.cacheBytes(), 0U);
        co_return;
    };

    boost::cobalt::run(run_test());
    std::error_code ec;
    fs::remove(tmp, ec);
}

BOOST_AUTO_TEST_CASE(seedChokeAlgorithms)
{
    using Clock = SeedChokeScheduler::Clock;
    const auto t0 = Clock::now();
    const std::array<SeedChokeScheduler::PeerMetrics, 3> peers{
        SeedChokeScheduler::PeerMetrics{0, true, 100, 0.50}, // midpoint leech
        SeedChokeScheduler::PeerMetrics{1, true, 900, 0.50}, // fastest
        SeedChokeScheduler::PeerMetrics{2, true, 200, 0.98}, // almost seed
    };
    BOOST_CHECK(parseSeedChokingAlgorithm("fastest_upload") ==
                SeedChokingAlgorithm::fastest_upload);
    BOOST_CHECK(parseSeedChokingAlgorithm("anti_leech") == SeedChokingAlgorithm::anti_leech);

    SeedChokeScheduler fast(1, SeedChokingAlgorithm::fastest_upload);
    const auto f = fast.evaluate(peers, t0);
    BOOST_REQUIRE_EQUAL(f.size(), 1U);
    BOOST_CHECK_EQUAL(f[0], 1U);

    SeedChokeScheduler anti(1, SeedChokingAlgorithm::anti_leech);
    const auto a = anti.evaluate(peers, t0);
    BOOST_REQUIRE_EQUAL(a.size(), 1U);
    BOOST_CHECK_EQUAL(a[0], 2U);

    SeedChokeScheduler rr(1, SeedChokingAlgorithm::round_robin);
    const auto r1 = rr.evaluate(peers, t0);
    const auto r2 = rr.evaluate(peers, t0 + std::chrono::seconds(10));
    BOOST_REQUIRE_EQUAL(r1.size(), 1U);
    BOOST_REQUIRE_EQUAL(r2.size(), 1U);
    BOOST_CHECK_NE(r1[0], r2[0]);
}

BOOST_AUTO_TEST_CASE(webSeedBep17TargetBuilder)
{
    InfoHash ih{};
    ih.fill(std::byte{0xAB});
    const auto url =
        WebSeed::buildBep17Target("http://seed.example/webseed", ih, 3, std::pair{0ULL, 16383ULL});
    BOOST_CHECK(url.starts_with("http://seed.example/webseed?info_hash=%AB%AB"));
    BOOST_CHECK(url.ends_with("&piece=3&ranges=0-16383"));
}

BOOST_AUTO_TEST_CASE(createTorrentAndParseRoundtrip)
{
    namespace fs = std::filesystem;
    const auto dir = fs::temp_directory_path() / "aria2_next_create_torrent_dir";
    const auto out_file = fs::temp_directory_path() / "aria2_next_create_torrent_out.torrent";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::remove(out_file, ec);
    fs::create_directories(dir / "sub");
    {
        std::ofstream f1(dir / "a.bin", std::ios::binary);
        f1 << std::string(10000, 'X');
        std::ofstream f2(dir / "sub" / "b.bin", std::ios::binary);
        f2 << std::string(10000, 'Y');
    }

    CreateTorrentResult res;
    auto run_test = [&]() -> boost::cobalt::task<void>
    {
        aria2_next::core::BlockingPool pool(1);
        CreateTorrentOptions opts;
        opts.source_ = dir;
        opts.output_ = out_file;
        opts.trackers_ = {"http://127.0.0.1:8080/announce", "http://127.0.0.1:8081/announce"};
        opts.comment_ = "unit test";
        opts.is_private_ = true;
        res = co_await asyncCreateTorrent(std::move(opts), pool);
    };
    boost::cobalt::run(run_test());

    BOOST_CHECK_EQUAL(res.total_length_, 20000ULL);
    BOOST_CHECK_EQUAL(res.piece_length_, 16384U);
    BOOST_CHECK_EQUAL(res.pieces_, 2U);

    std::ifstream in(out_file, std::ios::binary);
    const std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    fs::remove_all(dir, ec);
    fs::remove(out_file, ec);

    const auto parsed = parseTorrent(raw);
    BOOST_REQUIRE(parsed.has_value());
    BOOST_CHECK(parsed->info_.multi_);
    BOOST_CHECK(parsed->info_.private_);
    BOOST_CHECK_EQUAL(parsed->info_.total_length_, 20000);
    BOOST_CHECK_EQUAL(parsed->trackers_.size(), 2U);
    BOOST_CHECK(parsed->info_.hash_v1_ == res.info_hash_);
}

BOOST_AUTO_TEST_CASE(trackerSessionDynamicAddRemove)
{
    InfoHash ih{};
    ih.fill(std::byte{0x12});
    PeerId pid{};
    pid.fill(std::byte{0x34});
    const std::array<TrackerUrl, 1> urls{
        TrackerUrl{"http://127.0.0.1:9991/announce", 0}
    };
    TrackerSession session(urls, ih, pid, 6881, std::chrono::milliseconds(1000));
    BOOST_CHECK(!session.addTracker("http://127.0.0.1:9991/announce", 0)); // duplicate
    BOOST_CHECK(session.addTracker("http://127.0.0.1:9992/announce", 1));
    BOOST_CHECK(session.removeTracker("http://127.0.0.1:9992/announce"));
    BOOST_CHECK(!session.removeTracker("http://127.0.0.1:9992/announce"));
}

BOOST_AUTO_TEST_CASE(webSeedMirrorsBep17Loopback)
{
    namespace asio = boost::asio;
    namespace co = boost::cobalt;
    InfoHash ih{};
    ih.fill(std::byte{0x77});
    const std::string expected = "0123456789ABCDEF";

    auto run_test = [&]() -> co::task<void>
    {
        auto exec = co::this_thread::get_executor();
        asio::ip::tcp::acceptor acceptor(exec, {asio::ip::address_v4::loopback(), 0});
        const auto port = acceptor.local_endpoint().port();

        auto server = [&]() -> co::promise<void>
        {
            asio::ip::tcp::socket sock(exec);
            co_await acceptor.async_accept(sock, co::use_op);
            std::string req;
            co_await asio::async_read_until(sock, asio::dynamic_buffer(req), "\r\n\r\n",
                                            co::use_op);
            BOOST_CHECK(req.starts_with("GET /seed?info_hash=wwwwwwwwwwwwwwwwwwww"));
            BOOST_CHECK(req.contains("&piece=1&ranges=4-19"));
            BOOST_CHECK(!req.contains("Range:"));
            const std::string resp =
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 16\r\n\r\n" + expected;
            co_await asio::async_write(sock, asio::buffer(resp), co::use_op);
        };

        auto server_task = server();
        const std::array<std::string, 1> http_seeds{"http://127.0.0.1:" + std::to_string(port) +
                                                    "/seed"};
        WebSeedMirrors mirrors({}, false, {}, http_seeds, ih, 16384U);
        BOOST_CHECK(mirrors.available());
        BOOST_CHECK(mirrors.isBep17());
        std::vector<std::byte> buf(expected.size());
        co_await mirrors.current().readBep17(mirrors.infoHash(), mirrors.pieceSize(), 16388U, buf,
                                             std::chrono::milliseconds(3000));
        mirrors.close();
        co_await server_task;
        const std::string actual(reinterpret_cast<const char*>(buf.data()), buf.size());
        BOOST_CHECK_EQUAL(actual, expected);
    };

    co::run(run_test());
}

BOOST_AUTO_TEST_CASE(dhtLookupBep33ScrapeAggregation)
{
    namespace asio = boost::asio;
    namespace co = boost::cobalt;
    namespace ip = asio::ip;
    NodeId local_id{}, remote_id{};
    local_id.fill(std::byte{0x10});
    remote_id.fill(std::byte{0x20});
    InfoHash ih{};
    ih.fill(std::byte{0x30});

    auto run_test = [&]() -> co::task<void>
    {
        auto exec = co::this_thread::get_executor();
        ip::udp::socket mock(exec, ip::udp::endpoint(ip::address_v4::loopback(), 0));
        const auto mock_ep = mock.local_endpoint();

        auto responder = [&]() -> co::promise<void>
        {
            std::array<char, 2048> buf{};
            ip::udp::endpoint sender;
            const auto n = co_await mock.async_receive_from(asio::buffer(buf), sender, co::use_op);
            const auto pkt = decodeDhtPacket(std::string_view(buf.data(), n));
            const auto* req = std::get_if<DhtRequest>(&pkt);
            BOOST_REQUIRE(req != nullptr);
            BOOST_CHECK(req->query_.method_ == DhtMethod::get_peers);
            std::array<std::byte, 256> bloom_s{};
            std::array<std::byte, 256> bloom_p{};
            bloom_s[0] = std::byte{0x03}; // 2 bits -> ~1
            bloom_p[0] = std::byte{0x0F}; // 4 bits -> ~2
            const std::string bfs(reinterpret_cast<const char*>(bloom_s.data()), bloom_s.size());
            const std::string bfp(reinterpret_cast<const char*>(bloom_p.data()), bloom_p.size());
            const std::string rid(reinterpret_cast<const char*>(remote_id.data()),
                                  remote_id.size());
            const std::string resp = "d1:rd4:BFpe256:" + bfp + "4:BFsd256:" + bfs +
                                     "2:id20:" + rid + "5:nodes0:5:token2:tke1:t" +
                                     std::to_string(req->transaction_.size()) + ":" +
                                     req->transaction_ + "1:y1:re";
            co_await mock.async_send_to(asio::buffer(resp), sender, co::use_op);
        };

        auto responder_task = responder();
        DhtRpc rpc({
            DhtNode{local_id, ip::udp::endpoint(ip::address_v4::loopback(), 0)}
        });
        DhtLookup lookup(rpc, std::chrono::milliseconds(1000), std::chrono::milliseconds(3000));
        auto* tbl = lookup.routes(ip::udp::v4());
        BOOST_REQUIRE(tbl != nullptr);
        tbl->confirm({remote_id, mock_ep}, std::chrono::steady_clock::now());
        const auto res = co_await lookup.getPeers(ih, 0);
        co_await responder_task;
        co_await rpc.shutdown();
        BOOST_REQUIRE(res.scrape_seeders_.has_value());
        BOOST_REQUIRE(res.scrape_leechers_.has_value());
        BOOST_CHECK_EQUAL(*res.scrape_seeders_, 1U);
        BOOST_CHECK_EQUAL(*res.scrape_leechers_, 2U);
    };

    co::run(run_test());
}
