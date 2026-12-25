#define BOOST_TEST_MODULE aria2_next_bt_ext_v2_tests

#include "protocol/bt/native/DhtRoutingTable.hpp"
#include "protocol/bt/native/PeerExtensions.hpp"
#include "protocol/bt/native/PeerPriority.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"
#include "protocol/bt/native/PieceWindow.hpp"
#include "protocol/bt/native/SeedListener.hpp"
#include "protocol/bt/native/SeedPeer.hpp"
#include "protocol/bt/native/SeedSource.hpp"
#include "protocol/bt/native/TrackerReply.hpp"
#include "protocol/bt/native/TrackerSession.hpp"
#include "protocol/bt/native/V1Payload.hpp"
#include "protocol/bt/native/VerifiedPieces.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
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
