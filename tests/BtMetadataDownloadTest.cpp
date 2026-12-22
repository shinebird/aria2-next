#define BOOST_TEST_MODULE Aria2NextBtMetadataDownloadTests
#include "checksum/DigestEngine.hpp"
#include "core/BlockingPool.hpp"
#include "protocol/bt/native/BudgetSlot.hpp"
#include "protocol/bt/native/MetadataDownload.hpp"
#include "protocol/bt/native/MetadataProtocol.hpp"
#include "protocol/bt/native/PeerExtensions.hpp"

#include <chrono>
#include <cstddef>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/asio/error.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>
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
    using namespace aria2_next::bt::native;
    using aria2_next::core::BlockingPool;
    using Endpoint = asio::ip::tcp::endpoint;
    using Milliseconds = std::chrono::milliseconds;

    auto bytes(std::string_view text) { return std::as_bytes(std::span(text)); }

    auto queued() -> co::task<void>
    {
        SessionBudget budget({1, 1, 1, 1024});
        BlockingPool pool(1);
        {
            BudgetSlot holder(budget);
            const bool cancelled = false;
            co_await holder.acquire(1024, cancelled);
            const auto held = budget.used();
            MetadataDownload op(budget, pool);
            auto waiting = op.run({}, {}, {});
            op.cancel();
            try
            {
                co_await waiting;
                BOOST_FAIL("Queued metadata operation succeeded");
            }
            catch (const boost::system::system_error& e)
            {
                BOOST_CHECK(e.code() == asio::error::operation_aborted);
            }
            BOOST_CHECK(budget.used() == held);
        }
        BOOST_CHECK(budget.used() == BudgetUsage{});
    }

    auto cancelLater(asio::steady_timer& timer, MetadataDownload& op) -> co::promise<void>
    {
        const auto [ec] = co_await co::as_tuple(timer.async_wait(co::use_op));
        if (!ec)
        {
            op.cancel();
            op.cancel();
        }
    }

    auto transfer(InfoHash hash, std::vector<Endpoint> peers, BudgetUsage limits,
                  Milliseconds timeout, Milliseconds delay) -> co::task<void>
    {
        SessionBudget budget(limits);
        BlockingPool pool(1);
        aria2_next::core::TokenBucket task, shared;
        std::size_t received = 0;
        const MetadataFlow flow{task, &shared, [&](std::size_t n)
                                {
                                    BOOST_REQUIRE_GT(n, 0U);
                                    BOOST_REQUIRE_LE(n, block_size);
                                    received += n;
                                }};
        MetadataDownload op(budget, pool, &flow);
        PeerId id;
        id.fill(std::byte{0x37});
        asio::steady_timer timer(co::this_thread::get_executor(), delay);
        std::optional<co::promise<void>> cancel;
        if (delay.count())
            cancel.emplace(cancelLater(timer, op));
        try
        {
            const auto torrent = co_await op.run(hash, id, std::move(peers), timeout);
            BOOST_CHECK_GE(received, torrent.size() - 8U);
            auto digest = aria2_next::checksum::DigestEngine::create("sha-256").value();
            digest.update(bytes(torrent));
            std::cout << "TORRENT " << torrent.size() << " " << digest.finalizeHex() << std::endl;
        }
        catch (const ProtocolError& e)
        {
            std::cout << "PROTOCOL " << e.what() << std::endl;
        }
        catch (const boost::system::system_error& e)
        {
            std::cout << (e.code() == asio::error::operation_aborted ? "CANCELLED" : "DISCONNECTED")
                      << std::endl;
        }
        timer.cancel();
        if (cancel)
            co_await *cancel;
        BOOST_REQUIRE(budget.used() == BudgetUsage{});
        const auto peak = budget.peak();
        BOOST_CHECK_EQUAL(peak.tasks_, 1U);
        BOOST_CHECK_EQUAL(peak.peers_, 1U);
        BOOST_CHECK_LE(peak.requests_, 4U);
        BOOST_CHECK_LE(peak.requests_, limits.requests_);
        BOOST_CHECK_LE(peak.piece_bytes_, limits.piece_bytes_);
        std::cout << "RECEIVED " << received << std::endl;
        std::cout << "PEAK " << peak.requests_ << ' ' << peak.piece_bytes_ << std::endl;
    }
} // namespace

BOOST_AUTO_TEST_CASE(metadataMessages)
{
    for (const auto type : {MetadataType::request, MetadataType::reject})
    {
        const auto header = encodeMetadataHeader(type, 4294967295U);
        const auto msg = decodeMetadata(header.bytes());
        BOOST_REQUIRE(msg);
        BOOST_CHECK(msg->type_ == type);
        BOOST_CHECK_EQUAL(msg->piece_, 4294967295U);
    }
    const auto header = encodeMetadataHeader(MetadataType::data, 1, block_size + 3);
    std::vector<std::byte> packet(header.bytes().begin(), header.bytes().end());
    packet.resize(packet.size() + 3);
    const auto msg = decodeMetadata(packet);
    BOOST_REQUIRE(msg);
    BOOST_CHECK(msg->type_ == MetadataType::data);
    BOOST_CHECK_EQUAL(msg->total_, block_size + 3);
    BOOST_CHECK(msg->block_.data() == packet.data() + header.length_);
    BOOST_CHECK_EQUAL(msg->block_.size(), 3U);
    BOOST_CHECK(!decodeMetadata(bytes("d8:msg_typei42ee")));
    for (const auto* bad :
         {"", "de", "d8:msg_typei1ee", "d8:msg_typei1e5:piecei0eea", "d8:msg_typei0e5:piecei-1ee",
          "d8:msg_typei2e5:piecei0eea", "d8:msg_typei0e5:piecei4294967296ee",
          "d8:msg_typei0e5:piecei0e5:piecei0ee", "d8:msg_typei1e5:piecei0e10:total_sizei1eeab",
          "d8:msg_typei1e5:piecei1e10:total_sizei1eea"})
        BOOST_CHECK_THROW(decodeMetadata(bytes(bad)), ProtocolError);
}

BOOST_AUTO_TEST_CASE(metadataSizeUpdates)
{
    PeerExtensions ext;
    const auto update = [&](std::string_view handshake)
    { return ext.receive({0, bytes(handshake)}); };
    BOOST_CHECK(update("d13:metadata_sizei-1ee"));
    BOOST_CHECK_EQUAL(ext.remote_metadata_size_, 0U);
    ext.local_metadata_ = 1;
    for (const auto* bad :
         {"d13:metadata_sizei-1ee", "d13:metadata_sizei0ee", "d13:metadata_sizei4294967296ee",
          "d13:metadata_sizei1e13:metadata_sizei1ee"})
        BOOST_CHECK_THROW(update(bad), ProtocolError);
    BOOST_REQUIRE(update("d13:metadata_sizei13ee"));
    BOOST_REQUIRE(update("d1:md11:ut_metadatai5eee"));
    BOOST_CHECK_THROW(update("d1:md11:ut_metadatai6ee13:metadata_sizei14ee"), ProtocolError);
    BOOST_CHECK_EQUAL(ext.remote_metadata_size_, 13U);
    BOOST_CHECK_EQUAL(ext.remote_metadata_, 5U);
}

BOOST_AUTO_TEST_CASE(cancelQueued) { co::run(queued()); }

BOOST_AUTO_TEST_CASE(localMetadata)
{
    const auto& suite = boost::unit_test::framework::master_test_suite();
    if (suite.argc == 1)
        return;
    BOOST_REQUIRE_GE(suite.argc, 7);
    const std::string hex(suite.argv[1]);
    InfoHash hash;
    BOOST_REQUIRE_EQUAL(hex.size(), hash.size() * 2);
    for (std::size_t i = 0; i < hash.size(); ++i)
        hash[i] = static_cast<std::byte>(std::stoul(hex.substr(i * 2, 2), nullptr, 16));
    const BudgetUsage limits{1, 1, static_cast<std::uint32_t>(std::stoul(suite.argv[2])),
                             std::stoull(suite.argv[3])};
    std::vector<Endpoint> peers;
    for (int i = 6; i < suite.argc; ++i)
    {
        const std::string arg(suite.argv[i]);
        peers.emplace_back(asio::ip::make_address(arg.front() == '6' ? "::1" : "127.0.0.1"),
                           static_cast<unsigned short>(std::stoul(arg.substr(2))));
    }
    co::run(transfer(hash, std::move(peers), limits, Milliseconds(std::stoul(suite.argv[4])),
                     Milliseconds(std::stoul(suite.argv[5]))));
}
