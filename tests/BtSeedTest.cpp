#define BOOST_TEST_MODULE Aria2NextBtSeedTests

#include "checksum/DigestEngine.hpp"
#include "core/DownloadItem.hpp"
#include "protocol/bt/native/SeedListener.hpp"
#include "protocol/bt/native/SeedSession.hpp"
#include "protocol/bt/native/SeedSource.hpp"
#include "protocol/bt/native/VerifiedPieces.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include <boost/asio/ip/tcp.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/test/unit_test.hpp>

namespace
{
    using namespace aria2_next;
    using namespace bt::native;
    namespace co = boost::cobalt;
    namespace asio = boost::asio;
    using asio::ip::tcp;

    auto stopOnClose(tcp::socket& control, SeedSession& seed) -> co::promise<void>
    {
        co_await co::as_tuple(control.async_wait(tcp::socket::wait_read, co::use_op));
        seed.cancel();
        seed.cancel();
    }

    auto routes() -> co::task<void>
    {
        SeedListener listener;
        SeedOptions options;
        listener.open(options);
        InfoHash first{}, second{}, other{};
        second.front() = std::byte{1};
        other.front() = std::byte{2};
        const auto bind = [&](const InfoHash& key, const std::optional<InfoHash>& alias)
        {
            listener.attachSeed(
                key, alias,
                [](std::unique_ptr<PeerWire>, const Handshake&, const tcp::endpoint&) {},
                [] { return true; }, [](std::exception_ptr) {});
        };
        bind(first, second);
        BOOST_CHECK_THROW(bind(other, second), ProtocolError);
        BOOST_CHECK_THROW(bind(second, {}), ProtocolError);
        BOOST_CHECK_THROW(bind(first, other), ProtocolError);
        // The failed secondary registration must have released only "other".
        bind(other, {});
        listener.detachSeed(first, second);
        BOOST_CHECK_THROW(bind(other, {}), ProtocolError);
        bind(second, first);
        listener.detachSeed(second, first);
        listener.detachSeed(other, {});
        co_await listener.close();
    }

    auto exercise(char** argv) -> co::task<void>
    {
        tcp::socket control(co::this_thread::get_executor());
        const auto port = static_cast<std::uint16_t>(std::stoul(argv[1]));
        co_await control.async_connect({asio::ip::address_v4::loopback(), port}, co::use_op);

        core::BlockingPool pool(2);
        core::OutputReservations paths;
        std::shared_ptr<bt::Task> task;
        V1Payload payload;
        co_await pool.asyncRun(
            [&]
            {
                option::OptionStore opts;
                option::applyDefaultValues(opts);
                opts.put(option::PrefId::dir, ".");
                opts.put(option::PrefId::gid, "0000000000000001");
                opts.put(option::PrefId::check_integrity, "true");
                task = bt::load(opts, "test.torrent", {});
                auto& status = task->status_;
                if (status.metadata_ || status.trackers_.size() != 1)
                    throw ProtocolError("Expected local v1 fixture with one tracker");
                payload = bt::nativePayload(*task);
                auto names = core::reserveTorrent(status, opts, paths, false);
                for (std::size_t i = 0; i < names.size(); ++i)
                    status.files_[i].path_ = std::move(names[i]);
            });

        SeedOptions options;
        options.tracker_ = task->status_.trackers_.front();
        options.peer_id_.fill(std::byte{'S'});
        options.upload_rate_ = std::stoull(argv[2]);
        options.peer_timeout_ = std::chrono::milliseconds(std::stoul(argv[3]));
        options.ipv6_ = std::string_view(argv[4]) == "dual";
        const SeedSource source(".", task->status_.files_, payload, pool);
        SeedSession seed(source, std::move(options));
        auto stop = stopOnClose(control, seed);
        std::exception_ptr error;
        std::uint64_t uploaded = 0;
        try
        {
            uploaded = co_await seed.run();
        }
        catch (...)
        {
            error = std::current_exception();
        }
        control.close();
        co_await stop;
        if (error)
            std::rethrow_exception(error);
        std::cout << "NATIVE UPLOADED " << uploaded << std::endl;
    }
} // namespace

BOOST_AUTO_TEST_CASE(hybridRoutes) { co::run(routes()); }

BOOST_AUTO_TEST_CASE(pieceBounds)
{
    core::BlockingPool pool(1);
    std::array<bt::File, 2> files{
        {{0, "one", 8}, {1, "two", block_size}}
    };
    V1Payload payload;
    payload.length_ = block_size + 8;
    payload.piece_size_ = block_size;
    payload.piece_hashes_.resize(2);
    const SeedSource source(".", files, payload, pool);
    BOOST_CHECK_EQUAL(source.pieceLength(0), block_size);
    BOOST_CHECK_EQUAL(source.pieceLength(1), 8U);
    BOOST_CHECK_THROW(source.pieceLength(2), ProtocolError);
    BOOST_CHECK_THROW(source.pieceLength(UINT32_MAX), ProtocolError);
    files[1].length_--;
    BOOST_CHECK_THROW(SeedSource(".", files, payload, pool), ProtocolError);
}

BOOST_AUTO_TEST_CASE(localSeed)
{
    auto& suite = boost::unit_test::framework::master_test_suite();
    if (suite.argc == 1)
        return;
    BOOST_REQUIRE_EQUAL(suite.argc, 5);
    co::run(exercise(suite.argv));
}

BOOST_AUTO_TEST_CASE(scanPipelineAndPieceBytesCache)
{
    auto run_coro = []() -> co::task<void>
    {
        const auto dir = std::filesystem::temp_directory_path() / "aria2_next_bt_seed_scan_test";
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir);
        constexpr std::uint32_t piece_sz = block_size;
        constexpr std::uint32_t piece_cnt = 6U;
        const std::uint64_t total_len = static_cast<std::uint64_t>(piece_sz) * piece_cnt;
        std::vector<std::byte> content(total_len);
        for (std::size_t i = 0U; i < content.size(); ++i)
            content[i] = static_cast<std::byte>((i * 73U + 19U) & 0xFFU);

        V1Payload payload;
        payload.length_ = total_len;
        payload.piece_size_ = piece_sz;
        payload.piece_hashes_.resize(piece_cnt);
        for (std::uint32_t i = 0U; i < piece_cnt; ++i)
        {
            auto dig = checksum::DigestEngine::create("sha-1");
            BOOST_REQUIRE(dig.has_value());
            dig->update(std::span(content).subspan(std::size_t(i) * piece_sz, piece_sz));
            const auto hex = dig->finalizeHex();
            BOOST_REQUIRE_EQUAL(hex.size(), 40U);
            auto hexVal = [](char c) -> unsigned
            {
                return c >= '0' && c <= '9'   ? static_cast<unsigned>(c - '0')
                       : c >= 'a' && c <= 'f' ? static_cast<unsigned>(c - 'a' + 10)
                                              : static_cast<unsigned>(c - 'A' + 10);
            };
            for (std::size_t b = 0U; b < 20U; ++b)
                payload.piece_hashes_[i][b] =
                    static_cast<std::byte>((hexVal(hex[b * 2]) << 4U) | hexVal(hex[b * 2 + 1]));
        }

        // Write pieces 0..4, corrupt piece 2, leave piece 5 missing (short file).
        std::vector<std::byte> on_disk(std::size_t(5) * piece_sz);
        std::memcpy(on_disk.data(), content.data(), on_disk.size());
        on_disk[std::size_t(2) * piece_sz] ^= std::byte{0xFF};
        {
            std::ofstream out(dir / "data.bin", std::ios::binary | std::ios::trunc);
            out.write(reinterpret_cast<const char*>(on_disk.data()),
                      static_cast<std::streamsize>(on_disk.size()));
        }

        core::BlockingPool pool(2);
        std::array<bt::File, 1> files{{{0, "data.bin", total_len}}};
        {
            SeedSource source(dir, files, payload, pool);
            VerifiedPieces verified(payload);
            bool stopping = false;
            const bool missing_empty = co_await source.scan(verified, stopping);
            BOOST_CHECK(!missing_empty);
            BOOST_CHECK(verified.has(0));
            BOOST_CHECK(verified.has(1));
            BOOST_CHECK(!verified.has(2));
            BOOST_CHECK(verified.has(3));
            BOOST_CHECK(verified.has(4));
            BOOST_CHECK(!verified.has(5));

            source.setCacheBudget(std::size_t(piece_sz) * 4U);
            const auto p0_a = co_await source.readVerifiedRangeShared(0);
            const auto p0_b = co_await source.readVerifiedRangeShared(0);
            BOOST_REQUIRE(p0_a != nullptr && p0_b != nullptr);
            BOOST_CHECK(p0_a.get() == p0_b.get());
            BOOST_CHECK_EQUAL(source.cacheHits(), 1U);
            BOOST_CHECK_EQUAL(p0_a->size(), piece_sz);
            BOOST_CHECK(std::memcmp(p0_a->data(), content.data(), piece_sz) == 0);
            // Repeated read must also succeed without per-read file->size() regressions.
            const auto p1 = co_await source.readVerifiedRangeShared(1);
            BOOST_REQUIRE(p1 != nullptr);
            BOOST_CHECK(std::memcmp(p1->data(), content.data() + piece_sz, piece_sz) == 0);
        }

        std::filesystem::remove_all(dir);
    };
    co::run(run_coro());
}
