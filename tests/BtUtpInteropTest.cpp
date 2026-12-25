#define BOOST_TEST_MODULE Aria2NextBtUtpInteropTests
#include "BtUtpLibtorrentFixture.hpp"
#include "core/BlockingPool.hpp"
#include "net/UtpContext.hpp"
#include "protocol/bt/native/SeedListener.hpp"
#include "protocol/bt/native/SeedSession.hpp"
#include "protocol/bt/native/SeedSource.hpp"
#include "protocol/bt/native/SwarmDownload.hpp"
#include "protocol/bt/native/VerifiedPieces.hpp"
#include "storage/SingleFileDiskAdaptor.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/test/unit_test.hpp>

namespace
{
    namespace asio = boost::asio;
    namespace co = boost::cobalt;
    namespace fs = std::filesystem;
    using namespace aria2_next;
    using namespace aria2_next::bt::native;

    struct TempDir
    {
            fs::path path_;

            explicit TempDir(const char* name)
                : path_(
                      fs::temp_directory_path() /
                      (std::string("aria2_next_utp_interop_") + name + "_" +
                       std::to_string(std::chrono::steady_clock::now().time_since_epoch().count())))
            {
                fs::create_directories(path_);
            }

            ~TempDir()
            {
                std::error_code ec;
                fs::remove_all(path_, ec);
            }
    };

    auto readFile(const fs::path& path) -> std::vector<std::byte>
    {
        std::ifstream in(path, std::ios::binary | std::ios::ate);
        BOOST_REQUIRE(in.is_open());
        const auto size = static_cast<std::size_t>(in.tellg());
        in.seekg(0, std::ios::beg);
        std::vector<std::byte> data(size);
        in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(size));
        BOOST_REQUIRE(in.good());
        return data;
    }

    auto toPayload(const test_utp::TorrentFixtureData& fixture) -> V1Payload
    {
        V1Payload payload;
        payload.info_hash_ = fixture.info_hash_;
        payload.length_ = fixture.length_;
        payload.piece_size_ = fixture.piece_size_;
        payload.piece_hashes_ = fixture.piece_hashes_;
        return payload;
    }

    auto makePeerId(std::byte tag) -> PeerId
    {
        PeerId id{};
        constexpr char prefix[] = "-AN0001-";
        std::memcpy(id.data(), prefix, 8U);
        id[8] = tag;
        return id;
    }

    auto runNativeFromLibtorrent(bool lt_enable_tcp, bool lt_enable_utp, const char* name)
        -> co::task<void>
    {
        TempDir dir(name);
        const fs::path seed_dir = dir.path_ / "seed";
        const fs::path dl_dir = dir.path_ / "dl";
        fs::create_directories(seed_dir);
        fs::create_directories(dl_dir);

        const auto fixture =
            test_utp::createTorrentFixture(seed_dir.string(), 256U * 1024U, 0x12345678U);
        const auto payload = toPayload(fixture);

        test_utp::LtPeerNode lt_node(lt_enable_tcp, lt_enable_utp);
        lt_node.addSeed(fixture, seed_dir.string());
        const auto listen_port = lt_node.listenPort();
        BOOST_REQUIRE_NE(listen_port, 0U);

        net::UtpOptions utp_opts;
        utp_opts.bind_address_v4_ = asio::ip::address_v4::loopback();
        utp_opts.listen_port_ = 0U;
        utp_opts.initial_rto_ms_ = 120U;
        utp_opts.min_rto_ms_ = 80U;
        utp_opts.max_retransmissions_ = lt_enable_utp ? 8U : 2U;
        net::UtpContext utp(utp_opts);
        utp.open();

        core::BlockingPool pool(2);
        SessionBudget budget;
        SwarmDownload swarm(budget, pool);

        const fs::path out_path = dl_dir / fixture.file_name_;
        auto disk = storage::SingleFileDiskAdaptor::makeProxy(out_path, pool);

        SwarmOptions opts;
        opts.peer_id_ = makePeerId(std::byte{'D'});
        opts.initial_peers_.emplace_back(asio::ip::address_v4::loopback(), listen_port);
        opts.utp_ = &utp;
        opts.peer_timeout_ = std::chrono::seconds(10);
        opts.retry_delay_ = std::chrono::milliseconds(100);
        opts.max_peers_ = 2U;

        const auto res = co_await swarm.run(payload, std::move(opts), std::move(disk));
        BOOST_CHECK_EQUAL(res.written_, payload.length_);
        BOOST_CHECK(readFile(out_path) == fixture.payload_);

        if (lt_enable_utp)
        {
            BOOST_CHECK_GT(utp.stats().packets_received_, 0U);
        }

        co_await utp.shutdown();
    }

    auto runLibtorrentFromNativeSeed() -> co::task<void>
    {
        TempDir dir("lt_from_native");
        const fs::path seed_dir = dir.path_ / "seed";
        const fs::path dl_dir = dir.path_ / "dl";
        fs::create_directories(seed_dir);
        fs::create_directories(dl_dir);

        const auto fixture =
            test_utp::createTorrentFixture(seed_dir.string(), 256U * 1024U, 0x87654321U);
        const auto payload = toPayload(fixture);

        core::BlockingPool pool(2);
        std::vector<bt::File> files = {
            bt::File{0, fixture.file_name_, static_cast<std::int64_t>(payload.length_), 0, true}
        };
        SeedSource source(seed_dir, files, payload, pool);

        SeedOptions seed_opts;
        seed_opts.address_ = asio::ip::address_v4::loopback();
        seed_opts.port_ = 0U;
        seed_opts.enable_utp_ = true;
        seed_opts.incoming_only_ = true;
        seed_opts.peer_id_ = makePeerId(std::byte{'S'});
        seed_opts.max_peers_ = 2U;
        seed_opts.peer_timeout_ = std::chrono::seconds(10);

        SeedListener listener;
        const auto port = listener.open(seed_opts);
        BOOST_REQUIRE_NE(port, 0U);
        BOOST_REQUIRE(listener.utpContext() != nullptr);

        VerifiedPieces verified(payload);
        for (std::uint32_t i = 0U; i < verified.count(); ++i)
        {
            verified.mark(i);
        }

        SeedSession seed_session(source, seed_opts);
        auto seed_task = seed_session.runCommitted(listener, {}, verified);

        test_utp::LtPeerNode lt_node(false, true);
        lt_node.addDownloader(fixture, dl_dir.string());

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
        asio::steady_timer timer(co::this_thread::get_executor());
        bool is_seed = false;
        std::uint64_t ticks = 0U;
        while (std::chrono::steady_clock::now() < deadline)
        {
            if (ticks % 4U == 0U)
            {
                lt_node.connectPeer(port);
            }
            ++ticks;
            if (lt_node.isSeed())
            {
                is_seed = true;
                break;
            }
            timer.expires_after(std::chrono::milliseconds(50));
            co_await co::as_tuple(timer.async_wait(co::use_op));
        }

        const auto utp_recv = listener.utpContext()->stats().packets_received_;
        seed_session.cancel();
        co_await seed_task;
        co_await listener.close();

        BOOST_CHECK(is_seed);
        BOOST_CHECK_GT(utp_recv, 0U);
        if (is_seed)
        {
            BOOST_CHECK(readFile(dl_dir / fixture.file_name_) == fixture.payload_);
        }
    }
} // namespace

BOOST_AUTO_TEST_CASE(nativeUtpDownloadFromLibtorrentUtpOnlySeedTest)
{
    co::run(runNativeFromLibtorrent(false, true, "native_from_lt_utp"));
}

BOOST_AUTO_TEST_CASE(libtorrentUtpDownloadFromNativeSeedTest)
{
    co::run(runLibtorrentFromNativeSeed());
}

BOOST_AUTO_TEST_CASE(nativeFallbackToTcpWhenLibtorrentDisablesUtpTest)
{
    co::run(runNativeFromLibtorrent(true, false, "native_fallback_tcp"));
}
