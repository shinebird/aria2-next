#define BOOST_TEST_MODULE Aria2NextBtSeedTests

#include "core/DownloadItem.hpp"
#include "protocol/bt/native/SeedListener.hpp"
#include "protocol/bt/native/SeedSession.hpp"
#include "protocol/bt/native/SeedSource.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <exception>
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
