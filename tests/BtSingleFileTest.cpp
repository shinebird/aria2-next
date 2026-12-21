#define BOOST_TEST_MODULE Aria2NextBtSingleFileTests
#include "core/BlockingPool.hpp"
#include "protocol/bt/native/SingleFileDownload.hpp"
#include "storage/SingleFileDiskAdaptor.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/asio/error.hpp>
#include <boost/asio/ip/tcp.hpp>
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
    using aria2_next::net::CobaltTcpSocket;
    using aria2_next::net::wrapTcpSocket;
    using aria2_next::storage::SingleFileDiskAdaptor;
    using asio::ip::tcp;

    auto cancellation() -> co::task<void>
    {
        const auto ex = co::this_thread::get_executor();
        tcp::acceptor listener(ex, {asio::ip::address_v4::loopback(), 0});
        CobaltTcpSocket client(ex), server(ex);
        co_await client.async_connect(listener.local_endpoint(), co::use_op);
        co_await listener.async_accept(server, co::use_op);
        PeerWire wire(wrapTcpSocket(std::move(client)));
        PeerWire seed(wrapTcpSocket(std::move(server)));
        BlockingPool pool(1);
        SingleFileDownload op(wire, pool);
        SingleFileV1 file{{}, 1, block_size, {InfoHash{}}};
        auto result = op.run(std::move(file), {}, SingleFileDiskAdaptor::makeProxy({}, pool));
        static_cast<void>(co_await seed.readHandshake());
        op.cancel();
        op.cancel();
        BOOST_CHECK_THROW(co_await result, boost::system::system_error);
        BOOST_CHECK_THROW(co_await op.run({}, {}, {}), std::logic_error);
    }

    // Faults only exist in this test adaptor. The real write and close use the normal disk path.
    struct TestDisk : SingleFileDiskAdaptor
    {
            TestDisk(const std::filesystem::path& path, BlockingPool& pool, SingleFileDownload& op,
                     std::string_view mode)
                : SingleFileDiskAdaptor(path, pool), op_(op), mode_(mode)
            {
            }

            auto writeAt(std::uint64_t offset, std::span<const std::byte> buffer)
                -> co::promise<void>
            {
                if (mode_ == "write" && offset)
                    throw std::runtime_error("injected write failure");
                auto pending = SingleFileDiskAdaptor::writeAt(offset, buffer);
                if (mode_ == "cancel-write")
                    op_.cancel();
                co_await pending;
            }

            auto flushAndClose() -> co::promise<void>
            {
                if (mode_ == "sync")
                    throw std::runtime_error("injected sync failure");
                auto pending = SingleFileDiskAdaptor::flushAndClose();
                if (mode_ == "cancel-sync")
                    op_.cancel();
                co_await pending;
            }

            SingleFileDownload& op_;
            std::string_view mode_;
    };

    auto transfer(SingleFileV1 file, unsigned short port, std::string_view mode) -> co::task<void>
    {
        BlockingPool pool(1);
        CobaltTcpSocket socket(co::this_thread::get_executor());
        const tcp::endpoint endpoint(asio::ip::address_v4::loopback(), port);
        co_await socket.async_connect(endpoint, co::use_op);
        PeerWire peer(wrapTcpSocket(std::move(socket)));
        SingleFileDownload op(peer, pool);
        PeerId local{};
        local.fill(std::byte{0x37});
        const auto output = std::filesystem::current_path() / "result.bin";
        if (std::filesystem::exists(output))
            throw std::runtime_error("Expected a fresh test output");
        auto disk = mode == "normal"
                        ? SingleFileDiskAdaptor::makeProxy(output, pool)
                        : pro::make_proxy<aria2_next::storage::DiskAdaptorFacade, TestDisk>(
                              output, pool, op, mode);
        const auto result = co_await op.run(std::move(file), local, std::move(disk));
        std::cout << "COMMITTED " << result.written_ << ' ' << result.retries_ << ' '
                  << result.peak_requests_ << std::endl;
    }

    auto metadata() -> SingleFileV1
    {
        std::ifstream input("test.torrent", std::ios::binary | std::ios::ate);
        const auto size = input.tellg();
        if (size <= 0 || size > 1024 * 1024)
            throw std::runtime_error("Invalid test fixture size");
        std::vector<std::byte> bytes(static_cast<std::size_t>(size));
        if (!input.seekg(0).read(reinterpret_cast<char*>(bytes.data()), size))
            throw std::runtime_error("Cannot read torrent fixture");
        return parseSingleFileV1(bytes);
    }
} // namespace

BOOST_AUTO_TEST_CASE(singleFileLimits)
{
    SingleFileV1 file{};
    BOOST_CHECK(!file.valid());
    file.piece_size_ = block_size;
    file.length_ = block_size + 3;
    file.piece_hashes_.resize(1);
    BOOST_CHECK(!file.valid());
    file.piece_hashes_.resize(2);
    BOOST_CHECK(file.valid());
    file.piece_size_ = SingleFileV1::max_piece_size + 1;
    file.piece_hashes_.resize(1);
    BOOST_CHECK(!file.valid());
    BOOST_CHECK_THROW(static_cast<void>(parseSingleFileV1({})), ProtocolError);
}

BOOST_AUTO_TEST_CASE(cancelDuringHandshake) { co::run(cancellation()); }

// The Python fixtures invoke just this case with a local port and an optional fault.
BOOST_AUTO_TEST_CASE(localFile)
{
    const auto& suite = boost::unit_test::framework::master_test_suite();
    if (suite.argc == 1)
    {
        // The plain C++ test also verifies a minimal v1 layout without starting a peer.
        constexpr std::string_view encoded =
            "d4:infod6:lengthi3e4:name1:x12:piece lengthi16384e6:pieces20:01234567890123456789ee";
        auto file = parseSingleFileV1(std::as_bytes(std::span(encoded)));
        BOOST_REQUIRE(file.valid());
        BOOST_CHECK_EQUAL(file.length_, 3U);
        BOOST_CHECK_EQUAL(file.piece_hashes_.size(), 1U);
        return;
    }
    BOOST_REQUIRE_EQUAL(suite.argc, 3);
    const auto port = std::stoul(suite.argv[1]);
    BOOST_REQUIRE(port > 0 && port <= 65535);
    try
    {
        co::run(transfer(metadata(), static_cast<unsigned short>(port), suite.argv[2]));
    }
    catch (const boost::system::system_error& e)
    {
        if (e.code() == asio::error::operation_aborted)
            std::cerr << "operation aborted" << std::endl;
        else if (e.code() == asio::error::eof || e.code() == asio::error::connection_reset)
            std::cerr << "peer closed" << std::endl;
        throw;
    }
}
