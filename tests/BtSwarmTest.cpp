#define BOOST_TEST_MODULE Aria2NextBtSwarmTests

#include "core/BlockingPool.hpp"
#include "core/NativeBt.hpp"
#include "net/ProxyTunnel.hpp"
#include "option/OptionStore.hpp"
#include "protocol/bt/BtSession.hpp"
#include "protocol/bt/native/Bencode.hpp"
#include "protocol/bt/native/BudgetSlot.hpp"
#include "protocol/bt/native/G2Scheduler.hpp"
#include "protocol/bt/native/LpdSession.hpp"
#include "protocol/bt/native/MagnetUri.hpp"
#include "protocol/bt/native/MultiFileDisk.hpp"
#include "protocol/bt/native/NativeDht.hpp"
#include "protocol/bt/native/PeerCrypto.hpp"
#include "protocol/bt/native/PieceWindow.hpp"
#include "protocol/bt/native/SeedSession.hpp"
#include "protocol/bt/native/SeedSource.hpp"
#include "protocol/bt/native/SwarmDownload.hpp"
#include "protocol/bt/native/TorrentInfo.hpp"
#include "protocol/bt/native/TrackerReply.hpp"
#include "protocol/bt/native/TrackerSession.hpp"
#include "protocol/bt/native/UdpTracker.hpp"
#include "protocol/bt/native/VerifiedPieces.hpp"
#include "protocol/bt/native/WebSeed.hpp"
#include "storage/SingleFileDiskAdaptor.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/asio/error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/system_error.hpp>
#include <boost/test/unit_test.hpp>

namespace
{
    using namespace aria2_next::bt::native;
    using namespace std::chrono_literals;
    namespace co = boost::cobalt;
    namespace asio = boost::asio;
    using aria2_next::core::BlockingPool;
    using aria2_next::storage::SingleFileDiskAdaptor;

    auto metadata(const std::string& path) -> V1Payload
    {
        std::ifstream stream(path, std::ios::binary | std::ios::ate);
        const auto size = stream.tellg();
        if (size <= 0 || size > 1024 * 1024)
            throw std::runtime_error("Invalid fixture");
        std::vector<std::byte> bytes(static_cast<std::size_t>(size));
        if (!stream.seekg(0).read(reinterpret_cast<char*>(bytes.data()), size))
            throw std::runtime_error("Short fixture");
        return parseSingleFileV1(bytes);
    }

    struct ObservedDisk : SingleFileDiskAdaptor
    {
            ObservedDisk(const std::string& prefix, BlockingPool& pool, std::string_view mode)
                : SingleFileDiskAdaptor(std::filesystem::absolute(prefix + ".bin"), pool),
                  prefix_(prefix), mode_(mode)
            {
            }
            auto writeAt(std::uint64_t offset, std::span<const std::byte> bytes)
                -> co::promise<void>
            {
                if (mode_ == "write" && offset)
                    throw std::runtime_error("write failure");
                co_await SingleFileDiskAdaptor::writeAt(offset, bytes);
            }
            auto flushAndClose() -> co::promise<void>
            {
                if (mode_ == "sync")
                    throw std::runtime_error("sync failure");
                co_await SingleFileDiskAdaptor::flushAndClose();
                std::ofstream(prefix_ + ".flushed") << "done";
            }
            std::string prefix_;
            std::string_view mode_;
    };
    auto cancelLater(asio::steady_timer& timer, SwarmDownload& op) -> co::promise<void>
    {
        const auto [ec] = co_await co::as_tuple(timer.async_wait(co::use_op));
        if (!ec)
        {
            op.cancel();
            op.cancel();
        }
    }
    auto one(SessionBudget& budget, BlockingPool& pool, int index, std::string url,
             std::string_view mode) -> co::promise<void>
    {
        const auto prefix = "task" + std::to_string(index);
        SwarmDownload op(budget, pool);
        SwarmOptions options;
        options.trackers_.push_back({std::move(url), 0});
        if (mode == "fallback" || mode == "full-slot" || mode == "rotate")
        {
            options.max_discoveries_ = 1;
            if (mode != "rotate")
                options.trackers_.push_back({options.trackers_.front().url_ + "&backup=1", 1});
            if (mode != "fallback")
                options.max_peers_ = 1;
        }
        options.announce_port_ = static_cast<std::uint16_t>(42000 + index);
        options.peer_id_.fill(std::byte(0x50 + index));
        options.peer_timeout_ = mode == "cancel" ? 3000ms : 1200ms;
        options.tracker_timeout_ = 900ms;
        options.retry_delay_ = 50ms;
        std::array<const SwarmPeer*, 4> active{};
        std::uint64_t delivered = 0;
        options.peer_changed_ = [&](std::uint8_t slot, const SwarmPeer* peer)
        {
            if (!peer && active[slot])
                delivered += active[slot]->received_;
            active[slot] = peer;
        };
        std::shared_ptr<const VerifiedPieces> verified;
        options.ready_ = [&](std::shared_ptr<const VerifiedPieces> scan) -> co::promise<void>
        {
            verified = std::move(scan);
            co_return;
        };
        auto disk = pro::make_proxy<aria2_next::storage::DiskAdaptorFacade, ObservedDisk>(
            prefix, pool, mode);
        asio::steady_timer timer(co::this_thread::get_executor(), mode == "queued" ? 100ms : 450ms);
        std::optional<co::promise<void>> cancel;
        if (mode == "cancel" || mode == "queued")
            cancel.emplace(cancelLater(timer, op));
        auto file = std::make_shared<const V1Payload>(metadata(prefix + ".torrent"));
        const std::array files{
            aria2_next::bt::File{0, prefix + ".bin", static_cast<std::int64_t>(file->length_)}
        };
        SeedListener listener;
        SeedOptions seed;
        SeedSource source(std::filesystem::current_path(), files, *file, pool);
        const SwarmUpload upload{source, listener, seed, false};
        if (mode == "write" || mode == "sync")
            options.upload_ = &upload;
        try
        {
            auto result = co_await op.runShared(file, std::move(options), std::move(disk));
            BOOST_REQUIRE(verified);
            BOOST_CHECK_EQUAL(verified->bytes(), result.written_);
            BOOST_CHECK_EQUAL(verified->prefixBytes(), result.written_);
            BOOST_CHECK_EQUAL(delivered, result.received_);
            std::cout << "RESULT " << index << ' ' << result.written_ << ' ' << result.received_
                      << ' ' << result.discoveries_ << ' ' << result.retries_ << ' '
                      << result.peak_requests_ << ' ' << result.dropped_ << ' ' << result.reclaimed_
                      << ' ' << result.completed_sent_ << ' ' << result.stopped_sent_;
            for (auto value : result.blocks_by_slot_)
                std::cout << ' ' << value;
            std::cout << std::endl;
        }
        catch (const boost::system::system_error& e)
        {
            std::cout << "ERROR " << index << ' '
                      << (e.code() == asio::error::operation_aborted ? "cancelled" : e.what())
                      << std::endl;
        }
        catch (const std::exception& e)
        {
            std::cout << "ERROR " << index << ' ' << e.what() << std::endl;
        }
        BOOST_CHECK_EQUAL(listener.uploads_.connections_, 0U);
        BOOST_CHECK_EQUAL(listener.uploads_.bytes_, 0U);
        if (mode == "write")
        {
            BOOST_REQUIRE(verified);
            BOOST_CHECK(verified->has(0));
            BOOST_CHECK(!verified->has(1));
            BOOST_CHECK_EQUAL(verified->prefixBytes(), verified->bytes());
        }
        for (auto* peer : active)
            BOOST_CHECK(peer == nullptr);
        timer.cancel();
        if (cancel)
            co_await *cancel;
    }
    auto webBudget() -> co::task<void>
    {
        BlockingPool pool(1);
        SessionBudget budget({1, 1, 1, 32768});
        auto file = std::make_shared<V1Payload>();
        file->length_ = 65536;
        file->piece_size_ = 16384;
        file->piece_hashes_.resize(4);
        const std::array files{
            aria2_next::bt::File{0, "original/a", 65536, 0, true}
        };
        const std::array<std::string, 2> paths{"original/a", "original/b"};
        SeedSource source(std::filesystem::current_path(), files, *file, pool);
        SeedListener listener;
        SeedOptions seed;
        const SwarmUpload upload{source, listener, seed, false};
        enum class Case
        {
            noName,
            noLayout,
            wrongCount,
            valid
        };
        for (const auto test : {Case::noName, Case::noLayout, Case::wrongCount, Case::valid})
        {
            SwarmOptions options;
            // Only a valid source may acquire a slot and attempt the loopback connection.
            const std::array<std::string, 1> urls{"http://127.0.0.1:1/file?local"};
            options.web_seeds_ = urls;
            options.web_name_ = "original";
            if (test == Case::noName)
                options.web_name_.clear();
            if (test == Case::noLayout || test == Case::wrongCount)
                options.web_paths_ = paths;
            if (test == Case::wrongCount)
                options.upload_ = &upload;
            SwarmDownload op(budget, pool);
            auto disk =
                SingleFileDiskAdaptor::makeProxy(std::filesystem::absolute("unused.bin"), pool);
            const auto [error, result] =
                co_await co::as_tuple(op.runShared(file, std::move(options), std::move(disk)));
            BOOST_REQUIRE(error);
            BOOST_CHECK(budget.used() == BudgetUsage{});
            const BudgetUsage expected =
                test == Case::valid ? BudgetUsage{1, 1, 1, 32768} : BudgetUsage{};
            BOOST_CHECK(budget.peak() == expected);
        }
    }

    auto releasePort() -> co::task<void>
    {
        BlockingPool pool(1);
        SessionBudget budget{};
        SeedListener listener;
        SeedOptions seed;
        LpdSession lpd({{asio::ip::address_v4::loopback()}}, 16771);
        seed.lpd_ = &lpd;
        const auto port = listener.open(seed, false);
        auto file = std::make_shared<V1Payload>();
        file->length_ = file->piece_size_ = 16384;
        file->piece_hashes_.resize(1);
        const std::array files{
            aria2_next::bt::File{0, "waiting.bin", static_cast<std::int64_t>(file->length_)}
        };
        SeedSource source(std::filesystem::current_path(), files, *file, pool);
        const SwarmUpload upload{source, listener, seed, true};
        SwarmOptions options;
        options.upload_ = &upload;
        SwarmDownload op(budget, pool);
        auto disk =
            SingleFileDiskAdaptor::makeProxy(std::filesystem::absolute("waiting.bin"), pool);
        auto job = op.runShared(file, std::move(options), std::move(disk));
        BOOST_CHECK_EQUAL(lpd.port(), port);
        BOOST_CHECK(listener.yieldPort());
        BOOST_CHECK_EQUAL(lpd.port(), 0);
        BOOST_CHECK(!job.ready());
        op.cancel();
        const auto [error, result] = co_await co::as_tuple(job);
        BOOST_CHECK(error);
        // Cancellation must have removed the old callback before a new registration.
        lpd.attach(file->info_hash_, {}, false);
        co_await lpd.shutdown();
        co_await listener.close(false);
    }

    auto multiFileIo(std::filesystem::path root) -> co::task<void>
    {
        BlockingPool pool(2);
        const std::vector<aria2_next::bt::File> files{
            {0,     "a", 3, 0, true},
            {1, "empty", 0, 0, true},
            {2, "sub/b", 4, 0, true},
            {3,     "c", 1, 0, true}
        };
        MultiFileDisk disk(root, files, pool, [] { return false; });
        co_await disk.openOrCreate(8, true);
        constexpr std::string_view data = "abcdefgh";
        co_await disk.writeAt(0, std::as_bytes(std::span(data)));
        // Out-of-order reads must not truncate a reopened file or skip a short member.
        std::array<std::byte, 8> bytes{};
        for (const auto offset : {6U, 1U, 3U, 7U, 0U})
        {
            const auto n = co_await disk.readAt(offset, bytes);
            BOOST_REQUIRE_EQUAL(n, data.size() - offset);
            BOOST_CHECK_EQUAL(std::string_view(reinterpret_cast<const char*>(bytes.data()), n),
                              data.substr(offset));
        }
        co_await disk.flushAndClose();
        BOOST_CHECK_EQUAL(std::filesystem::file_size(root / "empty"), 0U);
        std::filesystem::resize_file(root / "sub/b", 2);
        co_await disk.openOrCreate(8, false);
        const auto prefix = co_await disk.readAt(0, bytes);
        BOOST_CHECK_EQUAL(prefix, 5U);
        co_await disk.flushAndClose();

        // Gaps before, between and after real members must not reach their files.
        const std::array<std::uint64_t, 5> offsets{2, 6, 7, 11, 15};
        MultiFileDisk padded(root, files, pool, [] { return false; }, offsets);
        co_await padded.openOrCreate(15, true);
        constexpr std::string_view wire = "XXabcXXdefghXXX";
        constexpr std::string_view expected{"\0\0abc\0\0defgh\0\0\0", 15};
        co_await padded.writeAt(0, std::as_bytes(std::span(wire)));
        for (const auto offset : {12U, 0U, 6U, 2U, 14U, 5U})
        {
            bytes.fill(std::byte{0xff});
            const auto n = co_await padded.readAt(offset, bytes);
            BOOST_REQUIRE_EQUAL(n, std::min(bytes.size(), wire.size() - offset));
            BOOST_CHECK_EQUAL(std::string_view(reinterpret_cast<const char*>(bytes.data()), n),
                              expected.substr(offset, n));
        }
        co_await padded.flushAndClose();
        for (const auto& file : files)
            BOOST_CHECK_EQUAL(std::filesystem::file_size(root / file.path_), file.length_);

        // Cancel at the switch, after closing the first member but before opening the next.
        std::size_t checks = 0;
        const std::vector<aria2_next::bt::File> pair{
            {0,  "first", 3, 0, true},
            {1, "second", 5, 0, true}
        };
        MultiFileDisk interrupted(root, pair, pool, [&] { return ++checks == 2; });
        co_await interrupted.openOrCreate(8, true);
        try
        {
            co_await interrupted.writeAt(0, std::as_bytes(std::span(data)));
            BOOST_FAIL("Cross-file write ignored cancellation");
        }
        catch (const boost::system::system_error& error)
        {
            BOOST_CHECK(error.code() == asio::error::operation_aborted);
        }
        co_await interrupted.flushAndClose();
        BOOST_CHECK_EQUAL(std::filesystem::file_size(root / "first"), 3U);
        BOOST_CHECK(!std::filesystem::exists(root / "second"));

        // LRU cache (> 16 files): write, sync, random reads across evictions, overwrite, verify.
        std::vector<aria2_next::bt::File> many;
        std::string many_data;
        constexpr std::size_t many_count = 20U;
        constexpr std::size_t file_len = 7U;
        for (std::size_t i = 0U; i < many_count; ++i)
        {
            many.push_back({static_cast<int>(i), "lru/f" + std::to_string(i),
                            static_cast<std::int64_t>(file_len), 0, true});
            for (std::size_t j = 0U; j < file_len; ++j)
            {
                many_data.push_back(static_cast<char>('a' + ((i + j) % 26U)));
            }
        }
        MultiFileDisk lru_disk(root, many, pool, [] { return false; });
        co_await lru_disk.openOrCreate(many_count * file_len, true);
        co_await lru_disk.writeAt(0U, std::as_bytes(std::span(many_data)));
        co_await lru_disk.syncData();
        // Overwrite file 0 (evicted) and file 19 (MRU) to exercise both miss+evict and hit paths.
        constexpr std::string_view patch = "XYZ";
        co_await lru_disk.writeAt(0U, std::as_bytes(std::span(patch)));
        many_data.replace(0U, patch.size(), patch);
        co_await lru_disk.writeAt((many_count - 1U) * file_len, std::as_bytes(std::span(patch)));
        many_data.replace((many_count - 1U) * file_len, patch.size(), patch);
        std::array<std::byte, file_len> fbuf{};
        for (const std::size_t idx : {19U, 0U, 10U, 3U, 17U, 1U, 18U, 5U, 0U, 19U})
        {
            const auto got = co_await lru_disk.readAt(idx * file_len, fbuf);
            BOOST_REQUIRE_EQUAL(got, file_len);
            BOOST_CHECK_EQUAL(std::string_view(reinterpret_cast<const char*>(fbuf.data()), got),
                              std::string_view(many_data).substr(idx * file_len, file_len));
        }
        co_await lru_disk.flushAndClose();
    }

    auto exercise(int argc, char** argv) -> co::task<void>
    {
        BlockingPool pool(2);
        const bool tight = std::string_view(argv[1]) == "tight";
        const BudgetUsage limits =
            tight ? BudgetUsage{2, 4, 8, 131072} : BudgetUsage{2, 8, 128, 8388608};
        SessionBudget budget(limits);
        std::vector<co::promise<void>> tasks;
        tasks.reserve((argc - 2) / 2);
        for (int i = 2; i < argc; i += 2)
            tasks.emplace_back(one(budget, pool, (i - 2) / 2, argv[i], argv[i + 1]));
        for (auto& t : tasks)
            co_await t;
        const auto peak = budget.peak();
        BOOST_CHECK(budget.used() == BudgetUsage{});
        BOOST_CHECK(peak.tasks_ <= limits.tasks_ && peak.peers_ <= limits.peers_ &&
                    peak.requests_ <= limits.requests_ && peak.piece_bytes_ <= limits.piece_bytes_);
        std::cout << "PEAK " << peak.tasks_ << ' ' << peak.peers_ << ' ' << peak.requests_ << ' '
                  << peak.piece_bytes_ << std::endl;
    }
} // namespace

BOOST_AUTO_TEST_CASE(webSeedOriginalQuery)
{
    // No sockets: a WebSeed with a query cannot connect to a loopback address.
    const std::string url = "https://localhost/files?key=A%2Fb&v=2";
    const std::string torrent = "d4:infod5:filesld6:lengthi1e4:pathl1:aee"
                                "d6:lengthi2e4:pathl3:sub3:b #eee4:name4:pack12:piece lengthi16384e"
                                "6:pieces20:01234567890123456789e8:url-list" +
                                std::to_string(url.size()) + ":" + url + "e";
    aria2_next::option::OptionStore opts;
    opts.put(aria2_next::option::PrefId::bt_backend, "native");
    opts.put(aria2_next::option::PrefId::index_out, "2=renamed");
    const std::string backup = "http://localhost/backup";
    const auto task = aria2_next::bt::load(opts, {}, torrent, {url, backup, url});
    BOOST_REQUIRE_EQUAL(task->native_web_seeds_.size(), 2U);
    BOOST_REQUIRE_EQUAL(task->native_web_seeds_[0], url);
    BOOST_CHECK_EQUAL(task->native_web_seeds_[1], backup);
    const auto magnet =
        "magnet:?xt=urn:btih:" + task->status_.hash_ + "&ws=http%3A%2F%2Flocalhost%2Fextra";
    const auto cached = aria2_next::bt::load(opts, magnet, torrent, {backup});
    BOOST_REQUIRE_EQUAL(cached->native_web_seeds_.size(), 3U);
    BOOST_CHECK_EQUAL(cached->native_web_seeds_[0], url);
    BOOST_CHECK_EQUAL(cached->native_web_seeds_[1], "http://localhost/extra");
    BOOST_CHECK_EQUAL(cached->native_web_seeds_[2], backup);
    BOOST_REQUIRE_EQUAL(task->native_web_paths_.size(), 2U);
    BOOST_CHECK_EQUAL(task->status_.files_[1].path_, "renamed");
    WebSeed web(task->native_web_seeds_[0], true);
    BOOST_CHECK_EQUAL(web.target(task->native_web_paths_[1]),
                      "/files/pack/sub/b%20%23?key=A%2Fb&v=2");
}

BOOST_AUTO_TEST_CASE(webSeedBudget) { co::run(webBudget()); }
BOOST_AUTO_TEST_CASE(lpdPortRelease) { co::run(releasePort()); }

BOOST_AUTO_TEST_CASE(dhtAnnounceSchedule)
{
    const auto at = DhtSchedule::Clock::time_point{} + 30s;
    DhtSchedule schedule;
    BOOST_CHECK(schedule.next(true) <= at);
    schedule.completed(at, true, true);
    BOOST_CHECK(schedule.next(false) == at + 15min);
    BOOST_CHECK(schedule.next(true) == at + 1min);
    // Empty lookups and peer churn cannot postpone or repeat a successful announce.
    schedule.completed(at + 1min, false, false);
    BOOST_CHECK(schedule.next(true) == at + 2min);
    BOOST_CHECK(schedule.next(false) == at + 15min);
    schedule.completed(at + 14min + 30s, false, false);
    BOOST_CHECK(schedule.next(true) == at + 15min);
    schedule.completed(at + 15min, true, false);
    BOOST_CHECK(schedule.next(false) == at + 16min);
}

BOOST_AUTO_TEST_CASE(hybridDhtHandoff)
{
    const auto start = DhtSchedule::Clock::time_point{} + 10s;
    DhtSchedule v1, v2;
    v1.completed(start, true, true);
    v2.completed(start + 4s, true, false);
    // The downloader needs peers again. Only the failed identity may announce.
    const auto retry = start + 1min + 4s;
    for (auto* route : {&v1, &v2})
    {
        BOOST_CHECK(route->next(true) <= retry);
        const bool due = route->next(false) <= retry;
        BOOST_CHECK_EQUAL(due, route == &v2);
        route->completed(retry, due, due);
    }
    // A seed stops requesting extra peers without rescheduling either announce.
    BOOST_CHECK(v1.next(false) == start + 15min);
    BOOST_CHECK(v2.next(false) == retry + 15min);
    BOOST_CHECK(v1.next(true) == retry + 1min);
    BOOST_CHECK(v2.next(true) == retry + 1min);
}

BOOST_AUTO_TEST_CASE(multiFileBoundaries)
{
    namespace fs = std::filesystem;
    auto root = fs::temp_directory_path() /
                ("aria2-bt-layout-" +
                 std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    BOOST_REQUIRE(fs::create_directory(root));
    struct Cleanup
    {
            fs::path path;
            ~Cleanup()
            {
                std::error_code ec;
                fs::remove_all(path, ec);
            }
    } cleanup{root};
    co::run(multiFileIo(root));
}

BOOST_AUTO_TEST_CASE(sparsePieces)
{
    V1Payload file;
    file.piece_size_ = 4;
    file.length_ = 81;
    file.piece_hashes_.resize(21);
    VerifiedPieces done(file);
    for (std::uint32_t i = 0; i < 21; i += 2)
        done.mark(i);
    done.mark(20);
    BOOST_CHECK_EQUAL(done.bytes(), 41);
    BOOST_CHECK_EQUAL(done.prefixBytes(), 4);
    BOOST_CHECK_EQUAL(done.requiredSize(3, 8), 1);
    BOOST_CHECK_EQUAL(done.requiredSize(4, 8), 0);
    BOOST_CHECK_EQUAL(done.requiredSize(79, 81), 2);
    BOOST_CHECK_THROW(done.mark(21), std::out_of_range);
    VerifiedPieces restored(file);
    const std::array bits{std::byte{0xaa}, std::byte{0xaa}, std::byte{0xa8}};
    BOOST_CHECK(std::ranges::equal(bits, done.bitmap()));
    auto invalid = bits;
    invalid.back() |= std::byte{1};
    BOOST_CHECK(!restored.restore(invalid));
    BOOST_CHECK(!restored.restore(std::span(bits).first(2)));
    BOOST_REQUIRE(restored.restore(bits));
    BOOST_CHECK_EQUAL(restored.bytes(), done.bytes());
    PieceWindow window(file, 1024);
    window.allocate(restored);
    BOOST_CHECK_EQUAL(window.bytes(), 32);
    const std::array peer{std::byte{0xff}, std::byte{0xff}, std::byte{0xf8}};
    for (std::uint32_t i = 1; i < 17; i += 2)
    {
        const auto block = window.pick(0, peer);
        BOOST_REQUIRE(block);
        BOOST_CHECK_EQUAL(block->piece_, i);
    }
    BOOST_CHECK(!window.pick(0, peer));
    BOOST_CHECK_EQUAL(window.reclaim(0), 8);
    for (std::uint32_t i = 1; i < 21; i += 2)
    {
        const auto block = window.pick(1, peer);
        BOOST_REQUIRE(block);
        BOOST_CHECK_EQUAL(block->piece_, i);
        std::array<std::byte, 12> message{};
        message[3] = std::byte(i);
        BOOST_CHECK_EQUAL(window.accept(1, {MessageId::piece, message}), 4);
        BOOST_CHECK_EQUAL(window.index(), i);
        BOOST_CHECK_EQUAL(window.front().size(), 4);
        if (i == 3)
        {
            window.retry();
            BOOST_CHECK(window.front().empty());
            BOOST_REQUIRE(window.pick(1, peer));
            BOOST_CHECK_EQUAL(window.accept(1, {MessageId::piece, message}), 4);
        }
        restored.mark(i);
        window.advance();
        BOOST_CHECK_EQUAL(window.accept(1, {MessageId::piece, message}), 0);
    }
    BOOST_CHECK_EQUAL(restored.prefixBytes(), file.length_);
    BOOST_CHECK(!window.pick(0, peer));
    BOOST_CHECK(window.front().empty());
}

BOOST_AUTO_TEST_CASE(pureV2ShortTail)
{
    const std::string torrent =
        "d4:infod9:file treed1:ad0:d6:lengthi16387e11:pieces root32:"
        "01234567890123456789012345678901eee12:meta versioni2e4:name1:a12:piece lengthi65536eee";
    V1Payload file;
    file.v2_ = std::make_shared<const V2Payload>(std::as_bytes(std::span(torrent)));
    file.info_hash_ = file.identity().prefix();
    file.piece_size_ = file.v2_->pieceSize();
    file.length_ = file.v2_->wireLength();
    auto selection = std::make_shared<FileSelection>();
    selection->total_ = block_size + 3;
    selection->wanted_ = {block_size + 3};
    selection->partial_ = false;
    selection->pad_bytes_ = {static_cast<std::uint32_t>(file.length_ - selection->total_)};
    file.selection_ = selection;
    BOOST_REQUIRE(file.pureV2() && file.valid());
    BOOST_CHECK(file.pieceHashes().empty());
    BOOST_CHECK_EQUAL(file.pieceCount(), 1U);
    VerifiedPieces verified(file);
    PieceWindow window(file, file.piece_size_);
    window.allocate(verified);
    const std::array peer{std::byte{0x80}};
    const BlockRequest tail{0, block_size, 3};
    BOOST_REQUIRE(window.pick(0, peer));
    BOOST_REQUIRE(window.pick(0, peer) == tail);
    BOOST_CHECK(!window.pick(0, peer));
    BOOST_CHECK(!window.release(0, {0, block_size, block_size}));
    BOOST_REQUIRE(window.release(0, tail));
    BOOST_CHECK(window.pick(1, peer) == tail);
    verified.mark(0);
    BOOST_CHECK_EQUAL(verified.bytes(), file.length_);
    BOOST_CHECK_EQUAL(verified.completedBytes(), block_size + 3);
    file.info_hash_[0] ^= std::byte{1};
    BOOST_CHECK(!file.valid());
}

BOOST_AUTO_TEST_CASE(rejectOneBlock)
{
    V1Payload file;
    file.piece_size_ = 4 * block_size;
    file.length_ = 2 * block_size + 7;
    file.piece_hashes_.resize(1);
    VerifiedPieces verified(file);
    PieceWindow window(file, file.piece_size_);
    window.allocate(verified);
    const std::array peer{std::byte{0x80}};
    const auto a = window.pick(0, peer);
    const auto b = window.pick(0, peer);
    const auto tail = window.pick(1, peer);
    BOOST_REQUIRE(a && b && tail);
    BOOST_CHECK(!window.release(0, *tail));
    BOOST_CHECK(!window.release(1, {0, 2 * block_size, block_size}));
    BOOST_CHECK(!window.release(0, {1, 0, block_size}));
    BOOST_CHECK(!window.release(0, {0, 1, block_size}));
    BOOST_CHECK(!window.release(0, {0, 3 * block_size, 7}));
    BOOST_CHECK(!window.release(0, {0, 0, 1}));

    std::vector<std::byte> bytes(8 + block_size);
    const MessageView data{MessageId::piece, bytes};
    BOOST_CHECK_THROW(window.accept(0, data, &*a), ProtocolError);
    BOOST_CHECK_EQUAL(window.accept(0, data), block_size);
    BOOST_CHECK(!window.release(0, *a));
    BOOST_REQUIRE(window.release(0, *b, 1));
    BOOST_CHECK(!window.release(0, *b));
    BOOST_CHECK(!window.pick(0, peer));
    BOOST_REQUIRE(window.release(1, *tail));
    BOOST_CHECK(!window.release(1, *tail));
    BOOST_CHECK(window.pick(0, peer) == tail);
    bytes[6] = std::byte{0x40};
    BOOST_CHECK_EQUAL(window.accept(0, data), 0U);
    BOOST_CHECK_EQUAL(window.accept(1, data), block_size);
    BOOST_CHECK_EQUAL(window.reclaim(1), 0U);
    std::array<std::byte, 15> last{};
    last[6] = std::byte{0x80};
    BOOST_CHECK_EQUAL(window.accept(0, {MessageId::piece, last}), 7U);
    BOOST_CHECK_EQUAL(window.front().size(), file.length_);
    BOOST_CHECK_EQUAL(window.reclaim(0), 0U);
}

BOOST_AUTO_TEST_CASE(webSeedGaps)
{
    V1Payload file;
    file.piece_size_ = 4 * block_size;
    file.length_ = 3 * block_size + 7;
    file.piece_hashes_.resize(1);
    VerifiedPieces pieces(file);
    PieceWindow window(file, file.piece_size_);
    window.allocate(pieces);
    const std::array peer{std::byte{0x80}};
    for (unsigned i = 0; i < 4; ++i)
        BOOST_REQUIRE(window.pick(0, peer));
    // A peer delivered block 1 out of order, then disconnected.
    std::vector<std::byte> message(8 + block_size);
    message[6] = std::byte{0x40};
    message[8] = std::byte{7};
    BOOST_REQUIRE_EQUAL(window.accept(0, {MessageId::piece, message}), block_size);
    BOOST_REQUIRE_EQUAL(window.reclaim(0), 3U);
    auto gap = window.nextGap();
    BOOST_CHECK_EQUAL(gap.offset_, 0U);
    BOOST_CHECK_EQUAL(gap.bytes_.size(), block_size);
    window.completeGap(gap);
    BOOST_CHECK(window.front().empty());
    gap = window.nextGap();
    BOOST_CHECK_EQUAL(gap.offset_, 2 * block_size);
    BOOST_CHECK_EQUAL(gap.bytes_.size(), block_size + 7);
    window.completeGap(gap);
    BOOST_REQUIRE_EQUAL(window.front().size(), file.length_);
    BOOST_CHECK(window.front()[block_size] == std::byte{7});
    window.retry();
    BOOST_CHECK_EQUAL(window.nextGap().bytes_.size(), file.length_);
}

BOOST_AUTO_TEST_CASE(virtualBlocks)
{
    // The first and last byte of block 1 are padding. Blocks 0, 2 and
    // the short tail are entirely virtual, even after a retry.
    V1Payload file;
    file.piece_size_ = 4 * block_size;
    file.length_ = 3 * block_size + 7;
    file.piece_hashes_.resize(1);
    auto selection = std::make_shared<FileSelection>();
    selection->wanted_ = {block_size - 2};
    selection->total_ = block_size - 2;
    selection->partial_ = false;
    selection->padding_ = {
        {                 0, block_size + 1},
        {2 * block_size - 1,   file.length_}
    };
    selection->offsets_ = {block_size + 1, file.length_};
    selection->pad_bytes_ = {2 * block_size + 9};
    file.selection_ = selection;
    VerifiedPieces pieces(file);
    PieceWindow window(file, file.piece_size_);
    window.allocate(pieces);
    const std::array peer{std::byte{0x80}};
    const BlockRequest mixed{0, block_size, block_size};
    for (int n = 0; n < 2; ++n)
    {
        BOOST_REQUIRE(window.pick(0, peer) == mixed);
        BOOST_CHECK(!window.pick(0, peer));
        BOOST_CHECK_EQUAL(window.reclaim(0), 1);
        BOOST_CHECK(window.pick(1, peer) == mixed);
        window.retry();
    }
    const auto gap = window.nextGap();
    BOOST_CHECK_EQUAL(gap.offset_, block_size);
    BOOST_CHECK_EQUAL(gap.bytes_.size(), block_size);
    window.completeGap(gap);
    BOOST_CHECK_EQUAL(window.front().size(), file.length_);
    pieces.mark(0);
    BOOST_CHECK(pieces.has(0));
    BOOST_CHECK_EQUAL(pieces.completedBytes(), file.targetLength());
    BOOST_CHECK_EQUAL(pieces.bytes(), file.length_);
    BOOST_CHECK(!file.partial());
}

BOOST_AUTO_TEST_CASE(uploadableSelection)
{
    V1Payload file;
    file.length_ = 10;
    file.piece_size_ = 4;
    file.piece_hashes_.resize(3);
    auto selection = std::make_shared<FileSelection>();
    selection->wanted_ = {1, 0, 1};
    selection->total_ = 2;
    selection->pad_bytes_ = {1, 4, 1};
    selection->padding_ = {
        {3,  8},
        {9, 10}
    };
    selection->offsets_ = {0, 1, 8, 10};
    file.selection_ = selection;
    VerifiedPieces pieces(file);
    // A discarded boundary and a virtual piece alone cannot keep a session alive.
    pieces.mark(0);
    pieces.mark(1);
    BOOST_CHECK(!pieces.hasUploadableData());
    BOOST_CHECK_EQUAL(pieces.bytes(), 4);
    BOOST_CHECK_EQUAL(pieces.completedBytes(), 1);
    BOOST_CHECK(pieces.bitmap().front() == std::byte{0x40});
    pieces.mark(2);
    BOOST_CHECK(pieces.hasUploadableData());
    BOOST_CHECK_EQUAL(pieces.bytes(), 6);
    BOOST_CHECK_EQUAL(pieces.completedBytes(), 2);
    BOOST_CHECK(pieces.bitmap().front() == std::byte{0x60});
    BOOST_CHECK(pieces.progressMap().front() == std::byte{0xe0});
}

BOOST_AUTO_TEST_CASE(partialSelection)
{
    V1Payload file;
    file.piece_size_ = 4;
    file.length_ = 14;
    file.piece_hashes_.resize(4);
    file.selection_ = std::make_shared<const FileSelection>(FileSelection{
        {2, 0, 4, 2},
        8
    });
    VerifiedPieces pieces(file);
    pieces.mark(2);
    PieceWindow window(file, 32);
    window.allocate(pieces);
    const std::array peer{std::byte{0xf0}};
    for (auto index : {0u, 3u})
    {
        const auto request = window.pick(0, peer);
        BOOST_REQUIRE(request);
        BOOST_CHECK_EQUAL(request->piece_, index);
        BOOST_CHECK_EQUAL(request->length_, index ? 2U : 4U);
    }
    BOOST_CHECK(!window.pick(0, peer));
    pieces.mark(0);
    pieces.mark(0);
    pieces.mark(3);
    BOOST_CHECK_EQUAL(pieces.completedBytes(), 8);
    BOOST_CHECK_EQUAL(pieces.bytes(), 6);
    BOOST_CHECK_EQUAL(pieces.prefixBytes(), 0);
    BOOST_CHECK(pieces.bitmap().front() == std::byte{0x30});
    BOOST_CHECK(pieces.progressMap().front() == std::byte{0xb0});
    VerifiedPieces restored(file);
    BOOST_REQUIRE(restored.restore(pieces.progressMap()));
    BOOST_CHECK(!restored.has(0));
    BOOST_CHECK_EQUAL(restored.requiredSize(0, 2), 2);
    VerifiedPieces invalid(file);
    BOOST_CHECK(!invalid.restore(std::array{std::byte{0x40}}));

    aria2_next::bt::Status st;
    st.piece_length_ = 4;
    st.total_ = 8;
    st.files_ = {
        {0, "first", 2, 0, true},
        {1, "skip", 6},
        {2, "tail", 6, 0, true}
    };
    aria2_next::core::NativeProgress progress(st);
    progress.restore(restored);
    BOOST_CHECK_EQUAL(st.completed_, 8);
    BOOST_CHECK_EQUAL(st.files_[0].completed_, 2);
    BOOST_CHECK_EQUAL(st.files_[1].completed_, 0);
    BOOST_CHECK_EQUAL(st.files_[2].completed_, 6);
}

BOOST_AUTO_TEST_CASE(nativeProgressRecheck)
{
    aria2_next::bt::Status st;
    st.files_ = {
        {0,     "a", 3},
        {1, "empty", 0},
        {2,     "b", 4},
        {3,     "c", 1}
    };
    aria2_next::core::NativeProgress progress(st);
    for (const auto n : {3, 7, 8, 1, 1, 4, 0, 8})
    {
        progress.set(n);
        BOOST_CHECK_EQUAL(st.completed_, n);
        BOOST_CHECK_EQUAL(st.files_[0].completed_, std::min(n, 3));
        BOOST_CHECK_EQUAL(st.files_[1].completed_, 0);
        BOOST_CHECK_EQUAL(st.files_[2].completed_, std::clamp(n - 3, 0, 4));
        BOOST_CHECK_EQUAL(st.files_[3].completed_, n == 8 ? 1 : 0);
    }
}

BOOST_AUTO_TEST_CASE(nativePeerRates)
{
    using aria2_next::core::NativePeerStats;
    using namespace std::chrono_literals;
    aria2_next::bt::Status status;
    NativePeerStats stats(status);
    NativePeerStats::Time start{};
    SwarmPeer v4{"127.0.0.1", {}, 101}, v6{"::1", {}, 102};
    v6.incoming_ = true;
    stats.change(3, &v6, start);
    stats.change(0, &v4, start + 500ms);
    v6.received_ = 3 * block_size;
    v4.received_ = 4 * block_size;
    v6.uploaded_ = 6 * block_size;
    stats.sample(start + 1500ms);
    BOOST_REQUIRE_EQUAL(status.peers_.size(), 2U);
    BOOST_CHECK_EQUAL(status.peers_[0].port_, 101);
    BOOST_CHECK_EQUAL(status.peers_[0].down_, 4 * block_size);
    BOOST_CHECK_EQUAL(status.peers_[1].down_, 2 * block_size);
    BOOST_CHECK_EQUAL(status.peers_[1].up_, 4 * block_size);
    BOOST_CHECK(status.peers_[1].incoming_);

    // A status update or a second read at the same instant must not restart the window.
    v6.received_ += 2 * block_size + 6;
    stats.sample(start + 1500ms);
    v6.choked_ = false;
    v6.am_choking_ = false;
    v6.seed_ = true;
    stats.change(3, &v6, start + 1800ms);
    stats.change(0, nullptr, start + 2s);
    BOOST_REQUIRE_EQUAL(status.connections_, 1);
    BOOST_CHECK_EQUAL(status.seeds_, 1);
    BOOST_CHECK(!status.peers_.front().peer_choking_);
    BOOST_CHECK(!status.peers_.front().am_choking_);
    BOOST_CHECK_EQUAL(status.peers_.front().down_, 2 * block_size);
    stats.sample(start + 3500ms);
    BOOST_CHECK_EQUAL(status.peers_.front().down_, block_size + 3);
    stats.sample(start + 4500ms);
    BOOST_CHECK_EQUAL(status.peers_.front().down_, 0);

    // Simulate reusing both the slot and its storage for a fresh connection.
    stats.change(3, nullptr, start + 5s);
    BOOST_CHECK(status.peers_.empty());
    BOOST_CHECK_EQUAL(status.seeds_, 0);
    v6 = {"::1", {}, 103};
    stats.change(3, &v6, start + 5s);
    BOOST_REQUIRE_EQUAL(status.peers_.size(), 1U);
    BOOST_CHECK_EQUAL(status.peers_.front().port_, 103);
    BOOST_CHECK_EQUAL(status.peers_.front().down_, 0);
    v6.received_ = 3ULL << 30;
    v6.uploaded_ = 3ULL << 30;
    stats.sample(start + 6s);
    BOOST_CHECK_EQUAL(status.peers_.front().down_, 3LL << 30);
    BOOST_CHECK_EQUAL(status.peers_.front().up_, std::numeric_limits<int>::max());
    stats.change(3, nullptr, start + 7s);
    stats.sample(start + 8s);
    BOOST_CHECK_EQUAL(status.connections_, 0);
    BOOST_CHECK(status.peers_.empty());
}

BOOST_AUTO_TEST_CASE(g2Rebalances)
{
    G2Scheduler scheduler(64);
    scheduler.enable(0, true);
    scheduler.enable(1, true);
    BOOST_CHECK_EQUAL(scheduler.quota(1), 8U);
    auto sample = [&](int peer, int millis, int count)
    {
        G2Scheduler::Clock::time_point time{};
        scheduler.begin(peer, time);
        for (int i = 0; i < count; ++i)
        {
            time += std::chrono::milliseconds(millis);
            scheduler.delivered(peer, time);
        }
    };
    sample(0, 1, 8);
    sample(1, 20, 8);
    BOOST_CHECK_GT(scheduler.quota(0), scheduler.quota(1));
    BOOST_CHECK_GE(scheduler.quota(1), 2U);
    BOOST_CHECK_EQUAL(scheduler.quota(0) + scheduler.quota(1), 64U);
    sample(0, 20, 64);
    sample(1, 1, 64);
    BOOST_CHECK_GT(scheduler.quota(1), scheduler.quota(0));
    scheduler.enable(1, false);
    BOOST_CHECK_EQUAL(scheduler.quota(0), 64U);
    BOOST_CHECK_EQUAL(scheduler.quota(1), 0U);
    scheduler.reset(0);
    BOOST_CHECK_EQUAL(scheduler.quota(0), 0U);
}

BOOST_AUTO_TEST_CASE(udpTrackerUrls)
{
    const auto v6 = UdpTracker::parse("UDP://[::1]:1234/announce?p=a%2Fb");
    BOOST_CHECK_EQUAL(v6.host_, "::1");
    BOOST_CHECK_EQUAL(v6.service_, "1234");
    const std::string path = "/announce?p=a%2Fb";
    BOOST_REQUIRE_EQUAL(v6.options_.size(), path.size() + 2);
    BOOST_CHECK_EQUAL(v6.options_[0], 2U);
    BOOST_CHECK_EQUAL(v6.options_[1], path.size());
    BOOST_CHECK(std::equal(path.begin(), path.end(), v6.options_.begin() + 2));
    BOOST_CHECK(UdpTracker::parse("udp://localhost:80").options_.empty());
    for (const auto* url :
         {"udp://localhost", "udp://:80", "udp://localhost:0", "udp://localhost:65536",
          "udp://u@localhost:1", "udp://localhost:1/a#b", "ws://localhost:1"})
        BOOST_CHECK_THROW(static_cast<void>(UdpTracker::parse(url)), ProtocolError);
    std::array<std::string, 3> mixed{"udp://localhost:1", "http://localhost:2",
                                     "https://localhost"};
    BOOST_CHECK_NO_THROW(TrackerSession::validate(mixed));
    std::ranges::reverse(mixed);
    BOOST_CHECK_NO_THROW(TrackerSession::validate(mixed));
    mixed[1] = "udp://localhost";
    BOOST_CHECK_THROW(TrackerSession::validate(mixed), ProtocolError);
}

BOOST_AUTO_TEST_CASE(webSocketTrackerSelection)
{
    std::array<std::string, 4> urls{"Ws://localhost", "https://localhost", "wSS://[::1]:8443/a?b=c",
                                    "udp://127.0.0.1:1"};
    const auto skipped = TrackerSession::validate(urls);
    BOOST_REQUIRE_EQUAL(skipped.size(), 2U);
    BOOST_CHECK_EQUAL(skipped[0], 0U);
    BOOST_CHECK_EQUAL(skipped[1], 2U);
    urls[1] = urls[0];
    urls[3] = urls[2];
    BOOST_CHECK_THROW(TrackerSession::validate(urls), ProtocolError);
    urls[1] = "http://localhost";
    for (const auto* invalid :
         {"ws:///bad", "wss://u@localhost", "ws://localhost:0", "wss://localhost:65536",
          "ws://localhost/path#frag", "ftp://localhost/announce", "udp://localhost"})
    {
        urls[3] = invalid;
        BOOST_CHECK_THROW(TrackerSession::validate(urls), ProtocolError);
    }
}

BOOST_AUTO_TEST_CASE(dictionaryPeers)
{
    using namespace std::string_view_literals;
    const auto peer = [](std::string_view address, int port)
    {
        return "d2:ip" + std::to_string(address.size()) + ":" + std::string(address) + "4:porti" +
               std::to_string(port) + "ee";
    };
    const auto list = [](const std::string& entries)
    { return "d8:intervali1e12:min intervali2e5:peersl" + entries + "ee"; };
    const auto invalid = "i4ed2:ip3:::1ed2:ip3:::14:port1:1e" + peer("::", 1) +
                         peer("224.0.0.1", 2) + peer("::ffff:0.0.0.0", 3) +
                         peer("127.0.0.1\0extra"sv, 4) + peer("::1", 65536) + peer("::1", -1) +
                         peer("::1", 0) + peer("127.0.0.999", 5) + peer("bad..host", 6) +
                         peer("a-.test", 7) + peer("-bad", 8);
    BOOST_CHECK_THROW(static_cast<void>(decodeTrackerReply(list(invalid))), ProtocolError);
    BOOST_CHECK(decodeTrackerReply(list("")).peers_.empty());

    std::vector<TrackerHost> hosts;
    auto names = peer("LOCALHOST", 9) + peer("localhost", 9) + peer("localhost", 10);
    for (int i = 0; i < 10; ++i)
        names += peer("peer" + std::to_string(i) + ".test", i + 1);
    BOOST_CHECK(decodeTrackerReply(list(invalid + names), &hosts).peers_.empty());
    BOOST_REQUIRE_EQUAL(hosts.size(), 8U);
    BOOST_CHECK_EQUAL(hosts.front().name_, "localhost");
    BOOST_REQUIRE_EQUAL(hosts.front().ports_.size(), 2U);
    BOOST_CHECK_EQUAL(hosts.front().ports_[1], 10U);

    auto entries = invalid + names + peer("::ffff:127.0.0.1", 1);
    for (int i = 1; i <= 40; ++i)
        entries += peer("::1", i) + peer("127.0.0.1", i);
    const auto reply = decodeTrackerReply(list(entries), &hosts);
    BOOST_CHECK(hosts.empty());
    BOOST_CHECK_EQUAL(reply.interval_.count(), 2);
    BOOST_REQUIRE_EQUAL(reply.peers_.size(), 64U);
    for (std::size_t i = 0; i < reply.peers_.size(); ++i)
    {
        BOOST_CHECK(reply.peers_[i].address().is_loopback());
        BOOST_CHECK_EQUAL(reply.peers_[i].address().is_v6(), i % 2 == 1);
        BOOST_CHECK_EQUAL(reply.peers_[i].port(), i / 2 + 1);
    }
}

BOOST_AUTO_TEST_CASE(udpCompactPeers)
{
    using namespace std::string_view_literals;
    const auto v4 = "\x7f\0\0\1\x12\x34"sv;
    const auto v6 = "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\1\x12\x34"sv;
    std::string compact(v6);
    compact.append(v6);
    compact.append("\0\0\0\0\0\0\0\0\0\0\xff\xff"sv);
    compact.append(v4);
    const auto response = decodeUdpPeers(compact, true, 45);
    BOOST_REQUIRE_EQUAL(response.peers_.size(), 2U);
    BOOST_CHECK_EQUAL(response.interval_.count(), 45);
    BOOST_CHECK(response.peers_[0].address().is_v4());
    BOOST_CHECK(response.peers_[1].address().is_v6());
    for (const auto& peer : response.peers_)
    {
        BOOST_CHECK(peer.address().is_loopback());
        BOOST_CHECK_EQUAL(peer.port(), 0x1234U);
    }
    compact = "\0\0\0\0\0\1\xe0\0\0\1\0\1\x7f\0\0\1\0\0"sv;
    BOOST_CHECK(decodeUdpPeers(compact, false, 0).peers_.empty());
    for (int i = 1; i <= 40; ++i)
    {
        compact.append(v4);
        compact.back() = static_cast<char>(i);
    }
    BOOST_CHECK_EQUAL(decodeUdpPeers(compact, false, 1).peers_.size(), 32U);
    BOOST_CHECK_THROW(static_cast<void>(decodeUdpPeers(v4, true, 1)), ProtocolError);
    BOOST_CHECK_THROW(static_cast<void>(decodeUdpPeers("x", false, 1)), ProtocolError);
    BOOST_CHECK_THROW(static_cast<void>(decodeUdpPeers("", false, 86401)), ProtocolError);
}

BOOST_AUTO_TEST_CASE(priorityOrder)
{
    V1Payload file;
    file.piece_size_ = 4;
    file.length_ = 24;
    file.piece_hashes_.resize(6);
    VerifiedPieces verified(file);
    PieceWindow window(file, 12); // 3 slots
    const std::array<std::uint32_t, 4> priority{5, 0, 5, 3};
    window.allocate(verified, priority);
    const std::array peer{std::byte{0xfc}};
    std::vector<std::byte> storage(12);
    const auto makePiece = [&](std::uint32_t index) -> MessageView
    {
        storage.assign(12, std::byte{0x42});
        storage[0] = static_cast<std::byte>((index >> 24) & 0xff);
        storage[1] = static_cast<std::byte>((index >> 16) & 0xff);
        storage[2] = static_cast<std::byte>((index >> 8) & 0xff);
        storage[3] = static_cast<std::byte>(index & 0xff);
        storage[4] = storage[5] = storage[6] = storage[7] = std::byte{0};
        return {MessageId::piece, storage};
    };
    std::vector<std::uint32_t> picked;
    std::array<std::uint32_t, 3> expected_first{5, 0, 3};
    for (auto exp : expected_first)
    {
        const auto req = window.pick(0, peer);
        BOOST_REQUIRE(req);
        BOOST_CHECK_EQUAL(req->piece_, exp);
        BOOST_CHECK_EQUAL(req->offset_, 0U);
        BOOST_CHECK_EQUAL(req->length_, 4U);
        picked.push_back(req->piece_);
    }
    BOOST_CHECK(!window.pick(0, peer));
    BOOST_CHECK_THROW(window.accept(0, makePiece(4)), ProtocolError);
    BOOST_CHECK_EQUAL(window.accept(0, makePiece(5)), 4U);
    BOOST_CHECK_EQUAL(window.accept(0, makePiece(5)), 0U);
    BOOST_CHECK_EQUAL(window.index(), 5U);
    BOOST_CHECK_EQUAL(window.front().size(), 4U);
    verified.mark(5);
    window.advance();
    BOOST_CHECK_EQUAL(window.accept(0, makePiece(5)), 0U);
    const auto after_five = window.pick(0, peer);
    BOOST_REQUIRE(after_five);
    BOOST_CHECK_EQUAL(after_five->piece_, 1U);
    picked.push_back(after_five->piece_);
    BOOST_CHECK_EQUAL(window.accept(0, makePiece(0)), 4U);
    verified.mark(0);
    window.advance();
    const auto after_zero = window.pick(0, peer);
    BOOST_REQUIRE(after_zero);
    BOOST_CHECK_EQUAL(after_zero->piece_, 2U);
    picked.push_back(after_zero->piece_);
    BOOST_CHECK_EQUAL(window.accept(0, makePiece(3)), 4U);
    verified.mark(3);
    window.advance();
    const auto after_three = window.pick(0, peer);
    BOOST_REQUIRE(after_three);
    BOOST_CHECK_EQUAL(after_three->piece_, 4U);
    picked.push_back(after_three->piece_);
    BOOST_CHECK(!window.pick(0, peer));
    std::ranges::sort(picked);
    const std::vector<std::uint32_t> all{0, 1, 2, 3, 4, 5};
    BOOST_CHECK(picked == all);
}

BOOST_AUTO_TEST_CASE(g2HighPeerCount)
{
    BOOST_CHECK_EQUAL(G2Scheduler::max_peers, 254U);
    G2Scheduler scheduler(64, 12);
    for (std::size_t i = 0; i < 8; ++i)
        scheduler.enable(i, true);
    std::uint32_t sum = 0;
    for (std::size_t i = 0; i < 8; ++i)
    {
        BOOST_CHECK_GT(scheduler.quota(i), 0U);
        sum += scheduler.quota(i);
    }
    BOOST_CHECK_EQUAL(sum, 64U);

    // active > window must fall back to 1 slot each without stalling at quota 0.
    G2Scheduler tight(4, 8);
    for (std::size_t i = 0; i < 8; ++i)
        tight.enable(i, true);
    std::uint32_t tight_sum = 0, nonzero = 0;
    for (std::size_t i = 0; i < 8; ++i)
    {
        const auto q = tight.quota(i);
        tight_sum += q;
        if (q)
            ++nonzero;
        BOOST_CHECK_LE(q, 1U);
    }
    BOOST_CHECK_EQUAL(nonzero, 4U);
    BOOST_CHECK_EQUAL(tight_sum, 4U);

    BOOST_CHECK_THROW(static_cast<void>(G2Scheduler(0, 4)), std::invalid_argument);
    BOOST_CHECK_THROW(static_cast<void>(G2Scheduler(513, 4)), std::invalid_argument);
    BOOST_CHECK_THROW(static_cast<void>(G2Scheduler(4, 0)), std::invalid_argument);
    BOOST_CHECK_THROW(static_cast<void>(G2Scheduler(4, 255)), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(peerStatsHighSlots)
{
    using aria2_next::core::NativePeerStats;
    using namespace std::chrono_literals;
    aria2_next::bt::Status status;
    NativePeerStats stats(status, 10);
    NativePeerStats::Time start{};
    std::vector<SwarmPeer> peers;
    peers.reserve(8);
    for (std::size_t i = 0; i < 8; ++i)
        peers.push_back({"127.0.0.1", {}, static_cast<std::uint16_t>(2000 + i)});
    for (std::uint8_t i = 0; i < 8; ++i)
        stats.change(i, &peers[i], start);
    for (auto& p : peers)
        p.received_ = 2 * block_size;
    stats.sample(start + 1s);
    BOOST_REQUIRE_EQUAL(status.connections_, 8);
    BOOST_REQUIRE_EQUAL(status.peers_.size(), 8U);
    for (std::size_t i = 0; i < 8; ++i)
    {
        BOOST_CHECK_EQUAL(status.peers_[i].port_, 2000 + i);
        BOOST_CHECK_EQUAL(status.peers_[i].down_, 2 * block_size);
    }
    stats.change(3, nullptr, start + 1500ms);
    BOOST_REQUIRE_EQUAL(status.connections_, 7);
    BOOST_CHECK_EQUAL(status.peers_[3].port_, 2004);
    BOOST_CHECK_EQUAL(status.peers_[3].down_, 2 * block_size);
}

BOOST_AUTO_TEST_CASE(budgetDefaultHighPeers)
{
    SessionBudget budget{};
    auto check = [&]() -> co::task<void>
    {
        BudgetSlot slot(budget);
        BOOST_CHECK_EQUAL(slot.limits().peers_, 64U);
        BOOST_CHECK_EQUAL(slot.limits().requests_, 512U);
        bool cancelled = false;
        co_await slot.acquire(1024, cancelled);
        for (std::uint32_t i = 0; i < 8; ++i)
            slot.openPeer();
        BOOST_CHECK_EQUAL(budget.used().peers_, 8U);
        for (std::uint32_t i = 0; i < 8; ++i)
            slot.closePeer();
        BOOST_CHECK_EQUAL(budget.peak().peers_, 8U);
    };
    co::run(check());
    BOOST_CHECK(budget.used() == BudgetUsage{});
}

BOOST_AUTO_TEST_CASE(socks5UdpFraming)
{
    using aria2_next::net::decodeSocks5UdpDatagram;
    using aria2_next::net::encodeSocks5UdpDatagram;
    const std::array<unsigned char, 4> payload{0xde, 0xad, 0xbe, 0xef};

    for (std::string_view host : {"127.0.0.1", "2001:db8::1", "tracker.example"})
    {
        const auto wire = encodeSocks5UdpDatagram(host, 6881, payload);
        const auto decoded = decodeSocks5UdpDatagram(wire);
        BOOST_CHECK_EQUAL_COLLECTIONS(decoded.begin(), decoded.end(), payload.begin(),
                                      payload.end());
    }
    auto bad = encodeSocks5UdpDatagram("127.0.0.1", 6881, payload);
    bad[2] = 1; // FRAG != 0
    BOOST_CHECK(decodeSocks5UdpDatagram(bad).empty());
    bad[2] = 0;
    bad[0] = 1; // RSV != 0
    BOOST_CHECK(decodeSocks5UdpDatagram(bad).empty());
    const std::array<unsigned char, 3> short_buf{0, 0, 0};
    BOOST_CHECK(decodeSocks5UdpDatagram(short_buf).empty());
}

BOOST_AUTO_TEST_CASE(mseHandshakeLoopback)
{
    auto roundtrip = [](CryptoPolicy client_pol, CryptoPolicy server_pol, bool expect_encrypted,
                        bool wrong_hash = false)
    {
        InfoHash hash{};
        for (std::size_t i = 0; i < hash.size(); ++i)
            hash[i] = static_cast<std::byte>(0x10 + i);
        InfoHash other = hash;
        other[0] ^= std::byte{0xff};
        const auto req2_expected = computeMseReq2(wrong_hash ? other : hash);
        std::vector<std::byte> payload(100 * 1024);
        for (std::size_t i = 0; i < payload.size(); ++i)
            payload[i] = static_cast<std::byte>((i * 37 + 13) & 0xff);

        auto run = [&]() -> co::task<void>
        {
            const auto exec = co::this_thread::get_executor();
            asio::ip::tcp::acceptor acceptor(exec, {asio::ip::address_v4::loopback(), 0});
            const auto ep = acceptor.local_endpoint();
            aria2_next::net::CobaltTcpSocket server_sock(exec), client_sock(exec);
            auto accept_p = acceptor.async_accept(server_sock, co::use_op);
            co_await client_sock.async_connect(ep, co::use_op);
            co_await accept_p;

            auto client_stream = aria2_next::net::wrapTcpSocket(std::move(client_sock));
            auto server_stream = aria2_next::net::wrapTcpSocket(std::move(server_sock));
            auto client_hs = initiateMseHandshake(std::move(client_stream), hash, client_pol);
            std::array<std::byte, 20> first{};
            std::size_t got = 0;
            while (got < first.size())
                got += co_await server_stream.readSome(std::span(first).subspan(got));
            auto server_hs = co_await co::as_tuple(acceptMseHandshake(
                std::move(server_stream), first,
                [&](const InfoHash& r) -> std::optional<std::pair<InfoHash, CryptoPolicy>>
                {
                    if (r == req2_expected)
                        return std::pair{wrong_hash ? other : hash, server_pol};
                    return std::nullopt;
                }));
            if (wrong_hash)
            {
                BOOST_CHECK(std::get<0>(server_hs) != nullptr);
                client_hs.cancel();
                static_cast<void>(co_await co::as_tuple(client_hs));
                co_return;
            }
            BOOST_REQUIRE(!std::get<0>(server_hs));
            auto server_res = std::get<1>(std::move(server_hs));
            auto client_enc = co_await client_hs;
            BOOST_CHECK_EQUAL(server_res.encrypted_, expect_encrypted);
            BOOST_CHECK(server_res.info_hash_ == hash);

            std::vector<std::byte> received(payload.size());
            auto write_p = client_enc.writeAll(payload);
            std::size_t rpos = 0;
            while (rpos < received.size())
                rpos += co_await server_res.stream_.readSome(std::span(received).subspan(rpos));
            co_await write_p;
            BOOST_CHECK(received == payload);

            // Coalesced pair write (writeAll(first, second)) on both encrypted and plaintext paths.
            const std::size_t mid = payload.size() / 2U;
            const auto full_span = std::span<const std::byte>(payload);
            std::ranges::fill(received, std::byte{});
            auto pair_p = client_enc.writeAll(full_span.first(mid), full_span.subspan(mid));
            rpos = 0;
            while (rpos < received.size())
                rpos += co_await server_res.stream_.readSome(std::span(received).subspan(rpos));
            co_await pair_p;
            BOOST_CHECK(received == payload);

            // Coalesced scatter-gather write (writeAllVec) across 4 slices.
            const std::size_t q = payload.size() / 4U;
            const std::array<std::span<const std::byte>, 4> vec{
                full_span.subspan(0U, q), full_span.subspan(q, q), full_span.subspan(q * 2U, q),
                full_span.subspan(q * 3U)};
            std::ranges::fill(received, std::byte{});
            auto vec_p = client_enc.writeAllVec(vec);
            rpos = 0;
            while (rpos < received.size())
                rpos += co_await server_res.stream_.readSome(std::span(received).subspan(rpos));
            co_await vec_p;
            BOOST_CHECK(received == payload);
        };
        co::run(run());
    };
    roundtrip({true, true, true}, {true, true, true}, true);
    roundtrip({true, false, false}, {false, false, false}, false);
    roundtrip({true, true, true}, {true, true, true}, true, true);
}

BOOST_AUTO_TEST_CASE(bencodeStrictAndLenient)
{
    using namespace std::string_view_literals;
    const auto doc = bdecode("d1:ai42e1:bl1:xi-7e3:a\0be1:ci0ee"sv, {10, 32, true});
    BOOST_REQUIRE(doc.has_value());
    const auto root = doc->root();
    BOOST_CHECK_EQUAL(root.dictFindInt("a"), 42);
    BOOST_CHECK_EQUAL(root.dictFindInt("c"), 0);
    const auto list = root.dictFind("b");
    BOOST_REQUIRE_EQUAL(list.listSize(), 3U);
    BOOST_CHECK_EQUAL(list.listAt(0).stringValue(), "x");
    BOOST_CHECK_EQUAL(list.listAt(1).intValue(), -7);
    BOOST_CHECK_EQUAL(list.listAt(2).stringValue(), std::string_view("a\0b", 3));

    // Unordered keys: rejected in strict mode, accepted in lenient mode.
    BOOST_CHECK(!bdecode("d1:bi1e1:ai2ee", {10, 32, true}).has_value());
    BOOST_CHECK(bdecode("d1:bi1e1:ai2ee", {10, 32, false}).has_value());
    // Duplicate keys in strict mode.
    BOOST_CHECK(!bdecode("d1:ai1e1:ai2ee", {10, 32, true}).has_value());
    // Non-canonical ints / strings / limits.
    for (const auto* bad :
         {"", "i-0e", "i01e", "i-01e", "ie", "01:a", "5:abc", "i999999999999999999999e", "e"})
        BOOST_CHECK(!bdecode(bad, {10, 32, true}).has_value());
    BOOST_CHECK(!bdecode("llllleeeee", {3, 32, true}).has_value());
    BOOST_CHECK(!bdecode("li1ei2ei3ei4ee", {10, 3, true}).has_value());
}

BOOST_AUTO_TEST_CASE(torrentInfoParsing)
{
    const std::string data = "hello world";
    const auto piece_hash = sha1Digest(std::as_bytes(std::span(data)));
    std::string raw = "d8:announce20:http://127.0.0.1/ann4:infod6:lengthi11e4:name8:test.bin"
                      "12:piece lengthi16384e6:pieces20:";
    raw.append(reinterpret_cast<const char*>(piece_hash.data()), piece_hash.size());
    raw += "7:privatei1ee8:url-list21:http://127.0.0.1/filee";
    const auto parsed = parseTorrent(raw);
    BOOST_REQUIRE(parsed.has_value());
    BOOST_CHECK(parsed->info_.hash_v1_.has_value());
    BOOST_CHECK(!parsed->info_.hash_v2_.has_value());
    BOOST_CHECK_EQUAL(parsed->info_.name_, "test.bin");
    BOOST_CHECK_EQUAL(parsed->info_.total_length_, 11);
    BOOST_CHECK_EQUAL(parsed->info_.piece_length_, 16384);
    BOOST_CHECK_EQUAL(parsed->info_.piece_count_, 1);
    BOOST_CHECK(parsed->info_.private_);
    BOOST_CHECK(!parsed->info_.multi_);
    BOOST_REQUIRE_EQUAL(parsed->trackers_.size(), 1U);
    BOOST_CHECK_EQUAL(parsed->trackers_[0], "http://127.0.0.1/ann");
    BOOST_REQUIRE_EQUAL(parsed->web_seeds_.size(), 1U);

    // Path traversal inside multi-file torrent must be rejected.
    std::string bad = "d4:infod5:filesld6:lengthi0e4:pathl2:..4:evil.txteee4:name3:dir"
                      "12:piece lengthi16384e6:pieces0:ee";
    BOOST_CHECK(!parseTorrent(bad).has_value());
}

BOOST_AUTO_TEST_CASE(magnetUriParsing)
{
    // Base32 for 0x0102030405060708090a0b0c0d0e0f1011121314:
    const auto hex = parseMagnetUri(
        "magnet:?xt=urn:btih:0102030405060708090a0b0c0d0e0f1011121314"
        "&xt=urn:btmh:1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "&dn=hello+world%21&tr=http%3A%2F%2F127.0.0.1%2Fann&ws=http%3A%2F%2F127.0.0.1%2Ff"
        "&x.pe=[::1]:6881&so=0,2-3");
    BOOST_REQUIRE(hex.has_value());
    BOOST_REQUIRE(hex->hash_v1_.has_value());
    BOOST_REQUIRE(hex->hash_v2_.has_value());
    BOOST_CHECK_EQUAL(hex->name_, "hello world!");
    BOOST_REQUIRE_EQUAL(hex->trackers_.size(), 1U);
    BOOST_CHECK_EQUAL(hex->trackers_[0], "http://127.0.0.1/ann");
    BOOST_REQUIRE_EQUAL(hex->web_seeds_.size(), 1U);
    BOOST_REQUIRE_EQUAL(hex->peers_.size(), 1U);
    BOOST_CHECK_EQUAL(hex->peers_[0].first, "::1");
    BOOST_CHECK_EQUAL(hex->peers_[0].second, 6881);
    const std::vector<std::uint32_t> expected_so{0, 2, 3};
    BOOST_CHECK(hex->selected_files_ == expected_so);

    const auto b32 = parseMagnetUri("magnet:?xt=urn:btih:AEBAGBAFAYDQQCIKBMGA2DQPCAIREEYU");
    BOOST_REQUIRE(b32.has_value());
    BOOST_REQUIRE(b32->hash_v1_.has_value());
    BOOST_CHECK(*b32->hash_v1_ == *hex->hash_v1_);

    BOOST_CHECK(!parseMagnetUri("http://example.com").has_value());
    BOOST_CHECK(!parseMagnetUri("magnet:?dn=missing_hash").has_value());
    BOOST_CHECK(!parseMagnetUri("magnet:?xt=urn:btih:short").has_value());
}

BOOST_AUTO_TEST_CASE(invalidInputs)
{
    BOOST_CHECK_THROW(static_cast<void>(SessionBudget({2, 1, 2, 1024})), std::invalid_argument);
    BOOST_CHECK_THROW(static_cast<void>(decodeTrackerReply("d6:peers61:xe")), ProtocolError);
    BOOST_CHECK_THROW(static_cast<void>(decodeTrackerReply("d5:peers2:xxe")), ProtocolError);
    BOOST_CHECK_THROW(static_cast<void>(decodeTrackerReply("d14:failure reason3:bade")),
                      ProtocolError);
}

BOOST_AUTO_TEST_CASE(localSwarm)
{
    auto& suite = boost::unit_test::framework::master_test_suite();
    if (suite.argc == 1)
        return;
    BOOST_REQUIRE(suite.argc >= 4 && suite.argc <= 14 && suite.argc % 2 == 0);
    co::run(exercise(suite.argc, suite.argv));
}
