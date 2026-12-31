#define BOOST_TEST_MODULE AsyncFileIoTests

#include "checksum/DigestEngine.hpp"
#include "protocol/http/CookieStore.hpp"
#include "storage/LegacyAria2ControlReader.hpp"
#include "storage/SingleFileDiskAdaptor.hpp"
#include "util/AsyncFile.hpp"
#include "util/Netrc.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <mutex>
#include <span>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

#include <boost/asio/error.hpp>
#include <boost/cobalt/gather.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/system/system_error.hpp>
#include <boost/test/unit_test.hpp>
#include <boost/uuid/random_generator.hpp>
#include <boost/uuid/uuid_io.hpp>

#include <sqlite3.h>

namespace
{
    using namespace aria2_next;
    auto exerciseFiles(std::filesystem::path root) -> boost::cobalt::task<void>
    {
        core::BlockingPool pool;
        auto path = root / "nested" / u8"\u4e0b\u8f7d.bin";
        BOOST_CHECK(!(co_await util::asyncReadFile(pool, path)));
        std::vector<std::byte> data(8 * 1024 * 1024 + 37);
        for (std::size_t i = 0; i < data.size(); ++i)
            data[i] = static_cast<std::byte>((i + i / 65536) % 251);
        co_await util::asyncWriteFileAtomic(pool, path, data);
        BOOST_CHECK(!(co_await util::asyncReadFile(pool, path, data.size() - 1)));
        auto contents = co_await util::asyncReadFile(pool, path, data.size());
        BOOST_REQUIRE(contents && *contents == data);
        auto digest = checksum::DigestEngine::create("sha-256");
        digest->update(data);
        BOOST_CHECK_EQUAL(co_await checksum::DigestEngine::asyncHashFileHex(pool, path, "sha-256"),
                          digest->finalizeHex());
        bool failed = false;
        try
        {
            (void)co_await checksum::DigestEngine::asyncHashFileHex(pool, root / "missing",
                                                                    "sha-256");
        }
        catch (const std::exception&)
        {
            failed = true;
        }
        BOOST_CHECK(failed);
        {
            // Directory creation posts its completion back to this executor. Cancel
            // before yielding so openOrCreate must not enqueue a truncating open.
            core::BlockingPool serial(1);
            storage::SingleFileDiskAdaptor cancelled(path, serial);
            auto opening = cancelled.openOrCreate(data.size(), true);
            opening.cancel();
            try
            {
                co_await opening;
                BOOST_FAIL("Cancelled open completed successfully");
            }
            catch (const boost::system::system_error& e)
            {
                BOOST_CHECK(e.code() == boost::asio::error::operation_aborted);
            }
            co_await serial.asyncRun([] {});
        }
        contents = co_await util::asyncReadFile(pool, path);
        BOOST_REQUIRE(contents && *contents == data);

        storage::SingleFileDiskAdaptor disk(path, pool);
        constexpr std::size_t target = 1024 * 1024;
        co_await disk.openOrCreate(target, true);
        co_await disk.allocateSpace(storage::FileAllocMode::none, 0);
        co_await disk.writeAt(0, std::span(data).first(target));
        co_await disk.flushAndClose();
        BOOST_CHECK_EQUAL(std::filesystem::file_size(path), target);
        co_await disk.openOrCreate(target, true);
        co_await disk.allocateSpace(storage::FileAllocMode::prealloc, 0);
        co_await disk.flushAndClose();
        contents = co_await util::asyncReadFile(pool, path);
        BOOST_REQUIRE(contents && contents->size() == target);
        BOOST_CHECK(std::ranges::all_of(*contents, [](auto b) { return b == std::byte{}; }));

        // A checkpoint must leave the file writable until the final sync and close.
        co_await disk.openOrCreate(target, true);
        const auto bytes = std::span(data).first(target);
        co_await disk.writeAt(0, bytes.first(target / 2));
        co_await disk.syncData();
        co_await disk.writeAt(target / 2, bytes.subspan(target / 2));
        co_await disk.flushAndClose();
        contents = co_await util::asyncReadFile(pool, path);
        BOOST_REQUIRE(contents && std::ranges::equal(*contents, bytes));

        // Verify isolated file sync policy preserves write/sync/write/close semantics.
        storage::SingleFileDiskAdaptor isolated(path, pool, storage::FileSyncPolicy::isolated);
        co_await isolated.openOrCreate(target, true);
        co_await isolated.writeAt(0, bytes.first(target / 2));
        co_await isolated.syncData();
        co_await isolated.writeAt(target / 2, bytes.subspan(target / 2));
        co_await isolated.flushAndClose();
        contents = co_await util::asyncReadFile(pool, path);
        BOOST_REQUIRE(contents && std::ranges::equal(*contents, bytes));

        co_await util::asyncWriteFileAtomic(pool, path, {});
        contents = co_await util::asyncReadFile(pool, path, 0);
        BOOST_REQUIRE(contents && contents->empty());
        const std::string credentials =
            "default login anonymous\nmachine EXAMPLE login test password pw # comment";
        auto credential_bytes = std::as_bytes(std::span(credentials));
        co_await util::asyncWriteFileAtomic(pool, path,
                                            {credential_bytes.begin(), credential_bytes.end()});
        const auto netrc = co_await util::asyncLoadNetrc(pool, path);
        co_await util::asyncWriteFileAtomic(pool, path, {});
        BOOST_REQUIRE(netrc->lookup("example"));
        BOOST_CHECK_EQUAL(netrc->lookup("example")->password_, "pw");
        BOOST_CHECK_EQUAL(netrc->lookup("other")->username_, "anonymous");
        protocol::http::CookieStore cookies;
        cookies.ingestSetCookie("id=abc; HttpOnly", "example", "/");
        cookies.ingestSetCookie("gone=1; Max-Age=0", "example", "/");
        auto cookie_path = (root / "cookies").string();
        co_await cookies.asyncSaveToNetscapeFile(pool, cookie_path);
        protocol::http::CookieStore restored;
        co_await restored.asyncLoadFromFile(pool, cookie_path);
        BOOST_CHECK_EQUAL(restored.buildCookieHeader("example", "/", false), "id=abc");
        auto database = (root / "browser.sqlite").string();
        sqlite3* db = nullptr;
        BOOST_REQUIRE_EQUAL(sqlite3_open(database.c_str(), &db), SQLITE_OK);
        const auto status =
            sqlite3_exec(db,
                         "CREATE TABLE moz_cookies(host,path,isSecure,expiry,name,value);"
                         "INSERT INTO moz_cookies VALUES('example','/',0,0,'browser','ok');",
                         nullptr, nullptr, nullptr);
        sqlite3_close(db);
        BOOST_REQUIRE_EQUAL(status, SQLITE_OK);
        protocol::http::CookieStore browser_cookies;
        co_await browser_cookies.asyncLoadFromFile(pool, database);
        BOOST_CHECK_EQUAL(browser_cookies.buildCookieHeader("example", "/", false), "browser=ok");
        std::vector<std::byte> control(38);
        control[1] = std::byte{1};
        control[13] = std::byte{1};
        co_await util::asyncWriteFileAtomic(pool, path, control);
        auto legacy = co_await storage::asyncLoadLegacyAria2ControlFile(pool, path);
        BOOST_REQUIRE(legacy);
        BOOST_CHECK_EQUAL(legacy->format_version_, 1);
        BOOST_CHECK_EQUAL(std::distance(std::filesystem::directory_iterator(root),
                                        std::filesystem::directory_iterator()),
                          3);
        BOOST_CHECK_EQUAL(std::distance(std::filesystem::directory_iterator(path.parent_path()),
                                        std::filesystem::directory_iterator()),
                          1);
    }
} // namespace

BOOST_AUTO_TEST_CASE(asyncFileRoundTrip)
{
    auto root = std::filesystem::temp_directory_path() /
                boost::uuids::to_string(boost::uuids::random_generator()());
    BOOST_REQUIRE(std::filesystem::create_directory(root));
    try
    {
        boost::cobalt::run(exerciseFiles(root));
    }
    catch (...)
    {
        std::filesystem::remove_all(root);
        throw;
    }
    std::filesystem::remove_all(root);
}

BOOST_AUTO_TEST_CASE(fileSyncReservesWorkerAndTripsBreaker)
{
    struct Gate
    {
            std::mutex mutex_;
            std::condition_variable cv_;
            std::size_t entered_ = 0U;
            std::size_t peak_ = 0U;
            std::size_t active_ = 0U;
            bool release_ = false;

            auto enter() -> void
            {
                std::unique_lock lock(mutex_);
                ++entered_;
                ++active_;
                peak_ = std::max(peak_, active_);
                cv_.notify_all();
                cv_.wait(lock, [&] { return release_; });
                --active_;
            }

            auto waitForEntered(std::size_t count, std::chrono::milliseconds timeout) -> bool
            {
                std::unique_lock lock(mutex_);
                return cv_.wait_for(lock, timeout, [&] { return entered_ >= count; });
            }

            auto open() -> void
            {
                std::lock_guard lock(mutex_);
                release_ = true;
                cv_.notify_all();
            }

            auto reset() -> void
            {
                std::lock_guard lock(mutex_);
                entered_ = 0U;
                peak_ = 0U;
                active_ = 0U;
                release_ = false;
            }
    };

    auto run = []() -> boost::cobalt::task<void>
    {
        using namespace std::chrono_literals;
        core::BlockingPool pool(4U);
        Gate gate;

        auto sync_job = [&](Gate& target) -> boost::cobalt::promise<void>
        { co_await pool.asyncRunFileSync([&target] { target.enter(); }); };

        // Start 3 slow syncs first and let them pass sync_guard_us (500 us),
        // then submit a 4th; C1 must keep 1 worker free for ordinary asyncRun.
        auto s1 = sync_job(gate);
        auto s2 = sync_job(gate);
        auto s3 = sync_job(gate);
        BOOST_REQUIRE(gate.waitForEntered(3U, 2000ms));
        std::this_thread::sleep_for(5ms);
        auto s4 = sync_job(gate);
        std::this_thread::sleep_for(10ms);
        BOOST_CHECK_EQUAL(gate.entered_, 3U);
        BOOST_CHECK_EQUAL(gate.peak_, 3U);

        std::atomic_bool ordinary_done{false};
        co_await pool.asyncRun([&ordinary_done] { ordinary_done.store(true); });
        BOOST_CHECK(ordinary_done.load());
        BOOST_CHECK_EQUAL(gate.entered_, 3U);

        gate.open();
        co_await boost::cobalt::gather(s1, s2, s3, s4);
        BOOST_CHECK_EQUAL(gate.entered_, 4U);

        // One >= 16 ms sync trips the 100 ms breaker (safe cap = 4 - (7/4) = 3).
        gate.reset();
        co_await pool.asyncRunFileSync([] { std::this_thread::sleep_for(25ms); });
        auto b1 = sync_job(gate);
        auto b2 = sync_job(gate);
        auto b3 = sync_job(gate);
        BOOST_REQUIRE(gate.waitForEntered(3U, 2000ms));
        auto b4 = sync_job(gate);
        std::this_thread::sleep_for(10ms);
        BOOST_CHECK_EQUAL(gate.entered_, 3U);
        BOOST_CHECK_EQUAL(gate.peak_, 3U);
        gate.open();
        co_await boost::cobalt::gather(b1, b2, b3, b4);
        BOOST_CHECK_EQUAL(gate.entered_, 4U);

        // 8 quick syncs clear the breaker without stalling subsequent syncs.
        for (int i = 0; i < 8; ++i)
        {
            co_await pool.asyncRunFileSync([] {});
        }
    };

    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(fileSyncFallbackErrorsAndStopDrain)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        // Single-worker pool falls back directly to asyncRun.
        core::BlockingPool single(1U);
        bool single_ok = false;
        co_await single.asyncRunFileSync([&single_ok] { single_ok = true; });
        BOOST_CHECK(single_ok);
        BOOST_CHECK_THROW(
            co_await single.asyncRunFileSync([] { throw std::runtime_error("single boom"); }),
            std::runtime_error);

        // Exceptions on multi-worker SyncQueue must propagate and release their slot.
        core::BlockingPool pool(2U);
        BOOST_CHECK_THROW(
            co_await pool.asyncRunFileSync([] { throw std::runtime_error("multi boom"); }),
            std::runtime_error);
        bool recovered = false;
        co_await pool.asyncRunFileSync([&recovered] { recovered = true; });
        BOOST_CHECK(recovered);

        // stop() closes admission to new jobs while draining already-queued syncs.
        std::mutex mutex;
        std::condition_variable cv;
        bool entered = false;
        bool release = false;
        std::atomic_int completed{0};
        auto launch = [&](core::BlockingTask task) -> boost::cobalt::promise<void>
        { co_await pool.asyncRunFileSync(std::move(task)); };
        auto first_job = launch(
            [&]
            {
                {
                    std::lock_guard lock(mutex);
                    entered = true;
                    cv.notify_all();
                }
                std::unique_lock lock(mutex);
                cv.wait(lock, [&] { return release; });
                completed.fetch_add(1);
            });
        {
            std::unique_lock lock(mutex);
            BOOST_REQUIRE(
                cv.wait_for(lock, std::chrono::milliseconds(2000), [&] { return entered; }));
        }
        // Let first_job pass sync_guard_us so second_job stays queued in SyncQueue.
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        auto second_job = launch([&] { completed.fetch_add(1); });
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        BOOST_CHECK_EQUAL(completed.load(), 0);
        std::jthread releaser(
            [&]
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                std::lock_guard lock(mutex);
                release = true;
                cv.notify_all();
            });
        pool.stop();
        releaser.join();
        co_await boost::cobalt::gather(first_job, second_job);
        BOOST_CHECK_EQUAL(completed.load(), 2);
        BOOST_CHECK_THROW(co_await pool.asyncRunFileSync([] {}), std::runtime_error);
    };

    boost::cobalt::run(run());
}
