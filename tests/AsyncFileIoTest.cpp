#define BOOST_TEST_MODULE AsyncFileIoTests

#include "checksum/DigestEngine.hpp"
#include "core/DownloadIoPool.hpp"
#include "pal/Platform.hpp"
#include "protocol/http/CookieStore.hpp"
#include "storage/LegacyAria2ControlReader.hpp"
#include "storage/SingleFileDiskAdaptor.hpp"
#include "util/AsyncFile.hpp"
#include "util/Netrc.hpp"

#include <algorithm>
#include <filesystem>
#include <future>
#include <span>
#include <utility>

#include <boost/asio/error.hpp>
#include <boost/asio/post.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/system/system_error.hpp>
#include <boost/test/unit_test.hpp>
#include <boost/uuid/random_generator.hpp>
#include <boost/uuid/uuid_io.hpp>

#ifdef _OPENMP
    #include <omp.h>
#endif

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
#ifdef _OPENMP
    BOOST_AUTO_TEST_CASE(DownloadThreadOpenMpDefaults)
    {
        const int previous = omp_get_max_threads();
        const int expected = aria2_next::pal::getEnvUtf8("OMP_NUM_THREADS") ? previous : 1;
        {
            aria2_next::core::DownloadIoPool pool(2, 2);
            BOOST_CHECK_EQUAL(omp_get_max_threads(), expected);
            BOOST_REQUIRE_EQUAL(pool.acquire(), 0U);
            const auto worker = pool.acquire();
            BOOST_REQUIRE_EQUAL(worker, 1U);
            std::promise<int> observed;
            auto value = observed.get_future();
            boost::asio::post(pool.executor(worker), [result = std::move(observed)]() mutable
                              { result.set_value(omp_get_max_threads()); });
            BOOST_CHECK_EQUAL(value.get(), expected);
        }
        BOOST_CHECK_EQUAL(omp_get_max_threads(), previous);
    }
#endif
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
