#define BOOST_TEST_MODULE Aria2NextHttpTests
#include "checksum/DigestEngine.hpp"
#include "core/BlockingPool.hpp"
#include "core/ExitCode.hpp"
#include "core/HttpDownloadTask.hpp"
#include "core/RateLimiter.hpp"
#include "option/OptionStore.hpp"
#include "option/PrefId.hpp"
#include "protocol/http/ContentDisposition.hpp"
#include "protocol/http/CookieStore.hpp"
#include "protocol/http/GzipDecoder.hpp"
#include "segment/ByteRangeSet.hpp"
#include "storage/ResumeDatabase.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core/flat_buffer.hpp>
#include <boost/beast/http/field.hpp>
#include <boost/beast/http/message.hpp>
#include <boost/beast/http/read.hpp>
#include <boost/beast/http/status.hpp>
#include <boost/beast/http/string_body.hpp>
#include <boost/beast/http/verb.hpp>
#include <boost/beast/http/write.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/spawn.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/test/unit_test.hpp>

#include <zlib.h>

namespace
{
    using aria2_next::checksum::DigestEngine;
    using aria2_next::core::BlockingPool;
    using aria2_next::core::ExitCode;
    using aria2_next::core::HttpDownloadTask;
    using aria2_next::core::RateLimiter;
    using aria2_next::option::applyDefaultValues;
    using aria2_next::option::OptionStore;
    using aria2_next::option::PrefId;
    using aria2_next::protocol::http::CookieStore;
    using aria2_next::protocol::http::GzipDecoder;
    using aria2_next::protocol::http::parseContentDispositionFilename;
    using aria2_next::segment::ByteRangeSet;
    using aria2_next::storage::PersistedTaskState;
    using aria2_next::storage::ResumeDatabase;
    using aria2_next::storage::ResumeRecord;

    auto makeTestPayload(std::size_t size) -> std::string
    {
        std::string out(size, '\0');
        for (std::size_t i = 0U; i < size; ++i)
        {
            out[i] = static_cast<char>((i * 31U + 17U) & 0xFFU);
        }
        return out;
    }

    auto gzipCompress(std::string_view input) -> std::string
    {
        z_stream zs{};
        BOOST_REQUIRE_EQUAL(deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 16 + MAX_WBITS, 8,
                                         Z_DEFAULT_STRATEGY),
                            Z_OK);
        zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(input.data()));
        zs.avail_in = static_cast<uInt>(input.size());

        std::string out(deflateBound(&zs, static_cast<uLong>(input.size())) + 64U, '\0');
        zs.next_out = reinterpret_cast<Bytef*>(out.data());
        zs.avail_out = static_cast<uInt>(out.size());

        BOOST_REQUIRE_EQUAL(deflate(&zs, Z_FINISH), Z_STREAM_END);
        out.resize(zs.total_out);
        deflateEnd(&zs);
        return out;
    }

    auto computeSha256Hex(std::string_view data) -> std::string
    {
        auto engine = DigestEngine::create("sha-256");
        BOOST_REQUIRE(engine.has_value());
        engine->update(std::as_bytes(std::span<const char>(data)));
        return engine->finalizeHex();
    }

    auto writeLegacyAria2V1(const std::filesystem::path& ctrl_path, std::uint32_t piece_len,
                            std::uint64_t total_len, const std::vector<std::uint8_t>& bitfield)
        -> void
    {
        auto pushBe16 = [](std::vector<std::uint8_t>& buf, std::uint16_t v) -> void
        {
            buf.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
            buf.push_back(static_cast<std::uint8_t>(v & 0xFFU));
        };
        auto pushBe32 = [](std::vector<std::uint8_t>& buf, std::uint32_t v) -> void
        {
            buf.push_back(static_cast<std::uint8_t>((v >> 24U) & 0xFFU));
            buf.push_back(static_cast<std::uint8_t>((v >> 16U) & 0xFFU));
            buf.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
            buf.push_back(static_cast<std::uint8_t>(v & 0xFFU));
        };
        auto pushBe64 = [](std::vector<std::uint8_t>& buf, std::uint64_t v) -> void
        {
            for (int shift = 56; shift >= 0; shift -= 8)
            {
                buf.push_back(
                    static_cast<std::uint8_t>((v >> static_cast<unsigned>(shift)) & 0xFFU));
            }
        };

        std::vector<std::uint8_t> raw;
        pushBe16(raw, 1U); // version 1
        pushBe32(raw, 0U); // extension
        pushBe32(raw, 0U); // infoHashLength = 0
        pushBe32(raw, piece_len);
        pushBe64(raw, total_len);
        pushBe32(raw, 0U); // uploadLength = 0
        pushBe32(raw, static_cast<std::uint32_t>(bitfield.size()));
        raw.insert(raw.end(), bitfield.begin(), bitfield.end());
        pushBe32(raw, 0U); // numInFlight = 0

        std::ofstream out(ctrl_path, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(raw.data()),
                  static_cast<std::streamsize>(raw.size()));
    }

    struct EmbeddedHttpServer
    {
            boost::asio::ip::tcp::acceptor acceptor_;
            std::string payload_;
            std::string gzipped_payload_;
            std::atomic<bool> stop_{false};
            std::atomic<std::uint32_t> range_requests_{0U};

            EmbeddedHttpServer(std::string payload, std::string gzipped_payload)
                : acceptor_(boost::cobalt::this_thread::get_executor(),
                            boost::asio::ip::tcp::endpoint(
                                boost::asio::ip::make_address_v4("127.0.0.1"), 0U)),
                  payload_(std::move(payload)), gzipped_payload_(std::move(gzipped_payload))
            {
            }

            [[nodiscard]] auto port() const -> std::uint16_t
            {
                return acceptor_.local_endpoint().port();
            }

            auto handleSession(boost::asio::ip::tcp::socket sock) -> boost::cobalt::task<void>
            {
                try
                {
                    boost::beast::flat_buffer buf;
                    boost::beast::http::request<boost::beast::http::string_body> req;
                    co_await boost::beast::http::async_read(sock, buf, req, boost::cobalt::use_op);

                    boost::beast::http::response<boost::beast::http::string_body> res;
                    res.version(11);
                    res.keep_alive(false);

                    const std::string_view target = req.target();
                    if (target == "/redir")
                    {
                        res.result(boost::beast::http::status::found);
                        res.set(boost::beast::http::field::location, "/gzip-data");
                        res.prepare_payload();
                    }
                    else if (target == "/gzip-data")
                    {
                        res.result(boost::beast::http::status::ok);
                        res.set(boost::beast::http::field::content_encoding, "gzip");
                        res.set(boost::beast::http::field::content_disposition,
                                "attachment; filename=\"unzipped.bin\"");
                        if (req.method() == boost::beast::http::verb::head)
                        {
                            res.set(boost::beast::http::field::content_length,
                                    std::to_string(gzipped_payload_.size()));
                        }
                        else
                        {
                            res.body() = gzipped_payload_;
                            res.prepare_payload();
                        }
                    }
                    else if (target == "/payload.bin")
                    {
                        res.set(boost::beast::http::field::accept_ranges, "bytes");
                        res.set(boost::beast::http::field::etag, "\"v1-test\"");
                        res.set(boost::beast::http::field::content_disposition,
                                "attachment; filename=\"payload.bin\"");

                        const auto range_hdr = req[boost::beast::http::field::range];
                        if (req.method() == boost::beast::http::verb::head)
                        {
                            res.result(boost::beast::http::status::ok);
                            res.set(boost::beast::http::field::content_length,
                                    std::to_string(payload_.size()));
                        }
                        else if (!range_hdr.empty() && range_hdr.starts_with("bytes="))
                        {
                            range_requests_.fetch_add(1U, std::memory_order_relaxed);
                            const auto spec = range_hdr.substr(6U);
                            const auto dash = spec.find('-');
                            const std::uint64_t start =
                                std::stoull(std::string(spec.substr(0U, dash)));
                            const std::uint64_t end =
                                (dash + 1U < spec.size())
                                    ? std::stoull(std::string(spec.substr(dash + 1U)))
                                    : (payload_.size() - 1U);
                            const std::size_t len = static_cast<std::size_t>(end - start + 1U);
                            res.result(boost::beast::http::status::partial_content);
                            res.set(boost::beast::http::field::content_range,
                                    "bytes " + std::to_string(start) + "-" + std::to_string(end) +
                                        "/" + std::to_string(payload_.size()));
                            res.body() = payload_.substr(static_cast<std::size_t>(start), len);
                            res.prepare_payload();
                        }
                        else
                        {
                            res.result(boost::beast::http::status::ok);
                            res.body() = payload_;
                            res.prepare_payload();
                        }
                    }
                    else
                    {
                        res.result(boost::beast::http::status::not_found);
                        res.prepare_payload();
                    }

                    co_await boost::beast::http::async_write(sock, res, boost::cobalt::use_op);
                }
                catch (...)
                {
                }
            }

            auto serveLoop() -> boost::cobalt::task<void>
            {
                while (!stop_.load(std::memory_order_relaxed))
                {
                    boost::asio::ip::tcp::socket sock(boost::cobalt::this_thread::get_executor());
                    try
                    {
                        co_await acceptor_.async_accept(sock, boost::cobalt::use_op);
                    }
                    catch (...)
                    {
                        break;
                    }
                    boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(),
                                         handleSession(std::move(sock)),
                                         [](std::exception_ptr) -> void {});
                }
            }

            auto stop() noexcept -> void
            {
                stop_.store(true, std::memory_order_relaxed);
                boost::system::error_code ignored;
                acceptor_.close(ignored);
            }
    };

    auto runFullHttpIntegrationTest() -> boost::cobalt::task<void>
    {
        const std::string payload = makeTestPayload(256U * 1024U);
        const std::string expected_sha256 = computeSha256Hex(payload);
        const std::string gzip_plain = "Hello aria2-next gzip redirect test payload! 0123456789";
        const std::string gzip_compressed = gzipCompress(gzip_plain);

        EmbeddedHttpServer server(payload, gzip_compressed);
        const std::uint16_t port = server.port();
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), server.serveLoop(),
                             [](std::exception_ptr) -> void {});

        const auto tmp_dir =
            std::filesystem::temp_directory_path() / "aria2_next_http_integration_test";
        std::filesystem::remove_all(tmp_dir);
        std::filesystem::create_directories(tmp_dir);
        const auto db_path = tmp_dir / "resume.db";

        BlockingPool pool(2U);
        ResumeDatabase resume_db(pool);
        co_await resume_db.asyncOpen(db_path.string());
        RateLimiter limiter;
        std::atomic<bool> stop_flag{false};

        const std::string base_url = "http://127.0.0.1:" + std::to_string(port);

        // 1. Multi-segment concurrent download + SHA-256 verification
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "multi.bin");
            opts.put(PrefId::split, "4");
            opts.put(PrefId::max_connection_per_server, "4");
            opts.put(PrefId::min_split_size, "32768");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::checksum, "sha-256=" + expected_sha256);

            HttpDownloadTask task({base_url + "/payload.bin"}, opts, pool, resume_db, limiter,
                                  stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK_EQUAL(res.downloaded_bytes_, payload.size());
            BOOST_CHECK_GE(server.range_requests_.load(), 2U);

            // Verify downloaded file content
            std::ifstream in(tmp_dir / "multi.bin", std::ios::binary);
            std::string got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            BOOST_CHECK_EQUAL(got.size(), payload.size());
            BOOST_CHECK(got == payload);
        }

        // 2. Resume from resume.db (first 128 KB pre-populated)
        {
            const auto resume_file = tmp_dir / "resumed_db.bin";
            {
                std::ofstream out(resume_file, std::ios::binary | std::ios::trunc);
                out.write(payload.data(), static_cast<std::streamsize>(128U * 1024U));
                std::string zeros(128U * 1024U, '\0');
                out.write(zeros.data(), static_cast<std::streamsize>(zeros.size()));
            }

            ResumeRecord rec;
            rec.gid_ = "1122334455667788";
            rec.protocol_ = "http";
            rec.state_ = PersistedTaskState::paused;
            rec.base_dir_ = tmp_dir.string();
            rec.primary_path_ = resume_file.lexically_normal().string();
            rec.total_length_ = payload.size();
            rec.downloaded_bytes_ = 128U * 1024U;
            rec.completed_ranges_.add({0U, 128U * 1024U});
            rec.sources_.push_back({base_url + "/payload.bin", "\"v1-test\"", ""});
            co_await resume_db.asyncUpsertTask(rec);

            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "resumed_db.bin");
            opts.put(PrefId::split, "2");
            opts.put(PrefId::max_connection_per_server, "2");
            opts.put(PrefId::min_split_size, "32768");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::checksum, "sha-256=" + expected_sha256);

            HttpDownloadTask task({base_url + "/payload.bin"}, opts, pool, resume_db, limiter,
                                  stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);
            const auto after_db = co_await resume_db.asyncFindByGid("1122334455667788");
            BOOST_CHECK(!after_db.has_value());
        }

        // 3. Read-only import from legacy .aria2 control file (first 4 pieces of 32KB = 128KB)
        {
            const auto legacy_file = tmp_dir / "legacy_import.bin";
            const auto legacy_ctrl = tmp_dir / "legacy_import.bin.aria2";
            {
                std::ofstream out(legacy_file, std::ios::binary | std::ios::trunc);
                out.write(payload.data(), static_cast<std::streamsize>(128U * 1024U));
                std::string zeros(128U * 1024U, '\0');
                out.write(zeros.data(), static_cast<std::streamsize>(zeros.size()));
            }
            // 8 pieces of 32KB; top 4 bits set -> 0xF0
            writeLegacyAria2V1(legacy_ctrl, 32U * 1024U, payload.size(), {0xF0U});

            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "legacy_import.bin");
            opts.put(PrefId::continue_download, "true");
            opts.put(PrefId::split, "2");
            opts.put(PrefId::max_connection_per_server, "2");
            opts.put(PrefId::min_split_size, "32768");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::checksum, "sha-256=" + expected_sha256);

            HttpDownloadTask task({base_url + "/payload.bin"}, opts, pool, resume_db, limiter,
                                  stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK(!std::filesystem::exists(tmp_dir / "multi.bin.aria2"));
        }

        // 4. Redirect + Gzip decoding
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::http_accept_gzip, "true");
            opts.put(PrefId::async_dns, "false");

            HttpDownloadTask task({base_url + "/redir"}, opts, pool, resume_db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);

            std::ifstream in(tmp_dir / "unzipped.bin", std::ios::binary);
            std::string got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            BOOST_CHECK_EQUAL(got, gzip_plain);
        }

        co_await resume_db.asyncClose();
        server.stop();
        std::filesystem::remove_all(tmp_dir);
    }
} // namespace

BOOST_AUTO_TEST_CASE(httpHelpersUnitTest)
{
    const auto cd1 = parseContentDispositionFilename(
        "attachment; filename=\"fallback.txt\"; filename*=UTF-8''hello%20world.bin");
    BOOST_REQUIRE(cd1.has_value());
    BOOST_CHECK_EQUAL(*cd1, "hello world.bin");

    CookieStore jar;
    jar.ingestSetCookie("sid=abc123; Domain=example.com; Path=/dl; Secure", "sub.example.com",
                        "/dl/file");
    BOOST_CHECK_EQUAL(jar.buildCookieHeader("sub.example.com", "/dl/file", true), "sid=abc123");
    BOOST_CHECK_EQUAL(jar.buildCookieHeader("sub.example.com", "/dl/file", false), "");

    const std::string plain = "Streaming gzip decode test payload 1234567890!";
    const std::string gz = gzipCompress(plain);
    GzipDecoder decoder;
    std::vector<std::byte> out;
    decoder.feed(std::as_bytes(std::span<const char>(gz)), out);
    BOOST_CHECK(decoder.finished());
    const std::string decoded(reinterpret_cast<const char*>(out.data()), out.size());
    BOOST_CHECK_EQUAL(decoded, plain);
}

BOOST_AUTO_TEST_CASE(httpMultiSegmentResumeAndGzipIntegrationTest)
{
    boost::cobalt::run(runFullHttpIntegrationTest());
}
