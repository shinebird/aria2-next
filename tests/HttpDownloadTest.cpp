#define BOOST_TEST_MODULE Aria2NextHttpTests
#include "checksum/DigestEngine.hpp"
#include "core/BlockingPool.hpp"
#include "core/ExitCode.hpp"
#include "core/HttpDownloadTask.hpp"
#include "core/RateLimiter.hpp"
#include "net/DnsResolver.hpp"
#include "net/ProxyTunnel.hpp"
#include "net/TlsContextFactory.hpp"
#include "option/OptionStore.hpp"
#include "option/PrefId.hpp"
#include "protocol/http/ContentDecoder.hpp"
#include "protocol/http/ContentDisposition.hpp"
#include "protocol/http/CookieStore.hpp"
#include "protocol/http/GzipDecoder.hpp"
#include "protocol/http/HttpClient.hpp"
#include "segment/ByteRangeSet.hpp"
#include "segment/HttpSegmentGate.hpp"
#include "segment/SegmentScheduler.hpp"
#include "segment/UriSelector.hpp"
#include "storage/ResumeDatabase.hpp"

#include <array>
#include <atomic>
#include <chrono>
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
#include <boost/asio/write.hpp>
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
#include <boost/system/system_error.hpp>
#include <boost/test/unit_test.hpp>

#include <zlib.h>

#ifdef ARIA2_NEXT_HAVE_BROTLI_ENC
    #include <brotli/encode.h>
#endif

#ifdef ARIA2_NEXT_HAVE_ZSTD
    #include <zstd.h>
#endif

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

    constexpr auto invalid_frames = std::to_array<std::pair<std::string_view, std::string_view>>({
        {     "/frames/bad-size",               "xyz\r\n"},
        {     "/frames/bad-crlf",     "1\r\nx!!0\r\n\r\n"},
        {"/frames/bad-extension", "1;=\r\nx\r\n0\r\n\r\n"},
        {  "/frames/bad-trailer",  "0\r\ninvalid\r\n\r\n"},
        {    "/frames/truncated",           "100000\r\nx"},
        {  "/frames/missing-end",            "1\r\nx\r\n"},
    });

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
        pushBe64(raw, 0U); // uploadLength = 0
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
            std::atomic<bool> saw_no_cache_{false};
            std::atomic<bool> saw_head_on_use_get_{false};
            std::atomic<std::size_t> auth_unauth_count_{0U};
            std::atomic<std::size_t> auth_ok_count_{0U};
            std::atomic<std::size_t> flaky_count_{0U};
            std::atomic<std::size_t> header_ua_count_{0U};
            std::atomic<bool> header_ua_matched_{false};
            std::atomic<std::size_t> header_multi_count_{0U};
            std::filesystem::path watch_ctrl_path_;
            std::atomic<bool> ctrl_existed_on_range_{true};
            std::atomic<std::uint64_t> min_range_start_{UINT64_MAX};
            std::atomic<std::size_t> ka_accepts_{0U};
            std::atomic<std::size_t> ka_requests_{0U};
            std::atomic<std::size_t> stale_hits_{0U};
            std::atomic<std::size_t> probe_get_count_{0U};
            std::atomic<std::size_t> probe_head_count_{0U};
            std::atomic<bool> saw_zero_zero_range_{false};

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
                const std::size_t accept_id =
                    ka_accepts_.fetch_add(1U, std::memory_order_relaxed) + 1U;
                try
                {
                    for (;;)
                    {
                        boost::beast::flat_buffer buf;
                        boost::beast::http::request<boost::beast::http::string_body> req;
                        co_await boost::beast::http::async_read(sock, buf, req,
                                                                boost::cobalt::use_op);

                        boost::beast::http::response<boost::beast::http::string_body> res;
                        res.version(11);
                        res.keep_alive(false);

                        const std::string_view target = req.target();
                        if (target == "/keepalive")
                        {
                            ka_requests_.fetch_add(1U, std::memory_order_relaxed);
                            res.keep_alive(req.keep_alive());
                            res.result(boost::beast::http::status::ok);
                            res.set(boost::beast::http::field::content_length, "2");
                            if (req.method() != boost::beast::http::verb::head)
                            {
                                res.body() = "ok";
                                res.prepare_payload();
                            }
                            co_await boost::beast::http::async_write(sock, res,
                                                                     boost::cobalt::use_op);
                            if (req.keep_alive())
                            {
                                continue;
                            }
                            co_return;
                        }
                        if (target == "/stale-ka")
                        {
                            const auto hit = stale_hits_.fetch_add(1U, std::memory_order_relaxed);
                            res.keep_alive(true);
                            res.result(boost::beast::http::status::ok);
                            res.set(boost::beast::http::field::content_length, "2");
                            if (req.method() != boost::beast::http::verb::head)
                            {
                                res.body() = "ok";
                                res.prepare_payload();
                            }
                            co_await boost::beast::http::async_write(sock, res,
                                                                     boost::cobalt::use_op);
                            if (hit == 0U && accept_id > 0U)
                            {
                                boost::system::error_code ignored;
                                sock.close(ignored);
                            }
                            co_return;
                        }
                        if (target == "/no-head-probe")
                        {
                            if (req.method() == boost::beast::http::verb::head)
                                probe_head_count_.fetch_add(1U, std::memory_order_relaxed);
                            else
                                probe_get_count_.fetch_add(1U, std::memory_order_relaxed);
                            const auto range_hdr = req[boost::beast::http::field::range];
                            if (range_hdr == "bytes=0-0")
                                saw_zero_zero_range_.store(true, std::memory_order_relaxed);
                            res.set(boost::beast::http::field::accept_ranges, "bytes");
                            res.set(boost::beast::http::field::etag, "\"nhp-v1\"");
                            if (!range_hdr.empty() && range_hdr.starts_with("bytes="))
                            {
                                const auto spec = range_hdr.substr(6U);
                                const auto dash = spec.find('-');
                                const std::uint64_t start =
                                    std::stoull(std::string(spec.substr(0U, dash)));
                                std::uint64_t cur =
                                    min_range_start_.load(std::memory_order_relaxed);
                                while (start < cur && !min_range_start_.compare_exchange_weak(
                                                          cur, start, std::memory_order_relaxed))
                                {
                                }
                                const std::uint64_t end =
                                    (dash + 1U < spec.size())
                                        ? std::stoull(std::string(spec.substr(dash + 1U)))
                                        : (payload_.size() - 1U);
                                const std::size_t len = static_cast<std::size_t>(end - start + 1U);
                                res.result(boost::beast::http::status::partial_content);
                                res.set(boost::beast::http::field::content_range,
                                        "bytes " + std::to_string(start) + "-" +
                                            std::to_string(end) + "/" +
                                            std::to_string(payload_.size()));
                                if (req.method() != boost::beast::http::verb::head)
                                {
                                    res.body() =
                                        payload_.substr(static_cast<std::size_t>(start), len);
                                    res.prepare_payload();
                                }
                            }
                            else
                            {
                                res.result(boost::beast::http::status::ok);
                                res.set(boost::beast::http::field::content_length,
                                        std::to_string(payload_.size()));
                                if (req.method() != boost::beast::http::verb::head)
                                {
                                    res.body() = payload_;
                                    res.prepare_payload();
                                }
                            }
                            co_await boost::beast::http::async_write(sock, res,
                                                                     boost::cobalt::use_op);
                            co_return;
                        }
                        if (target == "/no-cache")
                        {
                            saw_no_cache_ =
                                (req[boost::beast::http::field::cache_control] == "no-cache" &&
                                 req[boost::beast::http::field::pragma] == "no-cache");
                            res.result(boost::beast::http::status::ok);
                            res.set(boost::beast::http::field::content_length, "2");
                            if (req.method() != boost::beast::http::verb::head)
                            {
                                res.body() = "ok";
                                res.prepare_payload();
                            }
                        }
                        else if (target == "/use-get")
                        {
                            if (req.method() == boost::beast::http::verb::head)
                                saw_head_on_use_get_ = true;
                            res.result(boost::beast::http::status::ok);
                            res.set(boost::beast::http::field::content_length, "2");
                            if (req.method() != boost::beast::http::verb::head)
                            {
                                res.body() = "ok";
                                res.prepare_payload();
                            }
                        }
                        else if (target == "/auth")
                        {
                            const auto auth = req[boost::beast::http::field::authorization];
                            if (auth.empty())
                            {
                                auth_unauth_count_.fetch_add(1U, std::memory_order_relaxed);
                                res.result(boost::beast::http::status::unauthorized);
                                res.set(boost::beast::http::field::www_authenticate,
                                        "Basic realm=\"test\"");
                            }
                            else
                            {
                                auth_ok_count_.fetch_add(1U, std::memory_order_relaxed);
                                res.result(boost::beast::http::status::ok);
                                res.set(boost::beast::http::field::content_length, "2");
                                if (req.method() != boost::beast::http::verb::head)
                                    res.body() = "ok";
                            }
                            res.prepare_payload();
                        }
                        else if (target == "/cond")
                        {
                            if (!req[boost::beast::http::field::if_modified_since].empty())
                            {
                                res.result(boost::beast::http::status::not_modified);
                            }
                            else
                            {
                                res.result(boost::beast::http::status::ok);
                                res.set(boost::beast::http::field::content_length, "2");
                                if (req.method() != boost::beast::http::verb::head)
                                    res.body() = "ok";
                            }
                            res.prepare_payload();
                        }
                        else if (target == "/flaky404")
                        {
                            const auto n = flaky_count_.fetch_add(1U, std::memory_order_relaxed);
                            if (n < 2U)
                            {
                                res.result(boost::beast::http::status::not_found);
                            }
                            else
                            {
                                res.result(boost::beast::http::status::ok);
                                res.set(boost::beast::http::field::content_length, "2");
                                if (req.method() != boost::beast::http::verb::head)
                                    res.body() = "ok";
                            }
                            res.prepare_payload();
                        }
                        else if (target == "/headers")
                        {
                            const auto ua_range =
                                req.equal_range(boost::beast::http::field::user_agent);
                            std::size_t ua_count = 0U;
                            bool ua_ok = false;
                            for (auto it = ua_range.first; it != ua_range.second; ++it)
                            {
                                ++ua_count;
                                ua_ok = (it->value() == "custom-ua");
                            }
                            header_ua_count_ = ua_count;
                            header_ua_matched_ = (ua_count == 1U && ua_ok);

                            const auto multi_range = req.equal_range("X-Multi");
                            std::size_t multi_count = 0U;
                            for (auto it = multi_range.first; it != multi_range.second; ++it)
                            {
                                ++multi_count;
                            }
                            header_multi_count_ = multi_count;

                            res.result(boost::beast::http::status::ok);
                            res.set(boost::beast::http::field::content_length, "2");
                            if (req.method() != boost::beast::http::verb::head)
                            {
                                res.body() = "ok";
                                res.prepare_payload();
                            }
                        }
                        else if (target.starts_with("/frames/"))
                        {
                            std::string wire =
                                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
                            if (target == "/frames/split")
                            {
                                wire +=
                                    "3;foo=\"bar\"\r\nabc\r\n2\r\nde\r\n0\r\nX-End: yes\r\n\r\n";
                                for (const char& byte : wire)
                                {
                                    co_await boost::asio::async_write(
                                        sock, boost::asio::buffer(&byte, 1U),
                                        boost::cobalt::use_op);
                                }
                                continue;
                            }
                            if (target == "/frames/large")
                            {
                                wire += "100000\r\n";
                                co_await boost::asio::async_write(sock, boost::asio::buffer(wire),
                                                                  boost::cobalt::use_op);
                                wire = payload_ + "\r\n1\r\n!\r\n0\r\n\r\n";
                            }
                            else if (target == "/frames/empty")
                            {
                                wire += "0\r\n\r\n";
                            }
                            else if (target == "/frames/valid")
                            {
                                wire += "1\r\na\r\n2\r\nbc\r\n2\r\nde\r\n0\r\nX-End: yes\r\n\r\n";
                            }
                            else
                            {
                                for (const auto& [path, bytes] : invalid_frames)
                                {
                                    if (path == target)
                                    {
                                        wire += bytes;
                                        break;
                                    }
                                }
                                co_await boost::asio::async_write(sock, boost::asio::buffer(wire),
                                                                  boost::cobalt::use_op);
                                co_return;
                            }
                            co_await boost::asio::async_write(sock, boost::asio::buffer(wire),
                                                              boost::cobalt::use_op);
                            continue;
                        }
                        else if (target == "/slow-chunked")
                        {
                            const std::string hdr = "HTTP/1.1 200 OK\r\n"
                                                    "Transfer-Encoding: chunked\r\n"
                                                    "Connection: close\r\n\r\n";
                            co_await boost::asio::async_write(sock, boost::asio::buffer(hdr),
                                                              boost::cobalt::use_op);
                            boost::asio::steady_timer wait_timer(
                                boost::cobalt::this_thread::get_executor());
                            wait_timer.expires_after(std::chrono::seconds(2));
                            static_cast<void>(co_await boost::cobalt::as_tuple(
                                wait_timer.async_wait(boost::cobalt::use_op)));
                            const std::string body = "2\r\nok\r\n0\r\n\r\n";
                            co_await boost::asio::async_write(sock, boost::asio::buffer(body),
                                                              boost::cobalt::use_op);
                            co_return;
                        }
                        else if (target == "/slow")
                        {
                            boost::asio::steady_timer wait_timer(
                                boost::cobalt::this_thread::get_executor());
                            wait_timer.expires_after(std::chrono::seconds(2));
                            static_cast<void>(co_await boost::cobalt::as_tuple(
                                wait_timer.async_wait(boost::cobalt::use_op)));
                            res.result(boost::beast::http::status::ok);
                            res.set(boost::beast::http::field::content_length, "2");
                            if (req.method() != boost::beast::http::verb::head)
                            {
                                res.body() = "ok";
                                res.prepare_payload();
                            }
                        }
                        else if (target == "/redir")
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
                        else if (target == "/cd-utf8")
                        {
                            res.result(boost::beast::http::status::ok);
                            res.set(boost::beast::http::field::content_disposition,
                                    "attachment; filename=\"caf\xC3\xA9.txt\"");
                            if (req.method() == boost::beast::http::verb::head)
                            {
                                res.set(boost::beast::http::field::content_length, "2");
                            }
                            else
                            {
                                res.body() = "ok";
                                res.prepare_payload();
                            }
                        }
                        else if (target == "/payload.bin" || target == "/chunked.bin" ||
                                 target == "/fail-range.bin")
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
                                std::uint64_t cur =
                                    min_range_start_.load(std::memory_order_relaxed);
                                while (start < cur && !min_range_start_.compare_exchange_weak(
                                                          cur, start, std::memory_order_relaxed))
                                {
                                }
                                if (!watch_ctrl_path_.empty())
                                {
                                    ctrl_existed_on_range_.store(
                                        std::filesystem::exists(watch_ctrl_path_));
                                }
                                if (target == "/fail-range.bin")
                                {
                                    res.result(boost::beast::http::status::internal_server_error);
                                    res.prepare_payload();
                                }
                                else
                                {
                                    const std::uint64_t end =
                                        (dash + 1U < spec.size())
                                            ? std::stoull(std::string(spec.substr(dash + 1U)))
                                            : (payload_.size() - 1U);
                                    const std::size_t len =
                                        static_cast<std::size_t>(end - start + 1U);
                                    res.result(boost::beast::http::status::partial_content);
                                    res.set(boost::beast::http::field::content_range,
                                            "bytes " + std::to_string(start) + "-" +
                                                std::to_string(end) + "/" +
                                                std::to_string(payload_.size()));
                                    res.body() =
                                        payload_.substr(static_cast<std::size_t>(start), len);
                                    res.prepare_payload();
                                    if (target == "/chunked.bin")
                                        res.chunked(true);
                                }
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
                        co_return;
                    }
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

    auto exerciseHttpGate() -> boost::cobalt::task<void>
    {
        using namespace aria2_next::segment;
        constexpr std::size_t mib = 1024U * 1024U;
        const auto executor = boost::cobalt::this_thread::get_executor();
        HttpTransferTicket first(true);
        HttpTransferTicket bypass(false);
        BOOST_CHECK(!first.concurrent());
        HttpTransferTicket second(true);
        BOOST_CHECK(first.concurrent() && second.concurrent());
        BOOST_CHECK(!bypass.concurrent());
        for (int repeat = 0; repeat < 2; ++repeat)
        {
            HttpSegmentGate gate(8, 64 * mib, mib, executor);
            BOOST_REQUIRE_EQUAL(gate.granted(), 2U);
            const bool started = co_await gate.enter(0);
            const bool joined = co_await gate.enter(1);
            BOOST_REQUIRE(started && joined);
            auto parked = gate.enter(2);
            gate.begin();
            for (std::size_t i = 1; i <= 4; ++i)
            {
                // A single fast worker prevents a low-speed decision for the pair.
                gate.recordRead(0, std::chrono::milliseconds(40), mib);
                gate.recordRead(1, std::chrono::milliseconds(i <= 2 ? 1 : 40), mib);
                gate.progress(2 * i * mib);
                if (i < 4)
                    BOOST_CHECK_EQUAL(gate.granted(), 2U);
            }
            BOOST_REQUIRE_EQUAL(gate.granted(), 8U);
            const bool expanded = co_await parked;
            BOOST_CHECK(expanded);
            gate.leave(0);
            gate.leave(1);
            gate.leave(2);
            // Closing also returns the grants whose workers have not started yet.
            HttpSegmentGate stopping(8, 64 * mib, mib, executor);
            const bool live = co_await stopping.enter(0);
            BOOST_REQUIRE(live);
            auto waiting = stopping.enter(2);
            stopping.leave(0);
            const bool resumed = co_await waiting;
            BOOST_CHECK(!resumed);
        }
        // Fourteen extra slots are shared. The first slot is always available.
        std::vector<std::unique_ptr<HttpSegmentGate>> gates;
        for (std::size_t i = 0; i < 15; ++i)
        {
            gates.push_back(std::make_unique<HttpSegmentGate>(2, 8 * mib, mib, executor));
            BOOST_CHECK_EQUAL(gates.back()->granted(), i < 14 ? 2U : 1U);
        }
        gates.front()->close();
        HttpSegmentGate reused(2, 8 * mib, mib, executor);
        BOOST_CHECK_EQUAL(reused.granted(), 2U);
        second.release();
        BOOST_CHECK(!first.concurrent());
    }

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
            BOOST_CHECK(std::filesystem::exists(legacy_ctrl));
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
        {
            aria2_next::net::DnsResolver resolver;
            aria2_next::net::ClientTlsContext tls(pool, {});
            CookieStore cookies;
            aria2_next::protocol::http::HttpClient client(resolver, tls, cookies, {});
            BOOST_CHECK(client.isDirectHttp(base_url));
            BOOST_CHECK(!client.isDirectHttp("https://localhost/"));
            BOOST_CHECK(!client.isDirectHttp("ftp://localhost/"));
            aria2_next::protocol::http::HttpClientConfig config;
            config.http_proxy_.kind_ = aria2_next::net::ProxyKind::http;
            config.no_proxy_ = "localhost";
            aria2_next::protocol::http::HttpClient proxied(resolver, tls, cookies, config);
            BOOST_CHECK(!proxied.isDirectHttp(base_url));
            BOOST_CHECK(proxied.isDirectHttp("http://localhost/"));
            constexpr std::size_t start = 13U;
            constexpr std::size_t length = 131079U;
            for (const bool enabled : {false, true})
            {
                for (const auto* target : {"/payload.bin", "/chunked.bin"})
                {
                    auto stream = co_await client.asyncOpenRange(base_url + target, start,
                                                                 start + length - 1U, {}, enabled);
                    BOOST_CHECK_EQUAL(stream.usesDirectRead(),
                                      enabled && std::string_view(target) == "/payload.bin");
                    std::string data(length + 1U, ' ');
                    auto dest = std::as_writable_bytes(std::span(data));
                    std::size_t count = 0U;
                    while (count < data.size())
                    {
                        const auto got = co_await stream.asyncReadChunk(dest.subspan(count));
                        if (!got)
                            break;
                        count += got;
                    }
                    BOOST_CHECK_EQUAL(count, length);
                    BOOST_CHECK(data.substr(0, count) == payload.substr(start, length));
                    stream.close();
                }
            }
        }
        server.stop();
        std::filesystem::remove_all(tmp_dir);
    }
} // namespace

BOOST_AUTO_TEST_CASE(httpConcurrentGateReleaseTest) { boost::cobalt::run(exerciseHttpGate()); }

BOOST_AUTO_TEST_CASE(httpHelpersUnitTest)
{
    const auto cd1 = parseContentDispositionFilename(
        "attachment; filename=\"fallback.txt\"; filename*=UTF-8''hello%20world.bin");
    BOOST_REQUIRE(cd1.has_value());
    BOOST_CHECK_EQUAL(*cd1, "hello world.bin");

    // Plain filename parameter: default ISO-8859-1 vs UTF-8 opt-in.
    const auto cd_latin1 =
        parseContentDispositionFilename("attachment; filename=\"caf\xE9.txt\"", false);
    BOOST_REQUIRE(cd_latin1.has_value());
    BOOST_CHECK_EQUAL(*cd_latin1, "caf\xC3\xA9.txt");

    const auto cd_utf8 =
        parseContentDispositionFilename("attachment; filename=\"caf\xC3\xA9.txt\"", true);
    BOOST_REQUIRE(cd_utf8.has_value());
    BOOST_CHECK_EQUAL(*cd_utf8, "caf\xC3\xA9.txt");

    // RFC 5987 explicit ISO-8859-1 charset is always transcoded to UTF-8.
    const auto cd_ext_latin1 =
        parseContentDispositionFilename("attachment; filename*=ISO-8859-1''caf%E9.txt", true);
    BOOST_REQUIRE(cd_ext_latin1.has_value());
    BOOST_CHECK_EQUAL(*cd_ext_latin1, "caf\xC3\xA9.txt");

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

BOOST_AUTO_TEST_CASE(httpM71SemanticsTest)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        const std::string payload = makeTestPayload(1024U);
        EmbeddedHttpServer server(payload, {});
        const std::uint16_t port = server.port();
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), server.serveLoop(),
                             [](std::exception_ptr) -> void {});
        const auto tmp_dir = std::filesystem::temp_directory_path() / "aria2_next_http_m71_test";
        std::filesystem::remove_all(tmp_dir);
        std::filesystem::create_directories(tmp_dir);
        BlockingPool pool(2U);
        ResumeDatabase db(pool);
        co_await db.asyncOpen((tmp_dir / "resume.db").string());
        RateLimiter limiter;
        std::atomic<bool> stop_flag{false};
        const std::string base = "http://127.0.0.1:" + std::to_string(port);

        // 1. --http-no-cache
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "nc.txt");
            opts.put(PrefId::http_no_cache, "true");
            opts.put(PrefId::async_dns, "false");
            HttpDownloadTask task({base + "/no-cache"}, opts, pool, db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_CHECK(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK(server.saw_no_cache_.load());
        }

        // 2. --use-head=false
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "ug.txt");
            opts.put(PrefId::use_head, "false");
            opts.put(PrefId::async_dns, "false");
            HttpDownloadTask task({base + "/use-get"}, opts, pool, db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_CHECK(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK(!server.saw_head_on_use_get_.load());
        }

        // 3. --http-auth-challenge
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "auth.txt");
            opts.put(PrefId::http_auth_challenge, "true");
            opts.put(PrefId::http_user, "user");
            opts.put(PrefId::http_passwd, "pass");
            opts.put(PrefId::async_dns, "false");
            HttpDownloadTask task({base + "/auth"}, opts, pool, db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_CHECK(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK_GE(server.auth_unauth_count_.load(), 1U);
            BOOST_CHECK_GE(server.auth_ok_count_.load(), 1U);
        }

        // 4. --conditional-get (304 skips overwrite)
        {
            const auto cond_path = tmp_dir / "cond.txt";
            {
                std::ofstream out(cond_path, std::ios::binary | std::ios::trunc);
                out << "keep";
            }
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "cond.txt");
            opts.put(PrefId::conditional_get, "true");
            opts.put(PrefId::async_dns, "false");
            HttpDownloadTask task({base + "/cond"}, opts, pool, db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_CHECK(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK_EQUAL(res.downloaded_bytes_, 4U);
            std::ifstream in(cond_path, std::ios::binary);
            const std::string got((std::istreambuf_iterator<char>(in)), {});
            BOOST_CHECK_EQUAL(got, "keep");
        }

        // 5. --dry-run (does not create output file)
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "dry.txt");
            opts.put(PrefId::dry_run, "true");
            opts.put(PrefId::async_dns, "false");
            HttpDownloadTask task({base + "/no-cache"}, opts, pool, db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_CHECK(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK_EQUAL(res.total_bytes_, 2U);
            BOOST_CHECK(!std::filesystem::exists(tmp_dir / "dry.txt"));
        }

        // 6. --max-file-not-found (succeeds on 3rd attempt)
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "flaky.txt");
            opts.put(PrefId::max_file_not_found, "3");
            opts.put(PrefId::retry_wait, "0");
            opts.put(PrefId::async_dns, "false");
            HttpDownloadTask task({base + "/flaky404"}, opts, pool, db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_CHECK(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK_GE(server.flaky_count_.load(), 3U);
        }

        // 7. --timeout=1 triggers on /slow
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "slow.txt");
            opts.put(PrefId::timeout, "1");
            opts.put(PrefId::max_tries, "1");
            opts.put(PrefId::async_dns, "false");
            HttpDownloadTask task({base + "/slow"}, opts, pool, db, limiter, stop_flag);
            bool threw = false;
            try
            {
                const auto res = co_await task.asyncRun();
                threw = (res.exit_code_ != ExitCode::finished);
            }
            catch (const std::exception&)
            {
                threw = true;
            }
            BOOST_CHECK(threw);
        }

        co_await db.asyncClose();
        server.stop();
        std::filesystem::remove_all(tmp_dir);
    };
    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(httpChunkedFramingTest)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        const std::string payload = makeTestPayload(1024UZ * 1024U);
        EmbeddedHttpServer server(payload, {});
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), server.serveLoop(),
                             [](const std::exception_ptr&) -> void {});
        BlockingPool pool(2U);
        aria2_next::net::DnsResolver resolver;
        aria2_next::net::ClientTlsContext tls(pool, {});
        CookieStore cookies;
        aria2_next::protocol::http::HttpClientConfig cfg;
        cfg.use_head_ = false;
        cfg.io_timeout_sec_ = 3U;
        aria2_next::protocol::http::HttpClient client(resolver, tls, cookies, cfg);
        const auto base = "http://127.0.0.1:" + std::to_string(server.port());
        constexpr std::size_t odd_capacity = (128UZ * 1024U) - 1U;
        std::vector<char> storage(odd_capacity);
        const auto buf = std::as_writable_bytes(std::span(storage));
        const auto cases = std::to_array<std::pair<std::string_view, std::string>>({
            {"valid",       "abcde"},
            {"empty",            ""},
            {"split",       "abcde"},
            {"large", payload + "!"},
        });
        for (const auto& [path, expected] : cases)
        {
            auto opened = co_await client.asyncProbeOrOpen(base + "/frames/" + std::string(path));
            BOOST_REQUIRE(opened.stream_);
            auto& stream = *opened.stream_;
            std::string got;
            const auto dest = buf.first(path == "large" ? buf.size() : 2U);
            while (const auto count = co_await stream.asyncReadChunk(dest))
            {
                BOOST_REQUIRE_LE(count, dest.size());
                got.append(storage.data(), count);
            }
            const auto eof = co_await stream.asyncReadChunk(dest);
            BOOST_CHECK_EQUAL(eof, 0U);
            stream.close();
            BOOST_CHECK(got == expected);
        }
        BOOST_CHECK_EQUAL(client.reusedConnectionCount(), 3U);

        for (const auto& frame : invalid_frames)
        {
            auto stream =
                co_await client.asyncOpenRange(base + std::string(frame.first), 0U, std::nullopt);
            bool failed = false;
            try
            {
                while (co_await stream.asyncReadChunk(buf) > 0U)
                {
                }
            }
            catch (const boost::system::system_error&)
            {
                failed = true;
            }
            stream.close();
            BOOST_CHECK_MESSAGE(failed, frame.first);
        }
        BOOST_CHECK_EQUAL(client.reusedConnectionCount(), 4U);
        server.stop();
    };
    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(httpM72SemanticsTest)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        using aria2_next::segment::parsePieceSelectorMode;
        using aria2_next::segment::PieceSelectorMode;
        using aria2_next::segment::SegmentScheduler;

        // 1. SegmentScheduler piece selector modes
        {
            BOOST_CHECK(parsePieceSelectorMode("default") == PieceSelectorMode::default_largest);
            BOOST_CHECK(parsePieceSelectorMode("inorder") == PieceSelectorMode::inorder);
            BOOST_CHECK(parsePieceSelectorMode("random") == PieceSelectorMode::random);
            BOOST_CHECK(parsePieceSelectorMode("geom") == PieceSelectorMode::geom);
            BOOST_CHECK(parsePieceSelectorMode("unknown") == PieceSelectorMode::default_largest);

            // Missing ranges: [0, 4096), [8192, 24576), [28672, 36864)
            ByteRangeSet done;
            done.add(4096U, 4096U);
            done.add(24576U, 4096U);

            SegmentScheduler def_sched(36864U, 1024U, done, PieceSelectorMode::default_largest);
            const auto def_seg = def_sched.claimSegment();
            BOOST_REQUIRE(def_seg.has_value());
            BOOST_CHECK_EQUAL(def_seg->start_, 8192U);

            SegmentScheduler in_sched(36864U, 1024U, done, PieceSelectorMode::inorder);
            const auto in_seg = in_sched.claimSegment();
            BOOST_REQUIRE(in_seg.has_value());
            BOOST_CHECK_EQUAL(in_seg->start_, 0U);

            SegmentScheduler rand_sched(36864U, 1024U, done, PieceSelectorMode::random);
            const auto rand_seg = rand_sched.claimSegment();
            BOOST_REQUIRE(rand_seg.has_value());
            BOOST_CHECK(rand_seg->start_ == 0U || rand_seg->start_ == 8192U ||
                        rand_seg->start_ == 28672U);

            // geom is heavily biased toward the earliest pending offset (50% per draw).
            std::size_t first_hits = 0U;
            for (int trial = 0; trial < 40; ++trial)
            {
                SegmentScheduler geom_sched(36864U, 1024U, done, PieceSelectorMode::geom);
                const auto geom_seg = geom_sched.claimSegment();
                BOOST_REQUIRE(geom_seg.has_value());
                BOOST_CHECK(geom_seg->start_ == 0U || geom_seg->start_ == 8192U ||
                            geom_seg->start_ == 28672U);
                if (geom_seg->start_ == 0U)
                {
                    ++first_hits;
                }
            }
            BOOST_CHECK_GT(first_hits, 0U);
        }

        const std::string payload = makeTestPayload(256U * 1024U);
        const std::string expected_sha256 = computeSha256Hex(payload);
        EmbeddedHttpServer server(payload, {});
        const std::uint16_t port = server.port();
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), server.serveLoop(),
                             [](std::exception_ptr) -> void {});
        const auto tmp_dir = std::filesystem::temp_directory_path() / "aria2_next_http_m72_test";
        std::filesystem::remove_all(tmp_dir);
        std::filesystem::create_directories(tmp_dir);
        BlockingPool pool(2U);
        ResumeDatabase db(pool);
        co_await db.asyncOpen((tmp_dir / "resume.db").string());
        RateLimiter limiter;
        std::atomic<bool> stop_flag{false};
        const std::string base = "http://127.0.0.1:" + std::to_string(port);

        // 2. Custom headers replace defaults (case-insensitive) and preserve duplicate custom keys
        {
            aria2_next::net::DnsResolver resolver;
            aria2_next::net::ClientTlsContext tls(pool, {});
            CookieStore cookies;
            aria2_next::protocol::http::HttpClientConfig cfg;
            cfg.user_agent_ = "default-ua";
            cfg.custom_headers_.emplace_back("user-agent", "custom-ua");
            cfg.custom_headers_.emplace_back("X-Multi", "v1");
            cfg.custom_headers_.emplace_back("x-multi", "v2");
            aria2_next::protocol::http::HttpClient client(resolver, tls, cookies, cfg);
            const auto probe = co_await client.asyncProbe(base + "/headers");
            BOOST_CHECK_EQUAL(probe.total_length_.value_or(0U), 2U);
            BOOST_CHECK_EQUAL(server.header_ua_count_.load(), 1U);
            BOOST_CHECK(server.header_ua_matched_.load());
            BOOST_CHECK_EQUAL(server.header_multi_count_.load(), 2U);
        }

        // 3. Non-direct chunked asyncReadChunk respects io_timeout_sec_
        {
            aria2_next::net::DnsResolver resolver;
            aria2_next::net::ClientTlsContext tls(pool, {});
            CookieStore cookies;
            aria2_next::protocol::http::HttpClientConfig cfg;
            cfg.io_timeout_sec_ = 1U;
            aria2_next::protocol::http::HttpClient client(resolver, tls, cookies, cfg);
            auto stream = co_await client.asyncOpenRange(base + "/slow-chunked", 0U, std::nullopt);
            std::vector<std::byte> buf(1024U);
            bool timed_out = false;
            try
            {
                static_cast<void>(co_await stream.asyncReadChunk(buf));
            }
            catch (const std::exception& ex)
            {
                timed_out = std::string_view(ex.what()).find("timed out") != std::string_view::npos;
            }
            stream.close();
            BOOST_CHECK(timed_out);
        }

        // 4. --remove-control-file=true imports legacy .aria2 into resume.db and deletes it
        //    BEFORE sending resume Range requests.
        {
            const auto legacy_file = tmp_dir / "rm_ctrl.bin";
            const auto legacy_ctrl = tmp_dir / "rm_ctrl.bin.aria2";
            {
                std::ofstream out(legacy_file, std::ios::binary | std::ios::trunc);
                out.write(payload.data(), static_cast<std::streamsize>(128U * 1024U));
                std::string zeros(128U * 1024U, '\0');
                out.write(zeros.data(), static_cast<std::streamsize>(zeros.size()));
            }
            writeLegacyAria2V1(legacy_ctrl, 32U * 1024U, payload.size(), {0xF0U});

            // 4a. --dry-run=true must NOT delete .aria2.
            {
                OptionStore dry_opts;
                applyDefaultValues(dry_opts);
                dry_opts.put(PrefId::dir, tmp_dir.string());
                dry_opts.put(PrefId::out, "rm_ctrl.bin");
                dry_opts.put(PrefId::continue_download, "true");
                dry_opts.put(PrefId::remove_control_file, "true");
                dry_opts.put(PrefId::dry_run, "true");
                dry_opts.put(PrefId::use_head, "true");
                dry_opts.put(PrefId::async_dns, "false");
                HttpDownloadTask dry_task({base + "/payload.bin"}, dry_opts, pool, db, limiter,
                                          stop_flag);
                const auto dry_res = co_await dry_task.asyncRun();
                BOOST_REQUIRE(dry_res.exit_code_ == ExitCode::finished);
                BOOST_CHECK(std::filesystem::exists(legacy_ctrl));
            }

            server.watch_ctrl_path_ = legacy_ctrl;
            server.ctrl_existed_on_range_.store(true);
            server.min_range_start_.store(UINT64_MAX);

            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "rm_ctrl.bin");
            opts.put(PrefId::continue_download, "true");
            opts.put(PrefId::remove_control_file, "true");
            opts.put(PrefId::use_head, "true");
            opts.put(PrefId::split, "2");
            opts.put(PrefId::max_connection_per_server, "2");
            opts.put(PrefId::min_split_size, "32768");
            opts.put(PrefId::stream_piece_selector, "inorder");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::checksum, "sha-256=" + expected_sha256);

            HttpDownloadTask task({base + "/payload.bin"}, opts, pool, db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK_EQUAL(server.min_range_start_.load(), 128U * 1024U);
            BOOST_CHECK(!server.ctrl_existed_on_range_.load());
            BOOST_CHECK(std::filesystem::exists(legacy_file));
            BOOST_CHECK(!std::filesystem::exists(legacy_ctrl));
            server.watch_ctrl_path_.clear();
        }

        // 4b. On failure after takeover, .aria2 is already removed and resume.db keeps progress.
        {
            const auto fail_file = tmp_dir / "rm_ctrl_fail.bin";
            const auto fail_ctrl = tmp_dir / "rm_ctrl_fail.bin.aria2";
            {
                std::ofstream out(fail_file, std::ios::binary | std::ios::trunc);
                out.write(payload.data(), static_cast<std::streamsize>(128U * 1024U));
                std::string zeros(128U * 1024U, '\0');
                out.write(zeros.data(), static_cast<std::streamsize>(zeros.size()));
            }
            writeLegacyAria2V1(fail_ctrl, 32U * 1024U, payload.size(), {0xF0U});

            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "rm_ctrl_fail.bin");
            opts.put(PrefId::continue_download, "true");
            opts.put(PrefId::remove_control_file, "true");
            opts.put(PrefId::use_head, "true");
            opts.put(PrefId::split, "1");
            opts.put(PrefId::max_tries, "1");
            opts.put(PrefId::min_split_size, "32768");
            opts.put(PrefId::async_dns, "false");

            HttpDownloadTask task({base + "/fail-range.bin"}, opts, pool, db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_CHECK(res.exit_code_ != ExitCode::finished);
            BOOST_CHECK(!std::filesystem::exists(fail_ctrl));
            const auto saved =
                co_await db.asyncFindByPrimaryPath(fail_file.lexically_normal().string());
            BOOST_REQUIRE(saved.has_value());
            BOOST_CHECK_EQUAL(saved->downloaded_bytes_, 128U * 1024U);
        }

        co_await db.asyncClose();
        server.stop();
        std::filesystem::remove_all(tmp_dir);
    };
    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(httpM73EtaKeepAliveAndDirectGetTest)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        using aria2_next::segment::PieceSelectorMode;
        using aria2_next::segment::SegmentScheduler;
        using Clock = std::chrono::steady_clock;

        // 1. ETA-aware dynamic tail-splitting (enabled across all 4 modes, toggleable via flag).
        {
            const std::uint64_t seg_size = 4U * 1024U * 1024U;
            const std::uint64_t min_split = 512U * 1024U;
            for (const auto mode : {PieceSelectorMode::default_largest, PieceSelectorMode::inorder,
                                    PieceSelectorMode::random, PieceSelectorMode::geom})
            {
                std::atomic<bool> eta_flag{true};
                ByteRangeSet done;
                done.add(seg_size, seg_size);
                SegmentScheduler sched(14U * 1024U * 1024U, min_split, done, mode, true);
                sched.setEtaTailSplitFlag(&eta_flag);

                const auto s1 = sched.claimSegment();
                const auto s2 = sched.claimSegment();
                BOOST_REQUIRE(s1.has_value() && s2.has_value());
                const auto& fast_seg = (s1->end_ - s1->start_ > s2->end_ - s2->start_) ? *s1 : *s2;
                const auto& slow_seg = (s1->end_ - s1->start_ > s2->end_ - s2->start_) ? *s2 : *s1;

                const auto t0 = Clock::now();
                const auto t1 = t0 + std::chrono::milliseconds(100);
                // Fast: 2 MiB in 100 ms = 20 MiB/s, remaining 4 MiB -> ETA 0.2s (< 1s).
                static_cast<void>(sched.reportProgress(fast_seg.id_, 1U, t0));
                static_cast<void>(sched.reportProgress(fast_seg.id_, 2U * 1024U * 1024U, t1));
                // Slow: 10 KiB in 100 ms = 100 KiB/s, remaining ~4 MiB -> ETA ~40s (>= 1s).
                static_cast<void>(sched.reportProgress(slow_seg.id_, 1U, t0));
                static_cast<void>(sched.reportProgress(slow_seg.id_, 10U * 1024U, t1));

                const auto stolen = sched.claimSegment();
                BOOST_REQUIRE(stolen.has_value());
                BOOST_CHECK(stolen->start_ >= slow_seg.start_ && stolen->end_ <= slow_seg.end_);
            }

            // Fast segments with ETA < 1s are NOT split when ETA mode is ON,
            // and ARE split when turned OFF via atomic flag (RPC toggle).
            {
                std::atomic<bool> eta_flag{true};
                SegmentScheduler sched(8U * 1024U * 1024U, min_split, ByteRangeSet{},
                                       PieceSelectorMode::default_largest, true);
                sched.setEtaTailSplitFlag(&eta_flag);
                const auto s1 = sched.claimSegment();
                BOOST_REQUIRE(s1.has_value());
                const auto t0 = Clock::now();
                const auto t1 = t0 + std::chrono::milliseconds(100);
                static_cast<void>(sched.reportProgress(s1->id_, 1U, t0));
                static_cast<void>(sched.reportProgress(s1->id_, 4U * 1024U * 1024U, t1));
                BOOST_CHECK(!sched.claimSegment().has_value());

                eta_flag.store(false, std::memory_order_relaxed);
                BOOST_CHECK(sched.claimSegment().has_value());
            }
        }

        const std::string payload = makeTestPayload(256U * 1024U);
        const std::string expected_sha256 = computeSha256Hex(payload);
        EmbeddedHttpServer server(payload, {});
        const std::uint16_t port = server.port();
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), server.serveLoop(),
                             [](std::exception_ptr) -> void {});
        const auto tmp_dir = std::filesystem::temp_directory_path() / "aria2_next_http_m73_test";
        std::filesystem::remove_all(tmp_dir);
        std::filesystem::create_directories(tmp_dir);
        BlockingPool pool(2U);
        ResumeDatabase db(pool);
        co_await db.asyncOpen((tmp_dir / "resume.db").string());
        RateLimiter limiter;
        std::atomic<bool> stop_flag{false};
        const std::string base = "http://127.0.0.1:" + std::to_string(port);

        // 2. HTTP Keep-Alive reuses connection; disabled keep-alive does not.
        {
            aria2_next::net::DnsResolver resolver;
            aria2_next::net::ClientTlsContext tls(pool, {});
            CookieStore cookies;
            aria2_next::protocol::http::HttpClientConfig cfg;
            cfg.keep_alive_ = true;
            aria2_next::protocol::http::HttpClient client(resolver, tls, cookies, cfg);
            server.ka_accepts_.store(0U);
            server.ka_requests_.store(0U);
            std::vector<std::byte> buf(64U);

            auto s1 = co_await client.asyncOpenRange(base + "/keepalive", 0U, std::nullopt);
            while (co_await s1.asyncReadChunk(buf) > 0U)
            {
            }
            s1.close();

            auto s2 = co_await client.asyncOpenRange(base + "/keepalive", 0U, std::nullopt);
            while (co_await s2.asyncReadChunk(buf) > 0U)
            {
            }
            s2.close();

            BOOST_CHECK_EQUAL(server.ka_requests_.load(), 2U);
            BOOST_CHECK_EQUAL(server.ka_accepts_.load(), 1U);
            BOOST_CHECK_GE(client.reusedConnectionCount(), 1U);
        }
        {
            aria2_next::net::DnsResolver resolver;
            aria2_next::net::ClientTlsContext tls(pool, {});
            CookieStore cookies;
            aria2_next::protocol::http::HttpClientConfig cfg;
            cfg.keep_alive_ = false;
            aria2_next::protocol::http::HttpClient client(resolver, tls, cookies, cfg);
            server.ka_accepts_.store(0U);
            server.ka_requests_.store(0U);
            std::vector<std::byte> buf(64U);

            auto s1 = co_await client.asyncOpenRange(base + "/keepalive", 0U, std::nullopt);
            while (co_await s1.asyncReadChunk(buf) > 0U)
            {
            }
            s1.close();

            auto s2 = co_await client.asyncOpenRange(base + "/keepalive", 0U, std::nullopt);
            while (co_await s2.asyncReadChunk(buf) > 0U)
            {
            }
            s2.close();

            BOOST_CHECK_EQUAL(server.ka_requests_.load(), 2U);
            BOOST_CHECK_EQUAL(server.ka_accepts_.load(), 2U);
            BOOST_CHECK_EQUAL(client.reusedConnectionCount(), 0U);
        }

        // 3. Stale pooled keep-alive connection transparently reconnects.
        {
            aria2_next::net::DnsResolver resolver;
            aria2_next::net::ClientTlsContext tls(pool, {});
            CookieStore cookies;
            aria2_next::protocol::http::HttpClientConfig cfg;
            cfg.keep_alive_ = true;
            aria2_next::protocol::http::HttpClient client(resolver, tls, cookies, cfg);
            server.stale_hits_.store(0U);
            std::vector<std::byte> buf(64U);

            auto s1 = co_await client.asyncOpenRange(base + "/stale-ka", 0U, std::nullopt);
            while (co_await s1.asyncReadChunk(buf) > 0U)
            {
            }
            s1.close();

            auto s2 = co_await client.asyncOpenRange(base + "/stale-ka", 0U, std::nullopt);
            std::string body;
            while (const auto n = co_await s2.asyncReadChunk(buf))
            {
                body.append(reinterpret_cast<const char*>(buf.data()), n);
            }
            s2.close();
            BOOST_CHECK_EQUAL(body, "ok");
            BOOST_CHECK_EQUAL(server.stale_hits_.load(), 2U);
        }

        // 4. --use-head=false fresh download sends 1 GET (no HEAD, no bytes=0-0 probe).
        {
            server.probe_head_count_.store(0U);
            server.probe_get_count_.store(0U);
            server.saw_zero_zero_range_.store(false);

            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "direct_get.bin");
            opts.put(PrefId::use_head, "false");
            opts.put(PrefId::split, "1");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::checksum, "sha-256=" + expected_sha256);

            HttpDownloadTask task({base + "/no-head-probe"}, opts, pool, db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK_EQUAL(server.probe_head_count_.load(), 0U);
            BOOST_CHECK_EQUAL(server.probe_get_count_.load(), 1U);
            BOOST_CHECK(!server.saw_zero_zero_range_.load());
        }

        // 5. --use-head=false resume sends GET Range: bytes=131072- directly (no 0-0 probe).
        {
            const auto resume_file = tmp_dir / "direct_resume.bin";
            {
                std::ofstream out(resume_file, std::ios::binary | std::ios::trunc);
                out.write(payload.data(), static_cast<std::streamsize>(128U * 1024U));
                std::string zeros(128U * 1024U, '\0');
                out.write(zeros.data(), static_cast<std::streamsize>(zeros.size()));
            }
            ResumeRecord rec;
            rec.gid_ = "aabbccddeeff0011";
            rec.protocol_ = "http";
            rec.state_ = PersistedTaskState::paused;
            rec.base_dir_ = tmp_dir.string();
            rec.primary_path_ = resume_file.lexically_normal().string();
            rec.total_length_ = payload.size();
            rec.downloaded_bytes_ = 128U * 1024U;
            rec.completed_ranges_.add({0U, 128U * 1024U});
            rec.sources_.push_back({base + "/no-head-probe", "\"nhp-v1\"", ""});
            co_await db.asyncUpsertTask(rec);

            server.probe_head_count_.store(0U);
            server.probe_get_count_.store(0U);
            server.saw_zero_zero_range_.store(false);
            server.min_range_start_.store(UINT64_MAX);

            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "direct_resume.bin");
            opts.put(PrefId::continue_download, "true");
            opts.put(PrefId::use_head, "false");
            opts.put(PrefId::split, "1");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::checksum, "sha-256=" + expected_sha256);

            HttpDownloadTask task({base + "/no-head-probe"}, opts, pool, db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK_EQUAL(server.probe_head_count_.load(), 0U);
            BOOST_CHECK_EQUAL(server.probe_get_count_.load(), 1U);
            BOOST_CHECK(!server.saw_zero_zero_range_.load());
            BOOST_CHECK_EQUAL(server.min_range_start_.load(), 128U * 1024U);
        }

        co_await db.asyncClose();
        server.stop();
        std::filesystem::remove_all(tmp_dir);
    };
    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(httpSharedCrossTaskPoolTest)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        const std::string payload = makeTestPayload(16U * 1024U);
        EmbeddedHttpServer server(payload, {});
        const std::uint16_t port = server.port();
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), server.serveLoop(),
                             [](std::exception_ptr) -> void {});

        BlockingPool pool(2U);
        aria2_next::net::DnsResolver resolver;
        aria2_next::net::ClientTlsContext tls(pool, {});
        CookieStore cookies;
        auto shared_pool = aria2_next::protocol::http::createHttpConnectionPool();
        const std::string base = "http://127.0.0.1:" + std::to_string(port);
        std::vector<std::byte> buf(64U);

        // Two distinct HttpClient instances (simulating two tasks on the same I/O executor)
        // share the same idle TCP connection through shared_pool.
        server.ka_accepts_.store(0U);
        server.ka_requests_.store(0U);
        {
            aria2_next::protocol::http::HttpClientConfig cfg;
            cfg.keep_alive_ = true;
            aria2_next::protocol::http::HttpClient client1(resolver, tls, cookies, cfg,
                                                           shared_pool);
            auto s1 = co_await client1.asyncOpenRange(base + "/keepalive", 0U, std::nullopt);
            while (co_await s1.asyncReadChunk(buf) > 0U)
            {
            }
            s1.close();
        }
        {
            aria2_next::protocol::http::HttpClientConfig cfg;
            cfg.keep_alive_ = true;
            aria2_next::protocol::http::HttpClient client2(resolver, tls, cookies, cfg,
                                                           shared_pool);
            auto s2 = co_await client2.asyncOpenRange(base + "/keepalive", 0U, std::nullopt);
            while (co_await s2.asyncReadChunk(buf) > 0U)
            {
            }
            s2.close();
            BOOST_CHECK_GE(client2.reusedConnectionCount(), 1U);
        }
        BOOST_CHECK_EQUAL(server.ka_requests_.load(), 2U);
        BOOST_CHECK_EQUAL(server.ka_accepts_.load(), 1U);

        aria2_next::protocol::http::clearHttpConnectionPool(*shared_pool);
        server.stop();
    };
    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(uriSelectorReuseAndLeastUsedHostTest)
{
    using aria2_next::segment::NoAvailableUriError;
    using aria2_next::segment::ServerStat;
    using aria2_next::segment::UriSelector;

    ServerStat stats;
    const std::vector<std::string> uris{"http://host-a.example/f", "http://host-b.example/f"};

    // Least-used host across distinct UriSelector instances sharing ServerStat.
    {
        UriSelector s1(uris, stats, "inorder", 2U, true, true);
        const auto first = s1.pick(0U, false);
        BOOST_CHECK_EQUAL(first, 0U);
        BOOST_CHECK_EQUAL(stats.activeHostCount("host-a.example"), 1U);

        UriSelector s2_least(uris, stats, "inorder", 2U, true, true);
        BOOST_CHECK_EQUAL(s2_least.pick(0U, true), 1U);

        UriSelector s2_plain(uris, stats, "inorder", 2U, true, false);
        BOOST_CHECK_EQUAL(s2_plain.pick(0U, true), 0U);

        // Destroying s1 without explicit release() must return its active host count.
    }
    BOOST_CHECK_EQUAL(stats.activeHostCount("host-a.example"), 0U);

    // reuse_uri=false: probe does not consume URIs; non-probe consumes each URI once.
    {
        UriSelector no_reuse(uris, stats, "inorder", 4U, false, true);
        BOOST_CHECK_EQUAL(no_reuse.capacity(), 2U);
        BOOST_CHECK_EQUAL(no_reuse.pick(0U, true), 0U);
        BOOST_CHECK_EQUAL(no_reuse.pick(0U, false), 0U);
        BOOST_CHECK_EQUAL(no_reuse.pick(0U, false), 1U);
        BOOST_CHECK_THROW(static_cast<void>(no_reuse.pick(0U, false)), NoAvailableUriError);
        no_reuse.release(0U, 0U, std::chrono::milliseconds(1), true);
        no_reuse.release(1U, 0U, std::chrono::milliseconds(1), true);
        BOOST_CHECK_THROW(static_cast<void>(no_reuse.pick(0U, false)), NoAvailableUriError);
    }
    BOOST_CHECK_EQUAL(stats.activeHostCount("host-a.example"), 0U);
    BOOST_CHECK_EQUAL(stats.activeHostCount("host-b.example"), 0U);
}

BOOST_AUTO_TEST_CASE(httpContentDispositionUtf8AndReuseUriIntegrationTest)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        const std::string payload = makeTestPayload(16U * 1024U);
        EmbeddedHttpServer server(payload, {});
        const std::uint16_t port = server.port();
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), server.serveLoop(),
                             [](std::exception_ptr) -> void {});

        const auto tmp_dir =
            std::filesystem::temp_directory_path() / "aria2_next_cd_reuse_unit_test";
        std::filesystem::remove_all(tmp_dir);
        std::filesystem::create_directories(tmp_dir);

        BlockingPool pool(2U);
        RateLimiter limiter;
        std::atomic<bool> stop_flag{false};
        ResumeDatabase db(pool);
        co_await db.asyncOpen(":memory:");
        const std::string base = "http://127.0.0.1:" + std::to_string(port);

        // 1. --content-disposition-default-utf8=false vs true
        {
            OptionStore opts;
            aria2_next::option::applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::file_allocation, "none");
            opts.put(PrefId::no_proxy, "127.0.0.1");
            opts.put(PrefId::use_head, "true");
            opts.put(PrefId::content_disposition_default_utf8, "false");
            aria2_next::core::HttpDownloadTask task({base + "/cd-utf8"}, opts, pool, db, limiter,
                                                    stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_CHECK(res.exit_code_ == ExitCode::finished);
            const auto name = std::filesystem::u8path(res.output_path_).filename().u8string();
            const std::string utf8_name(reinterpret_cast<const char*>(name.data()), name.size());
            BOOST_CHECK_EQUAL(utf8_name, "caf\xC3\x83\xC2\xA9.txt");
        }
        {
            OptionStore opts;
            aria2_next::option::applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::file_allocation, "none");
            opts.put(PrefId::no_proxy, "127.0.0.1");
            opts.put(PrefId::use_head, "true");
            opts.put(PrefId::content_disposition_default_utf8, "true");
            aria2_next::core::HttpDownloadTask task({base + "/cd-utf8"}, opts, pool, db, limiter,
                                                    stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_CHECK(res.exit_code_ == ExitCode::finished);
            const auto name = std::filesystem::u8path(res.output_path_).filename().u8string();
            const std::string utf8_name(reinterpret_cast<const char*>(name.data()), name.size());
            BOOST_CHECK_EQUAL(utf8_name, "caf\xC3\xA9.txt");
        }

        // 2. --reuse-uri=false stops after single failed attempt instead of looping max_tries.
        {
            server.range_requests_.store(0U);
            OptionStore opts;
            aria2_next::option::applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "fail.bin");
            opts.put(PrefId::file_allocation, "none");
            opts.put(PrefId::no_proxy, "127.0.0.1");
            opts.put(PrefId::use_head, "true");
            opts.put(PrefId::split, "1");
            opts.put(PrefId::max_tries, "5");
            opts.put(PrefId::retry_wait, "0");
            opts.put(PrefId::reuse_uri, "false");
            aria2_next::core::HttpDownloadTask task({base + "/fail-range.bin"}, opts, pool, db,
                                                    limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_CHECK(res.exit_code_ != ExitCode::finished);
            BOOST_CHECK_EQUAL(server.range_requests_.load(), 1U);
        }

        co_await db.asyncClose();
        server.stop();
        std::filesystem::remove_all(tmp_dir);
    };
    boost::cobalt::run(run());
}

#if defined(ARIA2_NEXT_HAVE_BROTLI) || defined(ARIA2_NEXT_HAVE_ZSTD)
BOOST_AUTO_TEST_CASE(httpBrotliAndZstdContentEncodingTest)
{
    using aria2_next::protocol::http::ContentDecoder;
    using aria2_next::protocol::http::ContentEncoding;
    using aria2_next::protocol::http::isCompressedEncoding;
    using aria2_next::protocol::http::parseContentEncoding;
    using aria2_next::protocol::http::supportedAcceptEncoding;

    const auto ae = supportedAcceptEncoding();
    BOOST_CHECK(ae.find("gzip") != std::string_view::npos);
    BOOST_CHECK(ae.find("deflate") != std::string_view::npos);
    BOOST_CHECK(parseContentEncoding("  BR  ") == ContentEncoding::br);
    BOOST_CHECK(parseContentEncoding("Zstd") == ContentEncoding::zstd);
    BOOST_CHECK(isCompressedEncoding(ContentEncoding::br));
    BOOST_CHECK(isCompressedEncoding(ContentEncoding::zstd));
    BOOST_CHECK(!isCompressedEncoding(ContentEncoding::none));

    auto drainWithTinyOut = [](ContentEncoding enc, std::string_view compressed,
                               std::size_t in_step, std::size_t out_step) -> std::string
    {
        ContentDecoder dec(enc);
        std::string result;
        std::vector<std::byte> out_buf(out_step);
        std::size_t offset = 0U;
        while (offset < compressed.size() || dec.hasPendingOutput())
        {
            const std::size_t take = std::min(in_step, compressed.size() - offset);
            const auto in_span =
                std::as_bytes(std::span<const char>(compressed.data() + offset, take));
            const auto res = dec.feedTo(in_span, out_buf);
            offset += res.consumed_;
            if (res.produced_ > 0U)
            {
                result.append(reinterpret_cast<const char*>(out_buf.data()), res.produced_);
            }
            if (res.consumed_ == 0U && res.produced_ == 0U && !dec.hasPendingOutput())
            {
                break;
            }
        }
        BOOST_CHECK(dec.complete());
        return result;
    };

    const std::string plain = [&]() -> std::string
    {
        std::string s;
        s.reserve(256U * 1024U);
        for (std::size_t i = 0U; i < 2048U; ++i)
        {
            s += "aria2-next modern HTTP Content-Encoding streaming decode check #" +
                 std::to_string(i) + " payload-0123456789abcdef\n";
        }
        return s;
    }();
    const std::string expected_sha = computeSha256Hex(plain);

    std::string br_data;
    #if defined(ARIA2_NEXT_HAVE_BROTLI) && defined(ARIA2_NEXT_HAVE_BROTLI_ENC)
    BOOST_CHECK(ae.find("br") != std::string_view::npos);
    {
        std::size_t max_len = BrotliEncoderMaxCompressedSize(plain.size());
        br_data.resize(max_len);
        const int ok = BrotliEncoderCompress(
            BROTLI_DEFAULT_QUALITY, BROTLI_DEFAULT_WINDOW, BROTLI_MODE_GENERIC, plain.size(),
            reinterpret_cast<const std::uint8_t*>(plain.data()), &max_len,
            reinterpret_cast<std::uint8_t*>(br_data.data()));
        BOOST_REQUIRE_EQUAL(ok, BROTLI_TRUE);
        br_data.resize(max_len);
        BOOST_REQUIRE(!br_data.empty());
        const auto decoded = drainWithTinyOut(ContentEncoding::br, br_data, 137U, 17U);
        BOOST_CHECK_EQUAL(decoded, plain);
    }
    #endif

    std::string zstd_data;
    #ifdef ARIA2_NEXT_HAVE_ZSTD
    BOOST_CHECK(ae.find("zstd") != std::string_view::npos);
    {
        const std::size_t half = plain.size() / 2U;
        auto compressFrame = [](std::string_view part) -> std::string
        {
            std::string frame(ZSTD_compressBound(part.size()), '\0');
            const std::size_t n =
                ZSTD_compress(frame.data(), frame.size(), part.data(), part.size(), 3);
            BOOST_REQUIRE(!ZSTD_isError(n));
            frame.resize(n);
            return frame;
        };
        // Concatenate two independent zstd frames to verify RFC 8878 multi-frame support.
        zstd_data = compressFrame(std::string_view(plain).substr(0U, half)) +
                    compressFrame(std::string_view(plain).substr(half));
        const auto decoded = drainWithTinyOut(ContentEncoding::zstd, zstd_data, 137U, 17U);
        BOOST_CHECK_EQUAL(decoded, plain);

        // Truncated frame must stay incomplete.
        const std::string truncated = zstd_data.substr(0U, zstd_data.size() / 2U);
        ContentDecoder dec(ContentEncoding::zstd);
        std::vector<std::byte> out_buf(plain.size() + 64U);
        (void)dec.feedTo(std::as_bytes(std::span<const char>(truncated)), out_buf);
        BOOST_CHECK(!dec.complete());
    }
    #endif

    auto run = [&]() -> boost::cobalt::task<void>
    {
        using tcp = boost::asio::ip::tcp;
        tcp::acceptor acceptor(boost::cobalt::this_thread::get_executor(),
                               tcp::endpoint(boost::asio::ip::make_address_v4("127.0.0.1"), 0U));
        const std::uint16_t port = acceptor.local_endpoint().port();
        std::atomic<bool> stop_server{false};
        std::string seen_accept_encoding;

        auto serve = [&]() -> boost::cobalt::task<void>
        {
            while (!stop_server.load(std::memory_order_relaxed))
            {
                tcp::socket sock(boost::cobalt::this_thread::get_executor());
                try
                {
                    co_await acceptor.async_accept(sock, boost::cobalt::use_op);
                }
                catch (...)
                {
                    break;
                }
                try
                {
                    boost::beast::flat_buffer buf;
                    boost::beast::http::request<boost::beast::http::string_body> req;
                    co_await boost::beast::http::async_read(sock, buf, req, boost::cobalt::use_op);
                    if (req.count(boost::beast::http::field::accept_encoding) > 0U)
                    {
                        seen_accept_encoding =
                            std::string(req[boost::beast::http::field::accept_encoding]);
                    }
                    boost::beast::http::response<boost::beast::http::string_body> res;
                    res.version(11);
                    res.keep_alive(false);
                    res.result(boost::beast::http::status::ok);
                    const std::string_view target = req.target();
                    std::string body_data;
                    if (target == "/file.br")
                    {
                        res.set(boost::beast::http::field::content_encoding, "br");
                        body_data = br_data;
                    }
                    else if (target == "/file.zstd")
                    {
                        res.set(boost::beast::http::field::content_encoding, "zstd");
                        body_data = zstd_data;
                    }
                    else
                    {
                        res.set(boost::beast::http::field::content_encoding, "identity");
                        body_data = plain;
                    }
                    res.set(boost::beast::http::field::accept_ranges, "bytes");
                    res.set(boost::beast::http::field::content_length,
                            std::to_string(body_data.size()));
                    if (req.method() != boost::beast::http::verb::head)
                    {
                        res.body() = std::move(body_data);
                    }
                    co_await boost::beast::http::async_write(sock, res, boost::cobalt::use_op);
                }
                catch (...)
                {
                }
            }
        };
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), serve(),
                             [](std::exception_ptr) -> void {});

        const auto tmp_dir =
            std::filesystem::temp_directory_path() / "aria2_next_http_br_zstd_test";
        std::filesystem::remove_all(tmp_dir);
        std::filesystem::create_directories(tmp_dir);

        BlockingPool pool(2U);
        ResumeDatabase db(pool);
        co_await db.asyncOpen((tmp_dir / "resume.db").string());
        RateLimiter limiter;
        std::atomic<bool> stop_flag{false};
        const std::string base = "http://127.0.0.1:" + std::to_string(port);

        auto downloadAndVerify = [&](std::string_view path,
                                     std::string_view out_name) -> boost::cobalt::task<void>
        {
            seen_accept_encoding.clear();
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, std::string(out_name));
            opts.put(PrefId::http_accept_gzip, "true");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::no_proxy, "127.0.0.1");
            opts.put(PrefId::file_allocation, "none");
            opts.put(PrefId::split, "4");
            HttpDownloadTask task({base + std::string(path)}, opts, pool, db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);

            std::ifstream in(tmp_dir / out_name, std::ios::binary);
            std::string got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            BOOST_CHECK_EQUAL(got.size(), plain.size());
            BOOST_CHECK_EQUAL(computeSha256Hex(got), expected_sha);
        };

    #if defined(ARIA2_NEXT_HAVE_BROTLI) && defined(ARIA2_NEXT_HAVE_BROTLI_ENC)
        co_await downloadAndVerify("/file.br", "out_br.bin");
        BOOST_CHECK(seen_accept_encoding.find("br") != std::string::npos);
    #endif
    #ifdef ARIA2_NEXT_HAVE_ZSTD
        co_await downloadAndVerify("/file.zstd", "out_zstd.bin");
        BOOST_CHECK(seen_accept_encoding.find("zstd") != std::string::npos);
    #endif
        co_await downloadAndVerify("/file.raw", "out_raw.bin");

        co_await db.asyncClose();
        stop_server.store(true, std::memory_order_relaxed);
        boost::system::error_code ec;
        acceptor.close(ec);
        std::filesystem::remove_all(tmp_dir);
    };
    boost::cobalt::run(run());
}
#endif

#if defined(ARIA2_NEXT_HAVE_BROTLI) && defined(ARIA2_NEXT_HAVE_BROTLI_ENC) &&                      \
    defined(ARIA2_NEXT_HAVE_ZSTD)
BOOST_AUTO_TEST_CASE(httpStackedContentEncodingTest)
{
    using aria2_next::protocol::http::ContentDecoder;
    using aria2_next::protocol::http::ContentEncoding;
    using aria2_next::protocol::http::hasCompressedEncoding;
    using aria2_next::protocol::http::parseContentEncodingList;

    // 1. Header list parsing & validation.
    {
        const auto two = parseContentEncodingList("gzip, br");
        BOOST_REQUIRE_EQUAL(two.size(), 2U);
        BOOST_CHECK(two[0] == ContentEncoding::gzip);
        BOOST_CHECK(two[1] == ContentEncoding::br);

        const auto mixed = parseContentEncodingList("  identity , x-gzip , , ZSTD , identity  ");
        BOOST_REQUIRE_EQUAL(mixed.size(), 2U);
        BOOST_CHECK(mixed[0] == ContentEncoding::gzip);
        BOOST_CHECK(mixed[1] == ContentEncoding::zstd);

        BOOST_CHECK(!hasCompressedEncoding(""));
        BOOST_CHECK(!hasCompressedEncoding("identity"));
        BOOST_CHECK(!hasCompressedEncoding("identity, identity"));
        BOOST_CHECK(hasCompressedEncoding("gzip, br"));
        BOOST_CHECK(hasCompressedEncoding("identity, zstd"));
        BOOST_CHECK(hasCompressedEncoding("unknown"));

        BOOST_CHECK_THROW((void)parseContentEncodingList("gzip, unknown"), std::runtime_error);
        BOOST_CHECK_THROW(
            (void)parseContentEncodingList("gzip,gzip,gzip,gzip,gzip,gzip,gzip,gzip,gzip"),
            std::runtime_error);
    }

    auto brCompress = [](std::string_view input) -> std::string
    {
        std::size_t max_len = BrotliEncoderMaxCompressedSize(input.size());
        std::string out(max_len, '\0');
        const int ok = BrotliEncoderCompress(BROTLI_DEFAULT_QUALITY, BROTLI_DEFAULT_WINDOW,
                                             BROTLI_MODE_GENERIC, input.size(),
                                             reinterpret_cast<const std::uint8_t*>(input.data()),
                                             &max_len, reinterpret_cast<std::uint8_t*>(out.data()));
        BOOST_REQUIRE_EQUAL(ok, BROTLI_TRUE);
        out.resize(max_len);
        return out;
    };

    auto zstdCompressMultiFrame = [](std::string_view input) -> std::string
    {
        auto one = [](std::string_view part) -> std::string
        {
            std::string frame(ZSTD_compressBound(part.size()), '\0');
            const std::size_t n =
                ZSTD_compress(frame.data(), frame.size(), part.data(), part.size(), 3);
            BOOST_REQUIRE(!ZSTD_isError(n));
            frame.resize(n);
            return frame;
        };
        const std::size_t half = input.size() / 2U;
        return one(input.substr(0U, half)) + one(input.substr(half));
    };

    auto drainWithTinyOut = [](std::span<const ContentEncoding> list, std::string_view compressed,
                               std::size_t in_step, std::size_t out_step) -> std::string
    {
        ContentDecoder dec(list);
        std::string result;
        std::vector<std::byte> out_buf(out_step);
        std::size_t offset = 0U;
        while (offset < compressed.size() || dec.hasPendingOutput())
        {
            const std::size_t take = std::min(in_step, compressed.size() - offset);
            const auto in_span =
                std::as_bytes(std::span<const char>(compressed.data() + offset, take));
            const auto res = dec.feedTo(in_span, out_buf);
            offset += res.consumed_;
            if (res.produced_ > 0U)
            {
                result.append(reinterpret_cast<const char*>(out_buf.data()), res.produced_);
            }
            if (res.consumed_ == 0U && res.produced_ == 0U && !dec.hasPendingOutput())
            {
                break;
            }
        }
        BOOST_CHECK(dec.complete());
        return result;
    };

    const std::string plain = [&]() -> std::string
    {
        std::string s;
        s.reserve(256U * 1024U);
        for (std::size_t i = 0U; i < 2048U; ++i)
        {
            s += "aria2-next stacked Content-Encoding check #" + std::to_string(i) +
                 " abcdefghijklmnopqrstuvwxyz0123456789\n";
        }
        return s;
    }();
    const std::string expected_sha = computeSha256Hex(plain);

    // Build stacked encodings in header order (first applied -> last applied).
    const std::string gz_then_br = brCompress(gzipCompress(plain));
    const std::string br_then_zstd = zstdCompressMultiFrame(brCompress(plain));
    const std::string zstd_then_gz = gzipCompress(zstdCompressMultiFrame(plain));
    const std::string gz_br_zstd = zstdCompressMultiFrame(gz_then_br);

    // 2. Streaming unit tests with tiny 17 B output buffer & 137 B input chunks.
    {
        const auto list1 = parseContentEncodingList("gzip, br");
        BOOST_CHECK_EQUAL(drainWithTinyOut(list1, gz_then_br, 137U, 17U), plain);

        const auto list2 = parseContentEncodingList("zstd, gzip");
        BOOST_CHECK_EQUAL(drainWithTinyOut(list2, zstd_then_gz, 137U, 17U), plain);

        const auto list3 = parseContentEncodingList("gzip, br, zstd");
        BOOST_CHECK_EQUAL(drainWithTinyOut(list3, gz_br_zstd, 137U, 17U), plain);
    }

    // 3. End-to-end HttpDownloadTask loopback tests (comma list, multiple header lines, errors).
    auto run = [&]() -> boost::cobalt::task<void>
    {
        using tcp = boost::asio::ip::tcp;
        tcp::acceptor acceptor(boost::cobalt::this_thread::get_executor(),
                               tcp::endpoint(boost::asio::ip::make_address_v4("127.0.0.1"), 0U));
        const std::uint16_t port = acceptor.local_endpoint().port();
        std::atomic<bool> stop_server{false};

        auto serve = [&]() -> boost::cobalt::task<void>
        {
            while (!stop_server.load(std::memory_order_relaxed))
            {
                tcp::socket sock(boost::cobalt::this_thread::get_executor());
                try
                {
                    co_await acceptor.async_accept(sock, boost::cobalt::use_op);
                }
                catch (...)
                {
                    break;
                }
                try
                {
                    boost::beast::flat_buffer buf;
                    boost::beast::http::request<boost::beast::http::string_body> req;
                    co_await boost::beast::http::async_read(sock, buf, req, boost::cobalt::use_op);
                    boost::beast::http::response<boost::beast::http::string_body> res;
                    res.version(11);
                    res.keep_alive(false);
                    res.result(boost::beast::http::status::ok);
                    const std::string_view target = req.target();
                    std::string body_data;
                    if (target == "/gz-br")
                    {
                        res.set(boost::beast::http::field::content_encoding, "gzip, br");
                        body_data = gz_then_br;
                    }
                    else if (target == "/multi-hdr")
                    {
                        // Two distinct Content-Encoding header lines (RFC 9110 §5.3).
                        res.insert(boost::beast::http::field::content_encoding, "br");
                        res.insert(boost::beast::http::field::content_encoding, "zstd");
                        body_data = br_then_zstd;
                    }
                    else if (target == "/mixed-id")
                    {
                        res.set(boost::beast::http::field::content_encoding,
                                "identity, zstd, identity, gzip");
                        body_data = zstd_then_gz;
                    }
                    else
                    {
                        res.set(boost::beast::http::field::content_encoding, "gzip, unknown");
                        body_data = gz_then_br;
                    }
                    res.set(boost::beast::http::field::accept_ranges, "bytes");
                    res.set(boost::beast::http::field::content_length,
                            std::to_string(body_data.size()));
                    if (req.method() != boost::beast::http::verb::head)
                    {
                        res.body() = std::move(body_data);
                    }
                    co_await boost::beast::http::async_write(sock, res, boost::cobalt::use_op);
                }
                catch (...)
                {
                }
            }
        };
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), serve(),
                             [](std::exception_ptr) -> void {});

        const auto tmp_dir =
            std::filesystem::temp_directory_path() / "aria2_next_http_stacked_ce_test";
        std::filesystem::remove_all(tmp_dir);
        std::filesystem::create_directories(tmp_dir);

        BlockingPool pool(2U);
        ResumeDatabase db(pool);
        co_await db.asyncOpen((tmp_dir / "resume.db").string());
        RateLimiter limiter;
        std::atomic<bool> stop_flag{false};
        const std::string base = "http://127.0.0.1:" + std::to_string(port);

        auto runDownload = [&](std::string_view path,
                               std::string_view out_name) -> boost::cobalt::task<ExitCode>
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, std::string(out_name));
            opts.put(PrefId::http_accept_gzip, "true");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::no_proxy, "127.0.0.1");
            opts.put(PrefId::file_allocation, "none");
            opts.put(PrefId::split, "4");
            opts.put(PrefId::max_tries, "1");
            HttpDownloadTask task({base + std::string(path)}, opts, pool, db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            co_return res.exit_code_;
        };

        auto checkOk = [&](std::string_view path,
                           std::string_view out_name) -> boost::cobalt::task<void>
        {
            BOOST_REQUIRE(co_await runDownload(path, out_name) == ExitCode::finished);
            std::ifstream in(tmp_dir / out_name, std::ios::binary);
            std::string got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            BOOST_CHECK_EQUAL(got.size(), plain.size());
            BOOST_CHECK_EQUAL(computeSha256Hex(got), expected_sha);
        };

        co_await checkOk("/gz-br", "gz_br.bin");
        co_await checkOk("/multi-hdr", "multi_hdr.bin");
        co_await checkOk("/mixed-id", "mixed_id.bin");
        bool threw_unsupported = false;
        try
        {
            const auto code = co_await runDownload("/bad-ce", "bad_ce.bin");
            BOOST_CHECK(code != ExitCode::finished);
        }
        catch (const std::runtime_error& err)
        {
            threw_unsupported =
                std::string_view(err.what()).find("Unsupported HTTP Content-Encoding: unknown") !=
                std::string_view::npos;
        }
        BOOST_CHECK(threw_unsupported);

        co_await db.asyncClose();
        stop_server.store(true, std::memory_order_relaxed);
        boost::system::error_code ec;
        acceptor.close(ec);
        std::filesystem::remove_all(tmp_dir);
    };
    boost::cobalt::run(run());
}
#endif
