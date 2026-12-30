#define BOOST_TEST_MODULE Aria2NextHttp2Tests
#include "checksum/DigestEngine.hpp"
#include "core/BlockingPool.hpp"
#include "core/ExitCode.hpp"
#include "core/HttpDownloadTask.hpp"
#include "core/RateLimiter.hpp"
#include "net/DnsResolver.hpp"
#include "net/TlsContextFactory.hpp"
#include "option/OptionStore.hpp"
#include "option/PrefId.hpp"
#include "protocol/http/CookieStore.hpp"
#include "protocol/http/Http2Session.hpp"
#include "protocol/http/HttpClient.hpp"
#include "storage/ResumeDatabase.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/stream.hpp>
#include <boost/asio/ssl/stream_base.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>
#include <boost/beast/core/flat_buffer.hpp>
#include <boost/beast/http/field.hpp>
#include <boost/beast/http/message.hpp>
#include <boost/beast/http/read.hpp>
#include <boost/beast/http/string_body.hpp>
#include <boost/beast/http/write.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/result.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/spawn.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/scope/scope_exit.hpp>
#include <boost/system/system_error.hpp>
#include <boost/test/unit_test.hpp>

#ifndef NGHTTP2_NO_SSIZE_T
    #define NGHTTP2_NO_SSIZE_T
#endif
#include <nghttp2/nghttp2.h>

#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <zlib.h>

#ifdef ARIA2_NEXT_HAVE_BROTLI_ENC
    #include <brotli/encode.h>
#endif

#ifdef ARIA2_NEXT_HAVE_ZSTD
    #include <zstd.h>
#endif

#ifdef ARIA2_NEXT_HTTP2_CANCEL_TEST_HOOKS
namespace aria2_next::protocol::http
{
    namespace
    {
        auto cancelHook() -> auto&
        {
            static thread_local std::function<void(std::string_view,
                                                   const std::shared_ptr<Http2StreamHandle>&)>
                hook;
            return hook;
        }
    } // namespace

    auto onH2CancelBoundary(std::string_view stage,
                            const std::shared_ptr<Http2StreamHandle>& stream) -> void
    {
        if (cancelHook())
        {
            cancelHook()(stage, stream);
        }
    }
} // namespace aria2_next::protocol::http
#endif

namespace
{
    using aria2_next::checksum::DigestEngine;
    using aria2_next::core::BlockingPool;
    using aria2_next::core::ExitCode;
    using aria2_next::core::HttpDownloadTask;
    using aria2_next::core::RateLimiter;
    using aria2_next::net::ClientTlsContext;
    using aria2_next::net::DnsResolver;
    using aria2_next::option::applyDefaultValues;
    using aria2_next::option::OptionStore;
    using aria2_next::option::PrefId;
    using aria2_next::protocol::http::CookieStore;
    using aria2_next::protocol::http::createHttpConnectionPool;
    using aria2_next::protocol::http::HttpClient;
    using aria2_next::protocol::http::HttpClientConfig;
    using aria2_next::storage::ResumeDatabase;

    auto computeSha256Hex(std::string_view data) -> std::string
    {
        auto engine = DigestEngine::create("sha-256");
        BOOST_REQUIRE(engine.has_value());
        engine->update(std::as_bytes(std::span<const char>(data)));
        return engine->finalizeHex();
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

#ifdef ARIA2_NEXT_HAVE_BROTLI_ENC
    auto brCompress(std::string_view input) -> std::string
    {
        std::size_t max_len = BrotliEncoderMaxCompressedSize(input.size());
        std::string out(max_len, '\0');
        const int ok =
            BrotliEncoderCompress(6, BROTLI_DEFAULT_WINDOW, BROTLI_MODE_GENERIC, input.size(),
                                  reinterpret_cast<const std::uint8_t*>(input.data()), &max_len,
                                  reinterpret_cast<std::uint8_t*>(out.data()));
        BOOST_REQUIRE_EQUAL(ok, BROTLI_TRUE);
        out.resize(max_len);
        return out;
    }
#endif

#ifdef ARIA2_NEXT_HAVE_ZSTD
    auto zstdCompress(std::string_view input) -> std::string
    {
        std::string out(ZSTD_compressBound(input.size()), '\0');
        const std::size_t n = ZSTD_compress(out.data(), out.size(), input.data(), input.size(), 3);
        BOOST_REQUIRE(!ZSTD_isError(n));
        out.resize(n);
        return out;
    }
#endif

    auto configureSelfSignedCert(boost::asio::ssl::context& ctx) -> void
    {
        EVP_PKEY* pkey = EVP_RSA_gen(2048);
        BOOST_REQUIRE(pkey != nullptr);
        X509* x509 = X509_new();
        BOOST_REQUIRE(x509 != nullptr);
        ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
        X509_gmtime_adj(X509_get_notBefore(x509), 0);
        X509_gmtime_adj(X509_get_notAfter(x509), 3600 * 24);
        X509_set_pubkey(x509, pkey);
        X509_NAME* name = X509_NAME_new();
        BOOST_REQUIRE(name != nullptr);
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>("127.0.0.1"), -1, -1, 0);
        X509_set_subject_name(x509, name);
        X509_set_issuer_name(x509, name);
        X509_NAME_free(name);
        BOOST_REQUIRE(X509_sign(x509, pkey, EVP_sha256()) > 0);
        BOOST_REQUIRE_EQUAL(SSL_CTX_use_certificate(ctx.native_handle(), x509), 1);
        BOOST_REQUIRE_EQUAL(SSL_CTX_use_PrivateKey(ctx.native_handle(), pkey), 1);
        X509_free(x509);
        EVP_PKEY_free(pkey);
    }

    auto makeNv(std::string_view k, std::string_view v) noexcept -> nghttp2_nv
    {
        return nghttp2_nv{
            const_cast<std::uint8_t*>(reinterpret_cast<const std::uint8_t*>(k.data())),
            const_cast<std::uint8_t*>(reinterpret_cast<const std::uint8_t*>(v.data())),
            k.size(),
            v.size(),
            NGHTTP2_NV_FLAG_NONE,
        };
    }

    struct EmbeddedH2Server
    {
            using tcp = boost::asio::ip::tcp;
            using ssl_sock = boost::asio::ssl::stream<tcp::socket>;

            boost::asio::ssl::context ssl_ctx_{boost::asio::ssl::context::tls_server};
            tcp::acceptor acceptor_;
            boost::asio::steady_timer header_request_{boost::cobalt::this_thread::get_executor()};
            boost::asio::steady_timer resume_{boost::cobalt::this_thread::get_executor()};
            std::shared_ptr<std::size_t> closed_ = std::make_shared<std::size_t>();
            std::vector<std::string> resumed_paths_;
            bool allow_h2_ = true;
            std::atomic<bool> stop_{false};
            std::atomic<std::size_t> accepted_conns_{0U};
            std::atomic<std::size_t> h2_requests_{0U};
            std::atomic<std::size_t> h2_data_sent_{0U};
            std::string payload_;
            std::string br_payload_;
            std::string zstd_payload_;
            std::string gz_br_payload_;

            explicit EmbeddedH2Server(std::string payload, bool allow_h2 = true,
                                      bool compress = true)
                : acceptor_(boost::cobalt::this_thread::get_executor(),
                            tcp::endpoint(boost::asio::ip::make_address_v4("127.0.0.1"), 0U)),
                  allow_h2_(allow_h2), payload_(std::move(payload))
            {
                configureSelfSignedCert(ssl_ctx_);
#ifdef ARIA2_NEXT_HAVE_BROTLI_ENC
                if (compress)
                {
                    br_payload_ = brCompress(payload_);
                    gz_br_payload_ = brCompress(gzipCompress(payload_));
                }
#endif
#ifdef ARIA2_NEXT_HAVE_ZSTD
                if (compress)
                {
                    zstd_payload_ = zstdCompress(payload_);
                }
#endif
                static_cast<void>(compress);
                SSL_CTX_set_alpn_select_cb(
                    ssl_ctx_.native_handle(),
                    [](SSL*, const unsigned char** out, unsigned char* outlen,
                       const unsigned char* in, unsigned int inlen, void* arg) -> int
                    {
                        auto* self = static_cast<EmbeddedH2Server*>(arg);
                        if (self->allow_h2_)
                        {
                            static constexpr unsigned char kH2[] = {2, 'h', '2'};
                            static constexpr unsigned char kH1[] = {8,   'h', 't', 't', 'p',
                                                                    '/', '1', '.', '1'};
                            const unsigned char* chosen = nullptr;
                            unsigned char chosen_len = 0U;
                            if (SSL_select_next_proto(const_cast<unsigned char**>(&chosen),
                                                      &chosen_len, kH2, sizeof(kH2), in,
                                                      inlen) == OPENSSL_NPN_NEGOTIATED)
                            {
                                *out = chosen;
                                *outlen = chosen_len;
                                return SSL_TLSEXT_ERR_OK;
                            }
                            if (SSL_select_next_proto(const_cast<unsigned char**>(&chosen),
                                                      &chosen_len, kH1, sizeof(kH1), in,
                                                      inlen) == OPENSSL_NPN_NEGOTIATED)
                            {
                                *out = chosen;
                                *outlen = chosen_len;
                                return SSL_TLSEXT_ERR_OK;
                            }
                        }
                        else
                        {
                            static constexpr unsigned char kH1[] = {8,   'h', 't', 't', 'p',
                                                                    '/', '1', '.', '1'};
                            unsigned char* chosen = nullptr;
                            unsigned char chosen_len = 0U;
                            if (SSL_select_next_proto(&chosen, &chosen_len, kH1, sizeof(kH1), in,
                                                      inlen) == OPENSSL_NPN_NEGOTIATED)
                            {
                                *out = chosen;
                                *outlen = chosen_len;
                                return SSL_TLSEXT_ERR_OK;
                            }
                        }
                        return SSL_TLSEXT_ERR_NOACK;
                    },
                    this);
            }

            [[nodiscard]] auto port() const -> std::uint16_t
            {
                return acceptor_.local_endpoint().port();
            }

            auto stop() noexcept -> void
            {
                stop_.store(true, std::memory_order_relaxed);
                boost::system::error_code ec;
                acceptor_.close(ec);
            }

            struct BodySource
            {
                    std::string data_;
                    std::size_t offset_ = 0U;
                    bool hold_ = false;
                    bool released_ = false;
                    std::size_t hold_at_ = 16384U;
            };

            struct ReqState
            {
                    std::string method_;
                    std::string path_;
                    std::string range_;
                    std::string auth_;
            };

            auto handleH2(std::shared_ptr<ssl_sock> sock) -> boost::cobalt::task<void>
            {
                const auto closed = closed_;
                struct SessionCtx
                {
                        EmbeddedH2Server* server_;
                        bool paused_ = false;
                        std::unordered_map<std::int32_t, ReqState> reqs_;
                        std::unordered_map<std::int32_t, std::unique_ptr<BodySource>> bodies_;
                } ctx{this, false, {}, {}};

                nghttp2_session_callbacks* cbs = nullptr;
                nghttp2_session_callbacks_new(&cbs);
                nghttp2_session_callbacks_set_on_header_callback(
                    cbs,
                    [](nghttp2_session*, const nghttp2_frame* frame, const std::uint8_t* name,
                       std::size_t namelen, const std::uint8_t* value, std::size_t valuelen,
                       std::uint8_t, void* ud) -> int
                    {
                        if (frame->hd.type != NGHTTP2_HEADERS ||
                            frame->headers.cat != NGHTTP2_HCAT_REQUEST)
                        {
                            return 0;
                        }
                        auto* c = static_cast<SessionCtx*>(ud);
                        auto& r = c->reqs_[frame->hd.stream_id];
                        std::string_view k(reinterpret_cast<const char*>(name), namelen);
                        std::string_view v(reinterpret_cast<const char*>(value), valuelen);
                        if (k == ":method")
                            r.method_ = std::string(v);
                        else if (k == ":path")
                            r.path_ = std::string(v);
                        else if (k == "range")
                            r.range_ = std::string(v);
                        else if (k == "authorization")
                            r.auth_ = std::string(v);
                        return 0;
                    });
                nghttp2_session_callbacks_set_on_frame_recv_callback(
                    cbs,
                    [](nghttp2_session* session, const nghttp2_frame* frame, void* ud) -> int
                    {
                        if (frame->hd.type != NGHTTP2_HEADERS ||
                            frame->headers.cat != NGHTTP2_HCAT_REQUEST ||
                            (frame->hd.flags & NGHTTP2_FLAG_END_HEADERS) == 0U)
                        {
                            return 0;
                        }
                        auto* c = static_cast<SessionCtx*>(ud);
                        const std::int32_t sid = frame->hd.stream_id;
                        auto req = c->reqs_[sid];
                        c->reqs_.erase(sid);
                        c->server_->h2_requests_.fetch_add(1U, std::memory_order_relaxed);

                        auto submitBody = [&](std::string status,
                                              std::vector<std::pair<std::string, std::string>> hdrs,
                                              std::string body, bool hold = false) -> void
                        {
                            std::vector<nghttp2_nv> nva;
                            nva.push_back(makeNv(":status", status));
                            for (const auto& [k, v] : hdrs)
                                nva.push_back(makeNv(k, v));
                            if (req.method_ == "HEAD" || body.empty())
                            {
                                nghttp2_submit_response2(session, sid, nva.data(), nva.size(),
                                                         nullptr);
                                return;
                            }
                            auto src = std::make_unique<BodySource>();
                            src->data_ = std::move(body);
                            src->hold_ = hold;
                            nghttp2_data_provider2 dp{};
                            dp.source.ptr = src.get();
                            dp.read_callback = [](nghttp2_session*, std::int32_t, std::uint8_t* buf,
                                                  std::size_t len, std::uint32_t* flags,
                                                  nghttp2_data_source* s, void* ud) -> nghttp2_ssize
                            {
                                auto* b = static_cast<BodySource*>(s->ptr);
                                const std::size_t rem = b->data_.size() - b->offset_;
                                if (b->hold_ && !b->released_ && b->offset_ >= b->hold_at_ &&
                                    rem > 0U)
                                {
                                    return NGHTTP2_ERR_DEFERRED;
                                }
                                std::size_t take = std::min(len, rem);
                                if (b->hold_ && !b->released_)
                                {
                                    take = std::min(take, b->hold_at_ - b->offset_);
                                }
                                if (take > 0U)
                                {
                                    std::memcpy(buf, b->data_.data() + b->offset_, take);
                                    b->offset_ += take;
                                    static_cast<SessionCtx*>(ud)->server_->h2_data_sent_.fetch_add(
                                        take, std::memory_order_relaxed);
                                }
                                if (b->offset_ >= b->data_.size())
                                {
                                    *flags |= NGHTTP2_DATA_FLAG_EOF;
                                }
                                return static_cast<nghttp2_ssize>(take);
                            };
                            c->bodies_[sid] = std::move(src);
                            nghttp2_submit_response2(session, sid, nva.data(), nva.size(), &dp);
                        };

                        if (req.path_.starts_with("/queued"))
                            c->server_->resumed_paths_.push_back(req.path_);
                        if (req.path_ == "/pause")
                        {
                            const nghttp2_settings_entry limit{
                                NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 0};
                            nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, &limit, 1);
                            c->paused_ = true;
                            submitBody("200",
                                       {
                                           {"content-length", "2"}
                            },
                                       "ok");
                            return 0;
                        }
                        if (req.path_ == "/rst")
                        {
                            nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, sid,
                                                      NGHTTP2_CANCEL);
                            return 0;
                        }
                        if (req.path_ == "/goaway")
                        {
                            submitBody("200",
                                       {
                                           {"content-length", "2"}
                            },
                                       "ok");
                            nghttp2_submit_goaway(session, NGHTTP2_FLAG_NONE, sid, NGHTTP2_NO_ERROR,
                                                  nullptr, 0U);
                            return 0;
                        }
                        if (req.path_ == "/hold-headers")
                        {
                            c->server_->header_request_.cancel();
                            return 0;
                        }
                        if (req.path_ == "/early-close" || req.path_ == "/reset")
                        {
                            const auto code =
                                req.path_ == "/reset" ? NGHTTP2_REFUSED_STREAM : NGHTTP2_NO_ERROR;
                            return nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, sid, code);
                        }
                        if (req.path_ == "/slow-hold")
                        {
                            const auto& p = c->server_->payload_;
                            submitBody("200",
                                       {
                                           {"content-length", std::to_string(p.size())}
                            },
                                       p, true);
                            return 0;
                        }
                        if (req.path_ == "/release")
                        {
                            for (auto& [held_sid, src] : c->bodies_)
                            {
                                if (src->hold_ && !src->released_)
                                {
                                    src->released_ = true;
                                    nghttp2_session_resume_data(session, held_sid);
                                }
                            }
                            submitBody("200",
                                       {
                                           {"content-length", "2"}
                            },
                                       "ok");
                            return 0;
                        }
                        if (req.path_ == "/goaway-first-held")
                        {
                            std::int32_t keep_sid = 0;
                            for (const auto& [held_sid, src] : c->bodies_)
                            {
                                if (src->hold_ && !src->released_ &&
                                    (keep_sid == 0 || held_sid < keep_sid))
                                {
                                    keep_sid = held_sid;
                                }
                            }
                            if (keep_sid != 0)
                            {
                                c->bodies_[keep_sid]->released_ = true;
                                nghttp2_session_resume_data(session, keep_sid);
                                nghttp2_submit_goaway(session, NGHTTP2_FLAG_NONE, keep_sid,
                                                      NGHTTP2_NO_ERROR, nullptr, 0U);
                            }
                            submitBody("200",
                                       {
                                           {"content-length", "2"}
                            },
                                       "ok");
                            return 0;
                        }
                        if (req.path_ == "/redir")
                        {
                            submitBody("302",
                                       {
                                           {      "location", "/file.bin"},
                                           {"content-length",         "0"}
                            },
                                       {});
                            return 0;
                        }
                        if (req.path_ == "/auth")
                        {
                            if (req.auth_.empty())
                            {
                                submitBody("401",
                                           {
                                               {"www-authenticate", "Basic realm=\"test\""},
                                               {  "content-length",                    "0"}
                                },
                                           {});
                            }
                            else
                            {
                                submitBody("200",
                                           {
                                               {"content-length",
                                                std::to_string(c->server_->payload_.size())}
                                },
                                           c->server_->payload_);
                            }
                            return 0;
                        }
                        if (req.path_ == "/br")
                        {
                            submitBody("200",
                                       {
                                           {"content-encoding","br"                                                               },
                                           {  "content-length",
                                            std::to_string(c->server_->br_payload_.size())}
                            },
                                       c->server_->br_payload_);
                            return 0;
                        }
                        if (req.path_ == "/zstd")
                        {
                            submitBody("200",
                                       {
                                           {"content-encoding","zstd"                                                               },
                                           {  "content-length",
                                            std::to_string(c->server_->zstd_payload_.size())}
                            },
                                       c->server_->zstd_payload_);
                            return 0;
                        }
                        if (req.path_ == "/gz-br")
                        {
                            submitBody("200",
                                       {
                                           {"content-encoding","gzip, br"                                                               },
                                           {  "content-length",
                                            std::to_string(c->server_->gz_br_payload_.size())}
                            },
                                       c->server_->gz_br_payload_);
                            return 0;
                        }

                        const auto& p = c->server_->payload_;
                        if (!req.range_.empty() && req.range_.starts_with("bytes="))
                        {
                            const auto spec = req.range_.substr(6);
                            const auto dash = spec.find('-');
                            const std::size_t start = std::stoull(spec.substr(0, dash));
                            const std::size_t end = (dash + 1 < spec.size())
                                                        ? std::stoull(spec.substr(dash + 1))
                                                        : (p.size() - 1U);
                            const std::size_t len = end - start + 1U;
                            submitBody("206",
                                       {
                                           { "accept-ranges",                                                                                  "bytes"},
                                           { "content-range", "bytes " + std::to_string(start) +
 "-" + std::to_string(end) + "/" +
 std::to_string(p.size())                                                                },
                                           {"content-length",                                                                      std::to_string(len)}
                            },
                                       p.substr(start, len));
                            return 0;
                        }
                        submitBody("200",
                                   {
                                       { "accept-ranges",                  "bytes"},
                                       {"content-length", std::to_string(p.size())}
                        },
                                   p);
                        return 0;
                    });
                nghttp2_session_callbacks_set_on_stream_close_callback(
                    cbs,
                    [](nghttp2_session*, std::int32_t sid, std::uint32_t, void* ud) -> int
                    {
                        static_cast<SessionCtx*>(ud)->bodies_.erase(sid);
                        return 0;
                    });

                nghttp2_session* session = nullptr;
                nghttp2_session_server_new(&session, cbs, &ctx);
                nghttp2_session_callbacks_del(cbs);
                const std::array<nghttp2_settings_entry, 2> iv{
                    {
                     {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 16U},
                     {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 16U * 1024U * 1024U},
                     }
                };
                nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, iv.data(), iv.size());

                auto flush = [&]() -> boost::cobalt::promise<void>
                {
                    for (;;)
                    {
                        const std::uint8_t* ptr = nullptr;
                        const auto n = nghttp2_session_mem_send2(session, &ptr);
                        if (n <= 0)
                            break;
                        co_await boost::asio::async_write(*sock, boost::asio::buffer(ptr, n),
                                                          boost::cobalt::use_op);
                    }
                };

                try
                {
                    co_await flush();
                    std::vector<std::byte> buf(65536U);
                    while (nghttp2_session_want_read(session) != 0 ||
                           nghttp2_session_want_write(session) != 0)
                    {
                        const std::size_t n = co_await sock->async_read_some(
                            boost::asio::buffer(buf), boost::cobalt::use_op);
                        if (nghttp2_session_mem_recv2(
                                session, reinterpret_cast<const std::uint8_t*>(buf.data()), n) < 0)
                        {
                            break;
                        }
                        co_await flush();
                        if (ctx.paused_)
                        {
                            resume_.expires_after(std::chrono::seconds(4));
                            static_cast<void>(co_await boost::cobalt::as_tuple(
                                resume_.async_wait(boost::cobalt::use_op)));
                            ctx.paused_ = false;
                            const nghttp2_settings_entry limit{
                                NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 1};
                            nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, &limit, 1);
                            for (auto& [sid, body] : ctx.bodies_)
                                if (body->hold_ && !body->released_)
                                {
                                    body->released_ = true;
                                    nghttp2_session_resume_data(session, sid);
                                }
                            co_await flush();
                        }
                    }
                }
                catch (...)
                {
                }
                nghttp2_session_del(session);
                ++*closed;
            }

            auto handleH1(std::shared_ptr<ssl_sock> sock) -> boost::cobalt::task<void>
            {
                try
                {
                    boost::beast::flat_buffer buf;
                    boost::beast::http::request<boost::beast::http::string_body> req;
                    co_await boost::beast::http::async_read(*sock, buf, req, boost::cobalt::use_op);
                    boost::beast::http::response<boost::beast::http::string_body> res;
                    res.version(11);
                    res.keep_alive(false);
                    res.result(boost::beast::http::status::ok);
                    res.set(boost::beast::http::field::content_length,
                            std::to_string(payload_.size()));
                    if (req.method() != boost::beast::http::verb::head)
                    {
                        res.body() = payload_;
                    }
                    co_await boost::beast::http::async_write(*sock, res, boost::cobalt::use_op);
                }
                catch (...)
                {
                }
            }

            auto serveConn(std::shared_ptr<ssl_sock> ssl) -> boost::cobalt::task<void>
            {
                try
                {
                    co_await ssl->async_handshake(boost::asio::ssl::stream_base::server,
                                                  boost::cobalt::use_op);
                }
                catch (...)
                {
                    co_return;
                }
                const unsigned char* alpn = nullptr;
                unsigned int alpn_len = 0U;
                SSL_get0_alpn_selected(ssl->native_handle(), &alpn, &alpn_len);
                if (alpn != nullptr && alpn_len == 2U && std::memcmp(alpn, "h2", 2U) == 0)
                {
                    co_await handleH2(ssl);
                }
                else
                {
                    co_await handleH1(ssl);
                }
            }

            auto serveLoop() -> boost::cobalt::task<void>
            {
                while (!stop_.load(std::memory_order_relaxed))
                {
                    tcp::socket tcp_sock(boost::cobalt::this_thread::get_executor());
                    try
                    {
                        co_await acceptor_.async_accept(tcp_sock, boost::cobalt::use_op);
                    }
                    catch (...)
                    {
                        break;
                    }
                    accepted_conns_.fetch_add(1U, std::memory_order_relaxed);
                    auto ssl = std::make_shared<ssl_sock>(std::move(tcp_sock), ssl_ctx_);
                    boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(),
                                         serveConn(std::move(ssl)),
                                         [](std::exception_ptr) noexcept -> void {});
                }
            }
    };
} // namespace

BOOST_AUTO_TEST_CASE(http2MultiplexEncodingAndFallbackTest)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        std::string payload;
        payload.reserve(512U * 1024U);
        for (std::size_t i = 0U; i < 8192U; ++i)
        {
            payload += "aria2-next HTTP/2 nghttp2 multiplex payload line #" + std::to_string(i) +
                       " 0123456789abcdef\n";
        }
        const std::string expected_sha = computeSha256Hex(payload);

        EmbeddedH2Server h2_srv(payload, true);
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), h2_srv.serveLoop(),
                             [](std::exception_ptr) noexcept -> void {});

        const auto tmp_dir = std::filesystem::temp_directory_path() / "aria2_next_http2_test";
        std::filesystem::remove_all(tmp_dir);
        std::filesystem::create_directories(tmp_dir);

        BlockingPool pool(2U);
        ResumeDatabase db(pool);
        co_await db.asyncOpen((tmp_dir / "resume.db").string());
        RateLimiter limiter;
        std::atomic<bool> stop_flag{false};
        const std::string base = "https://127.0.0.1:" + std::to_string(h2_srv.port());

        // 1. 4 concurrent Range streams multiplexed over 1 single TLS/HTTP/2 connection.
        {
            DnsResolver resolver;
            ClientTlsContext tls(pool, {.check_certificate_ = false});
            CookieStore cookies;
            HttpClientConfig cfg;
            cfg.check_certificate_ = false;
            cfg.enable_http2_ = true;
            cfg.no_proxy_ = "127.0.0.1";
            auto conn_pool = createHttpConnectionPool();
            HttpClient client(resolver, tls, cookies, cfg, conn_pool);

            const std::size_t part = payload.size() / 4U;
            auto s0 = co_await client.asyncOpenRange(base + "/file.bin", 0U, part - 1U);
            auto s1 = co_await client.asyncOpenRange(base + "/file.bin", part, 2U * part - 1U);
            auto s2 = co_await client.asyncOpenRange(base + "/file.bin", 2U * part, 3U * part - 1U);
            auto s3 =
                co_await client.asyncOpenRange(base + "/file.bin", 3U * part, payload.size() - 1U);

            auto readAll = [](auto& st) -> boost::cobalt::promise<std::string>
            {
                std::string out;
                std::vector<std::byte> buf(16384U);
                for (;;)
                {
                    const std::size_t n = co_await st.asyncReadChunk(buf);
                    if (n == 0U)
                        break;
                    out.append(reinterpret_cast<const char*>(buf.data()), n);
                }
                co_return out;
            };
            const std::string combined = (co_await readAll(s0)) + (co_await readAll(s1)) +
                                         (co_await readAll(s2)) + (co_await readAll(s3));
            BOOST_CHECK_EQUAL(combined.size(), payload.size());
            BOOST_CHECK_EQUAL(computeSha256Hex(combined), expected_sha);
            BOOST_CHECK_EQUAL(h2_srv.accepted_conns_.load(), 1U);
            BOOST_CHECK(h2_srv.h2_requests_.load() >= 4U);

            // 2. RST_STREAM must throw instead of silently returning empty EOF.
            bool rst_threw = false;
            try
            {
                auto sr = co_await client.asyncOpenRange(base + "/rst", 0U, std::nullopt);
                static_cast<void>(sr);
            }
            catch (const std::exception&)
            {
                rst_threw = true;
            }
            BOOST_CHECK(rst_threw);

            // 3. GOAWAY succeeds on the in-flight stream and stops reusing that session.
            auto sg = co_await client.asyncOpenRange(base + "/goaway", 0U, std::nullopt);
            BOOST_CHECK_EQUAL(co_await readAll(sg), "ok");
        }

        // 4. End-to-end HttpDownloadTask over H2: redirect, auth challenge, br, zstd, stacked.
        auto downloadCheck = [&](std::string_view path, std::string_view out_name,
                                 bool with_auth = false) -> boost::cobalt::task<void>
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, std::string(out_name));
            opts.put(PrefId::check_certificate, "false");
            opts.put(PrefId::enable_http2, "true");
            opts.put(PrefId::http_accept_gzip, "true");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::no_proxy, "127.0.0.1");
            opts.put(PrefId::file_allocation, "none");
            opts.put(PrefId::split, "4");
            if (with_auth)
            {
                opts.put(PrefId::http_auth_challenge, "true");
                opts.put(PrefId::http_user, "u");
                opts.put(PrefId::http_passwd, "p");
            }
            HttpDownloadTask task({base + std::string(path)}, opts, pool, db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);
            std::ifstream in(tmp_dir / out_name, std::ios::binary);
            std::string got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            BOOST_CHECK_EQUAL(got.size(), payload.size());
            BOOST_CHECK_EQUAL(computeSha256Hex(got), expected_sha);
        };

        co_await downloadCheck("/redir", "h2_redir.bin");
        co_await downloadCheck("/auth", "h2_auth.bin", true);
#ifdef ARIA2_NEXT_HAVE_BROTLI_ENC
        co_await downloadCheck("/br", "h2_br.bin");
        co_await downloadCheck("/gz-br", "h2_gz_br.bin");
#endif
#ifdef ARIA2_NEXT_HAVE_ZSTD
        co_await downloadCheck("/zstd", "h2_zstd.bin");
#endif

        // 5. Fallback to HTTP/1.1 when server does not negotiate h2 in ALPN.
        EmbeddedH2Server h1_srv(payload, false);
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), h1_srv.serveLoop(),
                             [](std::exception_ptr) noexcept -> void {});
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "h1_fallback.bin");
            opts.put(PrefId::check_certificate, "false");
            opts.put(PrefId::enable_http2, "true");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::no_proxy, "127.0.0.1");
            opts.put(PrefId::file_allocation, "none");
            HttpDownloadTask task({"https://127.0.0.1:" + std::to_string(h1_srv.port()) + "/f"},
                                  opts, pool, db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);
            std::ifstream in(tmp_dir / "h1_fallback.bin", std::ios::binary);
            std::string got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            BOOST_CHECK_EQUAL(computeSha256Hex(got), expected_sha);
            BOOST_CHECK_EQUAL(h1_srv.h2_requests_.load(), 0U);
        }

        h1_srv.stop();
        h2_srv.stop();
        co_await db.asyncClose();
        std::filesystem::remove_all(tmp_dir);
    };
    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(http2MultiStreamCancelAndGoawayTest)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        std::string payload;
        payload.reserve(128U * 1024U);
        for (std::size_t i = 0U; i < 2048U; ++i)
        {
            payload += "aria2-next HTTP/2 cancel and GOAWAY payload line #" + std::to_string(i) +
                       " 0123456789abcdef\n";
        }
        const std::string expected_sha = computeSha256Hex(payload);

        EmbeddedH2Server h2_srv(payload, true);
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), h2_srv.serveLoop(),
                             [](std::exception_ptr) noexcept -> void {});

        BlockingPool pool(2U);
        DnsResolver resolver;
        ClientTlsContext tls(pool, {.check_certificate_ = false});
        CookieStore cookies;
        HttpClientConfig cfg;
        cfg.check_certificate_ = false;
        cfg.enable_http2_ = true;
        cfg.no_proxy_ = "127.0.0.1";
        auto conn_pool = createHttpConnectionPool();
        HttpClient client(resolver, tls, cookies, cfg, conn_pool);
        const std::string base = "https://127.0.0.1:" + std::to_string(h2_srv.port());

        auto readAtLeast = [](auto& st,
                              std::size_t min_bytes) -> boost::cobalt::promise<std::string>
        {
            std::string out;
            std::vector<std::byte> buf(16384U);
            while (out.size() < min_bytes)
            {
                const std::size_t n = co_await st.asyncReadChunk(buf);
                if (n == 0U)
                {
                    break;
                }
                out.append(reinterpret_cast<const char*>(buf.data()), n);
            }
            co_return out;
        };
        auto readRest = [](auto& st, std::string prefix) -> boost::cobalt::promise<std::string>
        {
            std::vector<std::byte> buf(16384U);
            for (;;)
            {
                const std::size_t n = co_await st.asyncReadChunk(buf);
                if (n == 0U)
                {
                    break;
                }
                prefix.append(reinterpret_cast<const char*>(buf.data()), n);
            }
            co_return prefix;
        };

        // 1. Multi-stream cancel: close 2 of 4 in-flight streams; survivors finish cleanly.
        auto s0 = co_await client.asyncOpenRange(base + "/slow-hold", 0U, std::nullopt);
        auto s1 = co_await client.asyncOpenRange(base + "/slow-hold", 0U, std::nullopt);
        auto s2 = co_await client.asyncOpenRange(base + "/slow-hold", 0U, std::nullopt);
        auto s3 = co_await client.asyncOpenRange(base + "/slow-hold", 0U, std::nullopt);
        auto p0 = co_await readAtLeast(s0, 16384U);
        static_cast<void>(co_await readAtLeast(s1, 16384U));
        auto p2 = co_await readAtLeast(s2, 16384U);
        static_cast<void>(co_await readAtLeast(s3, 16384U));
        s1.close();
        s3.close();

        auto rel = co_await client.asyncOpenRange(base + "/release", 0U, std::nullopt);
        BOOST_CHECK_EQUAL(co_await readRest(rel, {}), "ok");
        const std::string got0 = co_await readRest(s0, std::move(p0));
        const std::string got2 = co_await readRest(s2, std::move(p2));
        BOOST_CHECK_EQUAL(computeSha256Hex(got0), expected_sha);
        BOOST_CHECK_EQUAL(computeSha256Hex(got2), expected_sha);
        BOOST_CHECK_EQUAL(h2_srv.accepted_conns_.load(), 1U);

        // Single-stream fast path works after multi-stream cancel.
        auto single = co_await client.asyncOpenRange(base + "/file.bin", 0U, std::nullopt);
        BOOST_CHECK_EQUAL(computeSha256Hex(co_await readRest(single, {})), expected_sha);
        BOOST_CHECK_EQUAL(h2_srv.accepted_conns_.load(), 1U);

        // 2. Concurrent GOAWAY: lowest held stream finishes; higher-ID stream is rejected.
        auto keep = co_await client.asyncOpenRange(base + "/slow-hold", 0U, std::nullopt);
        auto victim = co_await client.asyncOpenRange(base + "/slow-hold", 0U, std::nullopt);
        auto pkeep = co_await readAtLeast(keep, 16384U);
        auto pvictim = co_await readAtLeast(victim, 16384U);
        // Trigger GOAWAY(last_stream_id=keep_sid) on conn #1; HttpClient transparently retries
        // the rejected /goaway-first-held request on a fresh conn #2.
        auto trig = co_await client.asyncOpenRange(base + "/goaway-first-held", 0U, std::nullopt);
        BOOST_CHECK_EQUAL(co_await readRest(trig, {}), "ok");
        BOOST_CHECK_EQUAL(h2_srv.accepted_conns_.load(), 2U);

        bool victim_threw = false;
        try
        {
            static_cast<void>(co_await readRest(victim, std::move(pvictim)));
        }
        catch (const std::exception& ex)
        {
            victim_threw = std::string_view(ex.what()).find("GOAWAY") != std::string_view::npos;
        }
        BOOST_CHECK(victim_threw);
        BOOST_CHECK_EQUAL(computeSha256Hex(co_await readRest(keep, std::move(pkeep))),
                          expected_sha);

        // Next request reuses conn #2 rather than the drained GOAWAY conn #1.
        auto after = co_await client.asyncOpenRange(base + "/file.bin", 0U, std::nullopt);
        BOOST_CHECK_EQUAL(computeSha256Hex(co_await readRest(after, {})), expected_sha);
        BOOST_CHECK_EQUAL(h2_srv.accepted_conns_.load(), 2U);

        h2_srv.stop();
    };
    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(http2ClosedStreamWindowReleaseTest)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        constexpr std::size_t kBodySize = 12U * 1024U * 1024U;
        std::string payload(kBodySize, '\0');
        for (std::size_t i = 0U; i < kBodySize; ++i)
        {
            payload[i] = static_cast<char>((i * 13U + 5U) & 0xFFU);
        }
        const std::string expected_sha = computeSha256Hex(payload);

        EmbeddedH2Server h2_srv(payload, true, false);
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), h2_srv.serveLoop(),
                             [](std::exception_ptr) noexcept -> void {});

        BlockingPool pool(2U);
        DnsResolver resolver;
        ClientTlsContext tls(pool, {.check_certificate_ = false});
        CookieStore cookies;
        HttpClientConfig cfg;
        cfg.check_certificate_ = false;
        cfg.enable_http2_ = true;
        cfg.no_proxy_ = "127.0.0.1";
        auto conn_pool = createHttpConnectionPool();
        HttpClient client(resolver, tls, cookies, cfg, conn_pool);
        const std::string base = "https://127.0.0.1:" + std::to_string(h2_srv.port());

        auto waitSent = [&](std::size_t target) -> boost::cobalt::promise<void>
        {
            boost::asio::steady_timer timer(boost::cobalt::this_thread::get_executor());
            for (int i = 0;
                 i < 500 && h2_srv.h2_data_sent_.load(std::memory_order_relaxed) < target; ++i)
            {
                timer.expires_after(std::chrono::milliseconds(10));
                static_cast<void>(
                    co_await boost::cobalt::as_tuple(timer.async_wait(boost::cobalt::use_op)));
            }
            BOOST_REQUIRE_GE(h2_srv.h2_data_sent_.load(std::memory_order_relaxed), target);
        };

        // 1. Discard 2 x 12 MiB (24 MiB > 16 MiB WINDOW_UPDATE threshold) after server EOF.
        auto s0 = co_await client.asyncOpenRange(base + "/file.bin", 0U, std::nullopt);
        auto s1 = co_await client.asyncOpenRange(base + "/file.bin", 0U, std::nullopt);
        co_await waitSent(2U * kBodySize);
        s0.close();
        s1.close();

        // 2. Open 2 more streams and close mid-flight (18 MiB sent across 2 x 12 MiB bodies).
        auto s2 = co_await client.asyncOpenRange(base + "/file.bin", 0U, std::nullopt);
        auto s3 = co_await client.asyncOpenRange(base + "/file.bin", 0U, std::nullopt);
        co_await waitSent(2U * kBodySize + 18U * 1024U * 1024U);
        s2.close();
        s3.close();

        // 3. Total discarded > 42 MiB (> 32 MiB conn window); a fresh stream on the same H2
        // connection must still complete without stalling.
        auto s4 = co_await client.asyncOpenRange(base + "/file.bin", 0U, std::nullopt);
        std::string got;
        got.reserve(kBodySize);
        std::vector<std::byte> buf(64U * 1024U);
        for (;;)
        {
            const std::size_t n = co_await s4.asyncReadChunk(buf);
            if (n == 0U)
            {
                break;
            }
            got.append(reinterpret_cast<const char*>(buf.data()), n);
        }
        BOOST_CHECK_EQUAL(computeSha256Hex(got), expected_sha);
        BOOST_CHECK_EQUAL(h2_srv.accepted_conns_.load(), 1U);

        h2_srv.stop();
    };
    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(http2ZeroCapacityAndIdleBudget)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        using namespace aria2_next::protocol::http;
        using namespace std::chrono_literals;
        const auto executor = boost::cobalt::this_thread::get_executor();
        const std::string payload(65536, 'H');
        EmbeddedH2Server server(payload, true, false);
        boost::cobalt::spawn(executor, server.serveLoop(), [](std::exception_ptr) noexcept {});
        BlockingPool workers(2U);
        DnsResolver resolver;
        ClientTlsContext tls(workers, {.check_certificate_ = false});
        CookieStore cookies;
        HttpClientConfig cfg;
        cfg.check_certificate_ = false;
        cfg.no_proxy_ = "127.0.0.1";
        cfg.io_timeout_sec_ = 5;
        auto shared = std::make_shared<HttpPoolResources>(Http2Limits{2, 1, 120ms});
        auto pool = createHttpConnectionPool(shared);
        HttpClient client(resolver, tls, cookies, cfg, pool);
        const auto base = "https://127.0.0.1:" + std::to_string(server.port());
        auto delay = [&](std::chrono::milliseconds duration) -> boost::cobalt::promise<void>
        {
            boost::asio::steady_timer timer(executor, duration);
            co_await timer.async_wait(boost::cobalt::use_op);
        };
        auto slow = co_await client.asyncOpenRange(base + "/slow-hold", 0, std::nullopt);
        BOOST_REQUIRE_EQUAL((co_await client.asyncProbe(base + "/pause")).status_code_, 200U);
        auto cancelled = client.asyncProbe(base + "/file.bin");
        cancelled.cancel();
        BOOST_CHECK_THROW(static_cast<void>(co_await std::move(cancelled)), std::exception);
        auto short_cfg = cfg;
        short_cfg.io_timeout_sec_ = 1;
        HttpClient short_client(resolver, tls, cookies, short_cfg, pool);
        BOOST_CHECK_THROW(static_cast<void>(co_await short_client.asyncProbe(base + "/file.bin")),
                          std::exception);
        BOOST_CHECK_EQUAL(http2PoolStats(*pool).waiting_, 0U);
        auto one = client.asyncProbe(base + "/queued-one");
        auto two = client.asyncProbe(base + "/queued-two");
        auto three = client.asyncProbe(base + "/queued-three");
        co_await delay(20ms);
        auto stats = http2PoolStats(*pool);
        BOOST_CHECK_EQUAL(stats.waiting_, 3U);
        BOOST_CHECK_EQUAL(stats.active_streams_, 1U);
        BOOST_CHECK_EQUAL(stats.idle_, 0U);
        BOOST_CHECK_EQUAL(server.h2_requests_.load(), 2U);
        BOOST_CHECK_EQUAL(server.accepted_conns_.load(), 1U);
        server.resume_.cancel();
        BOOST_CHECK_EQUAL((co_await std::move(one)).status_code_, 200U);
        BOOST_CHECK_EQUAL((co_await std::move(two)).status_code_, 200U);
        BOOST_CHECK_EQUAL((co_await std::move(three)).status_code_, 200U);
        BOOST_CHECK_EQUAL(server.accepted_conns_.load(), 1U);
        const std::vector<std::string> expected{"/queued-one", "/queued-two", "/queued-three"};
        BOOST_CHECK_EQUAL_COLLECTIONS(server.resumed_paths_.begin(), server.resumed_paths_.end(),
                                      expected.begin(), expected.end());
        co_await delay(175ms);
        BOOST_CHECK_EQUAL(http2PoolStats(*pool).idle_, 0U);
        std::string received;
        std::array<std::byte, 4096> buf{};
        while (const auto n = co_await slow.asyncReadChunk(buf))
            received.append(reinterpret_cast<const char*>(buf.data()), n);
        BOOST_CHECK_EQUAL(computeSha256Hex(received), computeSha256Hex(payload));
        slow.close();
        stats = http2PoolStats(*pool);
        BOOST_CHECK_EQUAL(stats.waiting_, 0U);
        BOOST_CHECK_EQUAL(stats.idle_, 1U);
        BOOST_CHECK_EQUAL(stats.reused_, 4U);
        BOOST_CHECK_EQUAL(stats.fresh_, 1U);

        auto other = createHttpConnectionPool(shared);
        auto other_cfg = cfg;
        other_cfg.tls_policy_key_ = "second-policy";
        HttpClient other_client(resolver, tls, cookies, other_cfg, other);
        BOOST_CHECK_EQUAL((co_await other_client.asyncProbe(base + "/file.bin")).status_code_,
                          200U);
        BOOST_CHECK_EQUAL(http2PoolStats(*other).overflow_, 1U);
        BOOST_CHECK_EQUAL(http2PoolStats(*other).idle_, 0U);
        co_await delay(180ms);
        BOOST_CHECK_EQUAL(http2PoolStats(*pool).expired_, 1U);
        BOOST_CHECK_EQUAL(http2PoolStats(*pool).idle_, 0U);
        BOOST_CHECK_EQUAL(*server.closed_, 2U);
        BOOST_CHECK_EQUAL((co_await other_client.asyncProbe(base + "/file.bin")).status_code_,
                          200U);
        BOOST_CHECK_EQUAL(http2PoolStats(*other).idle_, 1U);
        // An idle connection used again must not expire on its original deadline.
        co_await delay(75ms);
        const auto accepted = server.accepted_conns_.load();
        BOOST_REQUIRE_EQUAL((co_await other_client.asyncProbe(base + "/file.bin")).status_code_,
                            200U);
        co_await delay(75ms);
        BOOST_CHECK_EQUAL(http2PoolStats(*other).idle_, 1U);
        BOOST_CHECK_EQUAL(server.accepted_conns_.load(), accepted);
        // A second pause must not strand a waiter during explicit shutdown.
        BOOST_REQUIRE_EQUAL((co_await other_client.asyncProbe(base + "/pause")).status_code_, 200U);
        auto pending = other_client.asyncProbe(base + "/file.bin");
        BOOST_CHECK_EQUAL(http2PoolStats(*other).waiting_, 1U);
        clearHttpConnectionPool(*other);
        BOOST_CHECK_THROW(static_cast<void>(co_await std::move(pending)), std::exception);
        BOOST_CHECK_EQUAL(http2PoolStats(*other).waiting_, 0U);
        server.resume_.cancel();
        clearHttpConnectionPool(*pool);
        co_await delay(10ms);
        server.stop();
    };
    boost::cobalt::run(run());
}

namespace
{
    using namespace aria2_next::protocol::http;
    using namespace std::chrono_literals;

    struct HeaderFixture
    {
            EmbeddedH2Server server_{std::string(65536U, 'H'), true, false};
            BlockingPool workers_{2U};
            DnsResolver resolver_;
            ClientTlsContext tls_{workers_, {.check_certificate_ = false}};
            CookieStore cookies_;
            std::shared_ptr<HttpConnectionPool> pool_ = createHttpConnectionPool();
            std::string base_ = "https://127.0.0.1:" + std::to_string(server_.port());

            static constexpr std::uint32_t kTimeoutSeconds = 5U;
            auto client(std::uint32_t timeout = kTimeoutSeconds) -> HttpClient
            {
                HttpClientConfig cfg;
                cfg.check_certificate_ = false;
                cfg.no_proxy_ = "127.0.0.1";
                cfg.use_head_ = false;
                cfg.io_timeout_sec_ = timeout;
                return HttpClient(resolver_, tls_, cookies_, cfg, pool_);
            }

            auto waitForRequest() -> boost::cobalt::promise<void>
            {
                server_.header_request_.expires_after(3s);
                auto [wait_error] = co_await boost::cobalt::as_tuple(
                    server_.header_request_.async_wait(boost::cobalt::use_op));
                BOOST_REQUIRE(wait_error == boost::asio::error::operation_aborted);
            }
    };

    auto runHeaderCase(boost::cobalt::task<void> (*test)(HeaderFixture*))
        -> boost::cobalt::task<void>
    {
        HeaderFixture fixture;
        const auto executor = boost::cobalt::this_thread::get_executor();
        boost::cobalt::spawn(executor, fixture.server_.serveLoop(),
                             [](const std::exception_ptr&) noexcept {});
        auto result = co_await boost::cobalt::as_result(test(&fixture));
        const auto stats = http2PoolStats(*fixture.pool_);
        BOOST_CHECK_EQUAL(stats.active_streams_, 0U);
        BOOST_CHECK_EQUAL(stats.waiting_, 0U);
        clearHttpConnectionPool(*fixture.pool_);
        fixture.server_.stop();
        constexpr auto kDrainDelay = 10ms;
        boost::asio::steady_timer drain(executor, kDrainDelay);
        co_await drain.async_wait(boost::cobalt::use_op);
        result.value();
    }

    auto aborted(const boost::system::system_error& error) -> bool
    {
        return error.code() == boost::asio::error::operation_aborted;
    }

#ifdef ARIA2_NEXT_HTTP2_CANCEL_TEST_HOOKS
    auto cancelBoundary(HeaderFixture* fixture, std::string_view target, bool drop_handle = false)
        -> boost::cobalt::task<void>
    {
        auto client = fixture->client();
        auto request = client.asyncProbeOrOpen(fixture->base_ + "/hold-headers");
        bool injected = false;
        std::shared_ptr<Http2StreamHandle> retained;
        boost::scope::scope_exit clear([]() noexcept { cancelHook() = {}; });
        cancelHook() = [&](std::string_view stage, const std::shared_ptr<Http2StreamHandle>& stream)
        {
            if (stage == target)
            {
                injected = true;
                if (drop_handle)
                {
                    retained = stream;
                }
                request.cancel();
            }
        };
        BOOST_CHECK_EXCEPTION(static_cast<void>(co_await request), boost::system::system_error,
                              aborted);
        BOOST_REQUIRE(injected);
        if (drop_handle)
        {
            BOOST_REQUIRE(retained);
            auto pending = retained->asyncReadHeaders();
            BOOST_REQUIRE(!pending.ready());
            std::weak_ptr<Http2StreamHandle> weak = retained;
            retained.reset();
            BOOST_CHECK(weak.expired());
            BOOST_CHECK_EXCEPTION(static_cast<void>(co_await pending), boost::system::system_error,
                                  aborted);
        }
        const auto stats = http2PoolStats(*fixture->pool_);
        BOOST_CHECK_EQUAL(stats.retries_, 0U);
        BOOST_CHECK_EQUAL(stats.fresh_ + stats.reused_, 0U);
        BOOST_CHECK_EQUAL(stats.created_, target != "beforeWait" ? 0U : 1U);
        if (target != "beforeWait")
        {
            BOOST_CHECK_EQUAL(fixture->server_.h2_requests_.load(), 0U);
        }
    }
#endif
} // namespace

#ifdef ARIA2_NEXT_HTTP2_CANCEL_TEST_HOOKS
BOOST_AUTO_TEST_CASE(http2CancelBeforeHandshake)
{
    boost::cobalt::run(runHeaderCase([](HeaderFixture* fixture)
                                     { return cancelBoundary(fixture, "beforeHandshake"); }));
}

BOOST_AUTO_TEST_CASE(http2CancelAfterConnect)
{
    boost::cobalt::run(runHeaderCase([](HeaderFixture* fixture)
                                     { return cancelBoundary(fixture, "afterConnect"); }));
}

BOOST_AUTO_TEST_CASE(http2CancelBeforeHeaderWait)
{
    boost::cobalt::run(runHeaderCase([](HeaderFixture* fixture)
                                     { return cancelBoundary(fixture, "beforeWait"); }));
}

BOOST_AUTO_TEST_CASE(http2HeaderStateLifetime)
{
    boost::cobalt::run(runHeaderCase([](HeaderFixture* fixture)
                                     { return cancelBoundary(fixture, "beforeWait", true); }));
}
#endif

BOOST_AUTO_TEST_CASE(http2CancelDuringHeaderWait)
{
    boost::cobalt::run(runHeaderCase(
        [](HeaderFixture* fixture) -> boost::cobalt::task<void>
        {
            auto client = fixture->client();
            std::vector<HttpRangeStream> keep;
            keep.push_back(
                co_await client.asyncOpenRange(fixture->base_ + "/slow-hold", 0, std::nullopt));
            auto victim = client.asyncOpenRange(fixture->base_ + "/hold-headers", 0, std::nullopt);
            co_await fixture->waitForRequest();
            for (int i = 0; i < 2; ++i)
            {
                keep.push_back(
                    co_await client.asyncOpenRange(fixture->base_ + "/slow-hold", 0, std::nullopt));
            }
            BOOST_CHECK_EQUAL(http2PoolStats(*fixture->pool_).active_streams_, 4U);
            victim.cancel();
            BOOST_CHECK_EXCEPTION(static_cast<void>(co_await victim), boost::system::system_error,
                                  aborted);
            BOOST_CHECK_EQUAL(http2PoolStats(*fixture->pool_).active_streams_, 3U);
            BOOST_REQUIRE_EQUAL(
                (co_await client.asyncProbe(fixture->base_ + "/release")).status_code_, 200U);
            const auto expected = computeSha256Hex(fixture->server_.payload_);
            constexpr std::size_t kReadSize = 4096;
            std::array<std::byte, kReadSize> buffer{};
            for (auto& stream : keep)
            {
                auto digest = DigestEngine::create("sha-256");
                BOOST_REQUIRE(digest.has_value());
                while (const auto size = co_await stream.asyncReadChunk(buffer))
                {
                    digest->update(std::span(buffer).first(size));
                }
                BOOST_CHECK_EQUAL(digest->finalizeHex(), expected);
                stream.close();
            }
            BOOST_CHECK_EQUAL(
                (co_await client.asyncProbe(fixture->base_ + "/file.bin")).status_code_, 206U);
            BOOST_CHECK_EQUAL(fixture->server_.accepted_conns_.load(), 1U);
            BOOST_CHECK_EQUAL(http2PoolStats(*fixture->pool_).retries_, 0U);
        }));
}

BOOST_AUTO_TEST_CASE(http2CancelDoesNotRetry)
{
    boost::cobalt::run(runHeaderCase(
        [](HeaderFixture* fixture) -> boost::cobalt::task<void>
        {
            auto client = fixture->client(0);
            static_cast<void>(co_await client.asyncProbe(fixture->base_ + "/file.bin"));
            auto request = client.asyncProbe(fixture->base_ + "/hold-headers");
            co_await fixture->waitForRequest();
            request.cancel();
            BOOST_CHECK_EXCEPTION(static_cast<void>(co_await request), boost::system::system_error,
                                  aborted);
            const auto stats = http2PoolStats(*fixture->pool_);
            BOOST_CHECK_EQUAL(stats.retries_ + stats.reused_, 0U);
            BOOST_CHECK_EQUAL(fixture->server_.h2_requests_.load(), 2U);
            BOOST_CHECK_EQUAL(fixture->server_.accepted_conns_.load(), 1U);
        }));
}

BOOST_AUTO_TEST_CASE(http2CancelAndTimeoutRace)
{
    boost::cobalt::run(runHeaderCase(
        [](HeaderFixture* fixture) -> boost::cobalt::task<void>
        {
            auto client = fixture->client(1);
            static_cast<void>(co_await client.asyncProbe(fixture->base_ + "/file.bin"));
            auto request = client.asyncProbe(fixture->base_ + "/hold-headers");
            constexpr auto kCancelAfter = 950ms;
            boost::asio::steady_timer near_deadline(boost::cobalt::this_thread::get_executor(),
                                                    kCancelAfter);
            co_await fixture->waitForRequest();
            co_await near_deadline.async_wait(boost::cobalt::use_op);
            request.cancel();
            BOOST_CHECK_EXCEPTION(static_cast<void>(co_await request), boost::system::system_error,
                                  aborted);
            BOOST_CHECK_EXCEPTION(
                static_cast<void>(co_await client.asyncProbe(fixture->base_ + "/hold-headers")),
                boost::system::system_error, [](const boost::system::system_error& error)
                { return error.code() == boost::asio::error::timed_out; });
            BOOST_CHECK_EQUAL(http2PoolStats(*fixture->pool_).retries_, 0U);
        }));
}

BOOST_AUTO_TEST_CASE(http2PeerEarlyClose)
{
    boost::cobalt::run(runHeaderCase(
        [](HeaderFixture* fixture) -> boost::cobalt::task<void>
        {
            auto client = fixture->client();
            BOOST_CHECK_EXCEPTION(
                static_cast<void>(co_await client.asyncProbe(fixture->base_ + "/early-close")),
                std::runtime_error,
                [](const std::runtime_error& error)
                {
                    return std::string_view(error.what())
                        .starts_with("HTTP/2 stream closed before");
                });
            BOOST_CHECK_EXCEPTION(
                static_cast<void>(co_await client.asyncProbe(fixture->base_ + "/reset")),
                std::runtime_error, [](const std::runtime_error& error)
                { return std::string_view(error.what()).starts_with("HTTP/2 stream reset:"); });
            BOOST_CHECK_EQUAL(http2PoolStats(*fixture->pool_).retries_, 1U);
            BOOST_CHECK_EQUAL(fixture->server_.h2_requests_.load(), 3U);
        }));
}
