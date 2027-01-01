#define BOOST_TEST_MODULE Aria2NextHttp3Tests
#include "checksum/DigestEngine.hpp"
#include "core/BlockingPool.hpp"
#include "core/ExitCode.hpp"
#include "core/RateLimiter.hpp"
#include "net/DnsResolver.hpp"
#include "net/TlsContextFactory.hpp"
#include "protocol/http/AltSvcCache.hpp"
#include "protocol/http/ContentDecoder.hpp"
#include "protocol/http/CookieStore.hpp"
#include "protocol/http/Http3Session.hpp"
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
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/stream.hpp>
#include <boost/asio/ssl/stream_base.hpp>
#include <boost/beast/core/flat_buffer.hpp>
#include <boost/beast/http/field.hpp>
#include <boost/beast/http/message.hpp>
#include <boost/beast/http/read.hpp>
#include <boost/beast/http/string_body.hpp>
#include <boost/beast/http/write.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/spawn.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/scope/scope_exit.hpp>
#include <boost/test/unit_test.hpp>

#ifndef NGHTTP3_NO_SSIZE_T
    #define NGHTTP3_NO_SSIZE_T
#endif
#include <nghttp3/nghttp3.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/quic.h>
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

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
#endif

namespace
{
    using aria2_next::checksum::DigestEngine;
    using aria2_next::core::BlockingPool;
    using aria2_next::net::ClientTlsContext;
    using aria2_next::net::DnsResolver;
    using aria2_next::net::TlsContextOptions;
    using aria2_next::protocol::http::ContentDecoder;
    using aria2_next::protocol::http::ContentEncoding;
    using aria2_next::protocol::http::CookieStore;
    using aria2_next::protocol::http::createHttpConnectionPool;
    using aria2_next::protocol::http::Http3Session;
    using aria2_next::protocol::http::HttpClient;
    using aria2_next::protocol::http::HttpClientConfig;
    using aria2_next::protocol::http::parseAltSvcH3;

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

    auto makeSelfSignedCert(SSL_CTX* ctx) -> void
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
        BOOST_REQUIRE_EQUAL(SSL_CTX_use_certificate(ctx, x509), 1);
        BOOST_REQUIRE_EQUAL(SSL_CTX_use_PrivateKey(ctx, pkey), 1);
        X509_free(x509);
        EVP_PKEY_free(pkey);
    }

    auto makeNv(std::string_view k, std::string_view v) noexcept -> nghttp3_nv
    {
        return nghttp3_nv{
            const_cast<std::uint8_t*>(reinterpret_cast<const std::uint8_t*>(k.data())),
            const_cast<std::uint8_t*>(reinterpret_cast<const std::uint8_t*>(v.data())),
            k.size(),
            v.size(),
            NGHTTP3_NV_FLAG_NONE,
        };
    }

    auto nowNs() noexcept -> nghttp3_tstamp
    {
        const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch());
        return static_cast<nghttp3_tstamp>(std::max<std::int64_t>(0, ns.count()));
    }

    struct EmbeddedH3Server
    {
            std::string payload_;
            std::string br_payload_;
            std::string zstd_payload_;
            std::string gz_br_payload_;
            std::atomic<bool> stop_{false};
            std::atomic<std::size_t> accepted_conns_{0U};
            std::atomic<std::size_t> h3_requests_{0U};
            std::uint16_t port_ = 0U;
            std::thread thread_;

            explicit EmbeddedH3Server(std::string payload) : payload_(std::move(payload))
            {
#ifdef ARIA2_NEXT_HAVE_BROTLI_ENC
                br_payload_ = brCompress(payload_);
                gz_br_payload_ = brCompress(gzipCompress(payload_));
#endif
#ifdef ARIA2_NEXT_HAVE_ZSTD
                zstd_payload_ = zstdCompress(payload_);
#endif
                SOCKET fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
                BOOST_REQUIRE(fd != INVALID_SOCKET);
                sockaddr_in addr{};
                addr.sin_family = AF_INET;
                addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                addr.sin_port = 0;
                BOOST_REQUIRE_EQUAL(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)),
                                    0);
                int alen = sizeof(addr);
                BOOST_REQUIRE_EQUAL(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &alen),
                                    0);
                port_ = ntohs(addr.sin_port);
                u_long nb = 1;
                ::ioctlsocket(fd, FIONBIO, &nb);

                SSL_CTX* ctx = ::SSL_CTX_new(::OSSL_QUIC_server_method());
                BOOST_REQUIRE(ctx != nullptr);
                makeSelfSignedCert(ctx);
                SSL_CTX_set_alpn_select_cb(
                    ctx,
                    [](SSL*, const unsigned char** out, unsigned char* outlen,
                       const unsigned char* in, unsigned int inlen, void*) -> int
                    {
                        static constexpr unsigned char kH3[] = {2, 'h', '3'};
                        unsigned char* chosen = nullptr;
                        unsigned char chosen_len = 0U;
                        if (SSL_select_next_proto(&chosen, &chosen_len, kH3, sizeof(kH3), in,
                                                  inlen) == OPENSSL_NPN_NEGOTIATED)
                        {
                            *out = chosen;
                            *outlen = chosen_len;
                            return SSL_TLSEXT_ERR_OK;
                        }
                        return SSL_TLSEXT_ERR_NOACK;
                    },
                    nullptr);

                thread_ = std::thread([this, ctx, fd]() { runServer(ctx, fd); });
            }

            ~EmbeddedH3Server()
            {
                stop_.store(true, std::memory_order_relaxed);
                if (thread_.joinable())
                {
                    thread_.join();
                }
            }

            struct ReqState
            {
                    std::string method_;
                    std::string path_;
                    std::string range_;
            };

            struct BodyState
            {
                    std::string data_;
                    std::size_t off_ = 0U;
                    bool hold_ = false;
                    bool released_ = false;
                    std::size_t hold_at_ = 16384U;
            };

            auto runServer(SSL_CTX* ctx, SOCKET fd) -> void
            {
                SSL* listener = ::SSL_new_listener(ctx, 0U);
                if (!listener)
                {
                    ::closesocket(fd);
                    ::SSL_CTX_free(ctx);
                    return;
                }
                if (::SSL_set_fd(listener, static_cast<int>(fd)) != 1 ||
                    ::SSL_listen(listener) != 1 || ::SSL_set_blocking_mode(listener, 0) != 1)
                {
                    ::SSL_free(listener);
                    ::closesocket(fd);
                    ::SSL_CTX_free(ctx);
                    return;
                }

                struct ConnCtx
                {
                        EmbeddedH3Server* srv_;
                        SSL* conn_ = nullptr;
                        nghttp3_conn* h3_ = nullptr;
                        std::unordered_map<std::int64_t, SSL*> uni_send_;
                        std::unordered_map<std::int64_t, SSL*> uni_recv_;
                        std::unordered_map<std::int64_t, SSL*> bidi_;
                        std::unordered_map<std::int64_t, ReqState> reqs_;
                        std::unordered_map<std::int64_t, std::unique_ptr<BodyState>> bodies_;
                };

                std::vector<std::unique_ptr<ConnCtx>> conns;
                std::vector<std::uint8_t> buf(65536U);

                while (!stop_.load(std::memory_order_relaxed))
                {
                    ::SSL_handle_events(listener);
                    if (SSL* c = ::SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK))
                    {
                        accepted_conns_.fetch_add(1U, std::memory_order_relaxed);
                        ::SSL_set_blocking_mode(c, 0);
                        ::SSL_set_default_stream_mode(c, SSL_DEFAULT_STREAM_MODE_NONE);
                        ::SSL_set_incoming_stream_policy(c, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0U);
                        auto cc = std::make_unique<ConnCtx>();
                        cc->srv_ = this;
                        cc->conn_ = c;
                        conns.push_back(std::move(cc));
                    }

                    for (auto& cc : conns)
                    {
                        ::SSL_handle_events(cc->conn_);
                        if (!cc->h3_ && ::SSL_is_init_finished(cc->conn_) == 1)
                        {
                            nghttp3_callbacks cbs{};
                            cbs.recv_header = [](nghttp3_conn*, std::int64_t sid, std::int32_t,
                                                 nghttp3_rcbuf* name, nghttp3_rcbuf* value,
                                                 std::uint8_t, void* ud, void*) -> int
                            {
                                auto* cctx = static_cast<ConnCtx*>(ud);
                                auto nb = nghttp3_rcbuf_get_buf(name);
                                auto vb = nghttp3_rcbuf_get_buf(value);
                                std::string_view k(reinterpret_cast<const char*>(nb.base), nb.len);
                                std::string_view v(reinterpret_cast<const char*>(vb.base), vb.len);
                                auto& r = cctx->reqs_[sid];
                                if (k == ":method")
                                    r.method_ = std::string(v);
                                else if (k == ":path")
                                    r.path_ = std::string(v);
                                else if (k == "range")
                                    r.range_ = std::string(v);
                                return 0;
                            };
                            cbs.end_headers = [](nghttp3_conn* h3, std::int64_t sid, int, void* ud,
                                                 void*) -> int
                            {
                                auto* cctx = static_cast<ConnCtx*>(ud);
                                auto req = cctx->reqs_[sid];
                                cctx->reqs_.erase(sid);
                                cctx->srv_->h3_requests_.fetch_add(1U, std::memory_order_relaxed);
                                if (req.path_ == "/rst")
                                {
                                    if (auto it = cctx->bidi_.find(sid); it != cctx->bidi_.end())
                                    {
                                        SSL_STREAM_RESET_ARGS args{0x010CU};
                                        static_cast<void>(
                                            ::SSL_stream_reset(it->second, &args, sizeof(args)));
                                    }
                                    return 0;
                                }
                                if (req.path_ == "/release")
                                {
                                    for (auto& [held_sid, bs] : cctx->bodies_)
                                    {
                                        if (bs->hold_ && !bs->released_)
                                        {
                                            bs->released_ = true;
                                            nghttp3_conn_resume_stream(h3, held_sid);
                                        }
                                    }
                                    std::string ok = "ok";
                                    std::string len_s = std::to_string(ok.size());
                                    std::vector<nghttp3_nv> nva{
                                        makeNv(":status", "200"),
                                        makeNv("content-length", len_s),
                                    };
                                    auto bs = std::make_unique<BodyState>();
                                    bs->data_ = std::move(ok);
                                    nghttp3_data_reader dr{};
                                    dr.read_data = [](nghttp3_conn*, std::int64_t, nghttp3_vec* vec,
                                                      std::size_t, std::uint32_t* pflags, void*,
                                                      void* sud) -> nghttp3_ssize
                                    {
                                        auto* b = static_cast<BodyState*>(sud);
                                        vec[0].base = const_cast<std::uint8_t*>(
                                            reinterpret_cast<const std::uint8_t*>(b->data_.data()));
                                        vec[0].len = b->data_.size();
                                        b->off_ = b->data_.size();
                                        *pflags |= NGHTTP3_DATA_FLAG_EOF;
                                        return 1;
                                    };
                                    cctx->bodies_[sid] = std::move(bs);
                                    nghttp3_conn_set_stream_user_data(h3, sid,
                                                                      cctx->bodies_[sid].get());
                                    nghttp3_conn_submit_response(h3, sid, nva.data(), nva.size(),
                                                                 &dr);
                                    return 0;
                                }
                                if (req.path_ == "/goaway")
                                {
                                    for (auto& [held_sid, bs] : cctx->bodies_)
                                    {
                                        if (bs->hold_ && !bs->released_)
                                        {
                                            bs->released_ = true;
                                            nghttp3_conn_resume_stream(h3, held_sid);
                                        }
                                    }
                                    static_cast<void>(nghttp3_conn_shutdown(h3));
                                    std::string ok = "ok";
                                    std::string len_s = std::to_string(ok.size());
                                    std::vector<nghttp3_nv> nva{
                                        makeNv(":status", "200"),
                                        makeNv("content-length", len_s),
                                    };
                                    auto bs = std::make_unique<BodyState>();
                                    bs->data_ = std::move(ok);
                                    nghttp3_data_reader dr{};
                                    dr.read_data = [](nghttp3_conn*, std::int64_t, nghttp3_vec* vec,
                                                      std::size_t, std::uint32_t* pflags, void*,
                                                      void* sud) -> nghttp3_ssize
                                    {
                                        auto* b = static_cast<BodyState*>(sud);
                                        vec[0].base = const_cast<std::uint8_t*>(
                                            reinterpret_cast<const std::uint8_t*>(b->data_.data()));
                                        vec[0].len = b->data_.size();
                                        b->off_ = b->data_.size();
                                        *pflags |= NGHTTP3_DATA_FLAG_EOF;
                                        return 1;
                                    };
                                    cctx->bodies_[sid] = std::move(bs);
                                    nghttp3_conn_set_stream_user_data(h3, sid,
                                                                      cctx->bodies_[sid].get());
                                    nghttp3_conn_submit_response(h3, sid, nva.data(), nva.size(),
                                                                 &dr);
                                    return 0;
                                }
                                std::string body;
                                std::string ce;
                                std::string status = "200";
                                std::string cr;
                                bool hold = false;
                                if (req.path_ == "/slow-hold")
                                {
                                    body = cctx->srv_->payload_;
                                    hold = true;
                                }
                                else if (req.path_ == "/br")
                                {
                                    body = cctx->srv_->br_payload_;
                                    ce = "br";
                                }
                                else if (req.path_ == "/zstd")
                                {
                                    body = cctx->srv_->zstd_payload_;
                                    ce = "zstd";
                                }
                                else if (req.path_ == "/gz-br")
                                {
                                    body = cctx->srv_->gz_br_payload_;
                                    ce = "gzip, br";
                                }
                                else if (!req.range_.empty() && req.range_.starts_with("bytes="))
                                {
                                    const auto spec = req.range_.substr(6);
                                    const auto dash = spec.find('-');
                                    const std::size_t start = std::stoull(spec.substr(0, dash));
                                    const std::size_t end =
                                        (dash + 1 < spec.size())
                                            ? std::stoull(spec.substr(dash + 1))
                                            : (cctx->srv_->payload_.size() - 1U);
                                    body = cctx->srv_->payload_.substr(start, end - start + 1U);
                                    status = "206";
                                    cr = "bytes " + std::to_string(start) + "-" +
                                         std::to_string(end) + "/" +
                                         std::to_string(cctx->srv_->payload_.size());
                                }
                                else
                                {
                                    body = cctx->srv_->payload_;
                                }
                                std::string len_s = std::to_string(body.size());
                                std::vector<nghttp3_nv> nva;
                                nva.push_back(makeNv(":status", status));
                                nva.push_back(makeNv("accept-ranges", "bytes"));
                                nva.push_back(makeNv("content-length", len_s));
                                if (!ce.empty())
                                    nva.push_back(makeNv("content-encoding", ce));
                                if (!cr.empty())
                                    nva.push_back(makeNv("content-range", cr));
                                if (req.method_ == "HEAD" || body.empty())
                                {
                                    nghttp3_conn_submit_response(h3, sid, nva.data(), nva.size(),
                                                                 nullptr);
                                    return 0;
                                }
                                auto bs = std::make_unique<BodyState>();
                                bs->data_ = std::move(body);
                                bs->hold_ = hold;
                                nghttp3_data_reader dr{};
                                dr.read_data = [](nghttp3_conn*, std::int64_t, nghttp3_vec* vec,
                                                  std::size_t, std::uint32_t* pflags, void* ud2,
                                                  void* sud) -> nghttp3_ssize
                                {
                                    static_cast<void>(ud2);
                                    auto* b = static_cast<BodyState*>(sud);
                                    const std::size_t rem = b->data_.size() - b->off_;
                                    if (rem == 0U)
                                    {
                                        *pflags |= NGHTTP3_DATA_FLAG_EOF;
                                        return 0;
                                    }
                                    if (b->hold_ && !b->released_ && b->off_ >= b->hold_at_)
                                    {
                                        return NGHTTP3_ERR_WOULDBLOCK;
                                    }
                                    const std::size_t take =
                                        (b->hold_ && !b->released_)
                                            ? std::min(rem, b->hold_at_ - b->off_)
                                            : rem;
                                    vec[0].base = const_cast<std::uint8_t*>(
                                        reinterpret_cast<const std::uint8_t*>(b->data_.data() +
                                                                              b->off_));
                                    vec[0].len = take;
                                    b->off_ += take;
                                    if (b->off_ >= b->data_.size())
                                    {
                                        *pflags |= NGHTTP3_DATA_FLAG_EOF;
                                    }
                                    return 1;
                                };
                                cctx->bodies_[sid] = std::move(bs);
                                nghttp3_conn_set_stream_user_data(h3, sid,
                                                                  cctx->bodies_[sid].get());
                                nghttp3_conn_submit_response(h3, sid, nva.data(), nva.size(), &dr);
                                return 0;
                            };
                            nghttp3_settings st{};
                            nghttp3_settings_default(&st);
                            if (nghttp3_conn_server_new(&cc->h3_, &cbs, &st, nullptr, cc.get()) ==
                                0)
                            {
                                nghttp3_conn_set_max_client_streams_bidi(cc->h3_, 100);
                                auto openUni = [&]() -> std::int64_t
                                {
                                    SSL* s = ::SSL_new_stream(cc->conn_, SSL_STREAM_FLAG_UNI);
                                    const auto id =
                                        static_cast<std::int64_t>(::SSL_get_stream_id(s));
                                    cc->uni_send_[id] = s;
                                    return id;
                                };
                                nghttp3_conn_bind_control_stream(cc->h3_, openUni());
                                const auto qenc = openUni();
                                const auto qdec = openUni();
                                nghttp3_conn_bind_qpack_streams(cc->h3_, qenc, qdec);
                            }
                        }
                        if (!cc->h3_)
                        {
                            continue;
                        }
                        while (SSL* s = ::SSL_accept_stream(cc->conn_, SSL_ACCEPT_STREAM_NO_BLOCK))
                        {
                            const auto id = static_cast<std::int64_t>(::SSL_get_stream_id(s));
                            if (::SSL_get_stream_type(s) == SSL_STREAM_TYPE_BIDI)
                                cc->bidi_[id] = s;
                            else
                                cc->uni_recv_[id] = s;
                        }
                        auto pumpRead = [&](std::unordered_map<std::int64_t, SSL*>& map)
                        {
                            for (auto& [sid, s] : map)
                            {
                                for (int k = 0; k < 4; ++k)
                                {
                                    std::size_t got = 0U;
                                    const int rc = ::SSL_read_ex(s, buf.data(), buf.size(), &got);
                                    if (rc == 1 && got > 0U)
                                    {
                                        nghttp3_conn_read_stream2(cc->h3_, sid, buf.data(), got, 0,
                                                                  nowNs());
                                        continue;
                                    }
                                    if (::SSL_get_stream_read_state(s) == SSL_STREAM_STATE_FINISHED)
                                    {
                                        nghttp3_conn_read_stream2(cc->h3_, sid, nullptr, 0U, 1,
                                                                  nowNs());
                                    }
                                    else if (::SSL_get_stream_read_state(s) ==
                                             SSL_STREAM_STATE_RESET_REMOTE)
                                    {
                                        nghttp3_conn_shutdown_stream_read(cc->h3_, sid);
                                        nghttp3_conn_close_stream(cc->h3_, sid, 0x010CU);
                                        cc->bodies_.erase(sid);
                                    }
                                    break;
                                }
                            }
                        };
                        pumpRead(cc->uni_recv_);
                        pumpRead(cc->bidi_);

                        for (int g = 0; g < 64; ++g)
                        {
                            std::array<nghttp3_vec, 16> vecs{};
                            std::int64_t sid = -1;
                            int fin = 0;
                            const auto cnt = nghttp3_conn_writev_stream(cc->h3_, &sid, &fin,
                                                                        vecs.data(), vecs.size());
                            if (cnt < 0 || (sid == -1 && cnt == 0))
                                break;
                            SSL* s = nullptr;
                            if (auto it = cc->uni_send_.find(sid); it != cc->uni_send_.end())
                                s = it->second;
                            else if (auto it2 = cc->bidi_.find(sid); it2 != cc->bidi_.end())
                                s = it2->second;
                            if (!s)
                                break;
                            std::size_t total = 0U;
                            bool blocked = false;
                            bool stream_reset = false;
                            for (nghttp3_ssize i = 0; i < cnt; ++i)
                            {
                                if (vecs[static_cast<std::size_t>(i)].len == 0U)
                                    continue;
                                std::size_t w = 0U;
                                const int rc =
                                    ::SSL_write_ex(s, vecs[static_cast<std::size_t>(i)].base,
                                                   vecs[static_cast<std::size_t>(i)].len, &w);
                                if (rc == 1 && w > 0U)
                                {
                                    total += w;
                                    if (w < vecs[static_cast<std::size_t>(i)].len)
                                    {
                                        blocked = true;
                                        break;
                                    }
                                }
                                else
                                {
                                    const int ws = ::SSL_get_stream_write_state(s);
                                    if (ws == SSL_STREAM_STATE_RESET_REMOTE ||
                                        ws == SSL_STREAM_STATE_RESET_LOCAL ||
                                        ws == SSL_STREAM_STATE_CONN_CLOSED)
                                    {
                                        nghttp3_conn_shutdown_stream_write(cc->h3_, sid);
                                        nghttp3_conn_close_stream(cc->h3_, sid, 0x010CU);
                                        cc->bodies_.erase(sid);
                                        stream_reset = true;
                                        break;
                                    }
                                    blocked = true;
                                    break;
                                }
                            }
                            if (stream_reset)
                                continue;
                            if (total > 0U)
                            {
                                nghttp3_conn_add_write_offset(cc->h3_, sid, total);
                                nghttp3_conn_add_ack_offset(cc->h3_, sid, total);
                            }
                            if (fin != 0 && !blocked)
                            {
                                static_cast<void>(::SSL_stream_conclude(s, 0U));
                                nghttp3_conn_add_write_offset(cc->h3_, sid, 0U);
                            }
                            if (blocked)
                                break;
                        }
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }

                for (auto& cc : conns)
                {
                    if (cc->h3_)
                        nghttp3_conn_del(cc->h3_);
                    for (auto& [_, s] : cc->uni_send_)
                        ::SSL_free(s);
                    for (auto& [_, s] : cc->uni_recv_)
                        ::SSL_free(s);
                    for (auto& [_, s] : cc->bidi_)
                        ::SSL_free(s);
                    if (cc->conn_)
                        ::SSL_free(cc->conn_);
                }
                ::SSL_free(listener);
                ::closesocket(fd);
                ::SSL_CTX_free(ctx);
            }
    };
} // namespace

BOOST_AUTO_TEST_CASE(altSvcParsingTest)
{
    const auto h1 = parseAltSvcH3("h3=\":443\"; ma=86400", 443U);
    BOOST_REQUIRE(h1.has_value());
    BOOST_CHECK(!h1->clear_);
    BOOST_CHECK_EQUAL(h1->port_, 443U);
    BOOST_CHECK_EQUAL(h1->max_age_sec_, 86400U);

    const auto h2 = parseAltSvcH3("h3-29=\":443\", h3=\":8443\"; ma=120", 443U);
    BOOST_REQUIRE(h2.has_value());
    BOOST_CHECK_EQUAL(h2->port_, 8443U);
    BOOST_CHECK_EQUAL(h2->max_age_sec_, 120U);

    const auto clr = parseAltSvcH3("clear", 443U);
    BOOST_REQUIRE(clr.has_value());
    BOOST_CHECK(clr->clear_);

    const auto zero_ma = parseAltSvcH3("h3=\":443\"; ma=0", 443U);
    BOOST_REQUIRE(zero_ma.has_value());
    BOOST_CHECK(zero_ma->clear_);

    // Reject cross-origin host hijack.
    BOOST_CHECK(!parseAltSvcH3("h3=\"evil.example:443\"; ma=600", 443U).has_value());

    // Match ma= only on parameter boundaries and case-insensitively.
    const auto xma_only = parseAltSvcH3("h3=\":443\"; xma=0", 443U);
    BOOST_REQUIRE(xma_only.has_value());
    BOOST_CHECK(!xma_only->clear_);
    BOOST_CHECK_EQUAL(xma_only->max_age_sec_, 86400U);

    const auto xma_then_ma = parseAltSvcH3("h3=\":443\"; xma=0; ma=120", 443U);
    BOOST_REQUIRE(xma_then_ma.has_value());
    BOOST_CHECK(!xma_then_ma->clear_);
    BOOST_CHECK_EQUAL(xma_then_ma->max_age_sec_, 120U);

    const auto upper_ma = parseAltSvcH3("h3=\":443\"; persist=1; MA= 300", 443U);
    BOOST_REQUIRE(upper_ma.has_value());
    BOOST_CHECK(!upper_ma->clear_);
    BOOST_CHECK_EQUAL(upper_ma->max_age_sec_, 300U);
}

BOOST_AUTO_TEST_CASE(http3OpenSslQuicMultiplexAndEncodingTest)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        std::string payload;
        payload.reserve(256U * 1024U);
        for (std::size_t i = 0U; i < 4096U; ++i)
        {
            payload += "aria2-next HTTP/3 OpenSSL QUIC + nghttp3 line #" + std::to_string(i) +
                       " 0123456789abcdef\n";
        }
        const std::string expected_sha = computeSha256Hex(payload);

        EmbeddedH3Server h3_srv(payload);
        const boost::asio::ip::udp::endpoint peer(boost::asio::ip::make_address_v4("127.0.0.1"),
                                                  h3_srv.port_);
        TlsContextOptions tls_opts{.check_certificate_ = false};
        BlockingPool tls_workers(2U);
        ClientTlsContext factory(tls_workers, tls_opts);
        auto h3_tls = co_await factory.asyncGetHttp3(tls_opts);
        auto session = co_await Http3Session::connect(boost::cobalt::this_thread::get_executor(),
                                                      peer, "127.0.0.1", h3_tls, 5U);
        BOOST_REQUIRE(session && session->isAlive());

        const std::string authority = "127.0.0.1:" + std::to_string(h3_srv.port_);
        auto readStream = [](auto& st) -> boost::cobalt::promise<std::string>
        {
            std::string out;
            std::vector<std::byte> buf(16384U);
            for (;;)
            {
                const std::size_t n = co_await st.asyncReadData(buf);
                if (n == 0U)
                    break;
                out.append(reinterpret_cast<const char*>(buf.data()), n);
            }
            co_return out;
        };

        // 1. 4 concurrent Range streams multiplexed over 1 single QUIC connection.
        const std::size_t part = payload.size() / 4U;
        auto mkRange = [](std::size_t a,
                          std::size_t b) -> std::vector<std::pair<std::string, std::string>>
        {
            return {
                {"range", "bytes=" + std::to_string(a) + "-" + std::to_string(b)}
            };
        };
        const auto r0 = mkRange(0U, part - 1U);
        const auto r1 = mkRange(part, 2U * part - 1U);
        const auto r2 = mkRange(2U * part, 3U * part - 1U);
        const auto r3 = mkRange(3U * part, payload.size() - 1U);
        auto s0 = session->openStream("GET", authority, "/f", r0);
        auto s1 = session->openStream("GET", authority, "/f", r1);
        auto s2 = session->openStream("GET", authority, "/f", r2);
        auto s3 = session->openStream("GET", authority, "/f", r3);

        BOOST_CHECK_EQUAL((co_await s0->asyncReadHeaders()).status_code_, 206U);
        BOOST_CHECK_EQUAL((co_await s1->asyncReadHeaders()).status_code_, 206U);
        BOOST_CHECK_EQUAL((co_await s2->asyncReadHeaders()).status_code_, 206U);
        BOOST_CHECK_EQUAL((co_await s3->asyncReadHeaders()).status_code_, 206U);

        const std::string combined = (co_await readStream(*s0)) + (co_await readStream(*s1)) +
                                     (co_await readStream(*s2)) + (co_await readStream(*s3));
        BOOST_CHECK_EQUAL(combined.size(), payload.size());
        BOOST_CHECK_EQUAL(computeSha256Hex(combined), expected_sha);
        BOOST_CHECK_EQUAL(h3_srv.accepted_conns_.load(), 1U);

        // 2. Content-Encoding (br, zstd, stacked gzip, br) over HTTP/3.
        auto checkDecoded = [&](std::string_view path,
                                std::string_view ce_hdr) -> boost::cobalt::task<void>
        {
            auto st = session->openStream("GET", authority, path, {});
            const auto hdrs = co_await st->asyncReadHeaders();
            BOOST_REQUIRE_EQUAL(hdrs.status_code_, 200U);
            const std::string raw = co_await readStream(*st);
            const auto list = aria2_next::protocol::http::parseContentEncodingList(ce_hdr);
            ContentDecoder dec(list);
            std::string decoded;
            std::vector<std::byte> out(16384U);
            std::size_t off = 0U;
            while (off < raw.size() || dec.hasPendingOutput())
            {
                const auto res = dec.feedTo(
                    std::as_bytes(std::span<const char>(raw.data() + off, raw.size() - off)), out);
                off += res.consumed_;
                decoded.append(reinterpret_cast<const char*>(out.data()), res.produced_);
                if (res.consumed_ == 0U && res.produced_ == 0U && !dec.hasPendingOutput())
                    break;
            }
            BOOST_CHECK(dec.complete());
            BOOST_CHECK_EQUAL(computeSha256Hex(decoded), expected_sha);
        };
#ifdef ARIA2_NEXT_HAVE_BROTLI_ENC
        co_await checkDecoded("/br", "br");
        co_await checkDecoded("/gz-br", "gzip, br");
#endif
#ifdef ARIA2_NEXT_HAVE_ZSTD
        co_await checkDecoded("/zstd", "zstd");
#endif
        // 3. Alt-Svc upgrade end-to-end via HttpClient (HTTP/1.1 advertises h3, 2nd req uses H3).
        using tcp = boost::asio::ip::tcp;
        using ssl_sock = boost::asio::ssl::stream<tcp::socket>;
        boost::asio::ssl::context h1_ctx(boost::asio::ssl::context::tls_server);
        makeSelfSignedCert(h1_ctx.native_handle());
        tcp::acceptor acc(boost::cobalt::this_thread::get_executor(),
                          tcp::endpoint(boost::asio::ip::make_address_v4("127.0.0.1"), 0U));
        const std::uint16_t h1_port = acc.local_endpoint().port();
        std::atomic<bool> stop_h1{false};
        const std::string alt_svc = "h3=\":" + std::to_string(h3_srv.port_) + "\"; ma=60";

        auto serveH1 = [&]() -> boost::cobalt::task<void>
        {
            while (!stop_h1.load(std::memory_order_relaxed))
            {
                tcp::socket ts(boost::cobalt::this_thread::get_executor());
                try
                {
                    co_await acc.async_accept(ts, boost::cobalt::use_op);
                }
                catch (...)
                {
                    break;
                }
                ssl_sock ss(std::move(ts), h1_ctx);
                try
                {
                    co_await ss.async_handshake(boost::asio::ssl::stream_base::server,
                                                boost::cobalt::use_op);
                    boost::beast::flat_buffer buf;
                    boost::beast::http::request<boost::beast::http::string_body> req;
                    co_await boost::beast::http::async_read(ss, buf, req, boost::cobalt::use_op);
                    boost::beast::http::response<boost::beast::http::string_body> res;
                    res.version(11);
                    res.keep_alive(false);
                    res.result(boost::beast::http::status::ok);
                    res.set(boost::beast::http::field::alt_svc, alt_svc);
                    res.set(boost::beast::http::field::content_length,
                            std::to_string(payload.size()));
                    if (req.method() != boost::beast::http::verb::head)
                    {
                        res.body() = payload;
                    }
                    co_await boost::beast::http::async_write(ss, res, boost::cobalt::use_op);
                }
                catch (...)
                {
                }
            }
        };
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), serveH1(),
                             [](std::exception_ptr) noexcept -> void {});

        BlockingPool pool(2U);
        DnsResolver resolver;
        ClientTlsContext tls(pool, {.check_certificate_ = false});
        CookieStore cookies;
        HttpClientConfig cfg;
        cfg.check_certificate_ = false;
        cfg.enable_http3_ = true;
        cfg.enable_http2_ = false;
        cfg.no_proxy_ = "127.0.0.1";
        auto conn_pool = createHttpConnectionPool();
        HttpClient client(resolver, tls, cookies, cfg, conn_pool);
        const std::string h1_url = "https://127.0.0.1:" + std::to_string(h1_port) + "/f";

        // First probe over HTTP/1.1 receives Alt-Svc: h3=":<h3_port>".
        const auto p1 = co_await client.asyncProbe(h1_url);
        BOOST_CHECK_EQUAL(p1.status_code_, 200U);
        // Second request must automatically upgrade to HTTP/3!
        const std::size_t before_h3 = h3_srv.h3_requests_.load();
        auto upgraded = co_await client.asyncOpenRange(h1_url, 0U, std::nullopt);
        BOOST_CHECK_EQUAL(upgraded.statusCode(), 200U);
        std::string got;
        std::vector<std::byte> buf(32768U);
        for (;;)
        {
            const std::size_t n = co_await upgraded.asyncReadChunk(buf);
            if (n == 0U)
                break;
            got.append(reinterpret_cast<const char*>(buf.data()), n);
        }
        BOOST_CHECK_EQUAL(computeSha256Hex(got), expected_sha);
        BOOST_CHECK(h3_srv.h3_requests_.load() > before_h3);

        stop_h1.store(true, std::memory_order_relaxed);
        boost::system::error_code ec;
        acc.close(ec);
        session->close();
    };
    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(http3SessionResumptionCancelAndGoawayTest)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        std::string payload;
        payload.reserve(128U * 1024U);
        for (std::size_t i = 0U; i < 2048U; ++i)
        {
            payload += "aria2-next HTTP/3 resumption cancel GOAWAY line #" + std::to_string(i) +
                       " 0123456789abcdef\n";
        }
        const std::string expected_sha = computeSha256Hex(payload);

        EmbeddedH3Server h3_srv(payload);
        const boost::asio::ip::udp::endpoint peer(boost::asio::ip::make_address_v4("127.0.0.1"),
                                                  h3_srv.port_);
        const std::string authority = "127.0.0.1:" + std::to_string(h3_srv.port_);
        TlsContextOptions tls_opts{.check_certificate_ = false};
        BlockingPool tls_workers(2U);
        ClientTlsContext factory(tls_workers, tls_opts);
        auto h3_tls = co_await factory.asyncGetHttp3(tls_opts);

        auto readAtLeast = [](auto& st,
                              std::size_t min_bytes) -> boost::cobalt::promise<std::string>
        {
            std::string out;
            std::vector<std::byte> buf(16384U);
            while (out.size() < min_bytes)
            {
                const std::size_t n = co_await st.asyncReadData(buf);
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
                const std::size_t n = co_await st.asyncReadData(buf);
                if (n == 0U)
                {
                    break;
                }
                prefix.append(reinterpret_cast<const char*>(buf.data()), n);
            }
            co_return prefix;
        };

        // 1. Cold connection receives TLS 1.3 NewSessionTicket, then verifies RST_STREAM,
        //    multi-stream cancel, single-stream fast path, and graceful GOAWAY.
        auto s1 = co_await Http3Session::connect(boost::cobalt::this_thread::get_executor(), peer,
                                                 "127.0.0.1", h3_tls, 5U);
        BOOST_REQUIRE(s1 && s1->isAlive());
        BOOST_CHECK(!s1->sessionReused());

        {
            auto warmup = s1->openStream("GET", authority, "/f", {});
            BOOST_CHECK_EQUAL((co_await warmup->asyncReadHeaders()).status_code_, 200U);
            BOOST_CHECK_EQUAL(computeSha256Hex(co_await readRest(*warmup, {})), expected_sha);
        }

        // RST_STREAM must throw rather than returning empty EOF.
        {
            auto sr = s1->openStream("GET", authority, "/rst", {});
            bool rst_threw = false;
            try
            {
                static_cast<void>(co_await sr->asyncReadHeaders());
            }
            catch (const std::exception&)
            {
                rst_threw = true;
            }
            BOOST_CHECK(rst_threw);
            BOOST_CHECK(s1->isAlive());
        }

        // Multi-stream cancel: close 2 of 4 in-flight streams; survivors complete intact.
        {
            auto h0 = s1->openStream("GET", authority, "/slow-hold", {});
            auto h1 = s1->openStream("GET", authority, "/slow-hold", {});
            auto h2 = s1->openStream("GET", authority, "/slow-hold", {});
            auto h3 = s1->openStream("GET", authority, "/slow-hold", {});
            BOOST_CHECK_EQUAL((co_await h0->asyncReadHeaders()).status_code_, 200U);
            BOOST_CHECK_EQUAL((co_await h1->asyncReadHeaders()).status_code_, 200U);
            BOOST_CHECK_EQUAL((co_await h2->asyncReadHeaders()).status_code_, 200U);
            BOOST_CHECK_EQUAL((co_await h3->asyncReadHeaders()).status_code_, 200U);
            auto p0 = co_await readAtLeast(*h0, 16384U);
            static_cast<void>(co_await readAtLeast(*h1, 16384U));
            auto p2 = co_await readAtLeast(*h2, 16384U);
            static_cast<void>(co_await readAtLeast(*h3, 16384U));
            h1->close();
            h3->close();

            auto rel = s1->openStream("GET", authority, "/release", {});
            BOOST_CHECK_EQUAL((co_await rel->asyncReadHeaders()).status_code_, 200U);
            BOOST_CHECK_EQUAL(co_await readRest(*rel, {}), "ok");
            BOOST_CHECK_EQUAL(computeSha256Hex(co_await readRest(*h0, std::move(p0))),
                              expected_sha);
            BOOST_CHECK_EQUAL(computeSha256Hex(co_await readRest(*h2, std::move(p2))),
                              expected_sha);
            BOOST_CHECK(s1->isAlive());

            // Single-stream fast path remains healthy after cancellations.
            auto single = s1->openStream("GET", authority, "/f", {});
            BOOST_CHECK_EQUAL((co_await single->asyncReadHeaders()).status_code_, 200U);
            BOOST_CHECK_EQUAL(computeSha256Hex(co_await readRest(*single, {})), expected_sha);
        }

        // Graceful GOAWAY: in-flight stream finishes; session stops accepting new streams.
        {
            auto keep = s1->openStream("GET", authority, "/slow-hold", {});
            BOOST_CHECK_EQUAL((co_await keep->asyncReadHeaders()).status_code_, 200U);
            auto pkeep = co_await readAtLeast(*keep, 16384U);
            auto trig = s1->openStream("GET", authority, "/goaway", {});
            BOOST_CHECK_EQUAL((co_await trig->asyncReadHeaders()).status_code_, 200U);
            BOOST_CHECK_EQUAL(co_await readRest(*trig, {}), "ok");
            BOOST_CHECK_EQUAL(computeSha256Hex(co_await readRest(*keep, std::move(pkeep))),
                              expected_sha);
            BOOST_CHECK(!s1->canAcceptNewStream());
            BOOST_CHECK_THROW(static_cast<void>(s1->openStream("GET", authority, "/f", {})),
                              std::runtime_error);
        }
        s1->close();

        // 2. Second connection to the same endpoint/SNI/TLS options must resume TLS 1.3 session.
        auto s2 = co_await Http3Session::connect(boost::cobalt::this_thread::get_executor(), peer,
                                                 "127.0.0.1", h3_tls, 5U);
        BOOST_REQUIRE(s2 && s2->isAlive());
        BOOST_CHECK(s2->sessionReused());
        auto resumed_st = s2->openStream("GET", authority, "/f", {});
        BOOST_CHECK_EQUAL((co_await resumed_st->asyncReadHeaders()).status_code_, 200U);
        BOOST_CHECK_EQUAL(computeSha256Hex(co_await readRest(*resumed_st, {})), expected_sha);
        s2->close();
    };
    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(http3AltSvcPersistenceTest)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        std::string payload;
        payload.reserve(64U * 1024U);
        for (std::size_t i = 0U; i < 1024U; ++i)
        {
            payload += "aria2-next Alt-Svc persistence test line #" + std::to_string(i) + "\n";
        }
        const std::string expected_sha = computeSha256Hex(payload);

        EmbeddedH3Server h3_srv(payload);
        using tcp = boost::asio::ip::tcp;
        using ssl_sock = boost::asio::ssl::stream<tcp::socket>;
        boost::asio::ssl::context h1_ctx(boost::asio::ssl::context::tls_server);
        makeSelfSignedCert(h1_ctx.native_handle());
        tcp::acceptor acc(boost::cobalt::this_thread::get_executor(),
                          tcp::endpoint(boost::asio::ip::make_address_v4("127.0.0.1"), 0U));
        const std::uint16_t h1_port = acc.local_endpoint().port();
        std::atomic<bool> stop_h1{false};
        std::atomic<bool> send_clear{false};
        std::atomic<std::size_t> h1_requests{0U};
        const std::string alt_svc = "h3=\":" + std::to_string(h3_srv.port_) + "\"; ma=60";

        auto serveH1 = [&]() -> boost::cobalt::task<void>
        {
            while (!stop_h1.load(std::memory_order_relaxed))
            {
                tcp::socket ts(boost::cobalt::this_thread::get_executor());
                try
                {
                    co_await acc.async_accept(ts, boost::cobalt::use_op);
                }
                catch (...)
                {
                    break;
                }
                ssl_sock ss(std::move(ts), h1_ctx);
                try
                {
                    co_await ss.async_handshake(boost::asio::ssl::stream_base::server,
                                                boost::cobalt::use_op);
                    boost::beast::flat_buffer buf;
                    boost::beast::http::request<boost::beast::http::string_body> req;
                    co_await boost::beast::http::async_read(ss, buf, req, boost::cobalt::use_op);
                    h1_requests.fetch_add(1U, std::memory_order_relaxed);
                    boost::beast::http::response<boost::beast::http::string_body> res;
                    res.version(11);
                    res.keep_alive(false);
                    res.result(boost::beast::http::status::ok);
                    res.set(boost::beast::http::field::alt_svc,
                            send_clear.load(std::memory_order_relaxed) ? "clear" : alt_svc);
                    res.set(boost::beast::http::field::content_length,
                            std::to_string(payload.size()));
                    if (req.method() != boost::beast::http::verb::head)
                    {
                        res.body() = payload;
                    }
                    co_await boost::beast::http::async_write(ss, res, boost::cobalt::use_op);
                }
                catch (...)
                {
                }
            }
        };
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), serveH1(),
                             [](std::exception_ptr) noexcept -> void {});

        BlockingPool pool(2U);
        aria2_next::storage::ResumeDatabase db(pool);
        co_await db.asyncOpen(":memory:");
        DnsResolver resolver;
        ClientTlsContext tls(pool, {.check_certificate_ = false});
        CookieStore cookies;
        HttpClientConfig cfg;
        cfg.check_certificate_ = false;
        cfg.enable_http3_ = true;
        cfg.enable_http2_ = false;
        cfg.no_proxy_ = "127.0.0.1";
        const std::string h1_url = "https://127.0.0.1:" + std::to_string(h1_port) + "/f";

        using aria2_next::protocol::http::HttpPoolResources;
        auto savePool = [&](const HttpPoolResources& resources) -> boost::cobalt::promise<void>
        {
            const auto batch = resources.alt_svc_->snapshot(256U);
            std::vector<aria2_next::storage::AltSvcCacheEntry> rows;
            std::vector<std::string> deletes;
            for (const auto& change : batch)
                if (change.port_)
                    rows.push_back({change.origin_, change.port_, change.expires_unix_});
                else
                    deletes.push_back(change.origin_);
            co_await db.asyncSaveAltSvcCache(std::move(rows), std::move(deletes));
            resources.alt_svc_->acknowledge(batch);
        };

        // 1. pool1 discovers Alt-Svc via H1 and persists it to ResumeDatabase.
        {
            auto first = std::make_shared<HttpPoolResources>();
            auto cp1 = createHttpConnectionPool(first);
            HttpClient c1(resolver, tls, cookies, cfg, cp1);
            const auto p1 = co_await c1.asyncProbe(h1_url);
            BOOST_CHECK_EQUAL(p1.status_code_, 200U);
            BOOST_CHECK_EQUAL(h1_requests.load(), 1U);
            co_await savePool(*first);
            aria2_next::protocol::http::clearHttpConnectionPool(*cp1);
        }

        // 2. Fresh pool2 seeded from DB skips H1 discovery completely on its very first request.
        {
            const std::size_t h1_before = h1_requests.load();
            const std::size_t h3_before = h3_srv.h3_requests_.load();
            auto shared = std::make_shared<HttpPoolResources>();
            for (const auto& row : co_await db.asyncLoadAltSvcCache())
                shared->alt_svc_->seed(row.origin_key_, row.h3_port_, row.expires_at_unix_);
            auto cp2 = createHttpConnectionPool(shared);
            HttpClient c2(resolver, tls, cookies, cfg, cp2);
            auto st = co_await c2.asyncOpenRange(h1_url, 0U, std::nullopt);
            BOOST_CHECK_EQUAL(st.statusCode(), 200U);
            std::string got;
            std::vector<std::byte> buf(16384U);
            for (;;)
            {
                const std::size_t n = co_await st.asyncReadChunk(buf);
                if (n == 0U)
                {
                    break;
                }
                got.append(reinterpret_cast<const char*>(buf.data()), n);
            }
            BOOST_CHECK_EQUAL(computeSha256Hex(got), expected_sha);
            BOOST_CHECK_EQUAL(h1_requests.load(), h1_before);
            BOOST_CHECK(h3_srv.h3_requests_.load() > h3_before);

            // Another pool changes ports while the original QUIC connection is still reusable.
            EmbeddedH3Server replacement(payload);
            const auto origin = "127.0.0.1:" + std::to_string(h1_port);
            const auto changed = "h3=\":" + std::to_string(replacement.port_) + "\"; ma=60";
            std::jthread updater([&] { shared->alt_svc_->record(origin, h1_port, changed); });
            updater.join();
            auto next = co_await c2.asyncOpenRange(h1_url, 0U, std::nullopt);
            BOOST_CHECK_EQUAL(next.statusCode(), 200U);
            BOOST_CHECK_EQUAL(replacement.h3_requests_.load(), 1U);
            // Clear from H1 on a different pool. Neither pool may resurrect an old route.
            send_clear.store(true, std::memory_order_relaxed);
            auto cp_clr = createHttpConnectionPool(shared);
            auto direct = cfg;
            direct.enable_http3_ = false;
            HttpClient c_clr(resolver, tls, cookies, direct, cp_clr);
            const auto p_clr = co_await c_clr.asyncProbe(h1_url);
            BOOST_CHECK_EQUAL(p_clr.status_code_, 200U);
            aria2_next::protocol::http::clearHttpConnectionPool(*cp_clr);
            const auto before = h1_requests.load();
            BOOST_CHECK_EQUAL((co_await c2.asyncProbe(h1_url)).status_code_, 200U);
            BOOST_CHECK_EQUAL(h1_requests.load(), before + 1);
            BOOST_CHECK_EQUAL(replacement.h3_requests_.load(), 1U);
            std::string rest;
            while (const auto n = co_await next.asyncReadChunk(buf))
                rest.append(reinterpret_cast<const char*>(buf.data()), n);
            BOOST_CHECK_EQUAL(computeSha256Hex(rest), expected_sha);
            co_await savePool(*shared);
            aria2_next::protocol::http::clearHttpConnectionPool(*cp2);
            BOOST_CHECK((co_await db.asyncLoadAltSvcCache()).empty());
        }

        stop_h1.store(true, std::memory_order_relaxed);
        boost::system::error_code ec;
        acc.close(ec);
        co_await db.asyncClose();
    };
    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(altSvcRevisionAndBackoff)
{
    using aria2_next::protocol::http::AltSvcCache;
    AltSvcCache cache;
    const std::string key = "example.org:443";
    const auto now = AltSvcCache::Clock::now();
    unsigned wakes = 0;
    cache.setWake([&] { ++wakes; });
    cache.record(key, 443, "clear", now);
    cache.seed(key, 1234, 4102444800LL);
    BOOST_CHECK(!cache.lookup(key, now));
    auto first = cache.snapshot(1);
    cache.record(key, 443, "h3=\":55443\"; ma=600", now);
    const auto route = cache.lookup(key, now).value();
    cache.acknowledge(first);
    BOOST_CHECK_EQUAL(cache.pending(), 1U);
    BOOST_CHECK_EQUAL(wakes, 1U);
    cache.markFailed(key, route, now);
    cache.record(key, 443, "h3=\":55443\"; ma=600", now);
    BOOST_CHECK(!cache.lookup(key, now + std::chrono::seconds(299)));
    BOOST_CHECK_EQUAL(cache.lookup(key, now + std::chrono::seconds(300))->route_id_,
                      route.route_id_);
    cache.record(key, 443, "h3=\":55442\"; ma=60", now);
    cache.markFailed(key, route, now);
    BOOST_CHECK_EQUAL(cache.lookup(key, now)->port_, 55442U);
    BOOST_CHECK(!cache.lookup(key, now + std::chrono::seconds(60)));
    cache.record(key, 443, "h3=\":55442\"; ma=0", now);
    cache.markFailed(key, route, now);
    BOOST_CHECK(!cache.lookup(key, now));
    cache.record(key, 443, "h3=\":55443\"; ma=600", now);
    BOOST_CHECK_NE(cache.lookup(key, now)->route_id_, route.route_id_);
    for (unsigned i = 0; i < 300; ++i)
        cache.record(std::to_string(i), 443, "clear", now);
    auto batch = cache.snapshot(256);
    BOOST_REQUIRE_EQUAL(batch.size(), 256U);
    cache.record(key, 443, "clear", now);
    cache.acknowledge(batch);
    BOOST_CHECK_EQUAL(cache.pending(), 46U);
    auto tail = cache.snapshot(256);
    BOOST_REQUIRE_EQUAL(tail.back().origin_, key);
    BOOST_CHECK_EQUAL(tail.back().port_, 0U);
    cache.acknowledge(tail);
    BOOST_CHECK_EQUAL(cache.pending(), 0U);
    cache.record(key, 443, "clear", now);
    BOOST_CHECK_EQUAL(wakes, 2U);

    // Duplicate same-port refresh within persist window must not dirty or wake writer.
    AltSvcCache dup;
    unsigned dup_wakes = 0;
    dup.setWake([&] { ++dup_wakes; });
    const std::string dup_key = "dup.example:443";
    dup.record(dup_key, 443, "h3=\":443\"; ma=86400", now);
    auto dup_batch = dup.snapshot(1);
    BOOST_REQUIRE_EQUAL(dup_batch.size(), 1U);
    dup.acknowledge(dup_batch);
    BOOST_CHECK_EQUAL(dup.pending(), 0U);
    BOOST_CHECK_EQUAL(dup_wakes, 1U);
    dup.record(dup_key, 443, "h3=\":443\"; ma=86400", now + std::chrono::seconds(10));
    BOOST_CHECK_EQUAL(dup.pending(), 0U);
    BOOST_CHECK_EQUAL(dup_wakes, 1U);

    // Shortening TTL bumps revision while keeping route_id; markFailed with prior route still wins.
    const auto prior_route = dup.lookup(dup_key, now + std::chrono::seconds(10)).value();
    dup.record(dup_key, 443, "h3=\":443\"; ma=3600", now + std::chrono::seconds(10));
    BOOST_CHECK_EQUAL(dup.pending(), 1U);
    BOOST_CHECK_EQUAL(dup_wakes, 2U);
    const auto refreshed_route = dup.lookup(dup_key, now + std::chrono::seconds(10)).value();
    BOOST_CHECK_EQUAL(refreshed_route.route_id_, prior_route.route_id_);
    BOOST_CHECK_NE(refreshed_route.revision_, prior_route.revision_);
    dup.markFailed(dup_key, prior_route, now + std::chrono::seconds(10));
    BOOST_CHECK(!dup.lookup(dup_key, now + std::chrono::seconds(10)));
    dup.acknowledge(dup.snapshot(1));

    // Extending TTL significantly persists again.
    dup.record(dup_key, 443, "h3=\":443\"; ma=86400", now + std::chrono::seconds(10));
    BOOST_CHECK_EQUAL(dup.pending(), 1U);
    BOOST_CHECK_EQUAL(dup_wakes, 3U);
}

BOOST_AUTO_TEST_CASE(http3SessionTicketsSurviveContextRotation)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        EmbeddedH3Server h3_srv("ticket-rotation");
        const boost::asio::ip::udp::endpoint peer(boost::asio::ip::address_v4::loopback(),
                                                  h3_srv.port_);
        const std::string authority = "127.0.0.1:" + std::to_string(h3_srv.port_);
        TlsContextOptions tls_opts{.check_certificate_ = false};
        BlockingPool tls_workers(2U);
        ClientTlsContext factory(tls_workers, tls_opts);

        auto tls1 = co_await factory.asyncGetHttp3(tls_opts);
        BOOST_REQUIRE(tls1 && tls1->ctx_);
        auto s1 = co_await Http3Session::connect(boost::cobalt::this_thread::get_executor(), peer,
                                                 "127.0.0.1", tls1, 5U);
        BOOST_REQUIRE(s1 && s1->isAlive());
        BOOST_CHECK(!s1->sessionReused());
        auto r1 = s1->openStream("GET", authority, "/f", {});
        BOOST_CHECK_EQUAL((co_await r1->asyncReadHeaders()).status_code_, 200U);
        std::vector<std::byte> buf(4096U);
        while ((co_await r1->asyncReadData(buf)) > 0U)
        {
        }
        r1->close();
        s1->close();

        // Force repeated system-root TTL expiries so resolveHttp3 rebuilds SSL_CTX while reusing
        // the cache across both full-handshake and resumed-handshake closures.
        auto cur_tls = tls1;
        for (int iter = 0; iter < 4; ++iter)
        {
            cur_tls->expires_ = std::chrono::steady_clock::now() - std::chrono::seconds(1);
            auto next_tls = co_await factory.asyncGetHttp3(tls_opts);
            BOOST_REQUIRE(next_tls && next_tls->ctx_);
            BOOST_CHECK_NE(cur_tls->ctx_.get(), next_tls->ctx_.get());
            cur_tls = std::move(next_tls);

            auto s_rot = co_await Http3Session::connect(boost::cobalt::this_thread::get_executor(),
                                                        peer, "127.0.0.1", cur_tls, 5U);
            BOOST_REQUIRE(s_rot && s_rot->isAlive());
            BOOST_CHECK(s_rot->sessionReused());
            auto r_rot = s_rot->openStream("GET", authority, "/f", {});
            BOOST_CHECK_EQUAL((co_await r_rot->asyncReadHeaders()).status_code_, 200U);
            while ((co_await r_rot->asyncReadData(buf)) > 0U)
            {
            }
            r_rot->close();
            s_rot->close();
        }
    };
    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(http3CustomFilesRevalidated)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        EmbeddedH3Server server("hello");
        const boost::asio::ip::udp::endpoint peer(boost::asio::ip::address_v4::loopback(),
                                                  server.port_);
        const auto path = std::filesystem::temp_directory_path() /
                          ("m71-client-" + std::to_string(server.port_) + ".pem");
        boost::scope::scope_exit cleanup(
            [&]
            {
                std::error_code ec;
                std::filesystem::remove(path, ec);
            });
        boost::asio::ssl::context identity(boost::asio::ssl::context::tls_server);
        makeSelfSignedCert(identity.native_handle());
        auto* bio = BIO_new(BIO_s_mem());
        BOOST_REQUIRE(bio);
        BOOST_REQUIRE(PEM_write_bio_X509(bio, SSL_CTX_get0_certificate(identity.native_handle())));
        BOOST_REQUIRE(PEM_write_bio_PrivateKey(bio,
                                               SSL_CTX_get0_privatekey(identity.native_handle()),
                                               nullptr, nullptr, 0, nullptr, nullptr));
        const char* bytes = nullptr;
        const auto length = BIO_get_mem_data(bio, &bytes);
        std::ofstream(path, std::ios::binary).write(bytes, length);
        BIO_free(bio);
        TlsContextOptions opts{.check_certificate_ = false,
                               .client_certificate_path_ = path.string()};
        BlockingPool workers(2U);
        ClientTlsContext factory(workers, opts);
        auto connect = [&]() -> boost::cobalt::promise<std::shared_ptr<Http3Session>>
        {
            auto prepared = co_await factory.asyncGetHttp3(opts);
            co_return co_await Http3Session::connect(boost::cobalt::this_thread::get_executor(),
                                                     peer, "127.0.0.1", prepared, 5U);
        };
        auto checkHandshake = [&](Http3Session& session) -> boost::cobalt::promise<void>
        {
            auto st = session.openStream("GET", "127.0.0.1", "/f", {});
            BOOST_CHECK_EQUAL((co_await st->asyncReadHeaders()).status_code_, 200U);
            std::array<std::byte, 32> data{};
            while ((co_await st->asyncReadData(data)) != 0U)
            {
            }
            st->close();
            session.close();
        };
        auto first = co_await connect();
        co_await checkHandshake(*first);
        std::ofstream(path, std::ios::binary) << std::string(static_cast<std::size_t>(length), 'x');
        bool rejected = false;
        try
        {
            auto second = co_await connect();
            co_await checkHandshake(*second);
        }
        catch (const std::exception& ex)
        {
            rejected = std::string_view(ex.what()).find("certificate") != std::string_view::npos;
        }
        BOOST_CHECK(rejected);

        // Split the identity and replace the private key independently. Keep the
        // previously verified context alive so allocator address reuse cannot mask a hit.
        auto key_path = path;
        key_path += ".key";
        boost::scope::scope_exit clean_key(
            [&]
            {
                std::error_code ec;
                std::filesystem::remove(key_path, ec);
            });
        auto writeIdentity = [&]
        {
            auto write = [](const std::filesystem::path& file, const std::string& pem)
            { std::ofstream(file, std::ios::binary) << pem; };
            auto* ctx = identity.native_handle();
            std::unique_ptr<BIO, decltype(&BIO_free)> output(BIO_new(BIO_s_mem()), &BIO_free);
            BOOST_REQUIRE(PEM_write_bio_X509(output.get(), SSL_CTX_get0_certificate(ctx)));
            char* pem = nullptr;
            auto size = BIO_get_mem_data(output.get(), &pem);
            write(path, std::string(pem, static_cast<std::size_t>(size)));
            BIO_reset(output.get());
            BOOST_REQUIRE(PEM_write_bio_PrivateKey(output.get(), SSL_CTX_get0_privatekey(ctx),
                                                   nullptr, nullptr, 0, nullptr, nullptr));
            size = BIO_get_mem_data(output.get(), &pem);
            write(key_path, std::string(pem, static_cast<std::size_t>(size)));
        };
        opts.client_private_key_path_ = key_path.string();
        writeIdentity();
        auto previous = co_await factory.asyncGetHttp3(opts);
        // Force HTTP/3 via a seeded route. A new client must validate its identity even
        // with a healthy QUIC session available in the same pool.
        auto shared = std::make_shared<aria2_next::protocol::http::HttpPoolResources>();
        shared->alt_svc_->seed("127.0.0.1:443", server.port_, 4102444800LL);
        auto connections = createHttpConnectionPool(shared);
        DnsResolver resolver;
        CookieStore cookies;
        HttpClientConfig cfg;
        cfg.check_certificate_ = false;
        cfg.tls_options_ = opts;
        cfg.enable_http2_ = false;
        cfg.no_proxy_ = "127.0.0.1";
        HttpClient initial(resolver, factory, cookies, cfg, connections);
        const std::string url = "https://127.0.0.1/f";
        auto readVerified = [&](HttpClient& client) -> boost::cobalt::promise<void>
        {
            auto stream = co_await client.asyncOpenRange(url, 0U, std::nullopt);
            std::array<std::byte, 32> buffer{};
            std::string data;
            while (const auto n = co_await stream.asyncReadChunk(buffer))
                data.append(reinterpret_cast<const char*>(buffer.data()), n);
            BOOST_CHECK_EQUAL(data, "hello");
            stream.close();
        };
        co_await readVerified(initial);
        const auto requests = server.h3_requests_.load();
        std::ofstream(key_path, std::ios::binary) << "invalid";
        HttpClient invalid(resolver, factory, cookies, cfg, connections);
        BOOST_CHECK_THROW(static_cast<void>(co_await readVerified(invalid)), std::exception);
        BOOST_CHECK_EQUAL(server.h3_requests_.load(), requests);
        BOOST_CHECK(shared->alt_svc_->lookup("127.0.0.1:443").has_value());
        BOOST_CHECK_THROW(static_cast<void>(co_await factory.asyncGetHttp3(opts)), std::exception);
        makeSelfSignedCert(identity.native_handle());
        writeIdentity();
        auto changed = co_await factory.asyncGetHttp3(opts);
        BOOST_CHECK(!previous->current());
        BOOST_CHECK_NE(previous.get(), changed.get());
        BOOST_CHECK_EQUAL(X509_cmp(SSL_CTX_get0_certificate(changed->ctx_.get()),
                                   SSL_CTX_get0_certificate(identity.native_handle())),
                          0);
        auto renewed = co_await connect();
        BOOST_CHECK(!renewed->sessionReused());
        co_await checkHandshake(*renewed);
        HttpClient replacement(resolver, factory, cookies, cfg, connections);
        co_await readVerified(replacement);
        BOOST_CHECK_EQUAL(server.h3_requests_.load(), requests + 2U);
        BOOST_CHECK_EQUAL(replacement.reusedConnectionCount(), 0U);
        aria2_next::protocol::http::clearHttpConnectionPool(*connections);
    };
    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(http3SilentPeerReleasesReceiveLoop)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        using boost::asio::ip::udp;
        const auto executor = boost::cobalt::this_thread::get_executor();
        udp::socket silent(executor, udp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
        BlockingPool pool(1U);
        const TlsContextOptions opts{.check_certificate_ = false};
        ClientTlsContext factory(pool, opts);
        const auto tls = co_await factory.asyncGetHttp3(opts);
        const auto peer = silent.local_endpoint();
        const auto start = std::chrono::steady_clock::now();
        BOOST_CHECK_THROW(
            static_cast<void>(co_await Http3Session::connect(executor, peer, "127.0.0.1", tls, 1U)),
            std::exception);
        BOOST_CHECK(std::chrono::steady_clock::now() - start >= std::chrono::milliseconds(900));
        BOOST_CHECK_GT(silent.available(), 0U);
        auto pending = Http3Session::connect(executor, peer, "127.0.0.1", tls, 5U);
        pending.cancel();
        BOOST_CHECK_THROW(static_cast<void>(co_await std::move(pending)), std::exception);
    };
    // run() also has to drain the spawned receiver, writer and timer on both exits.
    boost::cobalt::run(run());
}
