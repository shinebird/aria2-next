#define BOOST_TEST_MODULE Aria2NextNetTests
#include "core/BlockingPool.hpp"
#include "core/RateLimiter.hpp"
#include "net/AnyStream.hpp"
#include "net/DnsResolver.hpp"
#include "net/HandshakeSplit.hpp"
#include "net/ProxyTunnel.hpp"
#include "net/TlsContextFactory.hpp"
#include "net/TlsStream.hpp"
#include "protocol/http/CookieStore.hpp"
#include "protocol/http/HttpClient.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <boost/asio/buffer.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/socket_base.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/stream.hpp>
#include <boost/asio/ssl/stream_base.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>
#include <boost/beast/core/flat_buffer.hpp>
#include <boost/beast/http/empty_body.hpp>
#include <boost/beast/http/read.hpp>
#include <boost/beast/http/string_body.hpp>
#include <boost/beast/http/write.hpp>
#include <boost/cobalt/join.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/race.hpp>
#include <boost/cobalt/result.hpp>
#include <boost/cobalt/run.hpp>
#include <boost/cobalt/spawn.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/test/unit_test.hpp>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#ifdef _WIN32
    #include <windows.h>

    #include <wincrypt.h>
    #undef X509_NAME
#endif

namespace
{
    using aria2_next::core::ProtocolBucket;
    using aria2_next::core::RateLimiter;
    using aria2_next::net::AnyStream;
    using aria2_next::net::CobaltTcpSocket;
    using aria2_next::net::connectThroughProxy;
    using aria2_next::net::createClientTlsContext;
    using aria2_next::net::DnsConfig;
    using aria2_next::net::DnsResolver;
    using aria2_next::net::matchesNoProxy;
    using aria2_next::net::parseProxyUrl;
    using aria2_next::net::ProxyKind;
    using aria2_next::net::reframeTlsClientHelloRecords;
    using aria2_next::net::TlsContextOptions;
    using aria2_next::net::TlsHandshakeOptions;
    using aria2_next::net::TlsSplitMode;
    using aria2_next::net::upgradeToTlsStream;

    auto createSelfSignedServerContext() -> boost::asio::ssl::context
    {
        boost::asio::ssl::context ctx(boost::asio::ssl::context::tls_server);
        ctx.set_options(boost::asio::ssl::context::default_workarounds |
                        boost::asio::ssl::context::no_sslv2 | boost::asio::ssl::context::no_sslv3);

        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(EVP_RSA_gen(2048U),
                                                                 &EVP_PKEY_free);
        BOOST_REQUIRE(pkey != nullptr);

        std::unique_ptr<X509, decltype(&X509_free)> x509(X509_new(), &X509_free);
        BOOST_REQUIRE(x509 != nullptr);
        ASN1_INTEGER_set(X509_get_serialNumber(x509.get()), 1L);
        X509_gmtime_adj(X509_get_notBefore(x509.get()), 0L);
        X509_gmtime_adj(X509_get_notAfter(x509.get()), 86400L);
        X509_set_pubkey(x509.get(), pkey.get());

        std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> name(X509_NAME_new(),
                                                                   &X509_NAME_free);
        BOOST_REQUIRE(name != nullptr);
        X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
        BOOST_REQUIRE_EQUAL(X509_set_subject_name(x509.get(), name.get()), 1);
        BOOST_REQUIRE_EQUAL(X509_set_issuer_name(x509.get(), name.get()), 1);
        BOOST_REQUIRE_EQUAL(X509_set_version(x509.get(), 2L), 1);
        std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> san(
            X509V3_EXT_conf_nid(nullptr, nullptr, NID_subject_alt_name, "DNS:localhost"),
            &X509_EXTENSION_free);
        BOOST_REQUIRE(san != nullptr);
        BOOST_REQUIRE_EQUAL(X509_add_ext(x509.get(), san.get(), -1), 1);
        BOOST_REQUIRE_EQUAL(X509_sign(x509.get(), pkey.get(), EVP_sha256()), 256);

        BOOST_REQUIRE_EQUAL(SSL_CTX_use_certificate(ctx.native_handle(), x509.get()), 1);
        BOOST_REQUIRE_EQUAL(SSL_CTX_use_PrivateKey(ctx.native_handle(), pkey.get()), 1);
        return ctx;
    }

    auto runLazyTlsContexts() -> boost::cobalt::task<void>
    {
        aria2_next::core::BlockingPool pool(2);
        aria2_next::net::ClientTlsContext verified(pool, {});
        auto [first, second] =
            co_await boost::cobalt::join(verified.asyncGet(), verified.asyncGet());
        auto* reused = co_await verified.asyncGet();
        BOOST_REQUIRE(first == second);
        BOOST_REQUIRE(reused == first);
        TlsContextOptions options;
        options.check_certificate_ = false;
        aria2_next::net::ClientTlsContext other(pool, std::move(options));
        auto* independent = co_await other.asyncGet();
        BOOST_REQUIRE(independent != first);
        BOOST_CHECK_EQUAL(SSL_CTX_get_verify_mode(first->native_handle()), SSL_VERIFY_PEER);
        BOOST_CHECK_EQUAL(SSL_CTX_get_verify_mode(independent->native_handle()), SSL_VERIFY_NONE);
    }

    auto runTlsSplitRoundtrip(TlsSplitMode mode, std::size_t split_size)
        -> boost::cobalt::task<void>
    {
        auto server_ctx = createSelfSignedServerContext();
        TlsContextOptions client_opts;
        client_opts.check_certificate_ = false;
        auto client_ctx = createClientTlsContext(client_opts);

        boost::asio::ip::tcp::acceptor acceptor(
            boost::cobalt::this_thread::get_executor(),
            boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address_v4("127.0.0.1"), 0U));
        const auto port = acceptor.local_endpoint().port();

        auto server_coro = [&]() -> boost::cobalt::promise<void>
        {
            CobaltTcpSocket peer(boost::cobalt::this_thread::get_executor());
            co_await acceptor.async_accept(peer, boost::cobalt::use_op);

            boost::asio::ssl::stream<CobaltTcpSocket> ssl_srv(std::move(peer), server_ctx);
            co_await ssl_srv.async_handshake(boost::asio::ssl::stream_base::server,
                                             boost::cobalt::use_op);

            std::array<char, 64> buf{};
            const std::size_t n =
                co_await ssl_srv.async_read_some(boost::asio::buffer(buf), boost::cobalt::use_op);
            co_await boost::asio::async_write(ssl_srv, boost::asio::buffer(buf.data(), n),
                                              boost::cobalt::use_op);
        };

        auto client_coro = [&]() -> boost::cobalt::promise<void>
        {
            DnsConfig dns_cfg;
            dns_cfg.async_dns_ = false;
            DnsResolver resolver(dns_cfg);
            const auto eps = co_await resolver.asyncResolve("127.0.0.1", port);

            CobaltTcpSocket sock(boost::cobalt::this_thread::get_executor());
            co_await sock.async_connect(eps.front(), boost::cobalt::use_op);

            TlsHandshakeOptions hs_opts;
            hs_opts.sni_host_ = "localhost";
            hs_opts.verify_peer_ = false;
            hs_opts.split_client_hello_size_ = split_size;
            hs_opts.split_mode_ = mode;

            AnyStream stream = co_await upgradeToTlsStream(std::move(sock), client_ctx, hs_opts);
            constexpr std::string_view payload = "hello-split-tls-payload";
            co_await stream.writeAll(std::as_bytes(std::span<const char>(payload)));

            std::array<std::byte, 64> reply{};
            const std::size_t n = co_await stream.readSome(reply);
            const std::string_view got(reinterpret_cast<const char*>(reply.data()), n);
            BOOST_CHECK_EQUAL(got, payload);
            stream.close();
        };

        co_await boost::cobalt::join(server_coro(), client_coro());
    }

    auto runSocks5HandshakeTest() -> boost::cobalt::task<void>
    {
        boost::asio::ip::tcp::acceptor acceptor(
            boost::cobalt::this_thread::get_executor(),
            boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address_v4("127.0.0.1"), 0U));
        const auto port = acceptor.local_endpoint().port();

        std::string observed_host;
        std::uint16_t observed_port = 0U;

        auto mock_proxy = [&]() -> boost::cobalt::promise<void>
        {
            CobaltTcpSocket peer(boost::cobalt::this_thread::get_executor());
            co_await acceptor.async_accept(peer, boost::cobalt::use_op);

            // 1. Greeting
            std::array<std::uint8_t, 4> greet{};
            co_await boost::asio::async_read(peer, boost::asio::buffer(greet),
                                             boost::cobalt::use_op);
            BOOST_CHECK_EQUAL(greet[0], 0x05U);
            BOOST_CHECK_EQUAL(greet[1], 0x02U);
            const std::array<std::uint8_t, 2> select_auth{0x05U, 0x02U};
            co_await boost::asio::async_write(peer, boost::asio::buffer(select_auth),
                                              boost::cobalt::use_op);

            // 2. RFC 1929 Username/Password auth
            std::array<std::uint8_t, 2> u_hdr{};
            co_await boost::asio::async_read(peer, boost::asio::buffer(u_hdr),
                                             boost::cobalt::use_op);
            std::string user(u_hdr[1], '\0');
            co_await boost::asio::async_read(peer, boost::asio::buffer(user),
                                             boost::cobalt::use_op);
            std::uint8_t p_len = 0U;
            co_await boost::asio::async_read(peer, boost::asio::buffer(&p_len, 1U),
                                             boost::cobalt::use_op);
            std::string pass(p_len, '\0');
            co_await boost::asio::async_read(peer, boost::asio::buffer(pass),
                                             boost::cobalt::use_op);
            BOOST_CHECK_EQUAL(user, "alice");
            BOOST_CHECK_EQUAL(pass, "secret");

            const std::array<std::uint8_t, 2> auth_ok{0x01U, 0x00U};
            co_await boost::asio::async_write(peer, boost::asio::buffer(auth_ok),
                                              boost::cobalt::use_op);

            // 3. CONNECT request (socks5h -> ATYP=0x03 domain)
            std::array<std::uint8_t, 5> req_hdr{};
            co_await boost::asio::async_read(peer, boost::asio::buffer(req_hdr),
                                             boost::cobalt::use_op);
            BOOST_CHECK_EQUAL(req_hdr[0], 0x05U);
            BOOST_CHECK_EQUAL(req_hdr[1], 0x01U);
            BOOST_CHECK_EQUAL(req_hdr[3], 0x03U);
            observed_host.resize(req_hdr[4]);
            co_await boost::asio::async_read(peer, boost::asio::buffer(observed_host),
                                             boost::cobalt::use_op);
            std::array<std::uint8_t, 2> port_bytes{};
            co_await boost::asio::async_read(peer, boost::asio::buffer(port_bytes),
                                             boost::cobalt::use_op);
            observed_port = static_cast<std::uint16_t>((port_bytes[0] << 8U) | port_bytes[1]);

            const std::array<std::uint8_t, 10> reply{0x05U, 0x00U, 0x00U, 0x01U, 127U,
                                                     0U,    0U,    1U,    0x1FU, 0x90U};
            co_await boost::asio::async_write(peer, boost::asio::buffer(reply),
                                              boost::cobalt::use_op);

            // Echo 4 bytes over established tunnel
            std::array<char, 4> ping{};
            co_await boost::asio::async_read(peer, boost::asio::buffer(ping),
                                             boost::cobalt::use_op);
            co_await boost::asio::async_write(peer, boost::asio::buffer(ping),
                                              boost::cobalt::use_op);
        };

        auto client = [&]() -> boost::cobalt::promise<void>
        {
            DnsConfig dns_cfg;
            dns_cfg.async_dns_ = false;
            DnsResolver resolver(dns_cfg);

            auto proxy = parseProxyUrl("socks5h://alice:secret@127.0.0.1:" + std::to_string(port));
            BOOST_CHECK(proxy.kind_ == ProxyKind::socks5h);
            auto sock = co_await connectThroughProxy(resolver, proxy, "example.test", 443U);

            constexpr std::array<char, 4> ping{'P', 'I', 'N', 'G'};
            co_await boost::asio::async_write(sock, boost::asio::buffer(ping),
                                              boost::cobalt::use_op);
            std::array<char, 4> pong{};
            co_await boost::asio::async_read(sock, boost::asio::buffer(pong),
                                             boost::cobalt::use_op);
            BOOST_CHECK(pong == ping);
        };

        co_await boost::cobalt::join(mock_proxy(), client());
        BOOST_CHECK_EQUAL(observed_host, "example.test");
        BOOST_CHECK_EQUAL(observed_port, 443U);
    }

    auto runRateLimiterTest() -> boost::cobalt::task<void>
    {
        RateLimiter limiter;
        auto task_bucket = limiter.createTaskDownloadBucket(0U);

        // Unlimited fast path
        const auto t0 = std::chrono::steady_clock::now();
        co_await limiter.acquireDownload(ProtocolBucket::http, task_bucket, 1048576U);
        const auto fast_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - t0)
                                 .count();
        BOOST_CHECK_LT(fast_ms, 50);

        // Protocol limit: 200 KB/s, consume 16KB burst + 20KB deficit -> >= ~50ms sleep
        limiter.setProtocolDownloadLimit(ProtocolBucket::http, 200000U);
        const auto t1 = std::chrono::steady_clock::now();
        co_await limiter.acquireDownload(ProtocolBucket::http, task_bucket, 60000U);
        co_await limiter.acquireDownload(ProtocolBucket::http, task_bucket, 20000U);
        const auto throttled_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                      std::chrono::steady_clock::now() - t1)
                                      .count();
        BOOST_CHECK_GE(throttled_ms, 40);

        // Task-only reserveDownload path (global + protocol unlimited -> no reservation lock).
        RateLimiter task_only_limiter;
        auto limited_task = task_only_limiter.createTaskDownloadBucket(100000U);
        BOOST_CHECK_EQUAL(
            task_only_limiter.reserveDownload(ProtocolBucket::http, task_bucket, 65536U).count(),
            0);
        BOOST_CHECK_EQUAL(
            task_only_limiter.reserveUpload(ProtocolBucket::http, task_bucket, 65536U).count(), 0);
        // Burst is max(16384, 100000 * 0.25) = 25000 B; reserving 50000 B yields ~250ms deficit.
        const auto task_wait =
            task_only_limiter.reserveDownload(ProtocolBucket::http, limited_task, 50000U);
        BOOST_CHECK_GE(std::chrono::duration_cast<std::chrono::milliseconds>(task_wait).count(),
                       200);

        // effectiveDownloadLimit returns minimum non-zero limit across global/protocol/task.
        BOOST_CHECK_EQUAL(
            task_only_limiter.effectiveDownloadLimit(ProtocolBucket::http, task_bucket), 0ULL);
        BOOST_CHECK_EQUAL(
            task_only_limiter.effectiveDownloadLimit(ProtocolBucket::http, limited_task),
            100000ULL);
        task_only_limiter.setProtocolDownloadLimit(ProtocolBucket::http, 500000ULL);
        BOOST_CHECK_EQUAL(
            task_only_limiter.effectiveDownloadLimit(ProtocolBucket::http, limited_task),
            100000ULL);
        BOOST_CHECK_EQUAL(
            task_only_limiter.effectiveDownloadLimit(ProtocolBucket::http, task_bucket), 500000ULL);
        task_only_limiter.setGlobalDownloadLimit(50000ULL);
        BOOST_CHECK_EQUAL(
            task_only_limiter.effectiveDownloadLimit(ProtocolBucket::http, limited_task), 50000ULL);
        BOOST_CHECK_EQUAL(
            task_only_limiter.effectiveDownloadLimit(ProtocolBucket::ftp, task_bucket), 50000ULL);
    }

#ifdef _WIN32
    BOOST_AUTO_TEST_CASE(WindowsRootsAndExplicitCaAreIsolated)
    {
        auto system = createClientTlsContext({});
        const auto* roots = X509_STORE_get0_objects(SSL_CTX_get_cert_store(system.native_handle()));
        BOOST_REQUIRE(roots);
        const auto contains = [roots](const X509* cert)
        {
            for (int i = 0; i < sk_X509_OBJECT_num(roots); ++i)
            {
                const auto* entry = X509_OBJECT_get0_X509(sk_X509_OBJECT_value(roots, i));
                if (entry && X509_cmp(entry, cert) == 0)
                    return true;
            }
            return false;
        };

        const auto close = [](HCERTSTORE store) { CertCloseStore(store, 0U); };
        std::unique_ptr<void, decltype(close)> store(CertOpenSystemStoreW(0U, L"ROOT"), close);
        BOOST_REQUIRE(store);
        std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)> current(
            nullptr, &CertFreeCertificateContext);
        unsigned checked = 0;
        while (true)
        {
            current.reset(CertEnumCertificatesInStore(store.get(), current.release()));
            if (!current)
                break;
            const unsigned char* der = current->pbCertEncoded;
            std::unique_ptr<X509, decltype(&X509_free)> cert(
                d2i_X509(nullptr, &der, static_cast<long>(current->cbCertEncoded)), &X509_free);
            if (cert)
            {
                BOOST_CHECK(contains(cert.get()));
                ++checked;
            }
        }
        BOOST_CHECK_GT(checked, 0U);
        BOOST_TEST_MESSAGE("Windows ROOT certificates checked: " << checked);

        auto server = createSelfSignedServerContext();
        auto* local = SSL_CTX_get0_certificate(server.native_handle());
        BOOST_REQUIRE(local);
        BOOST_CHECK(!contains(local));
        std::array<char, MAX_PATH> path{};
        BOOST_REQUIRE_NE(GetTempFileNameA(".", "a2", 0, path.data()), 0U);
        const auto cleanup = [](char* file) { DeleteFileA(file); };
        const std::unique_ptr<char, decltype(cleanup)> pem(path.data(), cleanup);
        {
            std::unique_ptr<BIO, decltype(&BIO_free)> out(BIO_new_file(pem.get(), "wb"), &BIO_free);
            BOOST_REQUIRE(out);
            BOOST_REQUIRE_EQUAL(PEM_write_bio_X509(out.get(), local), 1);
        }
        TlsContextOptions custom;
        custom.ca_certificate_path_ = pem.get();
        auto isolated = createClientTlsContext(custom);
        const auto* certs =
            X509_STORE_get0_objects(SSL_CTX_get_cert_store(isolated.native_handle()));
        BOOST_REQUIRE_EQUAL(sk_X509_OBJECT_num(certs), 1);
        const auto* loaded = X509_OBJECT_get0_X509(sk_X509_OBJECT_value(certs, 0));
        BOOST_REQUIRE(loaded);
        BOOST_CHECK_EQUAL(X509_cmp(loaded, local), 0);
    }
#endif

    BOOST_AUTO_TEST_CASE(LazyTlsContextsAreTaskLocal) { boost::cobalt::run(runLazyTlsContexts()); }

    BOOST_AUTO_TEST_CASE(SharedTlsContextRegistryReusesAndIsolates)
    {
        auto run = []() -> boost::cobalt::task<void>
        {
            aria2_next::core::BlockingPool pool(2U);
            aria2_next::net::TlsSessionCacheRegistry registry;
            const TlsContextOptions opts_a{.check_certificate_ = false,
                                           .min_tls_version_ = "TLSv1.2"};
            const TlsContextOptions opts_b{.check_certificate_ = false,
                                           .min_tls_version_ = "TLSv1.3"};
            aria2_next::net::ClientTlsContext c1(pool, opts_a, registry);
            aria2_next::net::ClientTlsContext c2(pool, opts_a, registry);
            aria2_next::net::ClientTlsContext c3(pool, opts_b, registry);
            auto* ctx1 = co_await c1.asyncGet();
            auto* ctx2 = co_await c2.asyncGet();
            auto* ctx3 = co_await c3.asyncGet();
            BOOST_REQUIRE(ctx1 != nullptr);
            BOOST_REQUIRE(ctx2 != nullptr);
            BOOST_REQUIRE(ctx3 != nullptr);
            BOOST_CHECK_EQUAL(ctx1->native_handle(), ctx2->native_handle());
            BOOST_CHECK_NE(ctx1->native_handle(), ctx3->native_handle());
            // Same registry session cache is attached to both shared context lookups.
            BOOST_CHECK_EQUAL(registry.getOrCreateContext(opts_a)->shared_cache_.get(),
                              registry.getOrCreate(opts_a).get());
            // Unregistered contexts remain isolated.
            aria2_next::net::ClientTlsContext standalone(pool, opts_a);
            auto* ctx4 = co_await standalone.asyncGet();
            BOOST_REQUIRE(ctx4 != nullptr);
            BOOST_CHECK_NE(ctx1->native_handle(), ctx4->native_handle());
        };
        boost::cobalt::run(run());
    }

    BOOST_AUTO_TEST_CASE(SharedTlsContextRegistryHashesCustomCaFiles)
    {
        auto serialize_cert = [](boost::asio::ssl::context& server) -> std::string
        {
            auto* cert = SSL_CTX_get0_certificate(server.native_handle());
            BOOST_REQUIRE(cert != nullptr);
            std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), &BIO_free);
            BOOST_REQUIRE(bio != nullptr);
            BOOST_REQUIRE_EQUAL(PEM_write_bio_X509(bio.get(), cert), 1);
            char* data = nullptr;
            const long len = BIO_get_mem_data(bio.get(), &data);
            BOOST_REQUIRE_GT(len, 0);
            return std::string(data, static_cast<std::size_t>(len));
        };

        const auto ca_path =
            std::filesystem::temp_directory_path() / "aria2_next_custom_ca_hash_test.pem";
        struct Cleanup
        {
                std::filesystem::path path_;
                ~Cleanup()
                {
                    std::error_code ec;
                    std::filesystem::remove(path_, ec);
                }
        } cleanup{ca_path};

        const auto writeText = [&](const std::string& text)
        {
            std::ofstream out(ca_path, std::ios::binary | std::ios::trunc);
            BOOST_REQUIRE(out.is_open());
            out.write(text.data(), static_cast<std::streamsize>(text.size()));
            out.close();
        };

        auto server_a = createSelfSignedServerContext();
        auto server_b = createSelfSignedServerContext();
        const std::string pem_a = serialize_cert(server_a);
        const std::string pem_b = serialize_cert(server_b);
        BOOST_REQUIRE_NE(pem_a, pem_b);

        auto run = [&]() -> boost::cobalt::task<void>
        {
            aria2_next::core::BlockingPool pool(2U);
            aria2_next::net::TlsSessionCacheRegistry registry;
            const auto ca_u8 = ca_path.generic_u8string();
            const std::string ca_str(ca_u8.begin(), ca_u8.end());

            TlsContextOptions ca_opts{.check_certificate_ = true, .ca_certificate_path_ = ca_str};
            writeText(pem_a);
            aria2_next::net::ClientTlsContext c1(pool, ca_opts, registry);
            aria2_next::net::ClientTlsContext c2(pool, ca_opts, registry);
            auto* ctx1 = co_await c1.asyncGet();
            auto* ctx2 = co_await c2.asyncGet();
            auto original_cache = registry.getOrCreate(ca_opts);
            BOOST_CHECK_EQUAL(c1.generation(), c2.generation());
            BOOST_REQUIRE(ctx1 != nullptr);
            BOOST_REQUIRE(ctx2 != nullptr);
            BOOST_CHECK_EQUAL(ctx1->native_handle(), ctx2->native_handle());

#ifdef ARIA2_NEXT_HAVE_HTTP3
            auto first = co_await c1.asyncGetHttp3(ca_opts);
            BOOST_CHECK_EQUAL(first.get(), (co_await c2.asyncGetHttp3(ca_opts)).get());
            BOOST_CHECK_NE(first->ctx_.get(), ctx1->native_handle());
            const auto original_time = std::filesystem::last_write_time(ca_path);
#endif

            BOOST_REQUIRE_EQUAL(
                SSL_CTX_set_min_proto_version(server_a.native_handle(), TLS1_3_VERSION), 1);
            BOOST_REQUIRE_EQUAL(SSL_CTX_set_num_tickets(server_a.native_handle(), 2), 1);
            auto check_peer = [](boost::asio::ssl::context* server,
                                 boost::asio::ssl::context* client,
                                 bool trusted) -> boost::cobalt::promise<void>
            {
                const auto executor = boost::cobalt::this_thread::get_executor();
                boost::asio::ip::tcp::acceptor acceptor(
                    executor, {boost::asio::ip::address_v4::loopback(), 0});
                auto serve = [](boost::asio::ip::tcp::acceptor* listener,
                                boost::asio::ssl::context* ctx) -> boost::cobalt::promise<void>
                {
                    CobaltTcpSocket connection(boost::cobalt::this_thread::get_executor());
                    co_await listener->async_accept(connection, boost::cobalt::use_op);
                    boost::asio::ssl::stream<CobaltTcpSocket> peer(std::move(connection), *ctx);
                    auto [error] = co_await boost::cobalt::as_tuple(peer.async_handshake(
                        boost::asio::ssl::stream_base::server, boost::cobalt::use_op));
                    if (error)
                    {
                        co_return;
                    }
                    std::array<char, 1> data{'k'};
                    co_await boost::asio::async_write(peer, boost::asio::buffer(data),
                                                      boost::cobalt::use_op);
                    static_cast<void>(co_await boost::cobalt::as_tuple(
                        peer.async_shutdown(boost::cobalt::use_op)));
                };
                auto fetch = [](boost::asio::ip::tcp::endpoint endpoint,
                                boost::asio::ssl::context* ctx,
                                bool expected) -> boost::cobalt::promise<void>
                {
                    CobaltTcpSocket socket(boost::cobalt::this_thread::get_executor());
                    co_await socket.async_connect(endpoint, boost::cobalt::use_op);
                    TlsHandshakeOptions opts;
                    opts.sni_host_ = "localhost";
                    opts.session_cache_key_ = "http:rotation";
                    opts.verify_peer_ = true;
                    auto handshake = co_await boost::cobalt::as_result(
                        upgradeToTlsStream(std::move(socket), *ctx, std::move(opts)));
                    BOOST_REQUIRE_EQUAL(handshake.has_value(), expected);
                    if (!expected)
                    {
                        co_return;
                    }
                    auto stream = std::move(handshake).value();
                    std::array<std::byte, 1> data{};
                    auto count = co_await stream.readSome(data);
                    BOOST_REQUIRE_EQUAL(count, 1U);
                    stream.close();
                };
                co_await boost::cobalt::join(serve(&acceptor, server),
                                             fetch(acceptor.local_endpoint(), client, trusted));
            };
            co_await check_peer(&server_a, ctx1, true);

            // Overwriting with another valid cert invalidates the cached SSL_CTX.
            writeText(pem_b);
            aria2_next::net::ClientTlsContext c3(pool, ca_opts, registry);
            auto* ctx3 = co_await c3.asyncGet();
            BOOST_REQUIRE(ctx3 != nullptr);
            BOOST_CHECK_NE(ctx1->native_handle(), ctx3->native_handle());
            BOOST_CHECK_NE(original_cache.get(), registry.getOrCreate(ca_opts).get());
            BOOST_CHECK_NE(c1.generation(), c3.generation());
            co_await check_peer(&server_a, ctx3, false);
            // The old context is still live and owns its unconsumed ticket.
            auto* previous =
                aria2_next::net::acquireCachedTlsSession(ctx1->native_handle(), "http:rotation");
            BOOST_REQUIRE(previous != nullptr);
            ::SSL_SESSION_free(previous);

#ifdef ARIA2_NEXT_HAVE_HTTP3
            std::filesystem::last_write_time(ca_path, original_time);
            auto second = co_await c3.asyncGetHttp3(ca_opts);
            BOOST_CHECK_NE(first->ctx_.get(), second->ctx_.get());
            BOOST_CHECK(!first->current());
            BOOST_CHECK(second->current());
#endif
            // Same-size overwrite with invalid PEM must miss cache and fail.
            writeText(std::string(pem_b.size(), 'X'));
            aria2_next::net::ClientTlsContext c_bad(pool, ca_opts, registry);
            BOOST_CHECK_THROW(static_cast<void>(co_await c_bad.asyncGet()), std::exception);

#ifdef ARIA2_NEXT_HAVE_HTTP3
            BOOST_CHECK_THROW(static_cast<void>(co_await c_bad.asyncGetHttp3(ca_opts)),
                              std::exception);
#endif
            // Restoring a valid cert recovers cleanly.
            writeText(pem_a);
            aria2_next::net::ClientTlsContext c_ok(pool, ca_opts, registry);
            auto* ctx_ok = co_await c_ok.asyncGet();
            BOOST_REQUIRE(ctx_ok != nullptr);

            // Disabled verification ignores ca_certificate_path_ and shares the verify_none
            // context.
            const TlsContextOptions noverify_plain{.check_certificate_ = false};
            const TlsContextOptions noverify_with_ca{.check_certificate_ = false,
                                                     .ca_certificate_path_ = ca_str};
            aria2_next::net::ClientTlsContext nv1(pool, noverify_plain, registry);
            aria2_next::net::ClientTlsContext nv2(pool, noverify_with_ca, registry);
            auto* nv_ctx1 = co_await nv1.asyncGet();
            auto* nv_ctx2 = co_await nv2.asyncGet();
            BOOST_CHECK_EQUAL(nv_ctx1->native_handle(), nv_ctx2->native_handle());
#ifdef ARIA2_NEXT_HAVE_HTTP3
            auto plain = co_await nv1.asyncGetHttp3(noverify_plain);
            BOOST_CHECK_EQUAL(plain.get(), (co_await nv2.asyncGetHttp3(noverify_with_ca)).get());
            auto restored = co_await c_ok.asyncGetHttp3(ca_opts);
            BOOST_CHECK_NE(second.get(), restored.get());

            // Independent tasks publishing the same replacement converge on one context.
            writeText(pem_b);
            auto pending1 = c1.asyncGetHttp3(ca_opts);
            auto pending2 = c2.asyncGetHttp3(ca_opts);
            auto published = co_await std::move(pending1);
            BOOST_CHECK_EQUAL(published.get(), (co_await std::move(pending2)).get());
            BOOST_CHECK(!restored->current());

            // Exercise the real size cut-off. Valid PEM followed by whitespace is loadable
            // even when its digest is unavailable, but must never enter the reusable cache.
            writeText(pem_a + std::string(16U * 1024U * 1024U, ' '));
            auto large = co_await c1.asyncGetHttp3(ca_opts);
            BOOST_CHECK(!large->cacheable_);
            BOOST_CHECK_NE(large.get(), (co_await c2.asyncGetHttp3(ca_opts)).get());
            writeText(pem_a);

            auto roots = co_await c1.asyncGetHttp3({});
            BOOST_CHECK(roots->current());
            roots->expires_ = std::chrono::steady_clock::now();
            BOOST_CHECK(!roots->current());
            BOOST_CHECK_NE(roots.get(), (co_await c1.asyncGetHttp3({})).get());
#endif
        };
        boost::cobalt::run(run());
    }
} // namespace

BOOST_AUTO_TEST_CASE(reframeTlsClientHelloRecordsTest)
{
    // Synthetic TLS 1.2 ClientHello record (payload 200 bytes) + 10-byte trailing record
    std::vector<std::byte> flight;
    flight.push_back(std::byte{0x16U});
    flight.push_back(std::byte{0x03U});
    flight.push_back(std::byte{0x01U});
    flight.push_back(std::byte{0x00U});
    flight.push_back(std::byte{200U});
    flight.push_back(std::byte{0x01U}); // HandshakeType::client_hello
    for (std::size_t i = 1U; i < 200U; ++i)
    {
        flight.push_back(static_cast<std::byte>(i & 0xFFU));
    }
    for (std::size_t i = 0U; i < 10U; ++i)
    {
        flight.push_back(std::byte{0xAAU});
    }

    const auto frames = reframeTlsClientHelloRecords(flight, 64U);
    // 200 / 64 = 4 ClientHello records (64, 64, 64, 8) + 1 trailing chunk = 5 frames
    BOOST_REQUIRE_EQUAL(frames.size(), 5U);

    std::vector<std::byte> reassembled;
    for (std::size_t i = 0U; i < 4U; ++i)
    {
        BOOST_CHECK(frames[i][0] == std::byte{0x16U});
        BOOST_CHECK(frames[i][1] == std::byte{0x03U});
        BOOST_CHECK(frames[i][2] == std::byte{0x01U});
        const std::size_t len =
            (static_cast<std::size_t>(std::to_integer<std::uint8_t>(frames[i][3])) << 8U) |
            static_cast<std::size_t>(std::to_integer<std::uint8_t>(frames[i][4]));
        BOOST_CHECK_LE(len, 64U);
        BOOST_CHECK_EQUAL(frames[i].size(), 5U + len);
        reassembled.insert(reassembled.end(), frames[i].begin() + 5, frames[i].end());
    }
    BOOST_CHECK_EQUAL(reassembled.size(), 200U);
    BOOST_CHECK(reassembled[0] == std::byte{0x01U});
    BOOST_CHECK_EQUAL(frames[4].size(), 10U);
}

BOOST_AUTO_TEST_CASE(noProxyAndProxyUrlParseTest)
{
    BOOST_CHECK(matchesNoProxy("sub.example.com", "example.com,localhost"));
    BOOST_CHECK(matchesNoProxy("example.com", ".example.com"));
    BOOST_CHECK(!matchesNoProxy("badexample.com", "example.com"));
    BOOST_CHECK(matchesNoProxy("10.20.30.40", "10.0.0.0/8,192.168.1.0/24"));
    BOOST_CHECK(!matchesNoProxy("11.20.30.40", "10.0.0.0/8"));
    BOOST_CHECK(matchesNoProxy("any.host", "*"));

    const auto p1 = parseProxyUrl("socks5://user:pass@127.0.0.1:1080");
    BOOST_CHECK(p1.kind_ == ProxyKind::socks5);
    BOOST_CHECK_EQUAL(p1.host_, "127.0.0.1");
    BOOST_CHECK_EQUAL(p1.port_, 1080U);
    BOOST_CHECK_EQUAL(p1.username_, "user");
    BOOST_CHECK_EQUAL(p1.password_, "pass");
}

BOOST_AUTO_TEST_CASE(tlsSplitRecordAndTcpLoopbackTest)
{
    boost::cobalt::run(runTlsSplitRoundtrip(TlsSplitMode::record, 64U));
    boost::cobalt::run(runTlsSplitRoundtrip(TlsSplitMode::tcp, 64U));
}

namespace
{
    auto serveTicketTest(boost::asio::ip::tcp::acceptor* listener, boost::asio::ssl::context* tls,
                         int sequence) -> boost::cobalt::promise<void>
    {
        using namespace aria2_next::net;
        CobaltTcpSocket socket(boost::cobalt::this_thread::get_executor());
        co_await listener->async_accept(socket, boost::cobalt::use_op);
        boost::asio::ssl::stream<CobaltTcpSocket> peer(std::move(socket), *tls);
        co_await peer.async_handshake(boost::asio::ssl::stream_base::server, boost::cobalt::use_op);
        BOOST_CHECK_EQUAL(::SSL_session_reused(peer.native_handle()), sequence == 1 ? 1 : 0);
        std::array<char, 1> byte{'k'};
        co_await boost::asio::async_write(peer, boost::asio::buffer(byte), boost::cobalt::use_op);
        auto [read_error, count] = co_await boost::cobalt::as_tuple(
            peer.async_read_some(boost::asio::buffer(byte), boost::cobalt::use_op));
        BOOST_CHECK_EQUAL(count, 0U);
        const bool notified =
            (::SSL_get_shutdown(peer.native_handle()) & SSL_RECEIVED_SHUTDOWN) != 0;
        BOOST_CHECK_EQUAL(notified, sequence != 1);
        if (notified)
        {
            static_cast<void>(
                co_await boost::cobalt::as_tuple(peer.async_shutdown(boost::cobalt::use_op)));
        }
    }

    auto fetchTicketTest(boost::asio::ip::tcp::endpoint remote, boost::asio::ssl::context* tls,
                         std::string cache_key, std::size_t capacity, bool interrupted)
        -> boost::cobalt::promise<void>
    {
        using namespace aria2_next::net;
        CobaltTcpSocket socket(boost::cobalt::this_thread::get_executor());
        co_await socket.async_connect(remote, boost::cobalt::use_op);
        TlsHandshakeOptions opts;
        opts.verify_peer_ = false;
        opts.sni_host_ = "localhost";
        opts.session_cache_key_ = std::move(cache_key);
        opts.input_buffer_size_ = capacity;
        auto stream = co_await upgradeToTlsStream(std::move(socket), *tls, std::move(opts));
        std::array<std::byte, 1> data{};
        const auto count = co_await stream.readSome(data);
        BOOST_REQUIRE_EQUAL(count, 1U);
        BOOST_CHECK(data.front() == std::byte{'k'});
        if (!interrupted)
        {
            const auto result = co_await stream.asyncFinishTls();
            BOOST_CHECK(result == TlsFinishResult::sent || result == TlsFinishResult::complete);
        }
        stream.close();
    }

} // namespace

BOOST_AUTO_TEST_CASE(Tls13FinalTicketAndCloseNotify)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        using namespace aria2_next::net;
        const auto executor = boost::cobalt::this_thread::get_executor();
        auto server = createSelfSignedServerContext();
        BOOST_REQUIRE_EQUAL(SSL_CTX_set_min_proto_version(server.native_handle(), TLS1_3_VERSION),
                            1);
        BOOST_REQUIRE_EQUAL(SSL_CTX_set_num_tickets(server.native_handle(), 1), 1);
        boost::asio::ip::tcp::acceptor acceptor(executor,
                                                {boost::asio::ip::address_v4::loopback(), 0});
        const auto endpoint = acceptor.local_endpoint();

        for (const auto size : {0U, 262144U})
        {
            auto client = createClientTlsContext({.check_certificate_ = false});
            constexpr int exchanges = 5;
            for (int step = 0; step < exchanges; ++step)
            {
                const bool abort = step == 1;
                const std::string key = step == 4 ? "http:other" : "http:loopback";
                co_await boost::cobalt::join(serveTicketTest(&acceptor, &server, step),
                                             fetchTicketTest(endpoint, &client, key, size, abort));
                if (step == 2)
                {
                    // A TLS 1.3 ticket may be consumed by exactly one executor.
                    auto* ctx = client.native_handle();
                    std::atomic<unsigned> acquired{0};
                    {
                        std::vector<std::jthread> consumers;
                        constexpr int contenders = 32;
                        consumers.reserve(contenders);
                        for (int i = 0; i < contenders; ++i)
                        {
                            consumers.emplace_back(
                                [&]
                                {
                                    if (auto* session = acquireCachedTlsSession(ctx, key))
                                    {
                                        ++acquired;
                                        ::SSL_SESSION_free(session);
                                    }
                                });
                        }
                    }
                    BOOST_CHECK_EQUAL(acquired.load(), 1U);
                }
            }
        }
    };
    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(socks5hLoopbackHandshakeTest) { boost::cobalt::run(runSocks5HandshakeTest()); }

BOOST_AUTO_TEST_CASE(rateLimiterThreeTierTest) { boost::cobalt::run(runRateLimiterTest()); }

BOOST_AUTO_TEST_CASE(httpsTlsPolicyKeyPoolIsolationTest)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        struct ServerState
        {
                boost::asio::ssl::context server_ctx_;
                boost::asio::ip::tcp::acceptor acceptor_;
                std::atomic<bool> stop_{false};
                std::atomic<std::size_t> accepts_{0U};
                std::atomic<std::size_t> requests_{0U};

                explicit ServerState(boost::asio::ssl::context ctx)
                    : server_ctx_(std::move(ctx)),
                      acceptor_(boost::cobalt::this_thread::get_executor(),
                                boost::asio::ip::tcp::endpoint(
                                    boost::asio::ip::make_address_v4("127.0.0.1"), 0U))
                {
                }
        };
        auto state = std::make_shared<ServerState>(createSelfSignedServerContext());
        const auto port = state->acceptor_.local_endpoint().port();

        auto handle_conn = [](std::shared_ptr<ServerState> s,
                              CobaltTcpSocket peer) -> boost::cobalt::task<void>
        {
            boost::asio::ssl::stream<CobaltTcpSocket> tls(std::move(peer), s->server_ctx_);
            auto [hs_ec] = co_await boost::cobalt::as_tuple(
                tls.async_handshake(boost::asio::ssl::stream_base::server, boost::cobalt::use_op));
            if (hs_ec)
            {
                co_return;
            }
            boost::beast::flat_buffer buffer;
            while (!s->stop_.load(std::memory_order_relaxed))
            {
                boost::beast::http::request<boost::beast::http::empty_body> req;
                auto [rd_ec, bytes] = co_await boost::cobalt::as_tuple(
                    boost::beast::http::async_read(tls, buffer, req, boost::cobalt::use_op));
                (void)bytes;
                if (rd_ec)
                {
                    break;
                }
                s->requests_.fetch_add(1U, std::memory_order_relaxed);
                boost::beast::http::response<boost::beast::http::string_body> res(
                    boost::beast::http::status::ok, req.version());
                res.keep_alive(req.keep_alive());
                res.set(boost::beast::http::field::content_type, "application/octet-stream");
                res.body() = "pong";
                res.prepare_payload();
                auto [wr_ec, written] = co_await boost::cobalt::as_tuple(
                    boost::beast::http::async_write(tls, res, boost::cobalt::use_op));
                (void)written;
                if (wr_ec || !res.keep_alive())
                {
                    break;
                }
            }
            boost::system::error_code ignore;
            tls.next_layer().close(ignore);
        };

        auto accept_loop =
            [handle_conn](std::shared_ptr<ServerState> s) -> boost::cobalt::task<void>
        {
            while (!s->stop_.load(std::memory_order_relaxed))
            {
                CobaltTcpSocket peer(boost::cobalt::this_thread::get_executor());
                auto [ec] = co_await boost::cobalt::as_tuple(
                    s->acceptor_.async_accept(peer, boost::cobalt::use_op));
                if (ec)
                {
                    break;
                }
                s->accepts_.fetch_add(1U, std::memory_order_relaxed);
                boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(),
                                     handle_conn(s, std::move(peer)),
                                     [](std::exception_ptr) -> void {});
            }
        };

        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), accept_loop(state),
                             [](std::exception_ptr) -> void {});

        aria2_next::core::BlockingPool pool(2U);
        DnsResolver resolver;
        aria2_next::protocol::http::CookieStore cookies;
        auto shared_pool = aria2_next::protocol::http::createHttpConnectionPool();
        const std::string base = "https://127.0.0.1:" + std::to_string(port);
        std::vector<std::byte> buf(64U);

        TlsContextOptions insecure_opts;
        insecure_opts.check_certificate_ = false;
        aria2_next::net::ClientTlsContext insecure_tls(pool, std::move(insecure_opts));

        TlsContextOptions verify_opts;
        verify_opts.check_certificate_ = true;
        aria2_next::net::ClientTlsContext verify_tls(pool, std::move(verify_opts));

        // 1. Identical tls_policy_key_ reuses the pooled HTTPS connection.
        {
            aria2_next::protocol::http::HttpClientConfig cfg1;
            cfg1.keep_alive_ = true;
            cfg1.check_certificate_ = false;
            cfg1.tls_policy_key_ = "0||||";
            cfg1.no_proxy_ = "127.0.0.1";
            aria2_next::protocol::http::HttpClient client1(resolver, insecure_tls, cookies, cfg1,
                                                           shared_pool);
            auto s1 = co_await client1.asyncOpenRange(base + "/a", 0U, std::nullopt);
            while (co_await s1.asyncReadChunk(buf) > 0U)
            {
            }
            s1.close();
        }
        {
            aria2_next::protocol::http::HttpClientConfig cfg2;
            cfg2.keep_alive_ = true;
            cfg2.check_certificate_ = false;
            cfg2.tls_policy_key_ = "0||||";
            cfg2.no_proxy_ = "127.0.0.1";
            aria2_next::protocol::http::HttpClient client2(resolver, insecure_tls, cookies, cfg2,
                                                           shared_pool);
            auto s2 = co_await client2.asyncOpenRange(base + "/b", 0U, std::nullopt);
            while (co_await s2.asyncReadChunk(buf) > 0U)
            {
            }
            s2.close();
            BOOST_CHECK_GE(client2.reusedConnectionCount(), 1U);
        }
        BOOST_CHECK_EQUAL(state->accepts_.load(), 1U);
        BOOST_CHECK_EQUAL(state->requests_.load(), 2U);

        // 2. A verifying client ("1||||") must not reuse the non-verifying socket ("0||||")
        //    and must fail certificate verification on a fresh handshake.
        {
            aria2_next::protocol::http::HttpClientConfig cfg3;
            cfg3.keep_alive_ = true;
            cfg3.check_certificate_ = true;
            cfg3.tls_policy_key_ = "1||||";
            cfg3.no_proxy_ = "127.0.0.1";
            aria2_next::protocol::http::HttpClient client3(resolver, verify_tls, cookies, cfg3,
                                                           shared_pool);
            bool threw = false;
            try
            {
                auto s3 = co_await client3.asyncOpenRange(base + "/c", 0U, std::nullopt);
                s3.close();
            }
            catch (const std::exception&)
            {
                threw = true;
            }
            BOOST_CHECK(threw);
            // reusedConnectionCount() reports the shared pool's cumulative counter (1 from
            // client2).
            BOOST_CHECK_EQUAL(client3.reusedConnectionCount(), 1U);
        }
        BOOST_CHECK_EQUAL(state->accepts_.load(), 2U);
        BOOST_CHECK_EQUAL(state->requests_.load(), 2U);

        // 3. A distinct non-verifying tls_policy_key_ ("0|tls1.3|||") must not reuse "0||||".
        {
            aria2_next::protocol::http::HttpClientConfig cfg4;
            cfg4.keep_alive_ = true;
            cfg4.check_certificate_ = false;
            cfg4.tls_policy_key_ = "0|tls1.3|||";
            cfg4.no_proxy_ = "127.0.0.1";
            aria2_next::protocol::http::HttpClient client4(resolver, insecure_tls, cookies, cfg4,
                                                           shared_pool);
            auto s4 = co_await client4.asyncOpenRange(base + "/d", 0U, std::nullopt);
            while (co_await s4.asyncReadChunk(buf) > 0U)
            {
            }
            s4.close();
            // Still 1: client4 must not reuse client1/client2's connection with a different policy
            // key.
            BOOST_CHECK_EQUAL(client4.reusedConnectionCount(), 1U);
        }
        BOOST_CHECK_EQUAL(state->accepts_.load(), 3U);
        BOOST_CHECK_EQUAL(state->requests_.load(), 3U);

        aria2_next::protocol::http::clearHttpConnectionPool(*shared_pool);
        state->stop_.store(true, std::memory_order_relaxed);
        boost::system::error_code ignore;
        state->acceptor_.close(ignore);
    };
    boost::cobalt::run(run());
}

BOOST_AUTO_TEST_CASE(blockingPoolLazyCancellationAndTlsRaceTest)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        aria2_next::core::BlockingPool pool(2U);

        // 1. Pre-cancelled slot: lazy task<void> must never dispatch the blocking lambda.
        std::atomic<bool> ran_when_cancelled{false};
        {
            boost::asio::steady_timer ready_timer(boost::cobalt::this_thread::get_executor());
            auto child_fn = [&]() -> boost::cobalt::promise<void>
            {
                bool caught = false;
                try
                {
                    ready_timer.expires_after(std::chrono::seconds(10));
                    co_await ready_timer.async_wait(boost::cobalt::use_op);
                }
                catch (...)
                {
                    caught = true;
                }
                if (caught)
                {
                    // Cancellation state is still active here; lazy asyncRun must not start.
                    co_await pool.asyncRun([&] { ran_when_cancelled.store(true); });
                }
            };
            auto child = child_fn();
            boost::asio::steady_timer tick(boost::cobalt::this_thread::get_executor());
            tick.expires_after(std::chrono::milliseconds(10));
            co_await tick.async_wait(boost::cobalt::use_op);
            child.cancel();
            try
            {
                co_await std::move(child);
            }
            catch (...)
            {
            }
        }
        pool.stop();
        BOOST_CHECK(!ran_when_cancelled.load());

        // 2. Cancel mid-flight: PoolDispatchOp keeps the awaiting frame alive until worker
        // finishes.
        aria2_next::core::BlockingPool pool2(2U);
        std::mutex mu;
        std::condition_variable cv;
        bool worker_started = false;
        bool allow_exit = false;
        bool worker_finished = false;
        {
            auto inflight_fn = [&]() -> boost::cobalt::promise<void>
            {
                co_await pool2.asyncRun(
                    [&]
                    {
                        std::unique_lock lock(mu);
                        worker_started = true;
                        cv.notify_all();
                        cv.wait(lock, [&] { return allow_exit; });
                        worker_finished = true;
                    });
            };
            auto inflight = inflight_fn();
            boost::asio::steady_timer poll_timer(boost::cobalt::this_thread::get_executor());
            for (int i = 0; i < 200; ++i)
            {
                {
                    std::lock_guard lock(mu);
                    if (worker_started)
                    {
                        break;
                    }
                }
                poll_timer.expires_after(std::chrono::milliseconds(5));
                co_await poll_timer.async_wait(boost::cobalt::use_op);
            }
            BOOST_REQUIRE(worker_started);
            inflight.cancel();
            {
                std::lock_guard lock(mu);
                allow_exit = true;
                cv.notify_all();
            }
            co_await std::move(inflight);
            BOOST_CHECK(worker_finished);
        }

        // 3. ClientTlsContext::asyncGet() inside boost::cobalt::race with immediate timer
        //    must never trigger a use-after-free when ClientTlsContext is destroyed immediately.
        {
            auto tls =
                std::make_unique<aria2_next::net::ClientTlsContext>(pool2, TlsContextOptions{});
            auto short_sleep = []() -> boost::cobalt::promise<void>
            {
                boost::asio::steady_timer t(boost::cobalt::this_thread::get_executor());
                t.expires_after(std::chrono::milliseconds(1));
                co_await t.async_wait(boost::cobalt::use_op);
            };
            static_cast<void>(co_await boost::cobalt::race(tls->asyncGet(), short_sleep()));
            tls.reset();
#ifdef ARIA2_NEXT_HAVE_HTTP3
            auto quic =
                std::make_unique<aria2_next::net::ClientTlsContext>(pool2, TlsContextOptions{});
            static_cast<void>(co_await boost::cobalt::race(quic->asyncGetHttp3({}), short_sleep()));
            quic.reset();
#endif
        }
        pool2.stop();
    };
    boost::cobalt::run(run());
}

namespace
{
    BOOST_AUTO_TEST_CASE(DnsLiteralThenConcurrentHostnameTest)
    {
        auto run = []() -> boost::cobalt::task<void>
        {
            constexpr std::uint16_t http_port = 80;
            constexpr std::uint16_t https_port = 443;
            constexpr std::uint16_t first_port = 8080;
            constexpr std::uint16_t second_port = 8081;
            constexpr std::uint16_t system_port = 9000;
            DnsResolver resolver;
            const auto ipv4 = co_await resolver.asyncResolve("127.0.0.1", http_port);
            BOOST_REQUIRE_EQUAL(ipv4.size(), 1U);
            BOOST_CHECK(ipv4.front().address().is_v4());
            BOOST_CHECK_EQUAL(ipv4.front().port(), 80U);
            const auto ipv6 = co_await resolver.asyncResolve("[::1]", https_port);
            BOOST_REQUIRE_EQUAL(ipv6.size(), 1U);
            BOOST_CHECK(ipv6.front().address().is_v6());
            BOOST_CHECK_EQUAL(ipv6.front().port(), 443U);

            auto first = resolver.asyncResolve("localhost", first_port);
            auto second = resolver.asyncResolve("localhost", second_port);
            const auto first_result = co_await std::move(first);
            const auto second_result = co_await std::move(second);
            BOOST_REQUIRE(!first_result.empty());
            BOOST_REQUIRE(!second_result.empty());
            for (const auto& endpoint : first_result)
            {
                BOOST_CHECK_EQUAL(endpoint.port(), 8080U);
            }
            for (const auto& endpoint : second_result)
            {
                BOOST_CHECK_EQUAL(endpoint.port(), 8081U);
            }
            const auto cached = co_await resolver.asyncResolve("LOCALHOST", first_port);
            BOOST_CHECK(cached == first_result);

            DnsConfig config;
            config.disable_ipv6_ = true;
            DnsResolver ipv4_only(config);
            bool rejected = false;
            try
            {
                static_cast<void>(co_await ipv4_only.asyncResolve("[::1]", http_port));
            }
            catch (const std::runtime_error&)
            {
                rejected = true;
            }
            BOOST_CHECK(rejected);
            config.async_dns_ = false;
            DnsResolver system(config);
            const auto endpoints = co_await system.asyncResolve("localhost", system_port);
            BOOST_REQUIRE(!endpoints.empty());
            for (const auto& endpoint : endpoints)
            {
                BOOST_CHECK(endpoint.address().is_v4());
                BOOST_CHECK_EQUAL(endpoint.port(), 9000U);
            }
        };
        boost::cobalt::run(run());
    }

} // namespace

BOOST_AUTO_TEST_CASE(socketRecvBufferSizeTest)
{
    auto run = []() -> boost::cobalt::task<void>
    {
        // Direct applySocketRecvBufferSize() on an open TCP socket.
        CobaltTcpSocket sock(boost::cobalt::this_thread::get_executor());
        sock.open(boost::asio::ip::tcp::v4());
        boost::asio::socket_base::receive_buffer_size before;
        sock.get_option(before);
        aria2_next::net::applySocketRecvBufferSize(sock, 0U);
        boost::asio::socket_base::receive_buffer_size unchanged;
        sock.get_option(unchanged);
        BOOST_CHECK_EQUAL(unchanged.value(), before.value());

        constexpr int requested = 262144;
        aria2_next::net::applySocketRecvBufferSize(sock, static_cast<std::size_t>(requested));
        boost::asio::socket_base::receive_buffer_size after;
        sock.get_option(after);
        BOOST_CHECK_GE(after.value(), requested);
        sock.close();

        // connectThroughProxy() propagates recv_buffer_size to the connected socket.
        boost::asio::ip::tcp::acceptor acceptor(
            boost::cobalt::this_thread::get_executor(),
            boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address_v4("127.0.0.1"), 0U));
        const auto port = acceptor.local_endpoint().port();
        auto accept_one = [&]() -> boost::cobalt::promise<void>
        {
            CobaltTcpSocket peer(boost::cobalt::this_thread::get_executor());
            co_await acceptor.async_accept(peer, boost::cobalt::use_op);
            peer.close();
        };
        auto server_job = accept_one();
        DnsResolver resolver;
        auto client_sock = co_await connectThroughProxy(resolver, {}, "127.0.0.1", port,
                                                        static_cast<std::size_t>(requested));
        boost::asio::socket_base::receive_buffer_size connected_buf;
        client_sock.get_option(connected_buf);
        BOOST_CHECK_GE(connected_buf.value(), requested);
        client_sock.close();
        co_await std::move(server_job);
        acceptor.close();
    };
    boost::cobalt::run(run());
}
