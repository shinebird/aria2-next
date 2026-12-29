#define BOOST_TEST_MODULE Aria2NextFtpAndSftpTests
#include "checksum/DigestEngine.hpp"
#include "core/BlockingPool.hpp"
#include "core/ExitCode.hpp"
#include "core/RateLimiter.hpp"
#include "core/StreamDownloadTask.hpp"
#include "net/DnsResolver.hpp"
#include "net/TlsContextFactory.hpp"
#include "option/OptionStore.hpp"
#include "option/PrefId.hpp"
#include "protocol/ftp/FtpClient.hpp"
#include "protocol/ftp/FtpReply.hpp"
#include "protocol/sftp/SftpClient.hpp"
#include "storage/ResumeDatabase.hpp"
#include "util/TimeParse.hpp"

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
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/asio/buffer.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/stream.hpp>
#include <boost/asio/ssl/stream_base.hpp>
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
#include <boost/test/unit_test.hpp>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

namespace
{
    using aria2_next::checksum::DigestEngine;
    using aria2_next::core::BlockingPool;
    using aria2_next::core::ExitCode;
    using aria2_next::core::RateLimiter;
    using aria2_next::core::StreamDownloadTask;
    using aria2_next::option::applyDefaultValues;
    using aria2_next::option::OptionStore;
    using aria2_next::option::PrefId;
    using aria2_next::protocol::ftp::FtpSecurityMode;
    using aria2_next::protocol::ftp::FtpTransferType;
    using aria2_next::protocol::ftp::isPrivateOrZeroIpv4;
    using aria2_next::protocol::ftp::parseEpsvReply;
    using aria2_next::protocol::ftp::parseFtpUri;
    using aria2_next::protocol::ftp::parseMdtmReply;
    using aria2_next::protocol::ftp::parsePasvReply;
    using aria2_next::protocol::ftp::parsePwdReply;
    using aria2_next::storage::PersistedTaskState;
    using aria2_next::storage::ResumeDatabase;
    using aria2_next::storage::ResumeRecord;
    using aria2_next::util::parseHttpDate;

    auto makePayload(std::size_t size) -> std::string
    {
        std::string out(size, '\0');
        for (std::size_t i = 0U; i < size; ++i)
        {
            out[i] = static_cast<char>((i * 53U + 11U) & 0xFFU);
        }
        return out;
    }

    auto sha256Hex(std::string_view data) -> std::string
    {
        auto eng = DigestEngine::create("sha-256");
        BOOST_REQUIRE(eng.has_value());
        eng->update(std::as_bytes(std::span<const char>(data)));
        return eng->finalizeHex();
    }

    auto createSelfSignedTlsServerCtx() -> boost::asio::ssl::context
    {
        boost::asio::ssl::context ctx(boost::asio::ssl::context::tls_server);
        ctx.set_options(boost::asio::ssl::context::default_workarounds |
                        boost::asio::ssl::context::no_sslv2 | boost::asio::ssl::context::no_sslv3);
        SSL_CTX_set_session_cache_mode(ctx.native_handle(), SSL_SESS_CACHE_SERVER);
        const unsigned char sid_ctx[] = "aria2-next-ftps-test";
        SSL_CTX_set_session_id_context(ctx.native_handle(), sid_ctx, sizeof(sid_ctx));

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
        X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>("127.0.0.1"), -1, -1, 0);
        X509_set_subject_name(x509.get(), name.get());
        X509_set_issuer_name(x509.get(), name.get());
        BOOST_REQUIRE_EQUAL(X509_sign(x509.get(), pkey.get(), EVP_sha256()), 256);

        BOOST_REQUIRE_EQUAL(SSL_CTX_use_certificate(ctx.native_handle(), x509.get()), 1);
        BOOST_REQUIRE_EQUAL(SSL_CTX_use_PrivateKey(ctx.native_handle(), pkey.get()), 1);
        return ctx;
    }

    // -------------------------------------------------------------------------
    // Embedded Mock FTP / Explicit FTPS / Implicit FTPS Server
    // -------------------------------------------------------------------------
    struct EmbeddedFtpServer
    {
            boost::asio::ip::tcp::acceptor acceptor_;
            boost::asio::ssl::context* tls_ctx_ = nullptr;
            bool implicit_tls_ = false;
            bool reject_epsv_ = false;
            std::string payload_;
            std::atomic<bool> stop_{false};
            std::atomic<std::uint32_t> connections_{0U};
            std::atomic<std::uint32_t> retr_count_{0U};
            std::atomic<std::uint32_t> mdtm_count_{0U};
            std::atomic<std::uint32_t> rest_count_{0U};
            std::atomic<std::uint32_t> pwd_count_{0U};
            std::atomic<std::uint32_t> epsv_count_{0U};
            std::atomic<std::uint32_t> abor_count_{0U};
            std::atomic<std::uint32_t> data_tls_reused_{0U};
            std::atomic<std::uint32_t> ctrl_tls_reused_{0U};

            EmbeddedFtpServer(std::string payload, boost::asio::ssl::context* tls_ctx = nullptr,
                              bool implicit_tls = false)
                : acceptor_(boost::cobalt::this_thread::get_executor(),
                            boost::asio::ip::tcp::endpoint(
                                boost::asio::ip::make_address_v4("127.0.0.1"), 0U)),
                  tls_ctx_(tls_ctx), implicit_tls_(implicit_tls), payload_(std::move(payload))
            {
            }

            [[nodiscard]] auto port() const -> std::uint16_t
            {
                return acceptor_.local_endpoint().port();
            }

            auto handleClient(boost::asio::ip::tcp::socket raw_sock) -> boost::cobalt::task<void>
            {
                connections_.fetch_add(1U, std::memory_order_relaxed);
                try
                {
                    using SslSock = boost::asio::ssl::stream<boost::asio::ip::tcp::socket>;
                    std::optional<boost::asio::ip::tcp::socket> plain_ctrl;
                    std::unique_ptr<SslSock> tls_ctrl;
                    bool ctrl_is_tls = false;
                    bool data_prot_p = false;
                    std::string rx_buf;

                    if (implicit_tls_ && tls_ctx_ != nullptr)
                    {
                        tls_ctrl = std::make_unique<SslSock>(std::move(raw_sock), *tls_ctx_);
                        co_await tls_ctrl->async_handshake(boost::asio::ssl::stream_base::server,
                                                           boost::cobalt::use_op);
                        if (SSL_session_reused(tls_ctrl->native_handle()) == 1)
                        {
                            ctrl_tls_reused_.fetch_add(1U, std::memory_order_relaxed);
                        }
                        ctrl_is_tls = true;
                    }
                    else
                    {
                        plain_ctrl.emplace(std::move(raw_sock));
                    }

                    auto writeCtrl = [&](std::string_view text) -> boost::cobalt::promise<void>
                    {
                        if (ctrl_is_tls)
                        {
                            co_await boost::asio::async_write(*tls_ctrl, boost::asio::buffer(text),
                                                              boost::cobalt::use_op);
                        }
                        else
                        {
                            co_await boost::asio::async_write(
                                *plain_ctrl, boost::asio::buffer(text), boost::cobalt::use_op);
                        }
                    };

                    auto readCtrlLine = [&]() -> boost::cobalt::promise<std::string>
                    {
                        const std::size_t n =
                            ctrl_is_tls ? co_await boost::asio::async_read_until(
                                              *tls_ctrl, boost::asio::dynamic_buffer(rx_buf), "\n",
                                              boost::cobalt::use_op)
                                        : co_await boost::asio::async_read_until(
                                              *plain_ctrl, boost::asio::dynamic_buffer(rx_buf),
                                              "\n", boost::cobalt::use_op);
                        std::string line = rx_buf.substr(0U, n);
                        rx_buf.erase(0U, n);
                        while (!line.empty() && (line.back() == '\r' || line.back() == '\n'))
                        {
                            line.pop_back();
                        }
                        co_return line;
                    };

                    co_await writeCtrl("220 aria2-next-mock-ftp ready\r\n");

                    std::unique_ptr<boost::asio::ip::tcp::acceptor> pasv_acceptor;
                    std::optional<boost::asio::ip::tcp::endpoint> active_ep;
                    std::uint64_t rest_offset = 0U;

                    while (!stop_.load(std::memory_order_relaxed))
                    {
                        std::string line = co_await readCtrlLine();
                        const auto sp = line.find(' ');
                        std::string cmd = (sp == std::string::npos) ? line : line.substr(0U, sp);
                        std::string arg =
                            (sp == std::string::npos) ? std::string{} : line.substr(sp + 1U);
                        std::ranges::transform(cmd, cmd.begin(), [](unsigned char c) -> char
                                               { return static_cast<char>(std::toupper(c)); });

                        if (cmd == "AUTH" && tls_ctx_ != nullptr && !ctrl_is_tls)
                        {
                            co_await writeCtrl("234 Proceed with TLS negotiation\r\n");
                            tls_ctrl = std::make_unique<SslSock>(std::move(*plain_ctrl), *tls_ctx_);
                            plain_ctrl.reset();
                            co_await tls_ctrl->async_handshake(
                                boost::asio::ssl::stream_base::server, boost::cobalt::use_op);
                            if (SSL_session_reused(tls_ctrl->native_handle()) == 1)
                            {
                                ctrl_tls_reused_.fetch_add(1U, std::memory_order_relaxed);
                            }
                            ctrl_is_tls = true;
                        }
                        else if (cmd == "USER")
                        {
                            co_await writeCtrl("331 Password required\r\n");
                        }
                        else if (cmd == "PASS")
                        {
                            co_await writeCtrl("230 Login successful\r\n");
                        }
                        else if (cmd == "PBSZ")
                        {
                            co_await writeCtrl("200 PBSZ=0\r\n");
                        }
                        else if (cmd == "PROT")
                        {
                            data_prot_p = (arg == "P" || arg == "p");
                            co_await writeCtrl("200 PROT P enabled\r\n");
                        }
                        else if (cmd == "TYPE")
                        {
                            co_await writeCtrl("200 Type set\r\n");
                        }
                        else if (cmd == "PWD")
                        {
                            pwd_count_.fetch_add(1U, std::memory_order_relaxed);
                            co_await writeCtrl("257 \"/\" is current directory\r\n");
                        }
                        else if (cmd == "CWD")
                        {
                            co_await writeCtrl("250 Directory changed\r\n");
                        }
                        else if (cmd == "MDTM")
                        {
                            mdtm_count_.fetch_add(1U, std::memory_order_relaxed);
                            co_await writeCtrl("213 20260115123045\r\n");
                        }
                        else if (cmd == "SIZE")
                        {
                            if (arg.find("missing") != std::string::npos)
                            {
                                co_await writeCtrl("550 No such file\r\n");
                            }
                            else
                            {
                                co_await writeCtrl("213 " + std::to_string(payload_.size()) +
                                                   "\r\n");
                            }
                        }
                        else if (cmd == "REST")
                        {
                            rest_count_.fetch_add(1U, std::memory_order_relaxed);
                            rest_offset = std::stoull(arg);
                            co_await writeCtrl("350 Restarting at " + arg + "\r\n");
                        }
                        else if (cmd == "EPSV")
                        {
                            epsv_count_.fetch_add(1U, std::memory_order_relaxed);
                            if (reject_epsv_)
                            {
                                co_await writeCtrl("502 EPSV not supported\r\n");
                                continue;
                            }
                            active_ep.reset();
                            pasv_acceptor = std::make_unique<boost::asio::ip::tcp::acceptor>(
                                boost::cobalt::this_thread::get_executor(),
                                boost::asio::ip::tcp::endpoint(
                                    boost::asio::ip::make_address_v4("127.0.0.1"), 0U));
                            const auto p = pasv_acceptor->local_endpoint().port();
                            co_await writeCtrl("229 Entering Extended Passive Mode (|||" +
                                               std::to_string(p) + "|)\r\n");
                        }
                        else if (cmd == "PASV")
                        {
                            active_ep.reset();
                            pasv_acceptor = std::make_unique<boost::asio::ip::tcp::acceptor>(
                                boost::cobalt::this_thread::get_executor(),
                                boost::asio::ip::tcp::endpoint(
                                    boost::asio::ip::make_address_v4("127.0.0.1"), 0U));
                            const auto p = pasv_acceptor->local_endpoint().port();
                            co_await writeCtrl("227 Entering Passive Mode (127,0,0,1," +
                                               std::to_string((p >> 8U) & 0xFFU) + "," +
                                               std::to_string(p & 0xFFU) + ").\r\n");
                        }
                        else if (cmd == "EPRT")
                        {
                            pasv_acceptor.reset();
                            // |1|127.0.0.1|port|
                            const auto d1 = arg.find('|', 1U);
                            const auto d2 = arg.find('|', d1 + 1U);
                            const auto d3 = arg.find('|', d2 + 1U);
                            const std::string ip = arg.substr(d1 + 1U, d2 - d1 - 1U);
                            const auto p = static_cast<std::uint16_t>(
                                std::stoul(arg.substr(d2 + 1U, d3 - d2 - 1U)));
                            active_ep = boost::asio::ip::tcp::endpoint(
                                boost::asio::ip::make_address(ip), p);
                            co_await writeCtrl("200 EPRT OK\r\n");
                        }
                        else if (cmd == "RETR")
                        {
                            retr_count_.fetch_add(1U, std::memory_order_relaxed);
                            boost::asio::ip::tcp::socket data_sock(
                                boost::cobalt::this_thread::get_executor());
                            if (pasv_acceptor)
                            {
                                co_await pasv_acceptor->async_accept(data_sock,
                                                                     boost::cobalt::use_op);
                                pasv_acceptor.reset();
                            }
                            else if (active_ep.has_value())
                            {
                                co_await data_sock.async_connect(*active_ep, boost::cobalt::use_op);
                                active_ep.reset();
                            }
                            co_await writeCtrl("150 Opening data connection\r\n");

                            const std::size_t off = static_cast<std::size_t>(
                                std::min<std::uint64_t>(rest_offset, payload_.size()));
                            rest_offset = 0U;
                            const std::string_view slice(payload_.data() + off,
                                                         payload_.size() - off);

                            bool transfer_failed = false;
                            try
                            {
                                if (data_prot_p && tls_ctx_ != nullptr)
                                {
                                    SslSock data_tls(std::move(data_sock), *tls_ctx_);
                                    co_await data_tls.async_handshake(
                                        boost::asio::ssl::stream_base::server,
                                        boost::cobalt::use_op);
                                    if (SSL_session_reused(data_tls.native_handle()) == 1)
                                    {
                                        data_tls_reused_.fetch_add(1U, std::memory_order_relaxed);
                                    }
                                    co_await boost::asio::async_write(data_tls,
                                                                      boost::asio::buffer(slice),
                                                                      boost::cobalt::use_op);
                                    boost::system::error_code sh_ec;
                                    try
                                    {
                                        co_await data_tls.async_shutdown(boost::cobalt::use_op);
                                    }
                                    catch (...)
                                    {
                                    }
                                }
                                else
                                {
                                    co_await boost::asio::async_write(data_sock,
                                                                      boost::asio::buffer(slice),
                                                                      boost::cobalt::use_op);
                                    boost::system::error_code ignored;
                                    data_sock.shutdown(boost::asio::ip::tcp::socket::shutdown_both,
                                                       ignored);
                                    data_sock.close(ignored);
                                }
                                co_await writeCtrl("226 Transfer complete\r\n");
                            }
                            catch (...)
                            {
                                transfer_failed = true;
                            }
                            if (transfer_failed)
                            {
                                co_await writeCtrl("426 Connection closed\r\n");
                            }
                        }
                        else if (cmd == "ABOR")
                        {
                            abor_count_.fetch_add(1U, std::memory_order_relaxed);
                            co_await writeCtrl("226 ABOR complete\r\n");
                        }
                        else if (cmd == "QUIT")
                        {
                            co_await writeCtrl("221 Bye\r\n");
                            break;
                        }
                        else
                        {
                            co_await writeCtrl("502 Command not implemented\r\n");
                        }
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
                                         handleClient(std::move(sock)),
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

    // -------------------------------------------------------------------------
    // Embedded Loopback SOCKS5h Relay Server (forwards TCP to 127.0.0.1:<port>)
    // -------------------------------------------------------------------------
    struct EmbeddedSocks5Relay
    {
            boost::asio::ip::tcp::acceptor acceptor_;
            std::atomic<bool> stop_{false};
            std::atomic<std::uint32_t> tunnels_opened_{0U};

            EmbeddedSocks5Relay()
                : acceptor_(boost::cobalt::this_thread::get_executor(),
                            boost::asio::ip::tcp::endpoint(
                                boost::asio::ip::make_address_v4("127.0.0.1"), 0U))
            {
            }

            [[nodiscard]] auto port() const -> std::uint16_t
            {
                return acceptor_.local_endpoint().port();
            }

            static auto pumpHalf(boost::asio::ip::tcp::socket& src,
                                 boost::asio::ip::tcp::socket& dst) -> boost::cobalt::task<void>
            {
                try
                {
                    std::array<char, 16384> buf{};
                    while (true)
                    {
                        const std::size_t n = co_await src.async_read_some(boost::asio::buffer(buf),
                                                                           boost::cobalt::use_op);
                        if (n == 0U)
                        {
                            break;
                        }
                        co_await boost::asio::async_write(dst, boost::asio::buffer(buf.data(), n),
                                                          boost::cobalt::use_op);
                    }
                }
                catch (...)
                {
                }
                boost::system::error_code ignored;
                dst.shutdown(boost::asio::ip::tcp::socket::shutdown_send, ignored);
            }

            auto handleClient(boost::asio::ip::tcp::socket client) -> boost::cobalt::task<void>
            {
                try
                {
                    std::array<std::uint8_t, 2> hdr{};
                    co_await boost::asio::async_read(client, boost::asio::buffer(hdr),
                                                     boost::cobalt::use_op);
                    std::vector<std::uint8_t> methods(hdr[1]);
                    co_await boost::asio::async_read(client, boost::asio::buffer(methods),
                                                     boost::cobalt::use_op);
                    const std::array<std::uint8_t, 2> no_auth{0x05U, 0x00U};
                    co_await boost::asio::async_write(client, boost::asio::buffer(no_auth),
                                                      boost::cobalt::use_op);

                    std::array<std::uint8_t, 4> req{};
                    co_await boost::asio::async_read(client, boost::asio::buffer(req),
                                                     boost::cobalt::use_op);
                    std::string target_ip = "127.0.0.1";
                    if (req[3] == 0x01U)
                    {
                        std::array<std::uint8_t, 4> ip{};
                        co_await boost::asio::async_read(client, boost::asio::buffer(ip),
                                                         boost::cobalt::use_op);
                        target_ip = std::to_string(ip[0]) + "." + std::to_string(ip[1]) + "." +
                                    std::to_string(ip[2]) + "." + std::to_string(ip[3]);
                    }
                    else if (req[3] == 0x03U)
                    {
                        std::uint8_t dlen = 0U;
                        co_await boost::asio::async_read(client, boost::asio::buffer(&dlen, 1U),
                                                         boost::cobalt::use_op);
                        std::string dom(dlen, '\0');
                        co_await boost::asio::async_read(client, boost::asio::buffer(dom),
                                                         boost::cobalt::use_op);
                        target_ip = "127.0.0.1";
                    }
                    std::array<std::uint8_t, 2> pbuf{};
                    co_await boost::asio::async_read(client, boost::asio::buffer(pbuf),
                                                     boost::cobalt::use_op);
                    const auto target_port = static_cast<std::uint16_t>((pbuf[0] << 8U) | pbuf[1]);

                    auto upstream = std::make_shared<boost::asio::ip::tcp::socket>(
                        boost::cobalt::this_thread::get_executor());
                    co_await upstream->async_connect(
                        boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address_v4(target_ip),
                                                       target_port),
                        boost::cobalt::use_op);

                    const std::array<std::uint8_t, 10> rep{0x05U, 0x00U, 0x00U, 0x01U, 127U,
                                                           0U,    0U,    1U,    0U,    0U};
                    co_await boost::asio::async_write(client, boost::asio::buffer(rep),
                                                      boost::cobalt::use_op);
                    tunnels_opened_.fetch_add(1U, std::memory_order_relaxed);

                    auto client_ptr =
                        std::make_shared<boost::asio::ip::tcp::socket>(std::move(client));
                    boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(),
                                         [](std::shared_ptr<boost::asio::ip::tcp::socket> a,
                                            std::shared_ptr<boost::asio::ip::tcp::socket> b)
                                             -> boost::cobalt::task<void>
                                         { co_await pumpHalf(*a, *b); }(client_ptr, upstream),
                                         [](std::exception_ptr) -> void {});
                    co_await pumpHalf(*upstream, *client_ptr);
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
                                         handleClient(std::move(sock)),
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

    // -------------------------------------------------------------------------
    // Minimal OpenSSL-backed Loopback SSH2 + SFTP v3 Server
    // (curve25519-sha256 + ssh-ed25519 + aes128-ctr + hmac-sha2-256)
    // -------------------------------------------------------------------------
    namespace ssh_mock
    {
        auto pushU32(std::vector<std::uint8_t>& out, std::uint32_t v) -> void
        {
            out.push_back(static_cast<std::uint8_t>((v >> 24U) & 0xFFU));
            out.push_back(static_cast<std::uint8_t>((v >> 16U) & 0xFFU));
            out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
            out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
        }

        auto pushU64(std::vector<std::uint8_t>& out, std::uint64_t v) -> void
        {
            pushU32(out, static_cast<std::uint32_t>(v >> 32U));
            pushU32(out, static_cast<std::uint32_t>(v & 0xFFFFFFFFU));
        }

        auto pushStr(std::vector<std::uint8_t>& out, std::string_view s) -> void
        {
            pushU32(out, static_cast<std::uint32_t>(s.size()));
            for (const char ch : s)
            {
                out.push_back(static_cast<std::uint8_t>(ch));
            }
        }

        auto pushBytes(std::vector<std::uint8_t>& out, std::span<const std::uint8_t> b) -> void
        {
            pushU32(out, static_cast<std::uint32_t>(b.size()));
            out.insert(out.end(), b.begin(), b.end());
        }

        auto pushMpint(std::vector<std::uint8_t>& out, std::span<const std::uint8_t> raw) -> void
        {
            std::size_t first = 0U;
            while (first < raw.size() && raw[first] == 0U)
            {
                ++first;
            }
            if (first == raw.size())
            {
                pushU32(out, 0U);
                return;
            }
            const bool need_zero = (raw[first] & 0x80U) != 0U;
            const std::size_t len = (raw.size() - first) + (need_zero ? 1U : 0U);
            pushU32(out, static_cast<std::uint32_t>(len));
            if (need_zero)
            {
                out.push_back(0U);
            }
            out.insert(out.end(), raw.begin() + static_cast<std::ptrdiff_t>(first), raw.end());
        }

        auto readU32(const std::uint8_t* p) noexcept -> std::uint32_t
        {
            return (static_cast<std::uint32_t>(p[0]) << 24U) |
                   (static_cast<std::uint32_t>(p[1]) << 16U) |
                   (static_cast<std::uint32_t>(p[2]) << 8U) | static_cast<std::uint32_t>(p[3]);
        }

        auto readU64(const std::uint8_t* p) noexcept -> std::uint64_t
        {
            return (static_cast<std::uint64_t>(readU32(p)) << 32U) | readU32(p + 4);
        }

        auto readStr(const std::vector<std::uint8_t>& buf, std::size_t& off) -> std::string
        {
            if (off + 4U > buf.size())
            {
                return {};
            }
            const std::uint32_t len = readU32(buf.data() + off);
            off += 4U;
            if (off + len > buf.size())
            {
                return {};
            }
            std::string s(reinterpret_cast<const char*>(buf.data() + off), len);
            off += len;
            return s;
        }

        auto deriveKey(std::span<const std::uint8_t> k_mpint, std::span<const std::uint8_t> h,
                       char letter, std::span<const std::uint8_t> session_id, std::size_t needed)
            -> std::vector<std::uint8_t>
        {
            std::vector<std::uint8_t> out;
            std::array<std::uint8_t, 32> digest{};
            {
                std::vector<std::uint8_t> in;
                in.insert(in.end(), k_mpint.begin(), k_mpint.end());
                in.insert(in.end(), h.begin(), h.end());
                in.push_back(static_cast<std::uint8_t>(letter));
                in.insert(in.end(), session_id.begin(), session_id.end());
                SHA256(in.data(), in.size(), digest.data());
                out.insert(out.end(), digest.begin(), digest.end());
            }
            while (out.size() < needed)
            {
                std::vector<std::uint8_t> in;
                in.insert(in.end(), k_mpint.begin(), k_mpint.end());
                in.insert(in.end(), h.begin(), h.end());
                in.insert(in.end(), out.begin(), out.end());
                SHA256(in.data(), in.size(), digest.data());
                out.insert(out.end(), digest.begin(), digest.end());
            }
            out.resize(needed);
            return out;
        }
    } // namespace ssh_mock

    struct EmbeddedSftpServer
    {
            boost::asio::ip::tcp::acceptor acceptor_;
            std::string payload_;
            std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> host_key_;
            std::vector<std::uint8_t> host_key_blob_;
            std::string host_key_sha256_hex_;
            std::atomic<bool> stop_{false};
            std::atomic<std::uint32_t> connections_{0U};
            std::atomic<std::uint32_t> close_handle_count_{0U};

            explicit EmbeddedSftpServer(std::string payload)
                : acceptor_(boost::cobalt::this_thread::get_executor(),
                            boost::asio::ip::tcp::endpoint(
                                boost::asio::ip::make_address_v4("127.0.0.1"), 0U)),
                  payload_(std::move(payload)),
                  host_key_(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"), &EVP_PKEY_free)
            {
                BOOST_REQUIRE(host_key_ != nullptr);
                std::array<std::uint8_t, 32> raw_pub{};
                std::size_t pub_len = raw_pub.size();
                BOOST_REQUIRE_EQUAL(
                    EVP_PKEY_get_raw_public_key(host_key_.get(), raw_pub.data(), &pub_len), 1);
                ssh_mock::pushStr(host_key_blob_, "ssh-ed25519");
                ssh_mock::pushBytes(host_key_blob_, raw_pub);
                host_key_sha256_hex_ = sha256Hex(std::string_view(
                    reinterpret_cast<const char*>(host_key_blob_.data()), host_key_blob_.size()));
            }

            [[nodiscard]] auto port() const -> std::uint16_t
            {
                return acceptor_.local_endpoint().port();
            }

            auto handleSession(boost::asio::ip::tcp::socket sock) -> boost::cobalt::task<void>
            {
                connections_.fetch_add(1U, std::memory_order_relaxed);
                try
                {
                    // 1. Banner exchange
                    constexpr std::string_view server_banner = "SSH-2.0-Aria2NextMockSsh";
                    const std::string server_banner_wire = std::string(server_banner) + "\r\n";
                    co_await boost::asio::async_write(sock, boost::asio::buffer(server_banner_wire),
                                                      boost::cobalt::use_op);

                    std::string banner_buf;
                    const std::size_t bn = co_await boost::asio::async_read_until(
                        sock, boost::asio::dynamic_buffer(banner_buf), "\n", boost::cobalt::use_op);
                    std::string client_banner = banner_buf.substr(0U, bn);
                    banner_buf.erase(0U, bn);
                    while (!client_banner.empty() &&
                           (client_banner.back() == '\r' || client_banner.back() == '\n'))
                    {
                        client_banner.pop_back();
                    }

                    // Buffered reader that consumes any bytes already in banner_buf first
                    auto readExact = [&](std::uint8_t* dst,
                                         std::size_t len) -> boost::cobalt::promise<void>
                    {
                        std::size_t done = 0U;
                        if (!banner_buf.empty())
                        {
                            const std::size_t take = std::min(len, banner_buf.size());
                            std::memcpy(dst, banner_buf.data(), take);
                            banner_buf.erase(0U, take);
                            done += take;
                        }
                        if (done < len)
                        {
                            co_await boost::asio::async_read(
                                sock, boost::asio::buffer(dst + done, len - done),
                                boost::cobalt::use_op);
                        }
                    };

                    bool encrypted = false;
                    std::uint32_t seq_c2s = 0U;
                    std::uint32_t seq_s2c = 0U;
                    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> enc_ctx(
                        nullptr, &EVP_CIPHER_CTX_free);
                    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> dec_ctx(
                        nullptr, &EVP_CIPHER_CTX_free);
                    std::vector<std::uint8_t> mac_c2s;
                    std::vector<std::uint8_t> mac_s2c;

                    auto sendPacket =
                        [&](std::span<const std::uint8_t> payload) -> boost::cobalt::promise<void>
                    {
                        const std::size_t block_size = encrypted ? 16U : 8U;
                        std::size_t pad_len =
                            block_size - ((4U + 1U + payload.size()) % block_size);
                        if (pad_len < 4U)
                        {
                            pad_len += block_size;
                        }
                        const auto packet_len =
                            static_cast<std::uint32_t>(1U + payload.size() + pad_len);

                        std::vector<std::uint8_t> plain;
                        plain.reserve(4U + packet_len);
                        ssh_mock::pushU32(plain, packet_len);
                        plain.push_back(static_cast<std::uint8_t>(pad_len));
                        plain.insert(plain.end(), payload.begin(), payload.end());
                        plain.resize(plain.size() + pad_len, 0U);

                        std::vector<std::uint8_t> wire;
                        if (encrypted)
                        {
                            // Compute HMAC-SHA2-256 over (seq_s2c || plain)
                            std::vector<std::uint8_t> mac_in;
                            ssh_mock::pushU32(mac_in, seq_s2c);
                            mac_in.insert(mac_in.end(), plain.begin(), plain.end());
                            std::array<std::uint8_t, 32> mac{};
                            unsigned int mac_len = 0U;
                            HMAC(EVP_sha256(), mac_s2c.data(), static_cast<int>(mac_s2c.size()),
                                 mac_in.data(), mac_in.size(), mac.data(), &mac_len);

                            wire.resize(plain.size() + 32U);
                            int outl = 0;
                            EVP_EncryptUpdate(enc_ctx.get(), wire.data(), &outl, plain.data(),
                                              static_cast<int>(plain.size()));
                            std::memcpy(wire.data() + plain.size(), mac.data(), 32U);
                        }
                        else
                        {
                            wire = std::move(plain);
                        }
                        ++seq_s2c;
                        co_await boost::asio::async_write(sock, boost::asio::buffer(wire),
                                                          boost::cobalt::use_op);
                    };

                    auto recvPacket = [&]() -> boost::cobalt::promise<std::vector<std::uint8_t>>
                    {
                        std::array<std::uint8_t, 4> len_buf{};
                        co_await readExact(len_buf.data(), 4U);
                        std::array<std::uint8_t, 4> len_plain = len_buf;
                        if (encrypted)
                        {
                            int outl = 0;
                            EVP_DecryptUpdate(dec_ctx.get(), len_plain.data(), &outl,
                                              len_buf.data(), 4);
                        }
                        const std::uint32_t pkt_len = ssh_mock::readU32(len_plain.data());
                        std::vector<std::uint8_t> body(pkt_len);
                        co_await readExact(body.data(), pkt_len);
                        if (encrypted)
                        {
                            int outl = 0;
                            EVP_DecryptUpdate(dec_ctx.get(), body.data(), &outl, body.data(),
                                              static_cast<int>(pkt_len));
                            std::array<std::uint8_t, 32> mac{};
                            co_await readExact(mac.data(), 32U);
                        }
                        ++seq_c2s;
                        const std::uint8_t pad_len = body[0];
                        std::vector<std::uint8_t> payload(
                            body.begin() + 1,
                            body.begin() + static_cast<std::ptrdiff_t>(pkt_len - pad_len));
                        co_return payload;
                    };

                    // 2. KEXINIT
                    std::vector<std::uint8_t> server_kexinit;
                    server_kexinit.push_back(20U);
                    std::array<std::uint8_t, 16> cookie{};
                    RAND_bytes(cookie.data(), 16);
                    server_kexinit.insert(server_kexinit.end(), cookie.begin(), cookie.end());
                    ssh_mock::pushStr(server_kexinit, "curve25519-sha256");
                    ssh_mock::pushStr(server_kexinit, "ssh-ed25519");
                    ssh_mock::pushStr(server_kexinit, "aes128-ctr");
                    ssh_mock::pushStr(server_kexinit, "aes128-ctr");
                    ssh_mock::pushStr(server_kexinit, "hmac-sha2-256");
                    ssh_mock::pushStr(server_kexinit, "hmac-sha2-256");
                    ssh_mock::pushStr(server_kexinit, "none");
                    ssh_mock::pushStr(server_kexinit, "none");
                    ssh_mock::pushStr(server_kexinit, "");
                    ssh_mock::pushStr(server_kexinit, "");
                    server_kexinit.push_back(0U);
                    ssh_mock::pushU32(server_kexinit, 0U);

                    co_await sendPacket(server_kexinit);
                    const auto client_kexinit = co_await recvPacket();

                    // 3. KEX_ECDH_INIT (30) -> KEX_ECDH_REPLY (31)
                    const auto kex_init_msg = co_await recvPacket();
                    std::size_t off = 1U;
                    const std::uint32_t qc_len = ssh_mock::readU32(kex_init_msg.data() + off);
                    off += 4U;
                    std::vector<std::uint8_t> q_c(
                        kex_init_msg.begin() + static_cast<std::ptrdiff_t>(off),
                        kex_init_msg.begin() + static_cast<std::ptrdiff_t>(off + qc_len));

                    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> srv_eph(
                        EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"), &EVP_PKEY_free);
                    std::array<std::uint8_t, 32> q_s{};
                    std::size_t qs_len = q_s.size();
                    EVP_PKEY_get_raw_public_key(srv_eph.get(), q_s.data(), &qs_len);

                    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> cli_pub(
                        EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, q_c.data(),
                                                    q_c.size()),
                        &EVP_PKEY_free);
                    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> dctx(
                        EVP_PKEY_CTX_new(srv_eph.get(), nullptr), &EVP_PKEY_CTX_free);
                    EVP_PKEY_derive_init(dctx.get());
                    EVP_PKEY_derive_set_peer(dctx.get(), cli_pub.get());
                    std::array<std::uint8_t, 32> shared_secret{};
                    std::size_t ss_len = shared_secret.size();
                    EVP_PKEY_derive(dctx.get(), shared_secret.data(), &ss_len);

                    std::vector<std::uint8_t> k_mpint;
                    ssh_mock::pushMpint(k_mpint, shared_secret);

                    // Compute exchange hash H
                    std::vector<std::uint8_t> h_input;
                    ssh_mock::pushStr(h_input, client_banner);
                    ssh_mock::pushStr(h_input, server_banner);
                    ssh_mock::pushBytes(h_input, client_kexinit);
                    ssh_mock::pushBytes(h_input, server_kexinit);
                    ssh_mock::pushBytes(h_input, host_key_blob_);
                    ssh_mock::pushBytes(h_input, q_c);
                    ssh_mock::pushBytes(h_input, q_s);
                    h_input.insert(h_input.end(), k_mpint.begin(), k_mpint.end());
                    std::array<std::uint8_t, 32> h_hash{};
                    SHA256(h_input.data(), h_input.size(), h_hash.data());

                    // Sign H with Ed25519 host key
                    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> sctx(EVP_MD_CTX_new(),
                                                                                 &EVP_MD_CTX_free);
                    EVP_DigestSignInit(sctx.get(), nullptr, nullptr, nullptr, host_key_.get());
                    std::array<std::uint8_t, 64> raw_sig{};
                    std::size_t sig_len = raw_sig.size();
                    EVP_DigestSign(sctx.get(), raw_sig.data(), &sig_len, h_hash.data(),
                                   h_hash.size());

                    std::vector<std::uint8_t> sig_blob;
                    ssh_mock::pushStr(sig_blob, "ssh-ed25519");
                    ssh_mock::pushBytes(sig_blob, raw_sig);

                    std::vector<std::uint8_t> kex_reply;
                    kex_reply.push_back(31U);
                    ssh_mock::pushBytes(kex_reply, host_key_blob_);
                    ssh_mock::pushBytes(kex_reply, q_s);
                    ssh_mock::pushBytes(kex_reply, sig_blob);
                    co_await sendPacket(kex_reply);

                    // 4. NEWKEYS (21)
                    const std::array<std::uint8_t, 1> newkeys{21U};
                    co_await sendPacket(newkeys);
                    const auto client_newkeys = co_await recvPacket();
                    if (client_newkeys.empty() || client_newkeys[0] != 21U)
                    {
                        co_return;
                    }

                    const auto iv_c2s = ssh_mock::deriveKey(k_mpint, h_hash, 'A', h_hash, 16U);
                    const auto iv_s2c = ssh_mock::deriveKey(k_mpint, h_hash, 'B', h_hash, 16U);
                    const auto key_c2s = ssh_mock::deriveKey(k_mpint, h_hash, 'C', h_hash, 16U);
                    const auto key_s2c = ssh_mock::deriveKey(k_mpint, h_hash, 'D', h_hash, 16U);
                    mac_c2s = ssh_mock::deriveKey(k_mpint, h_hash, 'E', h_hash, 32U);
                    mac_s2c = ssh_mock::deriveKey(k_mpint, h_hash, 'F', h_hash, 32U);

                    enc_ctx.reset(EVP_CIPHER_CTX_new());
                    dec_ctx.reset(EVP_CIPHER_CTX_new());
                    EVP_EncryptInit_ex(enc_ctx.get(), EVP_aes_128_ctr(), nullptr, key_s2c.data(),
                                       iv_s2c.data());
                    EVP_DecryptInit_ex(dec_ctx.get(), EVP_aes_128_ctr(), nullptr, key_c2s.data(),
                                       iv_c2s.data());
                    encrypted = true;

                    // 5. Main SSH message loop (userauth + channel + SFTP v3)
                    std::uint32_t remote_chan_id = 0U;
                    std::vector<std::uint8_t> sftp_rx;

                    while (!stop_.load(std::memory_order_relaxed))
                    {
                        const auto pkt = co_await recvPacket();
                        if (pkt.empty())
                        {
                            break;
                        }
                        const std::uint8_t msg_type = pkt[0];

                        if (msg_type == 5U) // SSH_MSG_SERVICE_REQUEST
                        {
                            std::size_t p = 1U;
                            const auto svc = ssh_mock::readStr(pkt, p);
                            std::vector<std::uint8_t> rep{6U};
                            ssh_mock::pushStr(rep, svc);
                            co_await sendPacket(rep);
                        }
                        else if (msg_type == 50U) // SSH_MSG_USERAUTH_REQUEST
                        {
                            std::size_t p = 1U;
                            const auto user = ssh_mock::readStr(pkt, p);
                            (void)ssh_mock::readStr(pkt, p); // service
                            const auto method = ssh_mock::readStr(pkt, p);
                            if (method == "password" && p < pkt.size())
                            {
                                ++p; // boolean FALSE
                                const auto pass = ssh_mock::readStr(pkt, p);
                                if (user == "alice" && pass == "secret")
                                {
                                    const std::array<std::uint8_t, 1> ok{52U};
                                    co_await sendPacket(ok);
                                    continue;
                                }
                            }
                            std::vector<std::uint8_t> fail{51U};
                            ssh_mock::pushStr(fail, "password");
                            fail.push_back(0U);
                            co_await sendPacket(fail);
                        }
                        else if (msg_type == 90U) // SSH_MSG_CHANNEL_OPEN
                        {
                            std::size_t p = 1U;
                            (void)ssh_mock::readStr(pkt, p); // "session"
                            remote_chan_id = ssh_mock::readU32(pkt.data() + p);
                            std::vector<std::uint8_t> conf{91U};
                            ssh_mock::pushU32(conf, remote_chan_id);
                            ssh_mock::pushU32(conf, 0U);
                            ssh_mock::pushU32(conf, 2U * 1024U * 1024U);
                            ssh_mock::pushU32(conf, 32768U);
                            co_await sendPacket(conf);
                        }
                        else if (msg_type == 98U) // SSH_MSG_CHANNEL_REQUEST
                        {
                            std::vector<std::uint8_t> ok{99U};
                            ssh_mock::pushU32(ok, remote_chan_id);
                            co_await sendPacket(ok);
                        }
                        else if (msg_type == 94U) // SSH_MSG_CHANNEL_DATA
                        {
                            const std::uint32_t data_len = ssh_mock::readU32(pkt.data() + 5U);
                            sftp_rx.insert(sftp_rx.end(), pkt.begin() + 9,
                                           pkt.begin() +
                                               static_cast<std::ptrdiff_t>(9U + data_len));

                            while (sftp_rx.size() >= 4U)
                            {
                                const std::uint32_t flen = ssh_mock::readU32(sftp_rx.data());
                                if (sftp_rx.size() < 4U + flen)
                                {
                                    break;
                                }
                                std::vector<std::uint8_t> frame(
                                    sftp_rx.begin() + 4,
                                    sftp_rx.begin() + static_cast<std::ptrdiff_t>(4U + flen));
                                sftp_rx.erase(sftp_rx.begin(),
                                              sftp_rx.begin() +
                                                  static_cast<std::ptrdiff_t>(4U + flen));

                                const std::uint8_t fx_type = frame[0];
                                std::vector<std::uint8_t> fx_rep;

                                if (fx_type == 1U) // SSH_FXP_INIT
                                {
                                    fx_rep.push_back(2U); // SSH_FXP_VERSION
                                    ssh_mock::pushU32(fx_rep, 3U);
                                }
                                else if (fx_type == 17U || fx_type == 7U) // STAT / LSTAT
                                {
                                    const std::uint32_t req_id =
                                        ssh_mock::readU32(frame.data() + 1U);
                                    fx_rep.push_back(105U); // SSH_FXP_ATTRS
                                    ssh_mock::pushU32(fx_rep, req_id);
                                    ssh_mock::pushU32(fx_rep, 0x00000001U | 0x00000008U);
                                    ssh_mock::pushU64(fx_rep, payload_.size());
                                    ssh_mock::pushU32(fx_rep, 1735689600U); // atime
                                    ssh_mock::pushU32(fx_rep, 1735689600U); // mtime
                                }
                                else if (fx_type == 3U) // SSH_FXP_OPEN
                                {
                                    const std::uint32_t req_id =
                                        ssh_mock::readU32(frame.data() + 1U);
                                    fx_rep.push_back(102U); // SSH_FXP_HANDLE
                                    ssh_mock::pushU32(fx_rep, req_id);
                                    ssh_mock::pushStr(fx_rep, "h1");
                                }
                                else if (fx_type == 5U) // SSH_FXP_READ
                                {
                                    std::size_t fp = 1U;
                                    const std::uint32_t req_id =
                                        ssh_mock::readU32(frame.data() + fp);
                                    fp += 4U;
                                    (void)ssh_mock::readStr(frame, fp); // handle
                                    const std::uint64_t offset =
                                        ssh_mock::readU64(frame.data() + fp);
                                    fp += 8U;
                                    const std::uint32_t rlen = ssh_mock::readU32(frame.data() + fp);

                                    if (offset >= payload_.size())
                                    {
                                        fx_rep.push_back(101U); // SSH_FXP_STATUS
                                        ssh_mock::pushU32(fx_rep, req_id);
                                        ssh_mock::pushU32(fx_rep, 1U); // SSH_FX_EOF
                                        ssh_mock::pushStr(fx_rep, "EOF");
                                        ssh_mock::pushStr(fx_rep, "");
                                    }
                                    else
                                    {
                                        const std::size_t take =
                                            static_cast<std::size_t>(std::min<std::uint64_t>(
                                                rlen, payload_.size() - offset));
                                        fx_rep.push_back(103U); // SSH_FXP_DATA
                                        ssh_mock::pushU32(fx_rep, req_id);
                                        ssh_mock::pushStr(
                                            fx_rep,
                                            std::string_view(payload_.data() +
                                                                 static_cast<std::size_t>(offset),
                                                             take));
                                    }
                                }
                                else if (fx_type == 4U) // SSH_FXP_CLOSE
                                {
                                    close_handle_count_.fetch_add(1U, std::memory_order_relaxed);
                                    const std::uint32_t req_id =
                                        ssh_mock::readU32(frame.data() + 1U);
                                    fx_rep.push_back(101U); // SSH_FXP_STATUS
                                    ssh_mock::pushU32(fx_rep, req_id);
                                    ssh_mock::pushU32(fx_rep, 0U); // SSH_FX_OK
                                    ssh_mock::pushStr(fx_rep, "OK");
                                    ssh_mock::pushStr(fx_rep, "");
                                }

                                if (!fx_rep.empty())
                                {
                                    std::vector<std::uint8_t> wrapped;
                                    ssh_mock::pushU32(wrapped,
                                                      static_cast<std::uint32_t>(fx_rep.size()));
                                    wrapped.insert(wrapped.end(), fx_rep.begin(), fx_rep.end());

                                    std::vector<std::uint8_t> ch_data{94U};
                                    ssh_mock::pushU32(ch_data, remote_chan_id);
                                    ssh_mock::pushBytes(ch_data, wrapped);
                                    co_await sendPacket(ch_data);
                                }
                            }
                        }
                        else if (msg_type == 97U || msg_type == 1U) // CLOSE / DISCONNECT
                        {
                            break;
                        }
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

    // -------------------------------------------------------------------------
    // Tiny HTTP Range Server for Cross-Protocol Mirror Test
    // -------------------------------------------------------------------------
    struct EmbeddedSimpleHttpServer
    {
            boost::asio::ip::tcp::acceptor acceptor_;
            std::string payload_;
            std::atomic<bool> stop_{false};
            std::atomic<std::uint32_t> requests_{0U};

            explicit EmbeddedSimpleHttpServer(std::string payload)
                : acceptor_(boost::cobalt::this_thread::get_executor(),
                            boost::asio::ip::tcp::endpoint(
                                boost::asio::ip::make_address_v4("127.0.0.1"), 0U)),
                  payload_(std::move(payload))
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
                    res.set(boost::beast::http::field::accept_ranges, "bytes");

                    const auto range_hdr = req[boost::beast::http::field::range];
                    if (req.method() == boost::beast::http::verb::head)
                    {
                        res.result(boost::beast::http::status::ok);
                        res.set(boost::beast::http::field::content_length,
                                std::to_string(payload_.size()));
                    }
                    else if (!range_hdr.empty() && range_hdr.starts_with("bytes="))
                    {
                        requests_.fetch_add(1U, std::memory_order_relaxed);
                        const auto spec = range_hdr.substr(6U);
                        const auto dash = spec.find('-');
                        const std::uint64_t start = std::stoull(std::string(spec.substr(0U, dash)));
                        const std::uint64_t end =
                            (dash + 1U < spec.size())
                                ? std::stoull(std::string(spec.substr(dash + 1U)))
                                : (payload_.size() - 1U);
                        res.result(boost::beast::http::status::partial_content);
                        res.set(boost::beast::http::field::content_range,
                                "bytes " + std::to_string(start) + "-" + std::to_string(end) + "/" +
                                    std::to_string(payload_.size()));
                        res.body() = payload_.substr(static_cast<std::size_t>(start),
                                                     static_cast<std::size_t>(end - start + 1U));
                        res.prepare_payload();
                    }
                    else
                    {
                        res.result(boost::beast::http::status::ok);
                        res.body() = payload_;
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

    auto runFtpAndFtpsTests() -> boost::cobalt::task<void>
    {
        const std::string payload = makePayload(256U * 1024U);
        const std::string expected_sha = sha256Hex(payload);
        auto tls_ctx = createSelfSignedTlsServerCtx();

        EmbeddedFtpServer plain_srv(payload, nullptr, false);
        EmbeddedFtpServer explicit_srv(payload, &tls_ctx, false);
        EmbeddedFtpServer implicit_srv(payload, &tls_ctx, true);
        EmbeddedSocks5Relay socks_relay;

        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), plain_srv.serveLoop(),
                             [](std::exception_ptr) -> void {});
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), explicit_srv.serveLoop(),
                             [](std::exception_ptr) -> void {});
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), implicit_srv.serveLoop(),
                             [](std::exception_ptr) -> void {});
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), socks_relay.serveLoop(),
                             [](std::exception_ptr) -> void {});

        const auto tmp_dir = std::filesystem::temp_directory_path() / "aria2_next_ftp_sftp_test";
        std::filesystem::remove_all(tmp_dir);
        std::filesystem::create_directories(tmp_dir);

        BlockingPool pool(2U);
        ResumeDatabase resume_db(pool);
        co_await resume_db.asyncOpen((tmp_dir / "resume.db").string());
        RateLimiter limiter;
        std::atomic<bool> stop_flag{false};

        // 1. Plain FTP passive (EPSV), --split=4, --remote-time=true, SHA-256
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "ftp_multi.bin");
            // Plain FTP must not open unrelated TLS credentials.
            opts.put(PrefId::ca_certificate, (tmp_dir / "absent-ca.pem").string());
            opts.put(PrefId::split, "4");
            opts.put(PrefId::max_connection_per_server, "4");
            opts.put(PrefId::min_split_size, "32768");
            opts.put(PrefId::remote_time, "true");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::checksum, "sha-256=" + expected_sha);

            StreamDownloadTask task(
                {"ftp://127.0.0.1:" + std::to_string(plain_srv.port()) + "/pub/payload.bin"}, opts,
                pool, resume_db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK_EQUAL(res.downloaded_bytes_, payload.size());
        }

        // A bypassed HTTP GET proxy must leave both the probe and the transfer on native FTP.
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "ftp_bypass.bin");
            opts.put(PrefId::all_proxy, "http://127.0.0.1:1/");
            opts.put(PrefId::proxy_method, "get");
            opts.put(PrefId::no_proxy, "example.org,127.0.0.1");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::max_tries, "1");
            opts.put(PrefId::checksum, "sha-256=" + expected_sha);
            StreamDownloadTask task(
                {"ftp://127.0.0.1:" + std::to_string(plain_srv.port()) + "/pub/payload.bin"}, opts,
                pool, resume_db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_CHECK(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK_EQUAL(res.downloaded_bytes_, payload.size());
        }

        // 2. Plain FTP active mode (--ftp-pasv=false, EPRT)
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "ftp_active.bin");
            opts.put(PrefId::ftp_pasv, "false");
            opts.put(PrefId::split, "1");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::checksum, "sha-256=" + expected_sha);

            StreamDownloadTask task(
                {"ftp://127.0.0.1:" + std::to_string(plain_srv.port()) + "/pub/payload.bin"}, opts,
                pool, resume_db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);
        }

        // 3. Explicit FTPS (ftpes://) with 64B record ClientHello split + TLS data session reuse
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "ftpes_split.bin");
            opts.put(PrefId::split, "2");
            opts.put(PrefId::max_connection_per_server, "2");
            opts.put(PrefId::min_split_size, "32768");
            opts.put(PrefId::check_certificate, "false");
            opts.put(PrefId::tls_split_client_hello, "64");
            opts.put(PrefId::tls_split_mode, "record");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::checksum, "sha-256=" + expected_sha);

            StreamDownloadTask task(
                {"ftpes://127.0.0.1:" + std::to_string(explicit_srv.port()) + "/pub/payload.bin"},
                opts, pool, resume_db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK_GE(explicit_srv.data_tls_reused_.load(), 1U);
        }

        // 4. Implicit FTPS (ftps://) with 64B record ClientHello split + TLS data session reuse
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "ftps_implicit.bin");
            opts.put(PrefId::split, "1");
            opts.put(PrefId::check_certificate, "false");
            opts.put(PrefId::tls_split_client_hello, "64");
            opts.put(PrefId::tls_split_mode, "record");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::checksum, "sha-256=" + expected_sha);

            StreamDownloadTask task(
                {"ftps://127.0.0.1:" + std::to_string(implicit_srv.port()) + "/pub/payload.bin"},
                opts, pool, resume_db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK_GE(implicit_srv.data_tls_reused_.load(), 1U);
        }

        // 5. FTP over SOCKS5h proxy (control + passive data both tunneled)
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "ftp_socks5h.bin");
            opts.put(PrefId::ftp_proxy,
                     "socks5h://127.0.0.1:" + std::to_string(socks_relay.port()));
            opts.put(PrefId::split, "1");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::checksum, "sha-256=" + expected_sha);

            StreamDownloadTask task(
                {"ftp://mock-ftp.test:" + std::to_string(plain_srv.port()) + "/pub/payload.bin"},
                opts, pool, resume_db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK_GE(socks_relay.tunnels_opened_.load(), 2U);
        }

        co_await resume_db.asyncClose();
        plain_srv.stop();
        explicit_srv.stop();
        implicit_srv.stop();
        socks_relay.stop();
        std::filesystem::remove_all(tmp_dir);
    }

    auto runSftpAndCrossMirrorTests() -> boost::cobalt::task<void>
    {
        const std::string payload = makePayload(256U * 1024U);
        const std::string expected_sha = sha256Hex(payload);

        EmbeddedSftpServer sftp_srv(payload);
        EmbeddedFtpServer ftp_srv(payload, nullptr, false);
        EmbeddedSimpleHttpServer http_srv(payload);

        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), sftp_srv.serveLoop(),
                             [](std::exception_ptr) -> void {});
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), ftp_srv.serveLoop(),
                             [](std::exception_ptr) -> void {});
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), http_srv.serveLoop(),
                             [](std::exception_ptr) -> void {});

        const auto tmp_dir = std::filesystem::temp_directory_path() / "aria2_next_sftp_mirror_test";
        std::filesystem::remove_all(tmp_dir);
        std::filesystem::create_directories(tmp_dir);

        BlockingPool pool(2U);
        ResumeDatabase resume_db(pool);
        co_await resume_db.asyncOpen((tmp_dir / "resume.db").string());
        RateLimiter limiter;
        std::atomic<bool> stop_flag{false};

        const std::string sftp_url =
            "sftp://alice:secret@127.0.0.1:" + std::to_string(sftp_srv.port()) + "/pub/payload.bin";

        // 1. SFTP multi-segment (--split=4) + --ssh-host-key-md=sha-256=<exact> + SHA-256 checksum
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "sftp_multi.bin");
            opts.put(PrefId::split, "4");
            opts.put(PrefId::max_connection_per_server, "4");
            opts.put(PrefId::min_split_size, "32768");
            opts.put(PrefId::ssh_host_key_md, "sha-256=" + sftp_srv.host_key_sha256_hex_);
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::checksum, "sha-256=" + expected_sha);

            StreamDownloadTask task({sftp_url}, opts, pool, resume_db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK_EQUAL(res.downloaded_bytes_, payload.size());
        }

        // 2. SFTP wrong host key fingerprint must be rejected
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "sftp_bad_key.bin");
            opts.put(PrefId::ssh_host_key_md,
                     "sha-256=0000000000000000000000000000000000000000000000000000000000000000");
            opts.put(PrefId::async_dns, "false");

            StreamDownloadTask task({sftp_url}, opts, pool, resume_db, limiter, stop_flag);
            bool threw = false;
            try
            {
                (void)co_await task.asyncRun();
            }
            catch (const std::exception&)
            {
                threw = true;
            }
            BOOST_CHECK(threw);
        }

        // 3. SFTP resume from resume.db (first 128 KB pre-populated)
        {
            const auto resume_file = tmp_dir / "sftp_resumed.bin";
            {
                std::ofstream out(resume_file, std::ios::binary | std::ios::trunc);
                out.write(payload.data(), static_cast<std::streamsize>(128U * 1024U));
                std::string zeros(128U * 1024U, '\0');
                out.write(zeros.data(), static_cast<std::streamsize>(zeros.size()));
            }
            ResumeRecord rec;
            rec.gid_ = "aabbccddeeff0011";
            rec.protocol_ = "sftp";
            rec.state_ = PersistedTaskState::paused;
            rec.base_dir_ = tmp_dir.string();
            rec.primary_path_ = resume_file.lexically_normal().string();
            rec.total_length_ = payload.size();
            rec.downloaded_bytes_ = 128U * 1024U;
            rec.completed_ranges_.add(0U, 128U * 1024U);
            rec.sources_.push_back({sftp_url, "", ""});
            co_await resume_db.asyncUpsertTask(rec);

            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "sftp_resumed.bin");
            opts.put(PrefId::split, "2");
            opts.put(PrefId::max_connection_per_server, "2");
            opts.put(PrefId::min_split_size, "32768");
            opts.put(PrefId::ssh_host_key_md, "sha-256=" + sftp_srv.host_key_sha256_hex_);
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::checksum, "sha-256=" + expected_sha);

            StreamDownloadTask task({sftp_url}, opts, pool, resume_db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);
            const auto after_db = co_await resume_db.asyncFindByGid("aabbccddeeff0011");
            BOOST_CHECK(!after_db.has_value());
        }

        // 4. Cross-protocol mirror download (HTTP + FTP collaborating on same file)
        {
            OptionStore opts;
            applyDefaultValues(opts);
            opts.put(PrefId::dir, tmp_dir.string());
            opts.put(PrefId::out, "mirror_http_ftp.bin");
            opts.put(PrefId::split, "4");
            opts.put(PrefId::max_connection_per_server, "2");
            opts.put(PrefId::min_split_size, "32768");
            opts.put(PrefId::async_dns, "false");
            opts.put(PrefId::checksum, "sha-256=" + expected_sha);

            StreamDownloadTask task(
                {"http://127.0.0.1:" + std::to_string(http_srv.port()) + "/payload.bin",
                 "ftp://127.0.0.1:" + std::to_string(ftp_srv.port()) + "/pub/payload.bin"},
                opts, pool, resume_db, limiter, stop_flag);
            const auto res = co_await task.asyncRun();
            BOOST_REQUIRE(res.exit_code_ == ExitCode::finished);
            BOOST_CHECK_GE(http_srv.requests_.load(), 1U);
            BOOST_CHECK_GE(ftp_srv.retr_count_.load(), 1U);
        }

        co_await resume_db.asyncClose();
        sftp_srv.stop();
        ftp_srv.stop();
        http_srv.stop();
        std::filesystem::remove_all(tmp_dir);
    }
    auto runBatch3OptimizationTests() -> boost::cobalt::task<void>
    {
        const std::string payload = makePayload(2U * 1024U * 1024U);
        const std::string expected_sha = sha256Hex(payload);
        const std::string small_payload = makePayload(256U * 1024U);
        const std::string small_sha = sha256Hex(small_payload);
        auto tls_ctx = createSelfSignedTlsServerCtx();

        EmbeddedFtpServer ftp_srv(payload, nullptr, false);
        EmbeddedFtpServer no_epsv_srv(small_payload, nullptr, false);
        no_epsv_srv.reject_epsv_ = true;
        EmbeddedFtpServer ftpes_srv(payload, &tls_ctx, false);
        EmbeddedSftpServer sftp_srv(small_payload);

        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), ftp_srv.serveLoop(),
                             [](std::exception_ptr) -> void {});
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), no_epsv_srv.serveLoop(),
                             [](std::exception_ptr) -> void {});
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), ftpes_srv.serveLoop(),
                             [](std::exception_ptr) -> void {});
        boost::cobalt::spawn(boost::cobalt::this_thread::get_executor(), sftp_srv.serveLoop(),
                             [](std::exception_ptr) -> void {});

        BlockingPool pool(2U);
        aria2_next::net::DnsResolver resolver;
        aria2_next::net::TlsContextOptions tls_opts;
        tls_opts.check_certificate_ = false;
        aria2_next::net::ClientTlsContext client_tls(pool, tls_opts);

        // 1. FTP probe option skips MDTM/REST/PWD + asyncFinishOrAbort() reuses control session
        {
            aria2_next::protocol::ftp::FtpClientConfig cfg;
            cfg.reuse_connection_ = true;
            aria2_next::protocol::ftp::FtpClient client(resolver, client_tls, cfg);
            const std::string url =
                "ftp://127.0.0.1:" + std::to_string(ftp_srv.port()) + "/%2Fpub/payload.bin";

            const auto probe = co_await client.asyncProbe(url, {false, false});
            BOOST_REQUIRE(probe.total_length_.has_value());
            BOOST_CHECK_EQUAL(*probe.total_length_, payload.size());
            BOOST_CHECK(!probe.remote_mtime_.has_value());
            BOOST_CHECK(!probe.accept_ranges_);
            BOOST_CHECK_EQUAL(ftp_srv.mdtm_count_.load(), 0U);
            BOOST_CHECK_EQUAL(ftp_srv.rest_count_.load(), 0U);
            BOOST_CHECK_EQUAL(ftp_srv.pwd_count_.load(), 0U);
            BOOST_CHECK_EQUAL(ftp_srv.connections_.load(), 1U);

            auto readExactRange = [&](std::uint64_t start,
                                      std::size_t len) -> boost::cobalt::promise<std::string>
            {
                auto stream = co_await client.asyncOpenRange(url, start, start + len - 1U);
                std::string out(len, '\0');
                std::size_t off = 0U;
                while (off < len)
                {
                    const auto got = co_await stream.asyncReadChunk(
                        std::as_writable_bytes(std::span<char>(out).subspan(off)));
                    BOOST_REQUIRE_GT(got, 0U);
                    off += got;
                }
                co_await stream.asyncFinishOrAbort();
                co_return out;
            };

            const auto s1 = co_await readExactRange(0U, 64U * 1024U);
            const auto s2 = co_await readExactRange(64U * 1024U, 64U * 1024U);
            BOOST_CHECK_EQUAL(ftp_srv.connections_.load(), 1U);
            BOOST_CHECK_EQUAL(ftp_srv.abor_count_.load(), 2U);
            BOOST_CHECK(s1 == payload.substr(0U, 64U * 1024U));
            BOOST_CHECK(s2 == payload.substr(64U * 1024U, 64U * 1024U));
        }

        // 2. Host-level EPSV unsupported cache persists across separate control sessions
        {
            aria2_next::protocol::ftp::FtpClientConfig cfg;
            cfg.reuse_connection_ = false;
            aria2_next::protocol::ftp::FtpClient client(resolver, client_tls, cfg);
            const std::string url =
                "ftp://127.0.0.1:" + std::to_string(no_epsv_srv.port()) + "/%2Fpub/payload.bin";

            for (int i = 0; i < 2; ++i)
            {
                auto stream = co_await client.asyncOpenRange(url, 0U, std::nullopt);
                std::string out;
                std::array<std::byte, 65536> buf{};
                while (true)
                {
                    const auto got = co_await stream.asyncReadChunk(buf);
                    if (got == 0U)
                    {
                        break;
                    }
                    out.append(reinterpret_cast<const char*>(buf.data()), got);
                }
                BOOST_CHECK_EQUAL(sha256Hex(out), small_sha);
            }
            BOOST_CHECK_EQUAL(no_epsv_srv.connections_.load(), 2U);
            BOOST_CHECK_EQUAL(no_epsv_srv.epsv_count_.load(), 1U);
        }

        // 3. FTPS control TLS session_cache_key_ reuse + 256 KiB BulkTls BIO over 2 MiB payload
        {
            aria2_next::protocol::ftp::FtpClientConfig cfg;
            cfg.reuse_connection_ = false;
            cfg.check_certificate_ = false;
            aria2_next::protocol::ftp::FtpClient client(resolver, client_tls, cfg);
            const std::string url =
                "ftpes://127.0.0.1:" + std::to_string(ftpes_srv.port()) + "/%2Fpub/payload.bin";

            for (int i = 0; i < 2; ++i)
            {
                auto stream = co_await client.asyncOpenRange(url, 0U, std::nullopt);
                std::string out;
                out.reserve(payload.size());
                std::vector<std::byte> buf(256U * 1024U);
                while (true)
                {
                    const auto got = co_await stream.asyncReadChunk(buf);
                    if (got == 0U)
                    {
                        break;
                    }
                    out.append(reinterpret_cast<const char*>(buf.data()), got);
                }
                BOOST_CHECK_EQUAL(sha256Hex(out), expected_sha);
            }
            BOOST_CHECK_EQUAL(ftpes_srv.connections_.load(), 2U);
            BOOST_CHECK_GE(ftpes_srv.ctrl_tls_reused_.load(), 1U);
        }

        // 4. SFTP idle session reuse (probe -> open -> finish -> open -> finish) + read-ahead drain
        {
            aria2_next::protocol::sftp::SftpClientConfig cfg;
            cfg.expected_host_key_md_ = "sha-256=" + sftp_srv.host_key_sha256_hex_;
            aria2_next::protocol::sftp::SftpClient client(resolver, cfg);
            const std::string url =
                "sftp://alice:secret@127.0.0.1:" + std::to_string(sftp_srv.port()) +
                "/pub/payload.bin";

            const auto probe = co_await client.asyncProbe(url);
            BOOST_CHECK_EQUAL(probe.total_length_, small_payload.size());
            BOOST_CHECK_EQUAL(sftp_srv.connections_.load(), 1U);

            auto s1 = co_await client.asyncOpenRange(url, 0U, 128U * 1024U - 1U);
            std::string part1(128U * 1024U, '\0');
            std::size_t off1 = 0U;
            std::size_t calls1 = 0U;
            while (off1 < part1.size())
            {
                const auto got = co_await s1.asyncReadChunk(
                    std::as_writable_bytes(std::span<char>(part1).subspan(off1)));
                BOOST_REQUIRE_GT(got, 0U);
                off1 += got;
                ++calls1;
            }
            co_await s1.asyncFinish();

            auto s2 = co_await client.asyncOpenRange(url, 128U * 1024U, small_payload.size() - 1U);
            std::string part2(128U * 1024U, '\0');
            std::size_t off2 = 0U;
            while (off2 < part2.size())
            {
                const auto got = co_await s2.asyncReadChunk(
                    std::as_writable_bytes(std::span<char>(part2).subspan(off2)));
                BOOST_REQUIRE_GT(got, 0U);
                off2 += got;
            }
            co_await s2.asyncFinish();

            BOOST_CHECK_EQUAL(sftp_srv.connections_.load(), 1U);
            BOOST_CHECK_EQUAL(sftp_srv.close_handle_count_.load(), 2U);
            BOOST_CHECK_LE(calls1, 5U);
            BOOST_CHECK_EQUAL(sha256Hex(part1 + part2), small_sha);
        }

        ftp_srv.stop();
        no_epsv_srv.stop();
        ftpes_srv.stop();
        sftp_srv.stop();
    }
} // namespace

BOOST_AUTO_TEST_CASE(ftpReplyAndTimeParseUnitTest)
{
    const auto u1 = parseFtpUri("ftp://user:pw@example.com/%2Fvar/ftp/pub/file%201.bin;type=a",
                                FtpSecurityMode::none);
    BOOST_CHECK(u1.security_ == FtpSecurityMode::none);
    BOOST_CHECK_EQUAL(u1.port_, 21U);
    BOOST_CHECK_EQUAL(u1.user_, "user");
    BOOST_CHECK_EQUAL(u1.password_, "pw");
    BOOST_CHECK(u1.is_absolute_root_);
    BOOST_REQUIRE_EQUAL(u1.dir_segments_.size(), 3U);
    BOOST_CHECK_EQUAL(u1.dir_segments_[0], "var");
    BOOST_CHECK_EQUAL(u1.filename_, "file 1.bin");
    BOOST_REQUIRE(u1.uri_type_override_.has_value());
    BOOST_CHECK(*u1.uri_type_override_ == FtpTransferType::ascii);

    const auto u2 = parseFtpUri("ftps://example.com/a/b.iso", FtpSecurityMode::none);
    BOOST_CHECK(u2.security_ == FtpSecurityMode::implicit_tls);
    BOOST_CHECK_EQUAL(u2.port_, 990U);

    const auto u3 = parseFtpUri("ftpes://example.com/a/b.iso", FtpSecurityMode::none);
    BOOST_CHECK(u3.security_ == FtpSecurityMode::explicit_tls);
    BOOST_CHECK_EQUAL(u3.port_, 21U);

    const auto epsv = parseEpsvReply("Entering Extended Passive Mode (|||54321|)");
    BOOST_REQUIRE(epsv.has_value());
    BOOST_CHECK(epsv->host_.empty());
    BOOST_CHECK_EQUAL(epsv->port_, 54321U);

    const auto pasv = parsePasvReply("Entering Passive Mode (192,168,1,5,20,10).");
    BOOST_REQUIRE(pasv.has_value());
    BOOST_CHECK_EQUAL(pasv->host_, "192.168.1.5");
    BOOST_CHECK_EQUAL(pasv->port_, 5130U);
    BOOST_CHECK(isPrivateOrZeroIpv4(pasv->host_));

    const auto pwd = parsePwdReply("\"/home/user/\"\"dir\"\"\" is current directory");
    BOOST_REQUIRE(pwd.has_value());
    BOOST_CHECK_EQUAL(*pwd, "/home/user/\"dir\"");

    BOOST_CHECK(parseMdtmReply("20260115123045").has_value());
    BOOST_CHECK(parseHttpDate("Sun, 06 Nov 1994 08:49:37 GMT").has_value());
}

BOOST_AUTO_TEST_CASE(ftpFtpsAndSocks5LoopbackIntegrationTest)
{
    boost::cobalt::run(runFtpAndFtpsTests());
}

BOOST_AUTO_TEST_CASE(sftpAndCrossProtocolMirrorIntegrationTest)
{
    boost::cobalt::run(runSftpAndCrossMirrorTests());
}

BOOST_AUTO_TEST_CASE(ftpAndSftpBatch3OptimizationsTest)
{
    boost::cobalt::run(runBatch3OptimizationTests());
}
