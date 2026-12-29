#include "protocol/http/Http3Session.hpp"
#include "net/TlsContextFactory.hpp"
#include "protocol/http/ByteRingBuffer.hpp"
#include "protocol/http/DataSignal.hpp"
#include "util/Compiler.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <exception>
#include <format>
#include <limits>
#include <memory>
#include <mutex>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/spawn.hpp>
#include <boost/cobalt/task.hpp>

#ifndef NGHTTP3_NO_SSIZE_T
    #define NGHTTP3_NO_SSIZE_T
#endif
#include <nghttp3/nghttp3.h>

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>

#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
#else
    #include <cerrno>
    #include <netinet/in.h>
    #include <sys/socket.h>
#endif

namespace aria2_next::protocol::http
{
    namespace
    {
        constexpr std::size_t kMaxUdpDatagram = 65536U;
        constexpr std::size_t kDgramSlotSize = 2048U;
        constexpr std::size_t kRecvBatchSize = 256U;
        constexpr std::size_t kMaxOutPoolSlots = 256U;
        constexpr std::size_t kMaxStreamPendingBytes = 8U * 1024U * 1024U;
        constexpr std::uint64_t kConnRxWindow = 32ULL * 1024ULL * 1024ULL;
        constexpr std::uint64_t kBidiStreamRxWindow = 16ULL * 1024ULL * 1024ULL;
        constexpr std::uint64_t kUniStreamRxWindow = 256ULL * 1024ULL;
        constexpr std::uint64_t kQuicUniStreamMax = 3ULL;
        constexpr std::size_t kQuicAckThresh = 32U;
        constexpr ngtcp2_duration kQuicMaxAckDelayNs = 10ULL * NGTCP2_MILLISECONDS;
        constexpr std::uint64_t kQuicIdleTimeoutNs = 30ULL * NGTCP2_SECONDS;
        constexpr std::uint32_t kMaxAltSvcAgeSec = 86400U;
        constexpr std::uint64_t kMaxConcurrentStreams = 100ULL;
        constexpr std::uint64_t kH3RequestCancelled = 0x010CU; // NGHTTP3_H3_REQUEST_CANCELLED
        constexpr std::uint64_t kH3NoError = 0x0100U;          // NGHTTP3_H3_NO_ERROR

        struct DgramSlot
        {
                std::array<std::byte, kDgramSlotSize> data_{};
                std::vector<std::byte> overflow_;
                std::size_t len_ = 0U;

                [[nodiscard]] auto ptr() const noexcept -> const std::byte*
                {
                    return overflow_.empty() ? data_.data() : overflow_.data();
                }

                [[nodiscard]] auto ptr() noexcept -> std::byte*
                {
                    return overflow_.empty() ? data_.data() : overflow_.data();
                }
        };

        auto ensureNgtcp2CryptoInit() noexcept -> void
        {
            static std::once_flag once;
            std::call_once(once,
                           []() noexcept -> void { static_cast<void>(ngtcp2_crypto_ossl_init()); });
        }

        auto toNs(std::chrono::steady_clock::time_point tp) noexcept -> ngtcp2_tstamp
        {
            const auto ns =
                std::chrono::duration_cast<std::chrono::nanoseconds>(tp.time_since_epoch());
            return static_cast<ngtcp2_tstamp>(std::max<std::int64_t>(0, ns.count()));
        }

        auto nowNs() noexcept -> ngtcp2_tstamp { return toNs(std::chrono::steady_clock::now()); }

        struct WaitSignal
        {
                boost::asio::steady_timer timer_;
                bool notified_ = false;

                explicit WaitSignal(const boost::asio::any_io_executor& ex) : timer_(ex) {}

                auto notify() noexcept -> void
                {
                    if (!notified_)
                    {
                        notified_ = true;
                        timer_.cancel();
                    }
                }

                auto wait() -> boost::cobalt::promise<void>
                {
                    while (!notified_)
                    {
                        timer_.expires_at(std::chrono::steady_clock::time_point::max());
                        static_cast<void>(co_await boost::cobalt::as_tuple(
                            timer_.async_wait(boost::cobalt::use_op)));
                    }
                    notified_ = false;
                }

                auto waitUntil(std::chrono::steady_clock::time_point deadline)
                    -> boost::cobalt::promise<void>
                {
                    if (notified_)
                    {
                        notified_ = false;
                        co_return;
                    }
                    timer_.expires_at(deadline);
                    static_cast<void>(
                        co_await boost::cobalt::as_tuple(timer_.async_wait(boost::cobalt::use_op)));
                    notified_ = false;
                }
        };

        auto makeNv(std::string_view name, std::string_view value) noexcept -> nghttp3_nv
        {
            return nghttp3_nv{
                const_cast<std::uint8_t*>(reinterpret_cast<const std::uint8_t*>(
                    name.data())), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                const_cast<std::uint8_t*>(reinterpret_cast<const std::uint8_t*>(
                    value.data())), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                name.size(),
                value.size(),
                NGHTTP3_NV_FLAG_NONE,
            };
        }

        auto parseStatus(std::string_view value) noexcept -> std::uint32_t
        {
            std::uint32_t code = 0U;
            for (const char ch : value)
            {
                if (ch < '0' || ch > '9')
                {
                    return 0U;
                }
                code = code * 10U + static_cast<std::uint32_t>(ch - '0');
            }
            return code;
        }

        auto fillSockAddr(const boost::asio::ip::udp::endpoint& ep,
                          std::array<std::byte, sizeof(sockaddr_storage)>& storage) noexcept
            -> ngtcp2_addr
        {
            storage.fill(std::byte{0});
            const auto* src = ep.data();
            const std::size_t len = ep.size();
            std::memcpy(storage.data(), src, std::min(len, storage.size()));
            ngtcp2_addr addr{};
            addr.addr = reinterpret_cast<ngtcp2_sockaddr*>(
                storage.data()); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
            addr.addrlen = static_cast<ngtcp2_socklen>(len);
            return addr;
        }

        auto lastOpenSslError(std::string_view prefix) -> std::string
        {
            const unsigned long code = ::ERR_get_error();
            if (code == 0UL)
            {
                return std::string(prefix);
            }
            std::array<char, 256> buf{};
            ::ERR_error_string_n(code, buf.data(), buf.size());
            return std::string(prefix) + ": " + buf.data();
        }

        auto createTlsClientContext(const net::TlsContextOptions& opts) -> SSL_CTX*
        {
            SSL_CTX* ctx = ::SSL_CTX_new(::TLS_client_method());
            if (!ctx)
            {
                throw std::runtime_error(lastOpenSslError("Failed to create OpenSSL TLS SSL_CTX"));
            }
            if (::SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1)
            {
                ::SSL_CTX_free(ctx);
                throw std::runtime_error(lastOpenSslError("Failed to enforce TLS 1.3 for HTTP/3"));
            }
            if (opts.check_certificate_)
            {
                ::SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
                if (!opts.ca_certificate_path_.empty())
                {
                    if (::SSL_CTX_load_verify_locations(ctx, opts.ca_certificate_path_.c_str(),
                                                        nullptr) != 1)
                    {
                        ::SSL_CTX_free(ctx);
                        throw std::runtime_error(
                            lastOpenSslError("Failed to load CA certificate for HTTP/3"));
                    }
                }
                else
                {
                    ::SSL_CTX_set_default_verify_paths(ctx);
                }
            }
            else
            {
                ::SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
            }
            if (!opts.client_certificate_path_.empty())
            {
                if (::SSL_CTX_use_certificate_chain_file(
                        ctx, opts.client_certificate_path_.c_str()) != 1)
                {
                    ::SSL_CTX_free(ctx);
                    throw std::runtime_error(
                        lastOpenSslError("Failed to load client certificate for HTTP/3"));
                }
                const auto& key_path = opts.client_private_key_path_.empty()
                                           ? opts.client_certificate_path_
                                           : opts.client_private_key_path_;
                if (::SSL_CTX_use_PrivateKey_file(ctx, key_path.c_str(), SSL_FILETYPE_PEM) != 1)
                {
                    ::SSL_CTX_free(ctx);
                    throw std::runtime_error(
                        lastOpenSslError("Failed to load client private key for HTTP/3"));
                }
            }
            net::attachTlsSessionCache(ctx);
            return ctx;
        }

        auto acquireTlsClientContext(const net::TlsContextOptions& opts) -> std::shared_ptr<SSL_CTX>
        {
            std::string key;
            key.reserve(4U + opts.ca_certificate_path_.size() +
                        opts.client_certificate_path_.size() +
                        opts.client_private_key_path_.size());
            key.push_back(opts.check_certificate_ ? '1' : '0');
            key.push_back('\0');
            key.append(opts.ca_certificate_path_);
            key.push_back('\0');
            key.append(opts.client_certificate_path_);
            key.push_back('\0');
            key.append(opts.client_private_key_path_);

            static std::mutex cache_mu;
            static std::unordered_map<std::string, std::shared_ptr<SSL_CTX>> cache;

            std::lock_guard<std::mutex> lock(cache_mu);
            if (auto it = cache.find(key); it != cache.end())
            {
                return it->second;
            }
            std::shared_ptr<SSL_CTX> ctx(createTlsClientContext(opts), ::SSL_CTX_free);
            cache.emplace(std::move(key), ctx);
            return ctx;
        }
    } // namespace

    auto parseAltSvcH3(std::string_view header_value, std::uint16_t origin_port)
        -> std::optional<AltSvcH3Hint>
    {
        const auto trimmed = util::trim(header_value);
        if (trimmed.empty())
        {
            return std::nullopt;
        }
        if (util::iequalsAscii(trimmed, "clear"))
        {
            return AltSvcH3Hint{.clear_ = true, .port_ = origin_port, .max_age_sec_ = 0U};
        }

        std::size_t pos = 0U;
        while (pos <= trimmed.size())
        {
            const std::size_t comma = trimmed.find(',', pos);
            const std::string_view entry =
                util::trim((comma == std::string_view::npos) ? trimmed.substr(pos)
                                                             : trimmed.substr(pos, comma - pos));
            if (entry.starts_with("h3=\"") || entry.starts_with("H3=\""))
            {
                const std::size_t end_q = entry.find('"', 4U);
                if (end_q != std::string_view::npos)
                {
                    const std::string_view authority = entry.substr(4U, end_q - 4U);
                    // Only allow same-origin authority (":port") to avoid cross-host hijack.
                    if (authority.starts_with(':'))
                    {
                        const auto port_parsed = util::parseInt64(authority.substr(1U));
                        if (port_parsed && *port_parsed > 0 && *port_parsed <= 65535)
                        {
                            std::uint32_t max_age = kMaxAltSvcAgeSec;
                            const auto params = entry.substr(end_q + 1U);
                            if (const auto ma_pos = params.find("ma=");
                                ma_pos != std::string_view::npos)
                            {
                                std::size_t end_num = ma_pos + 3U;
                                while (end_num < params.size() && params[end_num] >= '0' &&
                                       params[end_num] <= '9')
                                {
                                    ++end_num;
                                }
                                if (const auto ma_val = util::parseInt64(
                                        params.substr(ma_pos + 3U, end_num - (ma_pos + 3U)));
                                    ma_val && *ma_val >= 0)
                                {
                                    max_age = static_cast<std::uint32_t>(
                                        std::min<std::int64_t>(*ma_val, kMaxAltSvcAgeSec));
                                }
                            }
                            if (max_age == 0U)
                            {
                                return AltSvcH3Hint{
                                    .clear_ = true, .port_ = origin_port, .max_age_sec_ = 0U};
                            }
                            return AltSvcH3Hint{
                                .clear_ = false,
                                .port_ = static_cast<std::uint16_t>(*port_parsed),
                                .max_age_sec_ = max_age,
                            };
                        }
                    }
                }
            }
            if (comma == std::string_view::npos)
            {
                break;
            }
            pos = comma + 1U;
        }
        return std::nullopt;
    }

    struct Http3StreamHandle::State
    {
            std::int64_t stream_id_ = -1;
            Http3ResponseHeaders headers_;
            bool headers_done_ = false;
            bool eof_ = false;
            bool closed_by_caller_ = false;
            std::exception_ptr error_;

            std::span<std::byte> direct_out_;
            std::size_t direct_written_ = 0U;
            ByteRingBuffer pending_;
            std::uint64_t held_rx_credit_ = 0U;

            WaitSignal headers_signal_;
            DataSignal data_signal_;

            explicit State(const boost::asio::any_io_executor& ex) : headers_signal_(ex) {}

            [[nodiscard]] auto pendingSize() const noexcept -> std::size_t
            {
                return pending_.size();
            }

            auto appendPending(const std::byte* data, std::size_t len) -> void
            {
                pending_.append(data, len);
            }

            auto drainPending(std::span<std::byte> out) noexcept -> std::size_t
            {
                return pending_.drain(out);
            }
    };

    struct Http3Session::Impl
    {
            boost::asio::any_io_executor executor_;
            boost::asio::ip::udp::socket udp_sock_;
            boost::asio::ip::udp::endpoint peer_ep_;
            std::array<std::byte, sizeof(sockaddr_storage)> local_addr_storage_{};
            std::array<std::byte, sizeof(sockaddr_storage)> remote_addr_storage_{};
            ngtcp2_path path_{};

            std::shared_ptr<SSL_CTX> ssl_ctx_;
            SSL* ssl_ = nullptr;
            ngtcp2_crypto_ossl_ctx* ossl_ctx_ = nullptr;
            ngtcp2_crypto_conn_ref conn_ref_{};
            ngtcp2_conn* conn_ = nullptr;
            nghttp3_conn* h3_ = nullptr;

            std::unordered_map<std::int64_t, std::shared_ptr<Http3StreamHandle::State>> streams_;
            std::int64_t single_sid_ = -1;
            Http3StreamHandle::State* single_stream_ = nullptr;

            std::vector<std::byte> rx_buf_;
            std::array<std::byte, kDgramSlotSize> tx_buf_{};
            std::deque<DgramSlot> out_dgrams_;
            std::vector<DgramSlot> out_pool_;
            std::chrono::steady_clock::time_point armed_deadline_ =
                std::chrono::steady_clock::time_point::max();

            bool in_rx_burst_ = false;
            ngtcp2_tstamp current_rx_ts_ = 0U;
            std::uint64_t pending_conn_credit_ = 0U;
            std::int64_t pending_stream_sid_ = -1;
            std::uint64_t pending_stream_credit_ = 0U;
            std::unordered_map<std::int64_t, std::uint64_t> pending_stream_credits_;
            std::vector<DataCompletion> pending_data_wakes_;
            std::vector<DataCompletion> flushing_data_wakes_;

            WaitSignal pump_signal_;
            WaitSignal write_signal_;
            WaitSignal handshake_signal_;

            bool closed_ = false;
            bool draining_ = false;
            bool goaway_received_ = false;
            bool handshake_done_ = false;
            bool session_reused_ = false;
            std::exception_ptr handshake_error_;
            std::uint64_t peer_max_streams_ = kMaxConcurrentStreams;
            ngtcp2_ccerr last_error_{};

            Impl(const boost::asio::any_io_executor& ex, const boost::asio::ip::udp::endpoint& peer,
                 std::string_view sni_host, const net::TlsContextOptions& tls_opts,
                 std::uint32_t connect_timeout_sec)
                : executor_(ex), udp_sock_(ex), peer_ep_(peer),
                  ssl_ctx_(acquireTlsClientContext(tls_opts)), pump_signal_(ex), write_signal_(ex),
                  handshake_signal_(ex)
            {
                ensureNgtcp2CryptoInit();
                ngtcp2_ccerr_default(&last_error_);

                boost::system::error_code ec;
                udp_sock_.open(peer_ep_.protocol(), ec);
                if (ec)
                {
                    throw boost::system::system_error(ec);
                }
                udp_sock_.connect(peer_ep_, ec);
                if (ec)
                {
                    throw boost::system::system_error(ec);
                }
                udp_sock_.non_blocking(true, ec);
                boost::system::error_code buf_ec;
                udp_sock_.set_option(boost::asio::socket_base::receive_buffer_size(8 * 1024 * 1024),
                                     buf_ec);
                udp_sock_.set_option(boost::asio::socket_base::send_buffer_size(2 * 1024 * 1024),
                                     buf_ec);

                const auto local_ep = udp_sock_.local_endpoint(ec);
                if (ec)
                {
                    throw boost::system::system_error(ec);
                }
                path_.local = fillSockAddr(local_ep, local_addr_storage_);
                path_.remote = fillSockAddr(peer_ep_, remote_addr_storage_);

                ngtcp2_cid dcid{};
                ngtcp2_cid scid{};
                dcid.datalen = NGTCP2_MAX_CIDLEN;
                scid.datalen = NGTCP2_MAX_CIDLEN;
                if (::RAND_bytes(dcid.data, static_cast<int>(dcid.datalen)) != 1 ||
                    ::RAND_bytes(scid.data, static_cast<int>(scid.datalen)) != 1)
                {
                    throw std::runtime_error("Failed to generate QUIC connection IDs");
                }

                ngtcp2_settings settings{};
                ngtcp2_settings_default(&settings);
                settings.initial_ts = nowNs();
                settings.handshake_timeout =
                    (connect_timeout_sec > 0U)
                        ? (static_cast<ngtcp2_duration>(connect_timeout_sec) * NGTCP2_SECONDS)
                        : (10ULL * NGTCP2_SECONDS);
                settings.max_window = kConnRxWindow;
                settings.max_stream_window = 0U; // Managed explicitly via extend_max_*_offset.
                settings.no_pmtud = 0;
                settings.cc_algo = NGTCP2_CC_ALGO_CUBIC;
                settings.ack_thresh = kQuicAckThresh;

                ngtcp2_transport_params params{};
                ngtcp2_transport_params_default(&params);
                params.initial_max_streams_bidi = 0U;
                params.initial_max_stream_data_bidi_remote = 0U;
                params.initial_max_streams_uni = kQuicUniStreamMax;
                params.initial_max_stream_data_uni = kUniStreamRxWindow;
                params.initial_max_data = kConnRxWindow;
                params.initial_max_stream_data_bidi_local = kBidiStreamRxWindow;
                params.max_idle_timeout = kQuicIdleTimeoutNs;
                params.max_ack_delay = kQuicMaxAckDelayNs;

                ngtcp2_callbacks cbs{};
                cbs.client_initial = ngtcp2_crypto_client_initial_cb;
                cbs.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
                cbs.handshake_completed = onQuicHandshakeCompleted;
                cbs.encrypt = ngtcp2_crypto_encrypt_cb;
                cbs.decrypt = ngtcp2_crypto_decrypt_cb;
                cbs.hp_mask = ngtcp2_crypto_hp_mask_cb;
                cbs.recv_stream_data = onQuicRecvStreamData;
                cbs.acked_stream_data_offset = onQuicAckedStreamData;
                cbs.stream_close = onQuicStreamClose;
                cbs.recv_retry = ngtcp2_crypto_recv_retry_cb;
                cbs.extend_max_local_streams_bidi = onQuicExtendMaxLocalStreamsBidi;
                cbs.rand = onQuicRand;
                cbs.get_new_connection_id = onQuicGetNewCid;
                cbs.update_key = ngtcp2_crypto_update_key_cb;
                cbs.stream_reset = onQuicStreamReset;
                cbs.extend_max_stream_data = onQuicExtendMaxStreamData;
                cbs.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
                cbs.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
                cbs.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
                cbs.stream_stop_sending = onQuicStreamStopSending;
                cbs.recv_rx_key = onQuicRecvRxKey;

                const int rc =
                    ngtcp2_conn_client_new(&conn_, &dcid, &scid, &path_, NGTCP2_PROTO_VER_V1, &cbs,
                                           &settings, &params, nullptr, this);
                if (rc != 0 || conn_ == nullptr)
                {
                    throw std::runtime_error(std::string("Failed to create ngtcp2 client: ") +
                                             ngtcp2_strerror(rc));
                }

                conn_ref_.get_conn = getConnFromRef;
                conn_ref_.user_data = this;

                ssl_ = ::SSL_new(ssl_ctx_.get());
                if (!ssl_)
                {
                    throw std::runtime_error(lastOpenSslError("Failed to create QUIC TLS SSL"));
                }
                SSL_set_app_data(ssl_, &conn_ref_);
                ::SSL_set_connect_state(ssl_);

                static constexpr unsigned char kAlpnH3[] = {2, 'h', '3'};
                if (::SSL_set_alpn_protos(ssl_, kAlpnH3, sizeof(kAlpnH3)) != 0)
                {
                    throw std::runtime_error("Failed to set ALPN h3 for HTTP/3");
                }

                if (!sni_host.empty())
                {
                    std::string host_str(sni_host);
                    boost::system::error_code ip_ec;
                    boost::asio::ip::make_address(host_str, ip_ec);
                    if (ip_ec)
                    {
                        if (::SSL_set_tlsext_host_name(ssl_, host_str.c_str()) != 1)
                        {
                            throw std::runtime_error("Failed to set SNI host for HTTP/3");
                        }
                    }
                    if (tls_opts.check_certificate_)
                    {
                        X509_VERIFY_PARAM* param = ::SSL_get0_param(ssl_);
                        if (ip_ec)
                        {
                            ::X509_VERIFY_PARAM_set1_host(param, host_str.c_str(), host_str.size());
                        }
                        else
                        {
                            ::X509_VERIFY_PARAM_set1_ip_asc(param, host_str.c_str());
                        }
                    }
                }

                std::string cache_key = util::toLowerAscii(
                    sni_host.empty() ? peer.address().to_string() : std::string(sni_host));
                cache_key.push_back(':');
                cache_key.append(std::to_string(peer.port()));
                cache_key.append("|h3");
                if (SSL_SESSION* cached = net::acquireCachedTlsSession(ssl_ctx_.get(), cache_key);
                    cached != nullptr)
                {
                    ::SSL_set_session(ssl_, cached);
                    ::SSL_SESSION_free(cached);
                }
                net::setTlsSessionCacheKey(ssl_, std::move(cache_key));

                if (ngtcp2_crypto_ossl_ctx_new(&ossl_ctx_, ssl_) != 0 || ossl_ctx_ == nullptr)
                {
                    throw std::runtime_error("Failed to create ngtcp2_crypto_ossl_ctx");
                }
                ngtcp2_conn_set_tls_native_handle(conn_, ossl_ctx_);
                if (ngtcp2_crypto_ossl_configure_client_session(ssl_) != 0)
                {
                    throw std::runtime_error("Failed to configure OpenSSL QUIC-TLS callbacks");
                }
            }

            ~Impl()
            {
                if (h3_ != nullptr)
                {
                    nghttp3_conn_del(h3_);
                    h3_ = nullptr;
                }
                streams_.clear();
                single_sid_ = -1;
                single_stream_ = nullptr;
                // Per ngtcp2_crypto_ossl.h: detach app_data and free SSL before ngtcp2_conn.
                if (ssl_ != nullptr)
                {
                    SSL_set_app_data(ssl_, nullptr);
                    ::SSL_free(ssl_);
                    ssl_ = nullptr;
                }
                if (conn_ != nullptr)
                {
                    ngtcp2_conn_del(conn_);
                    conn_ = nullptr;
                }
                if (ossl_ctx_ != nullptr)
                {
                    ngtcp2_crypto_ossl_ctx_del(ossl_ctx_);
                    ossl_ctx_ = nullptr;
                }
                ssl_ctx_.reset();
                boost::system::error_code ignored;
                udp_sock_.close(ignored);
            }

            [[nodiscard]] auto findStream(std::int64_t sid) const noexcept
                -> Http3StreamHandle::State*
            {
                if (single_stream_ != nullptr && sid == single_sid_)
                {
                    return single_stream_;
                }
                if (auto it = streams_.find(sid); it != streams_.end())
                {
                    return it->second.get();
                }
                return nullptr;
            }

            auto trackSingleStream(std::int64_t sid, Http3StreamHandle::State* st) noexcept -> void
            {
                if (streams_.size() == 1U)
                {
                    single_sid_ = sid;
                    single_stream_ = st;
                }
                else
                {
                    single_sid_ = -1;
                    single_stream_ = nullptr;
                }
            }

            auto untrackStream(std::int64_t sid) noexcept -> void
            {
                if (single_sid_ == sid)
                {
                    single_sid_ = -1;
                    single_stream_ = nullptr;
                }
                if (streams_.size() == 1U)
                {
                    auto it = streams_.begin();
                    single_sid_ = it->first;
                    single_stream_ = it->second.get();
                }
            }

            static auto getConnFromRef(ngtcp2_crypto_conn_ref* ref) noexcept -> ngtcp2_conn*
            {
                return static_cast<Impl*>(ref->user_data)->conn_;
            }

            auto notifyData(Http3StreamHandle::State& st) noexcept -> void
            {
                if (in_rx_burst_)
                {
                    st.data_signal_.notifyDeferred(pending_data_wakes_);
                }
                else
                {
                    st.data_signal_.notifyNow();
                }
            }

            auto flushDataWakes() noexcept -> void
            {
                if (pending_data_wakes_.empty())
                {
                    return;
                }
                flushing_data_wakes_.swap(pending_data_wakes_);
                for (auto& h : flushing_data_wakes_)
                {
                    h(boost::system::error_code{});
                }
                flushing_data_wakes_.clear();
            }

            auto failAll(std::exception_ptr err) noexcept -> void
            {
                closed_ = true;
                if (!handshake_done_ && !handshake_error_)
                {
                    handshake_error_ = err;
                }
                for (auto& [id, st] : streams_)
                {
                    static_cast<void>(id);
                    if (!st->error_ && !st->eof_)
                    {
                        st->error_ = err;
                    }
                    st->eof_ = true;
                    st->headers_signal_.notify();
                    notifyData(*st);
                }
                streams_.clear();
                single_sid_ = -1;
                single_stream_ = nullptr;
                handshake_signal_.notify();
                pump_signal_.notify();
                write_signal_.notify();
            }

            auto sendConnectionCloseBestEffort() noexcept -> void
            {
                if (draining_ || conn_ == nullptr || !udp_sock_.is_open())
                {
                    return;
                }
                std::array<std::uint8_t, NGTCP2_MAX_UDP_PAYLOAD_SIZE> buf{};
                const auto n = ngtcp2_conn_write_connection_close(
                    conn_, nullptr, nullptr, buf.data(), buf.size(), &last_error_, nowNs());
                if (n > 0)
                {
                    boost::system::error_code ignored;
                    static_cast<void>(udp_sock_.send(
                        boost::asio::buffer(buf.data(), static_cast<std::size_t>(n)), 0, ignored));
                }
            }

            auto allocOutSlot(const std::byte* data, std::size_t len) -> DgramSlot
            {
                DgramSlot slot;
                if (!out_pool_.empty())
                {
                    slot = std::move(out_pool_.back());
                    out_pool_.pop_back();
                }
                if (len <= slot.data_.size())
                {
                    slot.overflow_.clear();
                    if (len > 0U)
                    {
                        std::memcpy(slot.data_.data(), data, len);
                    }
                }
                else
                {
                    slot.overflow_.assign(
                        data,
                        data + len); // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                }
                slot.len_ = len;
                return slot;
            }

            auto recycleOutSlot(DgramSlot&& slot) noexcept -> void
            {
                if (out_pool_.size() < kMaxOutPoolSlots && slot.overflow_.empty())
                {
                    slot.len_ = 0U;
                    out_pool_.push_back(std::move(slot));
                }
            }

            [[nodiscard]] auto recvNonBlocking(std::byte* dst, std::size_t cap) noexcept
                -> std::size_t
            {
                const auto fd = udp_sock_.native_handle();
#ifdef _WIN32
                const int rc =
                    ::recv(fd,
                           reinterpret_cast<char*>(
                               dst), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                           static_cast<int>(cap), 0);
                return (rc > 0) ? static_cast<std::size_t>(rc) : 0U;
#else
                const ssize_t rc = ::recv(fd, dst, cap, 0);
                return (rc > 0) ? static_cast<std::size_t>(rc) : 0U;
#endif
            }

            auto sendDatagramFast(const std::byte* data, std::size_t len) -> bool
            {
                if (closed_ || len == 0U)
                {
                    return false;
                }
                if (out_dgrams_.empty())
                {
                    const auto fd = udp_sock_.native_handle();
#ifdef _WIN32
                    const int rc =
                        ::send(fd,
                               reinterpret_cast<const char*>(
                                   data), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                               static_cast<int>(len), 0);
                    if (rc >= 0)
                    {
                        return true;
                    }
                    const int err = ::WSAGetLastError();
                    if (err == WSAEMSGSIZE)
                    {
                        return true;
                    }
                    if (err != WSAEWOULDBLOCK)
                    {
                        failAll(std::make_exception_ptr(boost::system::system_error(
                            boost::system::error_code(err, boost::system::system_category()))));
                        return false;
                    }
#else
                    const ssize_t rc = ::send(fd, data, len, 0);
                    if (rc >= 0)
                    {
                        return true;
                    }
                    const int err = errno;
                    if (err == EMSGSIZE)
                    {
                        return true;
                    }
                    if (err != EAGAIN && err != EWOULDBLOCK)
                    {
                        failAll(std::make_exception_ptr(boost::system::system_error(
                            boost::system::error_code(err, boost::system::generic_category()))));
                        return false;
                    }
#endif
                }
                out_dgrams_.push_back(allocOutSlot(data, len));
                write_signal_.notify();
                return true;
            }

            auto extendConnCredit(std::uint64_t bytes) noexcept -> void
            {
                if (closed_ || conn_ == nullptr || bytes == 0U)
                {
                    return;
                }
                if (in_rx_burst_)
                {
                    pending_conn_credit_ += bytes;
                }
                else
                {
                    ngtcp2_conn_extend_max_offset(conn_, bytes);
                }
            }

            auto extendRxCredit(std::int64_t sid, std::uint64_t bytes) noexcept -> void
            {
                if (closed_ || conn_ == nullptr || bytes == 0U)
                {
                    return;
                }
                if (!in_rx_burst_)
                {
                    ngtcp2_conn_extend_max_stream_offset(conn_, sid, bytes);
                    ngtcp2_conn_extend_max_offset(conn_, bytes);
                    return;
                }
                pending_conn_credit_ += bytes;
                if (pending_stream_sid_ == sid)
                {
                    pending_stream_credit_ += bytes;
                }
                else if (pending_stream_sid_ == -1)
                {
                    pending_stream_sid_ = sid;
                    pending_stream_credit_ = bytes;
                }
                else
                {
                    pending_stream_credits_[sid] += bytes;
                }
            }

            auto flushRxCredits() noexcept -> void
            {
                in_rx_burst_ = false;
                current_rx_ts_ = 0U;
                if (closed_ || conn_ == nullptr)
                {
                    pending_conn_credit_ = 0U;
                    pending_stream_sid_ = -1;
                    pending_stream_credit_ = 0U;
                    pending_stream_credits_.clear();
                    return;
                }
                if (pending_stream_sid_ != -1 && pending_stream_credit_ > 0U)
                {
                    ngtcp2_conn_extend_max_stream_offset(conn_, pending_stream_sid_,
                                                         pending_stream_credit_);
                }
                pending_stream_sid_ = -1;
                pending_stream_credit_ = 0U;
                if (!pending_stream_credits_.empty())
                {
                    for (const auto& [sid, credit] : pending_stream_credits_)
                    {
                        if (credit > 0U)
                        {
                            ngtcp2_conn_extend_max_stream_offset(conn_, sid, credit);
                        }
                    }
                    pending_stream_credits_.clear();
                }
                if (pending_conn_credit_ > 0U)
                {
                    ngtcp2_conn_extend_max_offset(conn_, pending_conn_credit_);
                    pending_conn_credit_ = 0U;
                }
            }

            auto initH3() -> bool
            {
                if (h3_ != nullptr)
                {
                    return true;
                }
                nghttp3_callbacks cbs{};
                cbs.begin_headers = onH3BeginHeaders;
                cbs.recv_header = onH3RecvHeader;
                cbs.end_headers = onH3EndHeaders;
                cbs.recv_data = onH3RecvData;
                cbs.deferred_consume = onH3DeferredConsume;
                cbs.stream_close = onH3StreamClose;
                cbs.stop_sending = onH3StopSending;
                cbs.reset_stream = onH3ResetStream;
                cbs.shutdown = onH3Shutdown;

                nghttp3_settings settings{};
                nghttp3_settings_default(&settings);
                settings.qpack_max_dtable_capacity = 4096U;
                settings.qpack_blocked_streams = 100U;

                if (nghttp3_conn_client_new(&h3_, &cbs, &settings, nullptr, this) != 0 ||
                    h3_ == nullptr)
                {
                    return false;
                }

                std::int64_t ctrl_id = -1;
                std::int64_t qenc_id = -1;
                std::int64_t qdec_id = -1;
                if (ngtcp2_conn_open_uni_stream(conn_, &ctrl_id, nullptr) != 0 ||
                    nghttp3_conn_bind_control_stream(h3_, ctrl_id) != 0 ||
                    ngtcp2_conn_open_uni_stream(conn_, &qenc_id, nullptr) != 0 ||
                    ngtcp2_conn_open_uni_stream(conn_, &qdec_id, nullptr) != 0 ||
                    nghttp3_conn_bind_qpack_streams(h3_, qenc_id, qdec_id) != 0)
                {
                    return false;
                }
                return true;
            }

            auto progressEgress(ngtcp2_tstamp ts = 0U) -> void
            {
                if (closed_ || conn_ == nullptr)
                {
                    return;
                }
                if (ts == 0U)
                {
                    ts = nowNs();
                }
                const std::size_t max_pkt = std::min<std::size_t>(
                    tx_buf_.size(), ngtcp2_conn_get_max_tx_udp_payload_size(conn_));
                const std::size_t quantum =
                    std::max<std::size_t>(max_pkt, ngtcp2_conn_get_send_quantum(conn_));
                const bool can_write_stream =
                    (h3_ != nullptr) && (ngtcp2_conn_get_max_data_left(conn_) > 0U);

                std::size_t total_sent = 0U;
                bool sent_any = false;
                while (total_sent < quantum && !closed_)
                {
                    std::array<nghttp3_vec, 16> vecs{};
                    std::int64_t sid = -1;
                    int fin = 0;
                    nghttp3_ssize veccnt = 0;

                    for (;;)
                    {
                        veccnt = 0;
                        sid = -1;
                        fin = 0;
                        if (can_write_stream)
                        {
                            veccnt = nghttp3_conn_writev_stream(h3_, &sid, &fin, vecs.data(),
                                                                vecs.size());
                            if (veccnt < 0)
                            {
                                failAll(std::make_exception_ptr(std::runtime_error(
                                    std::string("HTTP/3 writev error: ") +
                                    nghttp3_strerror(static_cast<int>(veccnt)))));
                                return;
                            }
                        }
                        const std::uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_MORE |
                                                    (fin != 0 ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0U);
                        ngtcp2_ssize ndatalen = -1;
                        const ngtcp2_ssize n = ngtcp2_conn_writev_stream(
                            conn_, &path_, nullptr,
                            reinterpret_cast<std::uint8_t*>(
                                tx_buf_
                                    .data()), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                            max_pkt, &ndatalen, flags, sid,
                            reinterpret_cast<const ngtcp2_vec*>(
                                vecs.data()), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                            static_cast<std::size_t>(veccnt), ts);
                        if (n == 0)
                        {
                            if (sent_any)
                            {
                                ngtcp2_conn_update_pkt_tx_time(conn_, ts);
                            }
                            return;
                        }
                        if (n < 0)
                        {
                            if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED)
                            {
                                static_cast<void>(nghttp3_conn_block_stream(h3_, sid));
                                continue;
                            }
                            if (n == NGTCP2_ERR_STREAM_NOT_FOUND || n == NGTCP2_ERR_STREAM_SHUT_WR)
                            {
                                static_cast<void>(nghttp3_conn_shutdown_stream_write(h3_, sid));
                                continue;
                            }
                            if (n == NGTCP2_ERR_WRITE_MORE)
                            {
                                if (ndatalen >= 0)
                                {
                                    static_cast<void>(nghttp3_conn_add_write_offset(
                                        h3_, sid, static_cast<std::size_t>(ndatalen)));
                                }
                                continue;
                            }
                            failAll(std::make_exception_ptr(
                                std::runtime_error(std::string("ngtcp2 write error: ") +
                                                   ngtcp2_strerror(static_cast<int>(n)))));
                            return;
                        }
                        if (ndatalen >= 0 && h3_ != nullptr)
                        {
                            static_cast<void>(nghttp3_conn_add_write_offset(
                                h3_, sid, static_cast<std::size_t>(ndatalen)));
                        }
                        if (!sendDatagramFast(tx_buf_.data(), static_cast<std::size_t>(n)))
                        {
                            return;
                        }
                        total_sent += static_cast<std::size_t>(n);
                        sent_any = true;
                        break;
                    }
                }
                if (sent_any && conn_ != nullptr)
                {
                    ngtcp2_conn_update_pkt_tx_time(conn_, ts);
                }
            }

            auto maybeNotifyTimer(std::chrono::steady_clock::time_point now_tp = {},
                                  ngtcp2_tstamp now_ns = 0U) noexcept -> void
            {
                if (closed_ || conn_ == nullptr)
                {
                    return;
                }
                const ngtcp2_tstamp expiry = ngtcp2_conn_get_expiry(conn_);
                if (expiry == std::numeric_limits<ngtcp2_tstamp>::max())
                {
                    return;
                }
                if (now_ns == 0U)
                {
                    now_tp = std::chrono::steady_clock::now();
                    now_ns = toNs(now_tp);
                }
                if (expiry <= now_ns)
                {
                    pump_signal_.notify();
                    return;
                }
                const auto next_tp = now_tp + std::chrono::nanoseconds(expiry - now_ns);
                if (next_tp + std::chrono::milliseconds(1) < armed_deadline_)
                {
                    pump_signal_.notify();
                }
            }

            auto processIncomingPacket(const std::byte* data, std::size_t len, ngtcp2_tstamp ts)
                -> bool
            {
                if (closed_ || conn_ == nullptr || len == 0U)
                {
                    return false;
                }
                ngtcp2_pkt_info pi{};
                const int rv = ngtcp2_conn_read_pkt(
                    conn_, &path_, &pi,
                    reinterpret_cast<const std::uint8_t*>(
                        data), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                    len, ts);
                if (rv != 0)
                {
                    if (rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_CLOSING)
                    {
                        draining_ = true;
                        failAll(std::make_exception_ptr(std::runtime_error(
                            std::string("ngtcp2 connection closed: ") + ngtcp2_strerror(rv))));
                    }
                    else if (rv == NGTCP2_ERR_CRYPTO)
                    {
                        ngtcp2_ccerr_set_liberr(&last_error_, rv, nullptr, 0U);
                        auto msg = [&]() NO_INLINE
                        { return lastOpenSslError("HTTP/3 QUIC TLS handshake failed"); }();
                        failAll(std::make_exception_ptr(std::runtime_error(msg)));
                    }
                    else
                    {
                        ngtcp2_ccerr_set_liberr(&last_error_, rv, nullptr, 0U);
                        failAll(std::make_exception_ptr(std::runtime_error(
                            std::string("ngtcp2 read error: ") + ngtcp2_strerror(rv))));
                    }
                    return false;
                }
                return true;
            }

            static auto onQuicRand(std::uint8_t* dest, std::size_t destlen, const ngtcp2_rand_ctx*)
                -> void
            {
                if (destlen > 0U && ::RAND_bytes(dest, static_cast<int>(destlen)) != 1)
                {
                    std::memset(dest, 0, destlen);
                }
            }

            static auto onQuicGetNewCid(ngtcp2_conn*, ngtcp2_cid* cid, std::uint8_t* token,
                                        std::size_t cidlen, void*) -> int
            {
                if (::RAND_bytes(cid->data, static_cast<int>(cidlen)) != 1 ||
                    ::RAND_bytes(token, NGTCP2_STATELESS_RESET_TOKENLEN) != 1)
                {
                    return NGTCP2_ERR_CALLBACK_FAILURE;
                }
                cid->datalen = cidlen;
                return 0;
            }

            static auto onQuicRecvRxKey(ngtcp2_conn*, ngtcp2_encryption_level level, void* ud)
                -> int
            {
                if (level != NGTCP2_ENCRYPTION_LEVEL_1RTT)
                {
                    return 0;
                }
                auto* self = static_cast<Impl*>(ud);
                return self->initH3() ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
            }

            static auto onQuicHandshakeCompleted(ngtcp2_conn*, void* ud) -> int
            {
                auto* self = static_cast<Impl*>(ud);
                const unsigned char* alpn = nullptr;
                unsigned int alpn_len = 0U;
                ::SSL_get0_alpn_selected(self->ssl_, &alpn, &alpn_len);
                if (!alpn || alpn_len != 2U || std::memcmp(alpn, "h3", 2U) != 0)
                {
                    self->handshake_error_ = std::make_exception_ptr(
                        std::runtime_error("HTTP/3 ALPN negotiation failed"));
                    return NGTCP2_ERR_CALLBACK_FAILURE;
                }
                if (!self->initH3())
                {
                    self->handshake_error_ = std::make_exception_ptr(
                        std::runtime_error("Failed to initialize HTTP/3 control streams"));
                    return NGTCP2_ERR_CALLBACK_FAILURE;
                }
                self->session_reused_ = (::SSL_session_reused(self->ssl_) == 1);
                self->handshake_done_ = true;
                self->handshake_signal_.notify();
                return 0;
            }

            static auto onQuicRecvStreamData(ngtcp2_conn*, std::uint32_t flags, std::int64_t sid,
                                             std::uint64_t, const std::uint8_t* data,
                                             std::size_t datalen, void* ud, void*) -> int
            {
                auto* self = static_cast<Impl*>(ud);
                if (self->h3_ == nullptr)
                {
                    self->extendRxCredit(sid, datalen);
                    return 0;
                }
                const int fin = (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0U ? 1 : 0;
                const ngtcp2_tstamp ts =
                    (self->current_rx_ts_ != 0U) ? self->current_rx_ts_ : nowNs();
                const nghttp3_ssize n =
                    nghttp3_conn_read_stream2(self->h3_, sid, data, datalen, fin, ts);
                if (n < 0)
                {
                    if (auto* st = self->findStream(sid); st != nullptr)
                    {
                        if (!st->error_)
                        {
                            st->error_ = std::make_exception_ptr(
                                std::runtime_error(std::string("HTTP/3 stream decode error: ") +
                                                   nghttp3_strerror(static_cast<int>(n))));
                        }
                        st->eof_ = true;
                        st->headers_signal_.notify();
                        self->notifyData(*st);
                    }
                    return NGTCP2_ERR_CALLBACK_FAILURE;
                }
                if (n > 0)
                {
                    self->extendRxCredit(sid, static_cast<std::uint64_t>(n));
                }
                return 0;
            }

            static auto onQuicAckedStreamData(ngtcp2_conn*, std::int64_t sid, std::uint64_t,
                                              std::uint64_t datalen, void* ud, void*) -> int
            {
                auto* self = static_cast<Impl*>(ud);
                if (self->h3_ != nullptr)
                {
                    const int rv = nghttp3_conn_add_ack_offset(self->h3_, sid, datalen);
                    if (rv != 0 && rv != NGHTTP3_ERR_STREAM_NOT_FOUND)
                    {
                        return NGTCP2_ERR_CALLBACK_FAILURE;
                    }
                }
                return 0;
            }

            static auto onQuicStreamClose(ngtcp2_conn* conn, std::uint32_t flags, std::int64_t sid,
                                          std::uint64_t app_error_code, void* ud, void*) -> int
            {
                auto* self = static_cast<Impl*>(ud);
                const std::uint64_t code =
                    (flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET) != 0U ? app_error_code
                                                                                : kH3NoError;
                if (self->h3_ != nullptr)
                {
                    const int rv = nghttp3_conn_close_stream(self->h3_, sid, code);
                    if (rv != 0 && rv != NGHTTP3_ERR_STREAM_NOT_FOUND)
                    {
                        return NGTCP2_ERR_CALLBACK_FAILURE;
                    }
                }
                if (!ngtcp2_is_bidi_stream(sid) && !ngtcp2_conn_is_local_stream(conn, sid))
                {
                    ngtcp2_conn_extend_max_streams_uni(conn, 1U);
                }
                return 0;
            }

            static auto onQuicStreamReset(ngtcp2_conn*, std::int64_t sid, std::uint64_t,
                                          std::uint64_t, void* ud, void*) -> int
            {
                auto* self = static_cast<Impl*>(ud);
                if (self->h3_ != nullptr)
                {
                    static_cast<void>(nghttp3_conn_shutdown_stream_read(self->h3_, sid));
                }
                return 0;
            }

            static auto onQuicStreamStopSending(ngtcp2_conn*, std::int64_t sid, std::uint64_t,
                                                void* ud, void*) -> int
            {
                auto* self = static_cast<Impl*>(ud);
                if (self->h3_ != nullptr)
                {
                    static_cast<void>(nghttp3_conn_shutdown_stream_read(self->h3_, sid));
                }
                return 0;
            }

            static auto onQuicExtendMaxStreamData(ngtcp2_conn*, std::int64_t sid, std::uint64_t,
                                                  void* ud, void*) -> int
            {
                auto* self = static_cast<Impl*>(ud);
                if (self->h3_ != nullptr)
                {
                    static_cast<void>(nghttp3_conn_unblock_stream(self->h3_, sid));
                }
                return 0;
            }

            static auto onQuicExtendMaxLocalStreamsBidi(ngtcp2_conn*, std::uint64_t max_streams,
                                                        void* ud) -> int
            {
                static_cast<Impl*>(ud)->peer_max_streams_ = max_streams;
                return 0;
            }

            static auto onH3BeginHeaders(nghttp3_conn*, std::int64_t sid, void* conn_ud, void*)
                -> int
            {
                auto* self = static_cast<Impl*>(conn_ud);
                if (auto* st = self->findStream(sid); st != nullptr)
                {
                    st->headers_ = {};
                }
                return 0;
            }

            static auto onH3RecvHeader(nghttp3_conn*, std::int64_t sid, std::int32_t,
                                       nghttp3_rcbuf* name, nghttp3_rcbuf* value, std::uint8_t,
                                       void* conn_ud, void*) -> int
            {
                auto* self = static_cast<Impl*>(conn_ud);
                auto* st = self->findStream(sid);
                if (st == nullptr)
                {
                    return 0;
                }
                const auto nb = nghttp3_rcbuf_get_buf(name);
                const auto vb = nghttp3_rcbuf_get_buf(value);
                const std::string_view k(
                    reinterpret_cast<const char*>(
                        nb.base), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                    nb.len);
                const std::string_view v(
                    reinterpret_cast<const char*>(
                        vb.base), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                    vb.len);
                if (k == ":status")
                {
                    st->headers_.status_code_ = parseStatus(v);
                }
                else if (!k.empty() && k[0] != ':')
                {
                    st->headers_.headers_.emplace_back(k, v);
                }
                return 0;
            }

            static auto onH3EndHeaders(nghttp3_conn*, std::int64_t sid, int fin, void* conn_ud,
                                       void*) -> int
            {
                auto* self = static_cast<Impl*>(conn_ud);
                auto* st = self->findStream(sid);
                if (st == nullptr)
                {
                    return 0;
                }
                if (st->headers_.status_code_ >= 200U)
                {
                    st->headers_done_ = true;
                    st->headers_signal_.notify();
                }
                if (fin != 0)
                {
                    st->eof_ = true;
                    self->notifyData(*st);
                }
                return 0;
            }

            static auto onH3RecvData(nghttp3_conn*, std::int64_t sid, const std::uint8_t* data,
                                     std::size_t datalen, void* conn_ud, void*) -> int
            {
                auto* self = static_cast<Impl*>(conn_ud);
                auto* st = self->findStream(sid);
                if (st == nullptr || st->closed_by_caller_)
                {
                    self->extendRxCredit(sid, datalen);
                    return 0;
                }
                const auto* raw = reinterpret_cast<const std::byte*>(
                    data); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                std::size_t offset = 0U;
                if (!st->direct_out_.empty() && st->pendingSize() == 0U &&
                    st->direct_written_ < st->direct_out_.size())
                {
                    const std::size_t take =
                        std::min(datalen, st->direct_out_.size() - st->direct_written_);
                    std::memcpy(st->direct_out_.data() + st->direct_written_, raw, take);
                    st->direct_written_ += take;
                    offset = take;
                }
                if (offset < datalen)
                {
                    st->appendPending(
                        raw + offset, // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                        datalen - offset);
                }
                if (st->pendingSize() <= kMaxStreamPendingBytes)
                {
                    self->extendRxCredit(sid, datalen);
                }
                else
                {
                    if (offset > 0U)
                    {
                        self->extendRxCredit(sid, offset);
                    }
                    st->held_rx_credit_ += (datalen - offset);
                }
                self->notifyData(*st);
                return 0;
            }

            static auto onH3DeferredConsume(nghttp3_conn*, std::int64_t sid, std::size_t consumed,
                                            void* conn_ud, void*) -> int
            {
                static_cast<Impl*>(conn_ud)->extendRxCredit(sid, consumed);
                return 0;
            }

            static auto onH3StreamClose(nghttp3_conn*, std::int64_t sid,
                                        std::uint64_t app_error_code, void* conn_ud, void*) -> int
            {
                auto* self = static_cast<Impl*>(conn_ud);
                auto it = self->streams_.find(sid);
                if (it == self->streams_.end())
                {
                    return 0;
                }
                auto st = std::move(it->second);
                self->streams_.erase(it);
                self->untrackStream(sid);
                if (app_error_code != 0U && app_error_code != kH3NoError &&
                    !st->closed_by_caller_ && !st->error_)
                {
                    auto msg = [&]() NO_INLINE
                    {
                        return std::format("HTTP/3 stream closed with error {:#x}", app_error_code);
                    }();
                    st->error_ = std::make_exception_ptr(std::runtime_error(msg));
                }
                st->eof_ = true;
                // The stream is already erased from streams_, so return any held credit
                // to the connection window once pending data is at or below the threshold.
                if (st->held_rx_credit_ > 0U && st->pendingSize() <= kMaxStreamPendingBytes / 2U)
                {
                    self->extendConnCredit(std::exchange(st->held_rx_credit_, 0U));
                }
                st->headers_signal_.notify();
                self->notifyData(*st);
                return 0;
            }

            static auto onH3StopSending(nghttp3_conn*, std::int64_t sid,
                                        std::uint64_t app_error_code, void* conn_ud, void*) -> int
            {
                auto* self = static_cast<Impl*>(conn_ud);
                if (self->conn_ != nullptr)
                {
                    static_cast<void>(
                        ngtcp2_conn_shutdown_stream_read(self->conn_, 0U, sid, app_error_code));
                }
                return 0;
            }

            static auto onH3ResetStream(nghttp3_conn*, std::int64_t sid,
                                        std::uint64_t app_error_code, void* conn_ud, void*) -> int
            {
                auto* self = static_cast<Impl*>(conn_ud);
                if (self->conn_ != nullptr)
                {
                    static_cast<void>(
                        ngtcp2_conn_shutdown_stream_write(self->conn_, 0U, sid, app_error_code));
                }
                if (auto* st = self->findStream(sid); st != nullptr)
                {
                    if (!st->closed_by_caller_ && !st->error_)
                    {
                        auto msg = [&]() NO_INLINE
                        {
                            return std::format("HTTP/3 stream reset with error {:#x}",
                                               app_error_code);
                        }();
                        st->error_ = std::make_exception_ptr(std::runtime_error(msg));
                    }
                    st->eof_ = true;
                    st->headers_signal_.notify();
                    self->notifyData(*st);
                }
                return 0;
            }

            static auto onH3Shutdown(nghttp3_conn*, std::int64_t id, void* conn_ud) -> int
            {
                auto* self = static_cast<Impl*>(conn_ud);
                self->goaway_received_ = true;
                for (auto it = self->streams_.begin(); it != self->streams_.end();)
                {
                    if (it->first >= id)
                    {
                        if (!it->second->error_ && !it->second->eof_)
                        {
                            it->second->error_ = std::make_exception_ptr(
                                std::runtime_error("HTTP/3 stream rejected by GOAWAY"));
                        }
                        it->second->eof_ = true;
                        it->second->headers_signal_.notify();
                        self->notifyData(*it->second);
                        it = self->streams_.erase(it);
                    }
                    else
                    {
                        ++it;
                    }
                }
                if (self->streams_.size() == 1U)
                {
                    auto it = self->streams_.begin();
                    self->single_sid_ = it->first;
                    self->single_stream_ = it->second.get();
                }
                else
                {
                    self->single_sid_ = -1;
                    self->single_stream_ = nullptr;
                }
                return 0;
            }

            static auto runRecvLoop(std::shared_ptr<Http3Session> owner)
                -> boost::cobalt::task<void>
            {
                auto* self = owner->impl_.get();
                if (self->rx_buf_.empty())
                {
                    self->rx_buf_.resize(kMaxUdpDatagram);
                }
                while (!self->closed_)
                {
                    auto [ec, n] = co_await boost::cobalt::as_tuple(self->udp_sock_.async_receive(
                        boost::asio::buffer(self->rx_buf_), boost::cobalt::use_op));
                    if (ec)
                    {
                        if (!self->closed_)
                        {
                            self->failAll(std::make_exception_ptr(boost::system::system_error(ec)));
                        }
                        break;
                    }
                    if (n == 0U)
                    {
                        continue;
                    }
                    const ngtcp2_tstamp ts = nowNs();
                    self->current_rx_ts_ = ts;
                    self->in_rx_burst_ = true;
                    bool ok = self->processIncomingPacket(self->rx_buf_.data(), n, ts);
                    for (std::size_t i = 1U; ok && i < kRecvBatchSize && !self->closed_; ++i)
                    {
                        const std::size_t got =
                            self->recvNonBlocking(self->rx_buf_.data(), self->rx_buf_.size());
                        if (got == 0U)
                        {
                            break;
                        }
                        ok = self->processIncomingPacket(self->rx_buf_.data(), got, ts);
                    }
                    self->flushRxCredits();
                    if (ok && !self->closed_)
                    {
                        const auto end_tp = std::chrono::steady_clock::now();
                        const ngtcp2_tstamp end_ns = toNs(end_tp);
                        self->progressEgress(end_ns);
                        self->maybeNotifyTimer(end_tp, end_ns);
                    }
                    self->flushDataWakes();
                }
            }

            static auto runWriteLoop(std::shared_ptr<Http3Session> owner)
                -> boost::cobalt::task<void>
            {
                auto* self = owner->impl_.get();
                while (!self->closed_)
                {
                    while (!self->out_dgrams_.empty() && !self->closed_)
                    {
                        auto dgram = std::move(self->out_dgrams_.front());
                        self->out_dgrams_.pop_front();
                        auto [ec, sent] = co_await boost::cobalt::as_tuple(
                            self->udp_sock_.async_send(boost::asio::buffer(dgram.ptr(), dgram.len_),
                                                       boost::cobalt::use_op));
                        static_cast<void>(sent);
                        self->recycleOutSlot(std::move(dgram));
                        if (ec && !self->closed_)
                        {
                            self->failAll(std::make_exception_ptr(boost::system::system_error(ec)));
                            co_return;
                        }
                    }
                    if (self->closed_)
                    {
                        break;
                    }
                    co_await self->write_signal_.wait();
                }
            }

            static auto runTimerLoop(std::shared_ptr<Http3Session> owner)
                -> boost::cobalt::task<void>
            {
                auto* self = owner->impl_.get();
                while (!self->closed_)
                {
                    const auto now_tp = std::chrono::steady_clock::now();
                    const ngtcp2_tstamp now = toNs(now_tp);
                    const ngtcp2_tstamp expiry = ngtcp2_conn_get_expiry(self->conn_);
                    if (expiry <= now)
                    {
                        const int rv = ngtcp2_conn_handle_expiry(self->conn_, now);
                        if (rv != 0)
                        {
                            self->failAll(std::make_exception_ptr(std::runtime_error(
                                std::string("ngtcp2 expiry error: ") + ngtcp2_strerror(rv))));
                            break;
                        }
                    }
                    self->progressEgress(now);
                    if (self->closed_)
                    {
                        break;
                    }
                    auto wait_until = std::chrono::steady_clock::time_point::max();
                    const ngtcp2_tstamp next_expiry = ngtcp2_conn_get_expiry(self->conn_);
                    if (next_expiry != std::numeric_limits<ngtcp2_tstamp>::max())
                    {
                        const auto cur_tp = std::chrono::steady_clock::now();
                        const ngtcp2_tstamp cur = toNs(cur_tp);
                        if (next_expiry <= cur)
                        {
                            continue;
                        }
                        wait_until = cur_tp + std::chrono::nanoseconds(next_expiry - cur);
                    }
                    self->armed_deadline_ = wait_until;
                    co_await self->pump_signal_.waitUntil(wait_until);
                }
            }
    };

    Http3StreamHandle::Http3StreamHandle(std::shared_ptr<Http3Session> session,
                                         std::shared_ptr<State> state) noexcept
        : session_(std::move(session)), state_(std::move(state))
    {
    }

    Http3StreamHandle::~Http3StreamHandle() { close(); }

    auto Http3StreamHandle::asyncReadHeaders() -> boost::cobalt::promise<Http3ResponseHeaders>
    {
        while (!state_->headers_done_ && !state_->eof_ && !state_->error_)
        {
            co_await state_->headers_signal_.wait();
        }
        if (state_->headers_done_)
        {
            co_return state_->headers_;
        }
        if (state_->error_)
        {
            std::rethrow_exception(state_->error_);
        }
        throw std::runtime_error("HTTP/3 stream closed before response headers arrived");
    }

    auto Http3StreamHandle::asyncReadData(std::span<std::byte> out)
        -> boost::cobalt::promise<std::size_t>
    {
        if (out.empty())
        {
            co_return 0U;
        }
        auto releaseDrainedCredit = [&]() noexcept -> void
        {
            if (state_->eof_)
            {
                if (state_->held_rx_credit_ > 0U &&
                    state_->pendingSize() <= kMaxStreamPendingBytes / 2U)
                {
                    session_->releaseClosedStreamCredit(std::exchange(state_->held_rx_credit_, 0U));
                }
                return;
            }
            session_->onStreamDrained(state_->stream_id_);
        };
        if (const std::size_t drained = state_->drainPending(out); drained > 0U)
        {
            releaseDrainedCredit();
            co_return drained;
        }
        if (state_->error_)
        {
            std::rethrow_exception(state_->error_);
        }
        if (state_->eof_)
        {
            releaseDrainedCredit();
            co_return 0U;
        }

        struct DirectGuard
        {
                State* st_;
                ~DirectGuard() noexcept { st_->direct_out_ = {}; }
        };
        state_->direct_out_ = out;
        state_->direct_written_ = 0U;
        DirectGuard guard{state_.get()};

        while (state_->direct_written_ == 0U && state_->pendingSize() == 0U && !state_->eof_ &&
               !state_->error_)
        {
            auto [wait_ec] = co_await boost::cobalt::as_tuple(DataWaitOp{state_->data_signal_});
            if (wait_ec)
            {
                state_->data_signal_.reset();
                throw boost::system::system_error(wait_ec);
            }
        }

        if (state_->direct_written_ > 0U)
        {
            const std::size_t got = state_->direct_written_;
            state_->direct_written_ = 0U;
            releaseDrainedCredit();
            co_return got;
        }
        if (const std::size_t drained = state_->drainPending(out); drained > 0U)
        {
            releaseDrainedCredit();
            co_return drained;
        }
        if (state_->error_)
        {
            std::rethrow_exception(state_->error_);
        }
        releaseDrainedCredit();
        co_return 0U;
    }

    auto Http3StreamHandle::eof() const noexcept -> bool
    {
        return state_->eof_ && state_->pendingSize() == 0U;
    }

    auto Http3StreamHandle::close() noexcept -> void
    {
        if (state_ && !state_->closed_by_caller_)
        {
            state_->closed_by_caller_ = true;
            if (session_)
            {
                if (!state_->eof_)
                {
                    session_->cancelStream(state_->stream_id_);
                }
                else if (state_->held_rx_credit_ > 0U)
                {
                    const std::uint64_t credit = state_->held_rx_credit_;
                    state_->held_rx_credit_ = 0U;
                    session_->releaseClosedStreamCredit(credit);
                }
            }
        }
    }

    auto Http3Session::connect(const boost::asio::any_io_executor& ex,
                               const boost::asio::ip::udp::endpoint& peer,
                               std::string_view sni_host, const net::TlsContextOptions& tls_opts,
                               std::uint32_t connect_timeout_sec)
        -> boost::cobalt::promise<std::shared_ptr<Http3Session>>
    {
        auto impl = std::make_unique<Impl>(ex, peer, sni_host, tls_opts, connect_timeout_sec);
        std::shared_ptr<Http3Session> session(new Http3Session(std::move(impl)));
        auto* self = session->impl_.get();

        // Kick off Initial packet before spawning loops.
        self->progressEgress();
        boost::cobalt::spawn(self->executor_, Impl::runRecvLoop(session),
                             [](std::exception_ptr) noexcept -> void {});
        boost::cobalt::spawn(self->executor_, Impl::runWriteLoop(session),
                             [](std::exception_ptr) noexcept -> void {});
        boost::cobalt::spawn(self->executor_, Impl::runTimerLoop(session),
                             [](std::exception_ptr) noexcept -> void {});

        const auto deadline =
            (connect_timeout_sec > 0U)
                ? (std::chrono::steady_clock::now() + std::chrono::seconds(connect_timeout_sec))
                : std::chrono::steady_clock::time_point::max();

        while (!self->handshake_done_ && !self->closed_ && !self->handshake_error_)
        {
            if (std::chrono::steady_clock::now() >= deadline)
            {
                session->close();
                throw std::runtime_error("HTTP/3 QUIC handshake timed out");
            }
            co_await self->handshake_signal_.waitUntil(deadline);
        }
        if (self->handshake_done_ && !self->closed_)
        {
            co_return session;
        }
        auto err = self->handshake_error_;
        session->close();
        if (err)
        {
            std::rethrow_exception(err);
        }
        throw std::runtime_error("HTTP/3 connection closed during handshake");
    }

    Http3Session::Http3Session(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

    Http3Session::~Http3Session() = default;

    auto Http3Session::isAlive() const noexcept -> bool
    {
        return impl_ != nullptr && !impl_->closed_ && impl_->handshake_done_ &&
               impl_->h3_ != nullptr;
    }

    auto Http3Session::canAcceptNewStream() const noexcept -> bool
    {
        return isAlive() && !impl_->goaway_received_ &&
               impl_->streams_.size() < impl_->peer_max_streams_;
    }

    auto Http3Session::sessionReused() const noexcept -> bool
    {
        return impl_ != nullptr && impl_->session_reused_;
    }

    auto Http3Session::openStream(std::string_view method, std::string_view authority,
                                  std::string_view path,
                                  std::span<const std::pair<std::string, std::string>> headers)
        -> std::shared_ptr<Http3StreamHandle>
    {
        if (!canAcceptNewStream())
        {
            throw std::runtime_error("HTTP/3 session cannot accept new stream");
        }
        std::int64_t sid = -1;
        if (const int rc = ngtcp2_conn_open_bidi_stream(impl_->conn_, &sid, nullptr); rc != 0)
        {
            throw std::runtime_error(std::string("Failed to open HTTP/3 request stream: ") +
                                     ngtcp2_strerror(rc));
        }

        std::vector<nghttp3_nv> nva;
        nva.reserve(4U + headers.size());
        nva.push_back(makeNv(":method", method));
        nva.push_back(makeNv(":scheme", "https"));
        nva.push_back(makeNv(":authority", authority));
        nva.push_back(makeNv(":path", path));
        for (const auto& [name, value] : headers)
        {
            nva.push_back(makeNv(name, value));
        }

        auto state = std::make_shared<Http3StreamHandle::State>(impl_->executor_);
        state->stream_id_ = sid;
        impl_->streams_.emplace(sid, state);
        impl_->trackSingleStream(sid, state.get());

        const int rc =
            nghttp3_conn_submit_request(impl_->h3_, sid, nva.data(), nva.size(), nullptr, nullptr);
        if (rc != 0)
        {
            impl_->streams_.erase(sid);
            impl_->untrackStream(sid);
            static_cast<void>(
                ngtcp2_conn_shutdown_stream(impl_->conn_, 0U, sid, kH3RequestCancelled));
            throw std::runtime_error(std::string("Failed to submit HTTP/3 request: ") +
                                     nghttp3_strerror(rc));
        }
        impl_->progressEgress();
        impl_->maybeNotifyTimer();
        return std::make_shared<Http3StreamHandle>(shared_from_this(), std::move(state));
    }

    auto Http3Session::onStreamDrained(std::int64_t stream_id) noexcept -> void
    {
        if (!impl_ || impl_->closed_)
        {
            return;
        }
        if (auto* st = impl_->findStream(stream_id); st != nullptr)
        {
            if (st->held_rx_credit_ > 0U && st->pendingSize() <= kMaxStreamPendingBytes / 2U)
            {
                const std::uint64_t credit = st->held_rx_credit_;
                st->held_rx_credit_ = 0U;
                impl_->extendRxCredit(stream_id, credit);
                impl_->progressEgress();
                impl_->maybeNotifyTimer();
            }
        }
    }

    auto Http3Session::releaseClosedStreamCredit(std::uint64_t credit) noexcept -> void
    {
        if (!impl_ || impl_->closed_ || impl_->conn_ == nullptr || credit == 0U)
        {
            return;
        }
        if (impl_->in_rx_burst_)
        {
            impl_->pending_conn_credit_ += credit;
        }
        else
        {
            ngtcp2_conn_extend_max_offset(impl_->conn_, credit);
        }
        impl_->progressEgress();
        impl_->maybeNotifyTimer();
    }

    auto Http3Session::cancelStream(std::int64_t stream_id) noexcept -> void
    {
        auto it = impl_->streams_.find(stream_id);
        if (it == impl_->streams_.end())
        {
            return;
        }
        auto st = std::move(it->second);
        impl_->streams_.erase(it);
        impl_->untrackStream(stream_id);
        if (!impl_->closed_)
        {
            if (st->held_rx_credit_ > 0U)
            {
                impl_->extendRxCredit(stream_id, st->held_rx_credit_);
                st->held_rx_credit_ = 0U;
            }
            if (impl_->conn_ != nullptr)
            {
                static_cast<void>(
                    ngtcp2_conn_shutdown_stream(impl_->conn_, 0U, stream_id, kH3RequestCancelled));
            }
            if (impl_->h3_ != nullptr)
            {
                static_cast<void>(nghttp3_conn_shutdown_stream_write(impl_->h3_, stream_id));
            }
            impl_->progressEgress();
            impl_->maybeNotifyTimer();
        }
        st->eof_ = true;
        st->headers_signal_.notify();
        impl_->notifyData(*st);
    }

    auto Http3Session::close() noexcept -> void
    {
        if (impl_ && !impl_->closed_)
        {
            impl_->sendConnectionCloseBestEffort();
            impl_->failAll(std::make_exception_ptr(std::runtime_error("HTTP/3 session closed")));
            boost::system::error_code ignored;
            impl_->udp_sock_.close(ignored);
        }
    }
} // namespace aria2_next::protocol::http
