#include "protocol/http/Http3Session.hpp"
#include "net/TlsContextFactory.hpp"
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
#include <memory>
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
#include <boost/cobalt/race.hpp>
#include <boost/cobalt/spawn.hpp>
#include <boost/cobalt/task.hpp>

#ifndef NGHTTP3_NO_SSIZE_T
    #define NGHTTP3_NO_SSIZE_T
#endif
#include <nghttp3/nghttp3.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/quic.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
#else
    #include <netinet/in.h>
#endif

namespace aria2_next::protocol::http
{
    namespace
    {
        constexpr std::size_t kMaxUdpDatagram = 65536U;
        constexpr std::size_t kDgramSlotSize = 2048U;
        constexpr std::size_t kRecvBatchSize = 128U;
        constexpr std::size_t kSendBatchSize = 64U;
        constexpr std::size_t kMaxOutPoolSlots = 256U;
        constexpr std::size_t kMaxStreamPendingBytes = 4U * 1024U * 1024U;
        constexpr std::size_t kStreamReadChunk = 128U * 1024U;
        constexpr std::uint32_t kMaxAltSvcAgeSec = 86400U;
        constexpr std::uint32_t kMaxConcurrentStreams = 100U;
        constexpr std::uint64_t kH3RequestCancelled = 0x010CU; // NGHTTP3_H3_REQUEST_CANCELLED

        struct DgramSlot
        {
                std::array<std::byte, kDgramSlotSize> data_{};
                std::size_t len_ = 0U;
        };

        auto nowNs() noexcept -> nghttp3_tstamp
        {
            const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now().time_since_epoch());
            return static_cast<nghttp3_tstamp>(std::max<std::int64_t>(0, ns.count()));
        }

        struct WaitSignal
        {
                boost::asio::steady_timer timer_;
                bool notified_ = false;

                explicit WaitSignal(const boost::asio::any_io_executor& ex) : timer_(ex) {}

                auto notify() noexcept -> void
                {
                    notified_ = true;
                    timer_.cancel();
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

        auto fillBioAddr(BIO_ADDR* ap, const boost::asio::ip::udp::endpoint& ep) -> bool
        {
            const auto port_be = htons(ep.port());
            if (ep.address().is_v4())
            {
                const auto bytes = ep.address().to_v4().to_bytes();
                return ::BIO_ADDR_rawmake(ap, AF_INET, bytes.data(), bytes.size(), port_be) == 1;
            }
            const auto bytes = ep.address().to_v6().to_bytes();
            return ::BIO_ADDR_rawmake(ap, AF_INET6, bytes.data(), bytes.size(), port_be) == 1;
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

        auto createQuicClientContext(const net::TlsContextOptions& opts) -> SSL_CTX*
        {
            SSL_CTX* ctx = ::SSL_CTX_new(::OSSL_QUIC_client_method());
            if (!ctx)
            {
                throw std::runtime_error(lastOpenSslError("Failed to create OpenSSL QUIC SSL_CTX"));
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
            SSL* ssl_ = nullptr;
            Http3ResponseHeaders headers_;
            bool headers_done_ = false;
            bool eof_ = false;
            bool quic_read_eof_ = false;
            bool closed_by_caller_ = false;
            bool request_fin_sent_ = false;
            std::exception_ptr error_;

            std::span<std::byte> direct_out_;
            std::size_t direct_written_ = 0U;
            std::vector<std::byte> pending_;
            std::size_t pending_offset_ = 0U;

            WaitSignal headers_signal_;
            WaitSignal data_signal_;

            explicit State(const boost::asio::any_io_executor& ex)
                : headers_signal_(ex), data_signal_(ex)
            {
            }

            ~State()
            {
                if (ssl_ != nullptr)
                {
                    ::SSL_free(ssl_);
                    ssl_ = nullptr;
                }
            }

            [[nodiscard]] auto pendingSize() const noexcept -> std::size_t
            {
                return pending_.size() - pending_offset_;
            }

            auto appendPending(const std::byte* data, std::size_t len) -> void
            {
                if (len == 0U)
                {
                    return;
                }
                if (pending_offset_ >= pending_.size())
                {
                    pending_.clear();
                    pending_offset_ = 0U;
                }
                else if (pending_offset_ > 0U && pending_offset_ >= pending_.size() / 2U)
                {
                    const std::size_t rem = pending_.size() - pending_offset_;
                    std::memmove(pending_.data(), pending_.data() + pending_offset_, rem);
                    pending_.resize(rem);
                    pending_offset_ = 0U;
                }
                pending_.insert(pending_.end(), data,
                                data +
                                    len); // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            }

            auto drainPending(std::span<std::byte> out) noexcept -> std::size_t
            {
                const std::size_t avail = pendingSize();
                if (avail == 0U || out.empty())
                {
                    return 0U;
                }
                const std::size_t take = std::min(avail, out.size());
                std::memcpy(out.data(), pending_.data() + pending_offset_, take);
                pending_offset_ += take;
                if (pending_offset_ >= pending_.size())
                {
                    pending_.clear();
                    pending_offset_ = 0U;
                }
                return take;
            }
    };

    struct Http3Session::Impl
    {
            boost::asio::any_io_executor executor_;
            boost::asio::ip::udp::socket udp_sock_;
            boost::asio::ip::udp::endpoint peer_ep_;
            BIO_ADDR* peer_addr_ = nullptr;
            SSL_CTX* ssl_ctx_ = nullptr;
            SSL* conn_ = nullptr;
            BIO* rbio_ = nullptr; // owned by conn_
            BIO* wbio_ = nullptr; // owned by conn_
            nghttp3_conn* h3_ = nullptr;

            std::unordered_map<std::int64_t, SSL*> uni_send_streams_;
            std::unordered_map<std::int64_t, SSL*> uni_recv_streams_;
            std::unordered_map<std::int64_t, std::shared_ptr<Http3StreamHandle::State>> streams_;

            std::array<DgramSlot, kRecvBatchSize> rx_slots_{};
            std::array<BIO_MSG, kRecvBatchSize> rx_msgs_{};
            std::array<DgramSlot, kSendBatchSize> tx_slots_{};
            std::array<BIO_MSG, kSendBatchSize> tx_msgs_{};
            std::vector<std::byte> rx_fallback_;
            std::vector<std::byte> recv_stream_buf_;
            std::vector<std::int64_t> active_ids_;

            std::deque<DgramSlot> out_dgrams_;
            std::vector<DgramSlot> out_pool_;
            std::chrono::steady_clock::time_point armed_deadline_ =
                std::chrono::steady_clock::time_point::max();
            WaitSignal pump_signal_;
            WaitSignal write_signal_;
            bool closed_ = false;
            bool goaway_received_ = false;
            bool handshake_done_ = false;
            std::uint64_t peer_max_streams_ = kMaxConcurrentStreams;

            Impl(const boost::asio::any_io_executor& ex, const boost::asio::ip::udp::endpoint& peer,
                 const net::TlsContextOptions& tls_opts)
                : executor_(ex), udp_sock_(ex), peer_ep_(peer), peer_addr_(::BIO_ADDR_new()),
                  ssl_ctx_(createQuicClientContext(tls_opts)), recv_stream_buf_(kStreamReadChunk),
                  pump_signal_(ex), write_signal_(ex)
            {
                if (!peer_addr_ || !fillBioAddr(peer_addr_, peer_ep_))
                {
                    throw std::runtime_error("Failed to encode peer UDP address for HTTP/3");
                }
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
                // Enlarge UDP receive buffer for high-throughput QUIC bursts.
                boost::system::error_code buf_ec;
                udp_sock_.set_option(boost::asio::socket_base::receive_buffer_size(2 * 1024 * 1024),
                                     buf_ec);
                udp_sock_.set_option(boost::asio::socket_base::send_buffer_size(2 * 1024 * 1024),
                                     buf_ec);

                conn_ = ::SSL_new(ssl_ctx_);
                if (!conn_)
                {
                    throw std::runtime_error(lastOpenSslError("Failed to create QUIC SSL object"));
                }
                rbio_ = ::BIO_new(::BIO_s_dgram_mem());
                wbio_ = ::BIO_new(::BIO_s_dgram_mem());
                if (!rbio_ || !wbio_)
                {
                    if (rbio_)
                        ::BIO_free(rbio_);
                    if (wbio_)
                        ::BIO_free(wbio_);
                    throw std::runtime_error("Failed to allocate OpenSSL dgram memory BIOs");
                }
                static_cast<void>(BIO_dgram_set_caps(rbio_, BIO_DGRAM_CAP_HANDLES_DST_ADDR |
                                                                BIO_DGRAM_CAP_PROVIDES_SRC_ADDR |
                                                                BIO_DGRAM_CAP_PROVIDES_DST_ADDR));
                static_cast<void>(BIO_dgram_set_caps(wbio_, BIO_DGRAM_CAP_HANDLES_DST_ADDR |
                                                                BIO_DGRAM_CAP_PROVIDES_SRC_ADDR |
                                                                BIO_DGRAM_CAP_PROVIDES_DST_ADDR));
                ::SSL_set_bio(conn_, rbio_, wbio_); // conn_ now owns rbio_ & wbio_.

                if (::SSL_set1_initial_peer_addr(conn_, peer_addr_) != 1)
                {
                    throw std::runtime_error(
                        lastOpenSslError("Failed to set initial QUIC peer address"));
                }
                if (::SSL_set_blocking_mode(conn_, 0) != 1)
                {
                    throw std::runtime_error(
                        lastOpenSslError("Failed to set QUIC non-blocking mode"));
                }
                static_cast<void>(
                    ::SSL_set_default_stream_mode(conn_, SSL_DEFAULT_STREAM_MODE_NONE));
                static_cast<void>(
                    ::SSL_set_incoming_stream_policy(conn_, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0U));
                static constexpr unsigned char kAlpnH3[] = {2, 'h', '3'};
                if (::SSL_set_alpn_protos(conn_, kAlpnH3, sizeof(kAlpnH3)) != 0)
                {
                    throw std::runtime_error("Failed to set ALPN h3 for HTTP/3");
                }
            }

            ~Impl()
            {
                if (h3_ != nullptr)
                {
                    nghttp3_conn_del(h3_);
                    h3_ = nullptr;
                }
                for (auto& [id, s] : uni_send_streams_)
                {
                    static_cast<void>(id);
                    if (s != nullptr)
                        ::SSL_free(s);
                }
                uni_send_streams_.clear();
                for (auto& [id, s] : uni_recv_streams_)
                {
                    static_cast<void>(id);
                    if (s != nullptr)
                        ::SSL_free(s);
                }
                uni_recv_streams_.clear();
                streams_.clear(); // frees stream SSL* before conn_.
                if (conn_ != nullptr)
                {
                    ::SSL_free(conn_);
                    conn_ = nullptr;
                }
                if (ssl_ctx_ != nullptr)
                {
                    ::SSL_CTX_free(ssl_ctx_);
                    ssl_ctx_ = nullptr;
                }
                if (peer_addr_ != nullptr)
                {
                    ::BIO_ADDR_free(peer_addr_);
                    peer_addr_ = nullptr;
                }
                boost::system::error_code ignored;
                udp_sock_.close(ignored);
            }

            auto failAll(std::exception_ptr err) noexcept -> void
            {
                closed_ = true;
                for (auto& [id, st] : streams_)
                {
                    static_cast<void>(id);
                    if (!st->error_ && !st->eof_)
                    {
                        st->error_ = err;
                    }
                    st->eof_ = true;
                    st->headers_signal_.notify();
                    st->data_signal_.notify();
                }
                streams_.clear();
                pump_signal_.notify();
                write_signal_.notify();
            }

            auto allocOutSlot(const std::byte* data, std::size_t len) -> DgramSlot
            {
                DgramSlot slot;
                if (!out_pool_.empty())
                {
                    slot = std::move(out_pool_.back());
                    out_pool_.pop_back();
                }
                const std::size_t copy_len = std::min(len, slot.data_.size());
                if (copy_len > 0U)
                {
                    std::memcpy(slot.data_.data(), data, copy_len);
                }
                slot.len_ = copy_len;
                return slot;
            }

            auto recycleOutSlot(DgramSlot&& slot) noexcept -> void
            {
                if (out_pool_.size() < kMaxOutPoolSlots)
                {
                    slot.len_ = 0U;
                    out_pool_.push_back(std::move(slot));
                }
            }

            auto drainOutgoingDatagrams() -> void
            {
                if (wbio_ == nullptr || closed_)
                {
                    return;
                }
                bool need_wake = false;
                for (;;)
                {
                    for (std::size_t i = 0U; i < kSendBatchSize; ++i)
                    {
                        tx_msgs_[i].data = tx_slots_[i].data_.data();
                        tx_msgs_[i].data_len = tx_slots_[i].data_.size();
                        tx_msgs_[i].peer = nullptr;
                        tx_msgs_[i].local = nullptr;
                        tx_msgs_[i].flags = 0U;
                    }
                    std::size_t processed = 0U;
                    const int ok = ::BIO_recvmmsg(wbio_, tx_msgs_.data(), sizeof(BIO_MSG),
                                                  kSendBatchSize, 0U, &processed);
                    if (ok != 1 || processed == 0U)
                    {
                        break;
                    }
                    for (std::size_t i = 0U; i < processed; ++i)
                    {
                        const std::size_t len = tx_msgs_[i].data_len;
                        if (len == 0U)
                        {
                            continue;
                        }
                        if (out_dgrams_.empty())
                        {
                            boost::system::error_code send_ec;
                            static_cast<void>(udp_sock_.send(
                                boost::asio::buffer(tx_slots_[i].data_.data(), len), 0, send_ec));
                            if (!send_ec)
                            {
                                continue;
                            }
                            if (send_ec != boost::asio::error::would_block &&
                                send_ec != boost::asio::error::try_again)
                            {
                                failAll(
                                    std::make_exception_ptr(boost::system::system_error(send_ec)));
                                return;
                            }
                        }
                        out_dgrams_.push_back(allocOutSlot(tx_slots_[i].data_.data(), len));
                        need_wake = true;
                    }
                    if (processed < kSendBatchSize)
                    {
                        break;
                    }
                }
                if (need_wake)
                {
                    write_signal_.notify();
                }
            }

            auto maybeNotifyTimer() noexcept -> void
            {
                if (closed_ || !conn_)
                {
                    return;
                }
                struct timeval tv{};
                int is_infinite = 1;
                if (::SSL_get_event_timeout(conn_, &tv, &is_infinite) == 1 && is_infinite == 0)
                {
                    const auto next_tp = std::chrono::steady_clock::now() +
                                         std::chrono::seconds(tv.tv_sec) +
                                         std::chrono::microseconds(tv.tv_usec);
                    if (next_tp < armed_deadline_)
                    {
                        pump_signal_.notify();
                    }
                }
            }

            auto initH3() -> void
            {
                nghttp3_callbacks cbs{};
                cbs.begin_headers = onBeginHeaders;
                cbs.recv_header = onRecvHeader;
                cbs.end_headers = onEndHeaders;
                cbs.recv_data = onRecvData;
                cbs.stream_close = onStreamClose;
                cbs.stop_sending = onStopSending;
                cbs.reset_stream = onResetStream;
                cbs.shutdown = onShutdown;

                nghttp3_settings settings{};
                nghttp3_settings_default(&settings);
                settings.qpack_max_dtable_capacity = 4096U;
                settings.qpack_blocked_streams = 100U;

                const int rc = nghttp3_conn_client_new(&h3_, &cbs, &settings, nullptr, this);
                if (rc != 0 || h3_ == nullptr)
                {
                    throw std::runtime_error(std::string("Failed to create nghttp3 client: ") +
                                             nghttp3_strerror(rc));
                }

                auto openUni = [&]() -> std::pair<std::int64_t, SSL*>
                {
                    SSL* s = ::SSL_new_stream(conn_, SSL_STREAM_FLAG_UNI);
                    if (!s)
                    {
                        throw std::runtime_error(
                            lastOpenSslError("Failed to open HTTP/3 unidirectional stream"));
                    }
                    const auto id = static_cast<std::int64_t>(::SSL_get_stream_id(s));
                    uni_send_streams_.emplace(id, s);
                    return {id, s};
                };

                const auto [ctrl_id, ctrl_ssl] = openUni();
                const auto [qenc_id, qenc_ssl] = openUni();
                const auto [qdec_id, qdec_ssl] = openUni();
                static_cast<void>(ctrl_ssl);
                static_cast<void>(qenc_ssl);
                static_cast<void>(qdec_ssl);

                if (const int r = nghttp3_conn_bind_control_stream(h3_, ctrl_id); r != 0)
                {
                    throw std::runtime_error(std::string("Failed to bind H3 control stream: ") +
                                             nghttp3_strerror(r));
                }
                if (const int r = nghttp3_conn_bind_qpack_streams(h3_, qenc_id, qdec_id); r != 0)
                {
                    throw std::runtime_error(std::string("Failed to bind H3 QPACK streams: ") +
                                             nghttp3_strerror(r));
                }
            }

            auto findSendStream(std::int64_t sid) noexcept -> SSL*
            {
                if (auto it = uni_send_streams_.find(sid); it != uni_send_streams_.end())
                {
                    return it->second;
                }
                if (auto it = streams_.find(sid); it != streams_.end())
                {
                    return it->second->ssl_;
                }
                return nullptr;
            }

            auto pumpOnce() -> void
            {
                if (closed_ || !conn_)
                {
                    return;
                }
                ::SSL_handle_events(conn_);

                if (h3_ != nullptr)
                {
                    // Accept server unidirectional streams (control, QPACK encoder/decoder).
                    while (SSL* s = ::SSL_accept_stream(conn_, SSL_ACCEPT_STREAM_NO_BLOCK |
                                                                   SSL_ACCEPT_STREAM_UNI))
                    {
                        const auto id = static_cast<std::int64_t>(::SSL_get_stream_id(s));
                        uni_recv_streams_.emplace(id, s);
                    }

                    auto& rbuf = recv_stream_buf_;
                    // Read incoming server uni streams.
                    for (auto it = uni_recv_streams_.begin(); it != uni_recv_streams_.end();)
                    {
                        const std::int64_t sid = it->first;
                        SSL* s = it->second;
                        bool erase_stream = false;
                        for (;;)
                        {
                            std::size_t got = 0U;
                            const int rc = ::SSL_read_ex(s, rbuf.data(), rbuf.size(), &got);
                            if (rc == 1 && got > 0U)
                            {
                                const auto n = nghttp3_conn_read_stream2(
                                    h3_, sid,
                                    reinterpret_cast<const std::uint8_t*>(
                                        rbuf.data()), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                                    got, 0, nowNs());
                                if (n < 0)
                                {
                                    failAll(std::make_exception_ptr(std::runtime_error(
                                        std::string("HTTP/3 control read error: ") +
                                        nghttp3_strerror(static_cast<int>(n)))));
                                    return;
                                }
                                continue;
                            }
                            const int err = ::SSL_get_error(s, rc);
                            if (err == SSL_ERROR_ZERO_RETURN ||
                                ::SSL_get_stream_read_state(s) == SSL_STREAM_STATE_FINISHED)
                            {
                                static_cast<void>(
                                    nghttp3_conn_read_stream2(h3_, sid, nullptr, 0U, 1, nowNs()));
                                erase_stream = true;
                            }
                            break;
                        }
                        if (erase_stream)
                        {
                            ::SSL_free(s);
                            it = uni_recv_streams_.erase(it);
                        }
                        else
                        {
                            ++it;
                        }
                    }

                    // Read active request bidirectional streams.
                    active_ids_.clear();
                    active_ids_.reserve(streams_.size());
                    for (const auto& [id, st] : streams_)
                    {
                        static_cast<void>(st);
                        active_ids_.push_back(id);
                    }
                    for (const std::int64_t sid : active_ids_)
                    {
                        auto it = streams_.find(sid);
                        if (it == streams_.end())
                        {
                            continue;
                        }
                        auto st = it->second;
                        if (st->closed_by_caller_ || st->quic_read_eof_ || !st->ssl_ ||
                            st->pendingSize() >= kMaxStreamPendingBytes)
                        {
                            continue;
                        }
                        for (int iter = 0; iter < 32; ++iter)
                        {
                            if (st->closed_by_caller_ ||
                                st->pendingSize() >= kMaxStreamPendingBytes)
                            {
                                break;
                            }
                            std::size_t got = 0U;
                            const int rc = ::SSL_read_ex(st->ssl_, rbuf.data(), rbuf.size(), &got);
                            if (rc == 1 && got > 0U)
                            {
                                const auto n = nghttp3_conn_read_stream2(
                                    h3_, sid,
                                    reinterpret_cast<const std::uint8_t*>(
                                        rbuf.data()), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                                    got, 0, nowNs());
                                if (n < 0)
                                {
                                    st->error_ = std::make_exception_ptr(std::runtime_error(
                                        std::string("HTTP/3 stream decode error: ") +
                                        nghttp3_strerror(static_cast<int>(n))));
                                    st->eof_ = true;
                                    st->headers_signal_.notify();
                                    st->data_signal_.notify();
                                    break;
                                }
                                continue;
                            }
                            const int rstate = ::SSL_get_stream_read_state(st->ssl_);
                            const int err = ::SSL_get_error(st->ssl_, rc);
                            if (err == SSL_ERROR_ZERO_RETURN || rstate == SSL_STREAM_STATE_FINISHED)
                            {
                                st->quic_read_eof_ = true;
                                static_cast<void>(
                                    nghttp3_conn_read_stream2(h3_, sid, nullptr, 0U, 1, nowNs()));
                                st->eof_ = true;
                                st->headers_signal_.notify();
                                st->data_signal_.notify();
                            }
                            else if (rstate == SSL_STREAM_STATE_RESET_REMOTE ||
                                     rstate == SSL_STREAM_STATE_CONN_CLOSED)
                            {
                                if (!st->error_)
                                {
                                    st->error_ = std::make_exception_ptr(
                                        std::runtime_error("HTTP/3 stream reset by peer"));
                                }
                                st->eof_ = true;
                                st->headers_signal_.notify();
                                st->data_signal_.notify();
                            }
                            break;
                        }
                    }

                    // Flush pending HTTP/3 frames into QUIC streams.
                    for (int guard = 0; guard < 64; ++guard)
                    {
                        std::array<nghttp3_vec, 16> vecs{};
                        std::int64_t sid = -1;
                        int fin = 0;
                        const auto veccnt =
                            nghttp3_conn_writev_stream(h3_, &sid, &fin, vecs.data(), vecs.size());
                        if (veccnt < 0)
                        {
                            failAll(std::make_exception_ptr(
                                std::runtime_error(std::string("HTTP/3 writev error: ") +
                                                   nghttp3_strerror(static_cast<int>(veccnt)))));
                            return;
                        }
                        if (sid == -1 && veccnt == 0)
                        {
                            break;
                        }
                        SSL* s = findSendStream(sid);
                        if (!s)
                        {
                            static_cast<void>(nghttp3_conn_close_stream2(
                                h3_, 0U, sid, kH3RequestCancelled, kH3RequestCancelled));
                            continue;
                        }
                        std::size_t total_written = 0U;
                        bool blocked = false;
                        for (nghttp3_ssize i = 0; i < veccnt; ++i)
                        {
                            if (vecs[static_cast<std::size_t>(i)].len == 0U)
                            {
                                continue;
                            }
                            std::size_t w = 0U;
                            const int rc =
                                ::SSL_write_ex(s, vecs[static_cast<std::size_t>(i)].base,
                                               vecs[static_cast<std::size_t>(i)].len, &w);
                            if (rc == 1 && w > 0U)
                            {
                                total_written += w;
                                if (w < vecs[static_cast<std::size_t>(i)].len)
                                {
                                    blocked = true;
                                    break;
                                }
                            }
                            else
                            {
                                blocked = true;
                                break;
                            }
                        }
                        if (total_written > 0U)
                        {
                            static_cast<void>(
                                nghttp3_conn_add_write_offset(h3_, sid, total_written));
                            static_cast<void>(nghttp3_conn_add_ack_offset(h3_, sid, total_written));
                        }
                        if (fin != 0 && !blocked)
                        {
                            static_cast<void>(::SSL_stream_conclude(s, 0U));
                            if (auto it = streams_.find(sid); it != streams_.end())
                            {
                                it->second->request_fin_sent_ = true;
                            }
                            static_cast<void>(nghttp3_conn_add_write_offset(h3_, sid, 0U));
                        }
                        if (blocked)
                        {
                            break;
                        }
                    }
                }

                drainOutgoingDatagrams();
            }

            static auto onBeginHeaders(nghttp3_conn*, std::int64_t sid, void* conn_ud, void*) -> int
            {
                auto* self = static_cast<Impl*>(conn_ud);
                if (auto it = self->streams_.find(sid); it != self->streams_.end())
                {
                    it->second->headers_ = {};
                }
                return 0;
            }

            static auto onRecvHeader(nghttp3_conn*, std::int64_t sid, std::int32_t,
                                     nghttp3_rcbuf* name, nghttp3_rcbuf* value, std::uint8_t,
                                     void* conn_ud, void*) -> int
            {
                auto* self = static_cast<Impl*>(conn_ud);
                auto it = self->streams_.find(sid);
                if (it == self->streams_.end())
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
                    it->second->headers_.status_code_ = parseStatus(v);
                }
                else if (!k.empty() && k[0] != ':')
                {
                    it->second->headers_.headers_.emplace_back(k, v);
                }
                return 0;
            }

            static auto onEndHeaders(nghttp3_conn*, std::int64_t sid, int fin, void* conn_ud, void*)
                -> int
            {
                auto* self = static_cast<Impl*>(conn_ud);
                auto it = self->streams_.find(sid);
                if (it == self->streams_.end())
                {
                    return 0;
                }
                auto& st = *it->second;
                if (st.headers_.status_code_ >= 200U)
                {
                    st.headers_done_ = true;
                    st.headers_signal_.notify();
                }
                if (fin != 0)
                {
                    st.eof_ = true;
                    st.data_signal_.notify();
                }
                return 0;
            }

            static auto onRecvData(nghttp3_conn*, std::int64_t sid, const std::uint8_t* data,
                                   std::size_t datalen, void* conn_ud, void*) -> int
            {
                auto* self = static_cast<Impl*>(conn_ud);
                auto it = self->streams_.find(sid);
                if (it == self->streams_.end() || it->second->closed_by_caller_)
                {
                    return 0;
                }
                auto& st = *it->second;
                const auto* raw = reinterpret_cast<const std::byte*>(
                    data); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                std::size_t offset = 0U;
                if (!st.direct_out_.empty() && st.pendingSize() == 0U &&
                    st.direct_written_ < st.direct_out_.size())
                {
                    const std::size_t take =
                        std::min(datalen, st.direct_out_.size() - st.direct_written_);
                    std::memcpy(st.direct_out_.data() + st.direct_written_, raw, take);
                    st.direct_written_ += take;
                    offset = take;
                }
                if (offset < datalen)
                {
                    st.appendPending(
                        raw + offset, // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                        datalen - offset);
                }
                st.data_signal_.notify();
                return 0;
            }

            static auto onStreamClose(nghttp3_conn*, std::int64_t sid, std::uint64_t app_error_code,
                                      void* conn_ud, void*) -> int
            {
                auto* self = static_cast<Impl*>(conn_ud);
                auto it = self->streams_.find(sid);
                if (it == self->streams_.end())
                {
                    return 0;
                }
                auto st = std::move(it->second);
                self->streams_.erase(it);
                if (app_error_code != 0U && app_error_code != NGHTTP3_H3_NO_ERROR &&
                    !st->closed_by_caller_ && !st->error_)
                {
                    auto msg = [&]() NO_INLINE
                    {
                        return std::format("HTTP/3 stream closed with error {:#x}", app_error_code);
                    }();
                    st->error_ = std::make_exception_ptr(std::runtime_error(msg));
                }
                st->eof_ = true;
                st->headers_signal_.notify();
                st->data_signal_.notify();
                return 0;
            }

            static auto onStopSending(nghttp3_conn*, std::int64_t sid, std::uint64_t, void* conn_ud,
                                      void*) -> int
            {
                auto* self = static_cast<Impl*>(conn_ud);
                if (auto* s = self->findSendStream(sid); s != nullptr)
                {
                    static_cast<void>(::SSL_stream_reset(s, nullptr, 0U));
                }
                return 0;
            }

            static auto onResetStream(nghttp3_conn*, std::int64_t sid, std::uint64_t app_error_code,
                                      void* conn_ud, void*) -> int
            {
                auto* self = static_cast<Impl*>(conn_ud);
                if (auto it = self->streams_.find(sid); it != self->streams_.end())
                {
                    if (!it->second->closed_by_caller_ && !it->second->error_)
                    {
                        auto msg = [&]() NO_INLINE
                        {
                            return std::format("HTTP/3 stream reset with error {:#x}",
                                               app_error_code);
                        }();
                        it->second->error_ = std::make_exception_ptr(std::runtime_error(msg));
                    }
                    it->second->eof_ = true;
                    it->second->headers_signal_.notify();
                    it->second->data_signal_.notify();
                }
                return 0;
            }

            static auto onShutdown(nghttp3_conn*, std::int64_t id, void* conn_ud) -> int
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
                        it->second->data_signal_.notify();
                        it = self->streams_.erase(it);
                    }
                    else
                    {
                        ++it;
                    }
                }
                return 0;
            }

            static auto runRecvLoop(std::shared_ptr<Http3Session> owner)
                -> boost::cobalt::task<void>
            {
                auto* self = owner->impl_.get();
                while (!self->closed_)
                {
                    auto [ec, n] = co_await boost::cobalt::as_tuple(self->udp_sock_.async_receive(
                        boost::asio::buffer(self->rx_slots_[0].data_), boost::cobalt::use_op));
                    std::size_t count = 0U;
                    if (ec == boost::asio::error::message_size)
                    {
                        if (self->rx_fallback_.empty())
                        {
                            self->rx_fallback_.resize(kMaxUdpDatagram);
                        }
                        auto [fb_ec, fb_n] =
                            co_await boost::cobalt::as_tuple(self->udp_sock_.async_receive(
                                boost::asio::buffer(self->rx_fallback_), boost::cobalt::use_op));
                        if (fb_ec)
                        {
                            if (!self->closed_)
                            {
                                self->failAll(
                                    std::make_exception_ptr(boost::system::system_error(fb_ec)));
                            }
                            break;
                        }
                        if (fb_n > 0U && self->rbio_ != nullptr)
                        {
                            BIO_MSG msg{};
                            msg.data = self->rx_fallback_.data();
                            msg.data_len = fb_n;
                            msg.peer = self->peer_addr_;
                            msg.local = nullptr;
                            std::size_t processed = 0U;
                            static_cast<void>(::BIO_sendmmsg(self->rbio_, &msg, sizeof(BIO_MSG), 1U,
                                                             0U, &processed));
                            if (self->handshake_done_)
                            {
                                self->pumpOnce();
                                self->maybeNotifyTimer();
                            }
                            else
                            {
                                self->pump_signal_.notify();
                            }
                        }
                        continue;
                    }
                    if (ec)
                    {
                        if (!self->closed_)
                        {
                            self->failAll(std::make_exception_ptr(boost::system::system_error(ec)));
                        }
                        break;
                    }
                    if (n > 0U)
                    {
                        self->rx_slots_[0].len_ = n;
                        self->rx_msgs_[0].data = self->rx_slots_[0].data_.data();
                        self->rx_msgs_[0].data_len = n;
                        self->rx_msgs_[0].peer = self->peer_addr_;
                        self->rx_msgs_[0].local = nullptr;
                        self->rx_msgs_[0].flags = 0U;
                        count = 1U;
                    }
                    // Drain any already-queued UDP datagrams non-blockingly into one batch.
                    while (count < kRecvBatchSize && !self->closed_)
                    {
                        boost::system::error_code nb_ec;
                        const std::size_t got = self->udp_sock_.receive(
                            boost::asio::buffer(self->rx_slots_[count].data_), 0, nb_ec);
                        if (nb_ec)
                        {
                            break;
                        }
                        if (got == 0U)
                        {
                            break;
                        }
                        self->rx_slots_[count].len_ = got;
                        self->rx_msgs_[count].data = self->rx_slots_[count].data_.data();
                        self->rx_msgs_[count].data_len = got;
                        self->rx_msgs_[count].peer = self->peer_addr_;
                        self->rx_msgs_[count].local = nullptr;
                        self->rx_msgs_[count].flags = 0U;
                        ++count;
                    }
                    if (count > 0U && self->rbio_ != nullptr)
                    {
                        std::size_t fed = 0U;
                        while (fed < count)
                        {
                            std::size_t processed = 0U;
                            const int ok =
                                ::BIO_sendmmsg(self->rbio_, self->rx_msgs_.data() + fed,
                                               sizeof(BIO_MSG), count - fed, 0U, &processed);
                            if (ok != 1 || processed == 0U)
                            {
                                break;
                            }
                            fed += processed;
                        }
                        if (self->handshake_done_)
                        {
                            self->pumpOnce();
                            self->maybeNotifyTimer();
                        }
                        else
                        {
                            self->pump_signal_.notify();
                        }
                    }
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
                        auto [ec, sent] =
                            co_await boost::cobalt::as_tuple(self->udp_sock_.async_send(
                                boost::asio::buffer(dgram.data_.data(), dgram.len_),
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

            static auto runPumpLoop(std::shared_ptr<Http3Session> owner)
                -> boost::cobalt::task<void>
            {
                auto* self = owner->impl_.get();
                while (!self->closed_)
                {
                    self->pumpOnce();
                    if (self->closed_)
                    {
                        break;
                    }
                    auto wait_until = std::chrono::steady_clock::time_point::max();
                    struct timeval tv{};
                    int is_infinite = 1;
                    if (::SSL_get_event_timeout(self->conn_, &tv, &is_infinite) == 1 &&
                        is_infinite == 0)
                    {
                        const auto dur =
                            std::chrono::seconds(tv.tv_sec) + std::chrono::microseconds(tv.tv_usec);
                        if (dur <= std::chrono::microseconds(0))
                        {
                            continue;
                        }
                        wait_until = std::chrono::steady_clock::now() + dur;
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
        if (const std::size_t drained = state_->drainPending(out); drained > 0U)
        {
            session_->onStreamDrained(state_->stream_id_);
            co_return drained;
        }
        if (state_->error_)
        {
            std::rethrow_exception(state_->error_);
        }
        if (state_->eof_)
        {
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
            co_await state_->data_signal_.wait();
        }

        if (state_->direct_written_ > 0U)
        {
            const std::size_t got = state_->direct_written_;
            state_->direct_written_ = 0U;
            session_->onStreamDrained(state_->stream_id_);
            co_return got;
        }
        if (const std::size_t drained = state_->drainPending(out); drained > 0U)
        {
            session_->onStreamDrained(state_->stream_id_);
            co_return drained;
        }
        if (state_->error_)
        {
            std::rethrow_exception(state_->error_);
        }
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
            if (!state_->eof_ && session_)
            {
                session_->cancelStream(state_->stream_id_);
            }
        }
    }

    auto Http3Session::connect(const boost::asio::any_io_executor& ex,
                               const boost::asio::ip::udp::endpoint& peer,
                               std::string_view sni_host, const net::TlsContextOptions& tls_opts,
                               std::uint32_t connect_timeout_sec)
        -> boost::cobalt::promise<std::shared_ptr<Http3Session>>
    {
        auto impl = std::make_unique<Impl>(ex, peer, tls_opts);
        if (!sni_host.empty())
        {
            std::string host_str(sni_host);
            boost::system::error_code ip_ec;
            boost::asio::ip::make_address(host_str, ip_ec);
            if (ip_ec)
            {
                if (::SSL_set_tlsext_host_name(impl->conn_, host_str.c_str()) != 1)
                {
                    throw std::runtime_error("Failed to set SNI host for HTTP/3");
                }
            }
            if (tls_opts.check_certificate_)
            {
                X509_VERIFY_PARAM* param = ::SSL_get0_param(impl->conn_);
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

        std::shared_ptr<Http3Session> session(new Http3Session(std::move(impl)));
        auto* self = session->impl_.get();
        boost::cobalt::spawn(self->executor_, Impl::runRecvLoop(session),
                             [](std::exception_ptr) noexcept -> void {});
        boost::cobalt::spawn(self->executor_, Impl::runWriteLoop(session),
                             [](std::exception_ptr) noexcept -> void {});

        const auto deadline =
            (connect_timeout_sec > 0U)
                ? (std::chrono::steady_clock::now() + std::chrono::seconds(connect_timeout_sec))
                : std::chrono::steady_clock::time_point::max();

        while (!self->closed_)
        {
            ::SSL_handle_events(self->conn_);
            const int rc = ::SSL_connect(self->conn_);
            self->drainOutgoingDatagrams();
            if (rc == 1)
            {
                const unsigned char* alpn = nullptr;
                unsigned int alpn_len = 0U;
                ::SSL_get0_alpn_selected(self->conn_, &alpn, &alpn_len);
                if (!alpn || alpn_len != 2U || std::memcmp(alpn, "h3", 2U) != 0)
                {
                    session->close();
                    throw std::runtime_error("HTTP/3 ALPN negotiation failed");
                }
                self->handshake_done_ = true;
                self->initH3();
                self->pumpOnce();
                boost::cobalt::spawn(self->executor_, Impl::runPumpLoop(session),
                                     [](std::exception_ptr) noexcept -> void {});
                co_return session;
            }
            const int ssl_err = ::SSL_get_error(self->conn_, rc);
            if (ssl_err != SSL_ERROR_WANT_READ && ssl_err != SSL_ERROR_WANT_WRITE)
            {
                auto msg = [&]() NO_INLINE
                { return lastOpenSslError("HTTP/3 QUIC handshake failed"); }();
                session->close();
                throw std::runtime_error(msg);
            }
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline)
            {
                session->close();
                throw std::runtime_error("HTTP/3 QUIC handshake timed out");
            }
            auto wait_until = deadline;
            struct timeval tv{};
            int is_infinite = 1;
            if (::SSL_get_event_timeout(self->conn_, &tv, &is_infinite) == 1 && is_infinite == 0)
            {
                const auto q_tp =
                    now + std::chrono::seconds(tv.tv_sec) + std::chrono::microseconds(tv.tv_usec);
                if (q_tp < wait_until)
                {
                    wait_until = q_tp;
                }
            }
            if (wait_until <= now)
            {
                continue;
            }
            co_await self->pump_signal_.waitUntil(wait_until);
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

    auto Http3Session::openStream(std::string_view method, std::string_view authority,
                                  std::string_view path,
                                  std::span<const std::pair<std::string, std::string>> headers)
        -> std::shared_ptr<Http3StreamHandle>
    {
        if (!canAcceptNewStream())
        {
            throw std::runtime_error("HTTP/3 session cannot accept new stream");
        }
        SSL* stream_ssl = ::SSL_new_stream(impl_->conn_, 0U);
        if (!stream_ssl)
        {
            throw std::runtime_error(lastOpenSslError("Failed to open HTTP/3 request stream"));
        }
        const auto sid = static_cast<std::int64_t>(::SSL_get_stream_id(stream_ssl));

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
        state->ssl_ = stream_ssl;
        impl_->streams_.emplace(sid, state);

        const int rc =
            nghttp3_conn_submit_request(impl_->h3_, sid, nva.data(), nva.size(), nullptr, nullptr);
        if (rc != 0)
        {
            impl_->streams_.erase(sid);
            auto msg = lastOpenSslError("Failed to submit HTTP/3 request");
            throw std::runtime_error(msg + " (" + nghttp3_strerror(rc) + ")");
        }
        impl_->pump_signal_.notify();
        return std::make_shared<Http3StreamHandle>(shared_from_this(), std::move(state));
    }

    auto Http3Session::onStreamDrained(std::int64_t) noexcept -> void
    {
        if (impl_ && !impl_->closed_)
        {
            impl_->pump_signal_.notify();
        }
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
        if (!impl_->closed_)
        {
            if (st->ssl_ != nullptr)
            {
                static_cast<void>(::SSL_stream_reset(st->ssl_, nullptr, 0U));
            }
            if (impl_->h3_ != nullptr)
            {
                static_cast<void>(nghttp3_conn_close_stream2(
                    impl_->h3_, 0U, stream_id, kH3RequestCancelled, kH3RequestCancelled));
            }
            impl_->pump_signal_.notify();
        }
        st->eof_ = true;
        st->headers_signal_.notify();
        st->data_signal_.notify();
    }

    auto Http3Session::close() noexcept -> void
    {
        if (impl_ && !impl_->closed_)
        {
            impl_->failAll(std::make_exception_ptr(std::runtime_error("HTTP/3 session closed")));
            boost::system::error_code ignored;
            impl_->udp_sock_.close(ignored);
        }
    }
} // namespace aria2_next::protocol::http
