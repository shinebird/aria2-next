#include "protocol/http/HttpClient.hpp"
#include "net/AnyStream.hpp"
#include "net/ProxyTunnel.hpp"
#include "net/StreamFacade.hpp"
#include "net/TlsStream.hpp"
#include "protocol/http/ContentDecoder.hpp"
#include "protocol/http/ContentDisposition.hpp"
#ifdef ARIA2_NEXT_HAVE_HTTP2
    #include "protocol/http/Http2Session.hpp"
#endif
#ifdef ARIA2_NEXT_HAVE_HTTP3
    #include "protocol/http/Http3Session.hpp"
#endif
#include "protocol/http/HttpAuth.hpp"
#include "util/Compiler.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/async_result.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/steady_timer.hpp>
#ifdef ARIA2_NEXT_HAVE_HTTP3
    #include <boost/asio/ip/udp.hpp>
#endif
#include <boost/beast/core/flat_buffer.hpp>
#include <boost/beast/http/buffer_body.hpp>
#include <boost/beast/http/empty_body.hpp>
#include <boost/beast/http/error.hpp>
#include <boost/beast/http/field.hpp>
#include <boost/beast/http/message.hpp>
#include <boost/beast/http/parser.hpp>
#include <boost/beast/http/read.hpp>
#include <boost/beast/http/string_body.hpp>
#include <boost/beast/http/verb.hpp>
#include <boost/beast/http/write.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/race.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>
#include <boost/url/parse.hpp>
#include <boost/url/url.hpp>
#include <boost/variant2/variant.hpp>

#include <proxy/proxy.h>

namespace aria2_next::protocol::http
{
    namespace
    {
        template <typename Seq> struct BufferSeqBox
        {
                const Seq& seq_; // NOLINT(cppcoreguidelines-avoid-const-or-ref-data-members)

                [[nodiscard]] auto firstMutable() const noexcept -> boost::asio::mutable_buffer
                {
                    for (auto it = boost::asio::buffer_sequence_begin(seq_);
                         it != boost::asio::buffer_sequence_end(seq_); ++it)
                    {
                        const boost::asio::mutable_buffer buf(*it);
                        if (buf.size() > 0U)
                        {
                            return buf;
                        }
                    }
                    return {};
                }

                [[nodiscard]] auto firstConst() const noexcept -> boost::asio::const_buffer
                {
                    for (auto it = boost::asio::buffer_sequence_begin(seq_);
                         it != boost::asio::buffer_sequence_end(seq_); ++it)
                    {
                        const boost::asio::const_buffer buf(*it);
                        if (buf.size() > 0U)
                        {
                            return buf;
                        }
                    }
                    return {};
                }
        };

        struct PrivateBeastStreamBridge
        {
                using executor_type = boost::asio::any_io_executor;
                net::AnyStream&
                    stream_; // NOLINT(cppcoreguidelines-avoid-const-or-ref-data-members)

                [[nodiscard]] auto get_executor() const // NOLINT(readability-identifier-naming)
                    -> executor_type
                {
                    return stream_.getExecutor();
                }

                template <typename MutableBufferSequence, typename CompletionToken>
                auto async_read_some( // NOLINT(readability-identifier-naming)
                    const MutableBufferSequence& buffers, CompletionToken&& token)
                {
                    return boost::asio::async_initiate<
                        CompletionToken, void(boost::system::error_code, std::size_t)>(
                        [this](auto handler, const auto& bufs) -> void
                        {
                            const BufferSeqBox<std::remove_cvref_t<decltype(bufs)>> box{bufs};
                            stream_.asyncReadErased(
                                pro::make_proxy_view<const net::MutableBufferSeqFacade>(box),
                                net::IoCompletionHandler(std::move(handler)));
                        },
                        token, buffers);
                }

                template <typename ConstBufferSequence, typename CompletionToken>
                auto async_write_some( // NOLINT(readability-identifier-naming)
                    const ConstBufferSequence& buffers, CompletionToken&& token)
                {
                    return boost::asio::async_initiate<
                        CompletionToken, void(boost::system::error_code, std::size_t)>(
                        [this](auto handler, const auto& bufs) -> void
                        {
                            const BufferSeqBox<std::remove_cvref_t<decltype(bufs)>> box{bufs};
                            stream_.asyncWriteErased(
                                pro::make_proxy_view<const net::ConstBufferSeqFacade>(box),
                                net::IoCompletionHandler(std::move(handler)));
                        },
                        token, buffers);
                }
        };

        struct ParsedHttpUri
        {
                bool is_https_ = false;
                bool is_ftp_ = false;
                std::string host_;
                std::uint16_t port_ = 80U;
                std::string target_;
                std::string host_header_;
                std::string user_;
                std::string password_;
        };

        auto parseHttpUri(std::string_view uri) -> ParsedHttpUri
        {
            const auto res = boost::urls::parse_uri(uri);
            if (!res)
            {
                throw std::invalid_argument(std::format("Invalid HTTP URI: '{}'", uri));
            }
            const auto scheme = util::toLowerAscii(res->scheme());
            if (scheme != "http" && scheme != "https" && scheme != "ftp")
            {
                throw std::invalid_argument(std::format("Unsupported HTTP scheme: '{}'", scheme));
            }

            ParsedHttpUri out;
            out.is_ftp_ = scheme == "ftp";
            out.is_https_ = (scheme == "https");
            out.host_ = std::string(res->host_address());
            if (out.host_.empty())
            {
                throw std::invalid_argument(std::format("HTTP URI missing host: '{}'", uri));
            }

            const std::uint16_t default_port =
                (scheme == "https") ? 443U : ((scheme == "ftp") ? 21U : 80U);
            out.port_ =
                (res->has_port() && res->port_number() != 0U) ? res->port_number() : default_port;

            const bool is_ipv6 = out.host_.find(':') != std::string::npos;
            const std::string formatted_host = is_ipv6 ? ("[" + out.host_ + "]") : out.host_;
            out.host_header_ = (out.port_ == default_port)
                                   ? formatted_host
                                   : std::format("{}:{}", formatted_host, out.port_);

            out.target_ = std::string(res->encoded_target());
            if (out.target_.empty())
            {
                out.target_ = "/";
            }
            if (res->has_userinfo())
            {
                out.user_ = res->user();
                out.password_ = res->password();
            }
            return out;
        }

        auto resolveRedirectUri(std::string_view base_uri, std::string_view location) -> std::string
        {
            const auto base = boost::urls::parse_uri(base_uri);
            const auto ref = boost::urls::parse_uri_reference(location);
            if (!base || !ref)
            {
                return std::string(location);
            }
            boost::urls::url resolved(*base);
            resolved.resolve(*ref);
            return std::string(resolved.buffer());
        }

        auto isRedirectStatus(std::uint32_t code) noexcept -> bool
        {
            return code == 301U || code == 302U || code == 303U || code == 307U || code == 308U;
        }

        auto parseContentRangeTotal(std::string_view content_range) -> std::optional<std::uint64_t>
        {
            // Example: "bytes 0-0/12345" or "bytes 0-99/*"
            const auto slash = content_range.rfind('/');
            if (slash == std::string_view::npos)
            {
                return std::nullopt;
            }
            const auto total_part = util::trim(content_range.substr(slash + 1U));
            if (total_part.empty() || total_part == "*")
            {
                return std::nullopt;
            }
            const auto parsed = util::parseInt64(total_part);
            if (!parsed || *parsed < 0)
            {
                return std::nullopt;
            }
            return static_cast<std::uint64_t>(*parsed);
        }

        auto selectProxy(const HttpClientConfig& cfg, const ParsedHttpUri& parsed)
            -> net::ProxyConfig
        {
            if (net::matchesNoProxy(parsed.host_, cfg.no_proxy_))
            {
                return {};
            }
            net::ProxyConfig proxy = parsed.is_https_ ? cfg.https_proxy_ : cfg.http_proxy_;
            if (parsed.is_ftp_ && cfg.ftp_get_proxy_)
                proxy = *cfg.ftp_get_proxy_;
            if (proxy.kind_ == net::ProxyKind::http && parsed.is_https_)
            {
                proxy.use_connect_tunnel_ = true;
            }
            return proxy;
        }

        auto hasCredentials(const ParsedHttpUri& parsed, const HttpClientConfig& cfg) -> bool
        {
            if (!parsed.user_.empty() || !cfg.http_user_.empty())
                return true;
            return cfg.netrc_ && lookupNetrcCredentials(*cfg.netrc_, parsed.host_).has_value();
        }

        auto sleepTimeout(std::uint32_t seconds) -> boost::cobalt::promise<void>
        {
            boost::asio::steady_timer timer(boost::cobalt::this_thread::get_executor());
            timer.expires_after(std::chrono::seconds(seconds));
            static_cast<void>(
                co_await boost::cobalt::as_tuple(timer.async_wait(boost::cobalt::use_op)));
        }

        struct StreamDeadline
        {
                struct State
                {
                        net::AnyStream* stream_ = nullptr;
                        bool timed_out_ = false;
                        bool active_ = true;
                };

                std::shared_ptr<State> state_;
                boost::asio::steady_timer timer_;
                bool has_timer_ = false;

                StreamDeadline(net::AnyStream& stream, std::uint32_t timeout_sec)
                    : timer_(boost::cobalt::this_thread::get_executor())
                {
                    if (timeout_sec > 0U)
                    {
                        has_timer_ = true;
                        state_ = std::make_shared<State>();
                        state_->stream_ = &stream;
                        timer_.expires_after(std::chrono::seconds(timeout_sec));
                        timer_.async_wait(
                            [state = state_](const boost::system::error_code& ec) noexcept
                            {
                                if (!ec && state->active_ && state->stream_ != nullptr)
                                {
                                    state->timed_out_ = true;
                                    state->stream_->close();
                                }
                            });
                    }
                }

                [[nodiscard]] auto timedOut() const noexcept -> bool
                {
                    return state_ && state_->timed_out_;
                }

                auto finish() noexcept -> void
                {
                    if (has_timer_)
                    {
                        has_timer_ = false;
                        state_->active_ = false;
                        state_->stream_ = nullptr;
                        timer_.cancel();
                    }
                }

                ~StreamDeadline() { finish(); }
        };

        auto
        buildRequest(boost::beast::http::verb method, const ParsedHttpUri& parsed,
                     const std::string& full_uri, const HttpClientConfig& cfg,
                     const CookieStore& cookie_store, const net::ProxyConfig& proxy,
                     std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>> range,
                     std::string_view if_range, bool allow_gzip, bool send_auth = true,
                     std::string_view if_modified_since = {})
            -> boost::beast::http::request<boost::beast::http::empty_body>
        {
            const bool direct_http_proxy =
                (proxy.kind_ == net::ProxyKind::http && !proxy.use_connect_tunnel_);
            const std::string req_target = direct_http_proxy ? full_uri : parsed.target_;

            boost::beast::http::request<boost::beast::http::empty_body> req{method, req_target, 11};
            req.set(boost::beast::http::field::host, parsed.host_header_);
            req.set(boost::beast::http::field::user_agent, cfg.user_agent_);
            req.set(boost::beast::http::field::accept, "*/*");
            req.set(boost::beast::http::field::connection,
                    cfg.keep_alive_ ? "keep-alive" : "close");

            if (cfg.http_no_cache_)
            {
                req.set(boost::beast::http::field::cache_control, "no-cache");
                req.set(boost::beast::http::field::pragma, "no-cache");
            }
            if (!if_modified_since.empty())
            {
                req.set(boost::beast::http::field::if_modified_since, if_modified_since);
            }
            if (!cfg.referer_.empty())
            {
                req.set(boost::beast::http::field::referer, cfg.referer_);
            }
            if (allow_gzip && cfg.accept_gzip_)
            {
                req.set(boost::beast::http::field::accept_encoding, supportedAcceptEncoding());
            }
            if (range.has_value())
            {
                const std::string range_hdr =
                    range->second.has_value()
                        ? std::format("bytes={}-{}", range->first, *range->second)
                        : std::format("bytes={}-", range->first);
                req.set(boost::beast::http::field::range, range_hdr);
                if (!if_range.empty())
                {
                    req.set(boost::beast::http::field::if_range, if_range);
                }
            }

            if (direct_http_proxy && (!proxy.username_.empty() || !proxy.password_.empty()))
            {
                req.set(boost::beast::http::field::proxy_authorization,
                        encodeBasicAuthHeader(proxy.username_, proxy.password_));
            }

            // Authentication priority: URI userinfo > explicit --http-user > .netrc
            if (send_auth)
            {
                if (!parsed.user_.empty())
                {
                    req.set(boost::beast::http::field::authorization,
                            encodeBasicAuthHeader(parsed.user_, parsed.password_));
                }
                else if (!cfg.http_user_.empty())
                {
                    req.set(boost::beast::http::field::authorization,
                            encodeBasicAuthHeader(cfg.http_user_, cfg.http_passwd_));
                }
                else if (cfg.netrc_)
                {
                    if (const auto creds = lookupNetrcCredentials(*cfg.netrc_, parsed.host_))
                    {
                        req.set(boost::beast::http::field::authorization,
                                encodeBasicAuthHeader(creds->username_, creds->password_));
                    }
                }
            }

            if (const auto cookie_hdr =
                    cookie_store.buildCookieHeader(parsed.host_, parsed.target_, parsed.is_https_);
                !cookie_hdr.empty())
            {
                req.set(boost::beast::http::field::cookie, cookie_hdr);
            }

            if (!cfg.custom_headers_.empty())
            {
                std::unordered_set<std::string> replaced;
                replaced.reserve(cfg.custom_headers_.size());
                for (const auto& [name, val] : cfg.custom_headers_)
                {
                    auto lower_name = util::toLowerAscii(name);
                    if (replaced.insert(std::move(lower_name)).second)
                    {
                        req.set(name, val);
                    }
                    else
                    {
                        req.insert(name, val);
                    }
                }
            }
            return req;
        }

        auto openTransportStreamInner(net::DnsResolver& resolver,
                                      net::ClientTlsContext& tls_context,
                                      const HttpClientConfig& cfg, const ParsedHttpUri& parsed,
                                      const net::ProxyConfig& proxy,
                                      std::string* negotiated_alpn = nullptr)
            -> boost::cobalt::promise<net::AnyStream>
        {
            auto tcp_sock = co_await net::connectThroughProxy(
                resolver, proxy, parsed.host_, parsed.port_, cfg.socket_recv_buffer_size_);
            if (!parsed.is_https_)
            {
                co_return net::wrapTcpSocket(std::move(tcp_sock));
            }

            auto* ssl_ctx = co_await tls_context.asyncGet();
            net::TlsHandshakeOptions hs_opts;
            hs_opts.sni_host_ = parsed.host_;
            hs_opts.verify_peer_ = cfg.check_certificate_;
            hs_opts.split_client_hello_size_ = cfg.tls_split_size_;
            hs_opts.split_mode_ = cfg.tls_split_mode_;
            hs_opts.input_buffer_size_ = 256U * 1024U;
            hs_opts.session_cache_key_ =
                util::toLowerAscii(parsed.host_) + ':' + std::to_string(parsed.port_);
#ifdef ARIA2_NEXT_HAVE_HTTP2
            if (cfg.enable_http2_ && negotiated_alpn != nullptr)
            {
                hs_opts.session_cache_key_.append("|h2");
                hs_opts.alpn_protocols_ = {"h2", "http/1.1"};
                hs_opts.negotiated_alpn_ = negotiated_alpn;
            }
#else
            static_cast<void>(negotiated_alpn);
#endif
            co_return co_await net::upgradeToTlsStream(std::move(tcp_sock), *ssl_ctx, hs_opts);
        }

        auto openTransportStream(net::DnsResolver& resolver, net::ClientTlsContext& tls_context,
                                 const HttpClientConfig& cfg, const ParsedHttpUri& parsed,
                                 const net::ProxyConfig& proxy,
                                 std::string* negotiated_alpn = nullptr)
            -> boost::cobalt::promise<net::AnyStream>
        {
            if (cfg.connect_timeout_sec_ == 0U)
            {
                co_return co_await openTransportStreamInner(resolver, tls_context, cfg, parsed,
                                                            proxy, negotiated_alpn);
            }
            auto outcome = co_await boost::cobalt::race(
                openTransportStreamInner(resolver, tls_context, cfg, parsed, proxy,
                                         negotiated_alpn),
                sleepTimeout(cfg.connect_timeout_sec_));
            if (outcome.index() == 1U)
            {
                auto msg = [&]() NO_INLINE
                {
                    return std::format("HTTP connect timed out for '{}:{}'", parsed.host_,
                                       parsed.port_);
                }();
                throw std::runtime_error(msg);
            }
            co_return std::move(boost::variant2::get<0>(outcome));
        }
        struct PoolKey
        {
                bool is_https_ = false;
                std::string host_;
                std::uint16_t port_ = 80U;
                std::string proxy_key_;
                std::string tls_key_;

                auto operator==(const PoolKey&) const -> bool = default;
        };

        auto makePoolKey(const ParsedHttpUri& parsed, const net::ProxyConfig& proxy,
                         const HttpClientConfig& cfg) -> PoolKey
        {
            PoolKey key;
            key.is_https_ = parsed.is_https_;
            key.host_ = util::toLowerAscii(parsed.host_);
            key.port_ = parsed.port_;
            if (proxy.kind_ != net::ProxyKind::none)
            {
                key.proxy_key_.reserve(proxy.host_.size() + proxy.username_.size() + 24U);
                key.proxy_key_.append(std::to_string(static_cast<int>(proxy.kind_)));
                key.proxy_key_.push_back('|');
                key.proxy_key_.push_back(proxy.use_connect_tunnel_ ? '1' : '0');
                key.proxy_key_.push_back('|');
                key.proxy_key_.append(proxy.host_);
                key.proxy_key_.push_back('|');
                key.proxy_key_.append(std::to_string(proxy.port_));
                key.proxy_key_.push_back('|');
                key.proxy_key_.append(proxy.username_);
            }
            if (parsed.is_https_)
            {
                key.tls_key_ = cfg.tls_policy_key_;
            }
            return key;
        }

        auto isStaleConnectionError(const boost::system::error_code& ec) noexcept -> bool
        {
            return ec == boost::asio::error::eof || ec == boost::asio::error::connection_reset ||
                   ec == boost::asio::error::broken_pipe ||
                   ec == boost::asio::error::connection_aborted ||
                   ec == boost::beast::http::error::end_of_stream;
        }
    } // namespace

    struct HttpConnectionPool
    {
            static constexpr std::size_t max_per_key = 16U;
            static constexpr std::size_t max_total = 64U;
            static constexpr auto idle_ttl = std::chrono::seconds(60);

            struct Entry
            {
                    PoolKey key_;
                    net::AnyStream stream_;
                    std::chrono::steady_clock::time_point idle_since_{};
            };

            std::mutex mutex_;
            std::vector<Entry> entries_;
#ifdef ARIA2_NEXT_HAVE_HTTP2
            struct H2Entry
            {
                    PoolKey key_;
                    std::shared_ptr<Http2Session> session_;
            };
            std::vector<H2Entry> h2_sessions_;
#endif
#ifdef ARIA2_NEXT_HAVE_HTTP3
            struct H3Entry
            {
                    PoolKey key_;
                    std::shared_ptr<Http3Session> session_;
            };
            struct AltSvcEntry
            {
                    std::uint16_t port_ = 443U;
                    std::chrono::steady_clock::time_point expires_at_{};
                    bool failed_ = false;
            };
            std::vector<H3Entry> h3_sessions_;
            std::unordered_map<std::string, AltSvcEntry> alt_svc_cache_;
            std::unordered_map<std::string, std::optional<PersistedAltSvc>> dirty_alt_svc_;
#endif
            std::atomic<std::size_t> reused_count_{0U};

#ifdef ARIA2_NEXT_HAVE_HTTP3
            static auto makeOriginKey(const ParsedHttpUri& parsed) -> std::string
            {
                return util::toLowerAscii(parsed.host_) + ':' + std::to_string(parsed.port_);
            }

            [[nodiscard]] auto takeH3(const PoolKey& key) -> std::shared_ptr<Http3Session>
            {
                std::lock_guard lock(mutex_);
                std::erase_if(h3_sessions_, [](const H3Entry& e) noexcept -> bool
                              { return !e.session_ || !e.session_->isAlive(); });
                for (auto it = h3_sessions_.rbegin(); it != h3_sessions_.rend(); ++it)
                {
                    if (it->key_ == key && it->session_->canAcceptNewStream())
                    {
                        return it->session_;
                    }
                }
                return {};
            }

            auto putH3(PoolKey key, std::shared_ptr<Http3Session> session) -> void
            {
                if (!session || !session->isAlive())
                {
                    return;
                }
                std::lock_guard lock(mutex_);
                std::erase_if(h3_sessions_, [](const H3Entry& e) noexcept -> bool
                              { return !e.session_ || !e.session_->isAlive(); });
                h3_sessions_.push_back(H3Entry{std::move(key), std::move(session)});
            }

            auto recordAltSvc(const ParsedHttpUri& parsed, std::string_view header_value) -> void
            {
                if (!parsed.is_https_)
                {
                    return;
                }
                const auto hint = parseAltSvcH3(header_value, parsed.port_);
                if (!hint)
                {
                    return;
                }
                const auto origin_key = makeOriginKey(parsed);
                const std::int64_t now_unix =
                    std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                        .count();
                std::lock_guard lock(mutex_);
                if (hint->clear_)
                {
                    alt_svc_cache_.erase(origin_key);
                    dirty_alt_svc_.insert_or_assign(origin_key, std::nullopt);
                    return;
                }
                const auto exp =
                    std::chrono::steady_clock::now() + std::chrono::seconds(hint->max_age_sec_);
                const std::int64_t exp_unix =
                    now_unix + static_cast<std::int64_t>(hint->max_age_sec_);
                auto& entry = alt_svc_cache_[origin_key];
                if (!entry.failed_ || entry.port_ != hint->port_)
                {
                    entry.port_ = hint->port_;
                    entry.expires_at_ = exp;
                    entry.failed_ = false;
                    dirty_alt_svc_.insert_or_assign(
                        origin_key, PersistedAltSvc{origin_key, hint->port_, exp_unix});
                }
            }

            auto seedAltSvc(std::span<const PersistedAltSvc> entries) -> void
            {
                if (entries.empty())
                {
                    return;
                }
                const std::int64_t now_unix =
                    std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                        .count();
                const auto now_steady = std::chrono::steady_clock::now();
                std::lock_guard lock(mutex_);
                for (const auto& item : entries)
                {
                    if (item.origin_key_.empty() || item.port_ == 0U ||
                        item.expires_at_unix_ <= now_unix)
                    {
                        continue;
                    }
                    if (alt_svc_cache_.contains(item.origin_key_))
                    {
                        continue;
                    }
                    alt_svc_cache_.emplace(
                        item.origin_key_,
                        AltSvcEntry{
                            .port_ = item.port_,
                            .expires_at_ =
                                now_steady + std::chrono::seconds(item.expires_at_unix_ - now_unix),
                            .failed_ = false,
                        });
                }
            }

            [[nodiscard]] auto takeAltSvcChanges()
                -> std::pair<std::vector<PersistedAltSvc>, std::vector<std::string>>
            {
                std::vector<PersistedAltSvc> upserts;
                std::vector<std::string> deletes;
                std::lock_guard lock(mutex_);
                for (auto& [key, val] : dirty_alt_svc_)
                {
                    if (val.has_value())
                    {
                        upserts.push_back(std::move(*val));
                    }
                    else
                    {
                        deletes.push_back(key);
                    }
                }
                dirty_alt_svc_.clear();
                return {std::move(upserts), std::move(deletes)};
            }

            [[nodiscard]] auto lookupAltSvcPort(const ParsedHttpUri& parsed)
                -> std::optional<std::uint16_t>
            {
                if (!parsed.is_https_)
                {
                    return std::nullopt;
                }
                const auto origin_key = makeOriginKey(parsed);
                const auto now = std::chrono::steady_clock::now();
                std::lock_guard lock(mutex_);
                auto it = alt_svc_cache_.find(origin_key);
                if (it == alt_svc_cache_.end())
                {
                    return std::nullopt;
                }
                if (now >= it->second.expires_at_)
                {
                    alt_svc_cache_.erase(it);
                    return std::nullopt;
                }
                if (it->second.failed_)
                {
                    return std::nullopt;
                }
                return it->second.port_;
            }

            auto markAltSvcFailed(const ParsedHttpUri& parsed) -> void
            {
                const auto origin_key = makeOriginKey(parsed);
                const auto exp = std::chrono::steady_clock::now() + std::chrono::minutes(5);
                std::lock_guard lock(mutex_);
                auto& entry = alt_svc_cache_[origin_key];
                entry.port_ = parsed.port_;
                entry.expires_at_ = exp;
                entry.failed_ = true;
            }
#endif

#ifdef ARIA2_NEXT_HAVE_HTTP2
            [[nodiscard]] auto takeH2(const PoolKey& key) -> std::shared_ptr<Http2Session>
            {
                std::lock_guard lock(mutex_);
                std::erase_if(h2_sessions_, [](const H2Entry& e) noexcept -> bool
                              { return !e.session_ || !e.session_->isAlive(); });
                for (auto it = h2_sessions_.rbegin(); it != h2_sessions_.rend(); ++it)
                {
                    if (it->key_ == key && it->session_->canAcceptNewStream())
                    {
                        return it->session_;
                    }
                }
                return {};
            }

            auto putH2(PoolKey key, std::shared_ptr<Http2Session> session) -> void
            {
                if (!session || !session->isAlive())
                {
                    return;
                }
                std::lock_guard lock(mutex_);
                std::erase_if(h2_sessions_, [](const H2Entry& e) noexcept -> bool
                              { return !e.session_ || !e.session_->isAlive(); });
                h2_sessions_.push_back(H2Entry{std::move(key), std::move(session)});
            }
#endif

            auto pruneExpired(std::chrono::steady_clock::time_point now) -> void
            {
                std::erase_if(entries_,
                              [&](Entry& e)
                              {
                                  if (now - e.idle_since_ >= idle_ttl || !e.stream_.valid())
                                  {
                                      e.stream_.close();
                                      return true;
                                  }
                                  return false;
                              });
            }

            [[nodiscard]] auto take(const PoolKey& key) -> net::AnyStream
            {
                const auto now = std::chrono::steady_clock::now();
                std::lock_guard lock(mutex_);
                pruneExpired(now);
                for (auto it = entries_.rbegin(); it != entries_.rend(); ++it)
                {
                    if (it->key_ == key)
                    {
                        net::AnyStream stream = std::move(it->stream_);
                        entries_.erase(std::next(it).base());
                        return stream;
                    }
                }
                return {};
            }

            auto put(PoolKey key, net::AnyStream stream) -> void
            {
                if (!stream.valid())
                {
                    return;
                }
                const auto now = std::chrono::steady_clock::now();
                std::lock_guard lock(mutex_);
                pruneExpired(now);
                std::size_t same_key_count = 0U;
                for (const auto& e : entries_)
                {
                    if (e.key_ == key)
                    {
                        ++same_key_count;
                    }
                }
                if (same_key_count >= max_per_key)
                {
                    for (auto it = entries_.begin(); it != entries_.end(); ++it)
                    {
                        if (it->key_ == key)
                        {
                            it->stream_.close();
                            entries_.erase(it);
                            break;
                        }
                    }
                }
                while (entries_.size() >= max_total)
                {
                    entries_.front().stream_.close();
                    entries_.erase(entries_.begin());
                }
                entries_.push_back(Entry{std::move(key), std::move(stream), now});
            }

            auto clear() noexcept -> void
            {
                std::lock_guard lock(mutex_);
                for (auto& e : entries_)
                {
                    e.stream_.close();
                }
                entries_.clear();
#ifdef ARIA2_NEXT_HAVE_HTTP2
                for (auto& e : h2_sessions_)
                {
                    if (e.session_)
                    {
                        e.session_->close();
                    }
                }
                h2_sessions_.clear();
#endif
#ifdef ARIA2_NEXT_HAVE_HTTP3
                for (auto& e : h3_sessions_)
                {
                    if (e.session_)
                    {
                        e.session_->close();
                    }
                }
                h3_sessions_.clear();
                alt_svc_cache_.clear();
                dirty_alt_svc_.clear();
#endif
            }

            ~HttpConnectionPool() { clear(); }
    };

    auto createHttpConnectionPool() -> std::shared_ptr<HttpConnectionPool>
    {
        return std::make_shared<HttpConnectionPool>();
    }

    auto clearHttpConnectionPool(HttpConnectionPool& pool) -> void { pool.clear(); }

    auto seedHttpConnectionPoolAltSvc(HttpConnectionPool& pool,
                                      std::span<const PersistedAltSvc> entries) -> void
    {
#ifdef ARIA2_NEXT_HAVE_HTTP3
        pool.seedAltSvc(entries);
#else
        static_cast<void>(pool);
        static_cast<void>(entries);
#endif
    }

    auto takeHttpConnectionPoolAltSvcChanges(HttpConnectionPool& pool)
        -> std::pair<std::vector<PersistedAltSvc>, std::vector<std::string>>
    {
#ifdef ARIA2_NEXT_HAVE_HTTP3
        return pool.takeAltSvcChanges();
#else
        static_cast<void>(pool);
        return {};
#endif
    }

    namespace
    {
#ifdef ARIA2_NEXT_HAVE_HTTP2
        auto findH2Header(const Http2ResponseHeaders& resp, std::string_view name)
            -> std::string_view
        {
            for (const auto& [k, v] : resp.headers_)
            {
                if (util::iequalsAscii(k, name))
                {
                    return v;
                }
            }
            return {};
        }

        auto joinH2Header(const Http2ResponseHeaders& resp, std::string_view name) -> std::string
        {
            std::string combined;
            for (const auto& [k, v] : resp.headers_)
            {
                if (!util::iequalsAscii(k, name))
                {
                    continue;
                }
                const std::string_view part = util::trim(v);
                if (part.empty())
                {
                    continue;
                }
                if (!combined.empty())
                {
                    combined.append(", ");
                }
                combined.append(part);
            }
            return combined;
        }

        auto buildH2Headers(
            const ParsedHttpUri& parsed, const HttpClientConfig& cfg,
            const CookieStore& cookie_store,
            const std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>>& range,
            std::string_view if_range, bool allow_gzip, bool send_auth,
            std::string_view if_modified_since) -> std::vector<std::pair<std::string, std::string>>
        {
            std::vector<std::pair<std::string, std::string>> headers;
            headers.reserve(12U + cfg.custom_headers_.size());
            headers.emplace_back("user-agent", cfg.user_agent_);
            headers.emplace_back("accept", "*/*");
            if (cfg.http_no_cache_)
            {
                headers.emplace_back("cache-control", "no-cache");
                headers.emplace_back("pragma", "no-cache");
            }
            if (!if_modified_since.empty())
            {
                headers.emplace_back("if-modified-since", std::string(if_modified_since));
            }
            if (!cfg.referer_.empty())
            {
                headers.emplace_back("referer", cfg.referer_);
            }
            if (allow_gzip && cfg.accept_gzip_)
            {
                headers.emplace_back("accept-encoding", std::string(supportedAcceptEncoding()));
            }
            if (range.has_value())
            {
                const std::string range_hdr =
                    range->second.has_value()
                        ? std::format("bytes={}-{}", range->first, *range->second)
                        : std::format("bytes={}-", range->first);
                headers.emplace_back("range", range_hdr);
                if (!if_range.empty())
                {
                    headers.emplace_back("if-range", std::string(if_range));
                }
            }
            if (send_auth)
            {
                std::string user;
                std::string pass;
                if (!parsed.user_.empty())
                {
                    user = parsed.user_;
                    pass = parsed.password_;
                }
                else if (!cfg.http_user_.empty())
                {
                    user = cfg.http_user_;
                    pass = cfg.http_passwd_;
                }
                else if (cfg.netrc_)
                {
                    if (const auto cred = lookupNetrcCredentials(*cfg.netrc_, parsed.host_))
                    {
                        user = cred->username_;
                        pass = cred->password_;
                    }
                }
                if (!user.empty() || !pass.empty())
                {
                    headers.emplace_back("authorization", encodeBasicAuthHeader(user, pass));
                }
            }
            const auto cookie_hdr =
                cookie_store.buildCookieHeader(parsed.host_, parsed.target_, parsed.is_https_);
            if (!cookie_hdr.empty())
            {
                headers.emplace_back("cookie", cookie_hdr);
            }
            for (const auto& [name, val] : cfg.custom_headers_)
            {
                const auto lower = util::toLowerAscii(name);
                if (lower == "host" || lower == "connection" || lower == "transfer-encoding" ||
                    lower == "keep-alive" || lower == "upgrade")
                {
                    continue;
                }
                headers.emplace_back(lower, val);
            }
            return headers;
        }

        auto awaitH2Headers(Http2StreamHandle& stream, std::uint32_t timeout_sec)
            -> boost::cobalt::promise<Http2ResponseHeaders>
        {
            if (timeout_sec == 0U)
            {
                co_return co_await stream.asyncReadHeaders();
            }
            auto outcome =
                co_await boost::cobalt::race(stream.asyncReadHeaders(), sleepTimeout(timeout_sec));
            if (outcome.index() == 1U)
            {
                stream.close();
                throw std::runtime_error("HTTP/2 header read timed out");
            }
            co_return std::move(boost::variant2::get<0>(outcome));
        }

        auto populateProbeFromH2Headers(HttpProbeResult& out, const std::string& current_uri,
                                        const ParsedHttpUri& parsed,
                                        const Http2ResponseHeaders& resp,
                                        bool content_disposition_default_utf8) -> void
        {
            out.final_uri_ = current_uri;
            out.status_code_ = resp.status_code_;
            out.etag_ = std::string(findH2Header(resp, "etag"));
            out.last_modified_ = std::string(findH2Header(resp, "last-modified"));
            out.content_type_ = std::string(findH2Header(resp, "content-type"));
            out.content_encoding_ = joinH2Header(resp, "content-encoding");

            const auto accept_ranges = findH2Header(resp, "accept-ranges");
            out.accept_ranges_ = util::iequalsAscii(util::trim(accept_ranges), "bytes") ||
                                 (resp.status_code_ == 206U);

            if (resp.status_code_ == 206U)
            {
                out.total_length_ = parseContentRangeTotal(findH2Header(resp, "content-range"));
            }
            if (!out.total_length_.has_value())
            {
                const auto cl = findH2Header(resp, "content-length");
                if (const auto len = util::parseInt64(cl); len && *len >= 0)
                {
                    out.total_length_ = static_cast<std::uint64_t>(*len);
                }
            }
            const auto cd = findH2Header(resp, "content-disposition");
            if (auto fn = parseContentDispositionFilename(cd, content_disposition_default_utf8))
            {
                out.suggested_filename_ = std::move(*fn);
            }
            else
            {
                out.suggested_filename_ = extractFilenameFromUrlPath(parsed.target_);
            }
        }
#endif

#ifdef ARIA2_NEXT_HAVE_HTTP3
        auto findH3Header(const Http3ResponseHeaders& resp, std::string_view name)
            -> std::string_view
        {
            for (const auto& [k, v] : resp.headers_)
            {
                if (util::iequalsAscii(k, name))
                {
                    return v;
                }
            }
            return {};
        }

        auto joinH3Header(const Http3ResponseHeaders& resp, std::string_view name) -> std::string
        {
            std::string combined;
            for (const auto& [k, v] : resp.headers_)
            {
                if (!util::iequalsAscii(k, name))
                {
                    continue;
                }
                const std::string_view part = util::trim(v);
                if (part.empty())
                {
                    continue;
                }
                if (!combined.empty())
                {
                    combined.append(", ");
                }
                combined.append(part);
            }
            return combined;
        }

        auto awaitH3Headers(Http3StreamHandle& stream, std::uint32_t timeout_sec)
            -> boost::cobalt::promise<Http3ResponseHeaders>
        {
            if (timeout_sec == 0U)
            {
                co_return co_await stream.asyncReadHeaders();
            }
            auto outcome =
                co_await boost::cobalt::race(stream.asyncReadHeaders(), sleepTimeout(timeout_sec));
            if (outcome.index() == 1U)
            {
                stream.close();
                throw std::runtime_error("HTTP/3 header read timed out");
            }
            co_return std::move(boost::variant2::get<0>(outcome));
        }

        auto populateProbeFromH3Headers(HttpProbeResult& out, const std::string& current_uri,
                                        const ParsedHttpUri& parsed,
                                        const Http3ResponseHeaders& resp,
                                        bool content_disposition_default_utf8) -> void
        {
            out.final_uri_ = current_uri;
            out.status_code_ = resp.status_code_;
            out.etag_ = std::string(findH3Header(resp, "etag"));
            out.last_modified_ = std::string(findH3Header(resp, "last-modified"));
            out.content_type_ = std::string(findH3Header(resp, "content-type"));
            out.content_encoding_ = joinH3Header(resp, "content-encoding");

            const auto accept_ranges = findH3Header(resp, "accept-ranges");
            out.accept_ranges_ = util::iequalsAscii(util::trim(accept_ranges), "bytes") ||
                                 (resp.status_code_ == 206U);

            if (resp.status_code_ == 206U)
            {
                out.total_length_ = parseContentRangeTotal(findH3Header(resp, "content-range"));
            }
            if (!out.total_length_.has_value())
            {
                const auto cl = findH3Header(resp, "content-length");
                if (const auto len = util::parseInt64(cl); len && *len >= 0)
                {
                    out.total_length_ = static_cast<std::uint64_t>(*len);
                }
            }
            const auto cd = findH3Header(resp, "content-disposition");
            if (auto fn = parseContentDispositionFilename(cd, content_disposition_default_utf8))
            {
                out.suggested_filename_ = std::move(*fn);
            }
            else
            {
                out.suggested_filename_ = extractFilenameFromUrlPath(parsed.target_);
            }
        }

        auto tryAcquireH3Session(net::DnsResolver& resolver, const HttpClientConfig& cfg,
                                 const std::shared_ptr<HttpConnectionPool>& pool,
                                 const PoolKey& pool_key, const ParsedHttpUri& parsed,
                                 const net::ProxyConfig& proxy)
            -> boost::cobalt::promise<std::pair<std::shared_ptr<Http3Session>, bool>>
        {
            if (!cfg.enable_http3_ || !parsed.is_https_ || proxy.kind_ != net::ProxyKind::none ||
                !pool)
            {
                co_return std::pair<std::shared_ptr<Http3Session>, bool>{nullptr, false};
            }
            if (auto existing = pool->takeH3(pool_key))
            {
                co_return std::pair{std::move(existing), true};
            }
            // Only upgrade to HTTP/3 when advertised via Alt-Svc (no blind UDP 443 probing).
            const auto alt_port = pool->lookupAltSvcPort(parsed);
            if (!alt_port)
            {
                co_return std::pair<std::shared_ptr<Http3Session>, bool>{nullptr, false};
            }
            try
            {
                const auto tcp_eps = co_await resolver.asyncResolve(parsed.host_, *alt_port);
                if (tcp_eps.empty())
                {
                    pool->markAltSvcFailed(parsed);
                    co_return std::pair<std::shared_ptr<Http3Session>, bool>{nullptr, false};
                }
                const boost::asio::ip::udp::endpoint udp_ep(tcp_eps.front().address(), *alt_port);
                auto tls_opts = cfg.tls_options_;
                tls_opts.check_certificate_ = cfg.check_certificate_;
                const std::uint32_t hs_timeout =
                    (cfg.connect_timeout_sec_ > 0U) ? std::min(cfg.connect_timeout_sec_, 5U) : 5U;
                auto session =
                    co_await Http3Session::connect(boost::cobalt::this_thread::get_executor(),
                                                   udp_ep, parsed.host_, tls_opts, hs_timeout);
                pool->putH3(pool_key, session);
                co_return std::pair{std::move(session), false};
            }
            catch (...)
            {
                // Transparent fallback to HTTP/2 or HTTP/1.1 with negative cache.
                pool->markAltSvcFailed(parsed);
                co_return std::pair<std::shared_ptr<Http3Session>, bool>{nullptr, false};
            }
        }
#endif

        auto joinContentEncoding(
            const boost::beast::http::header<false, boost::beast::http::fields>& msg) -> std::string
        {
            std::string combined;
            const auto [first, last] = msg.equal_range(boost::beast::http::field::content_encoding);
            for (auto it = first; it != last; ++it)
            {
                const std::string_view part = util::trim(it->value());
                if (part.empty())
                {
                    continue;
                }
                if (!combined.empty())
                {
                    combined.append(", ");
                }
                combined.append(part);
            }
            return combined;
        }

        auto populateProbeFromMessage(
            HttpProbeResult& out, const std::string& current_uri, const ParsedHttpUri& parsed,
            const boost::beast::http::header<false, boost::beast::http::fields>& msg,
            bool content_disposition_default_utf8) -> void
        {
            const std::uint32_t status = msg.result_int();
            out.final_uri_ = current_uri;
            out.status_code_ = status;
            out.etag_ = std::string(msg[boost::beast::http::field::etag]);
            out.last_modified_ = std::string(msg[boost::beast::http::field::last_modified]);
            out.content_type_ = std::string(msg[boost::beast::http::field::content_type]);
            out.content_encoding_ = joinContentEncoding(msg);

            const auto accept_ranges = msg[boost::beast::http::field::accept_ranges];
            out.accept_ranges_ =
                util::iequalsAscii(util::trim(accept_ranges), "bytes") || (status == 206U);

            if (status == 206U)
            {
                out.total_length_ =
                    parseContentRangeTotal(msg[boost::beast::http::field::content_range]);
            }
            if (!out.total_length_.has_value())
            {
                const auto cl = msg[boost::beast::http::field::content_length];
                if (!cl.empty())
                {
                    if (const auto parsed_cl = util::parseInt64(util::trim(cl));
                        parsed_cl && *parsed_cl >= 0)
                    {
                        out.total_length_ = static_cast<std::uint64_t>(*parsed_cl);
                    }
                }
            }

            const auto cd = msg[boost::beast::http::field::content_disposition];
            if (const auto cd_name =
                    parseContentDispositionFilename(cd, content_disposition_default_utf8))
            {
                out.suggested_filename_ = *cd_name;
            }
            else
            {
                out.suggested_filename_ = extractFilenameFromUrlPath(parsed.target_);
            }
        }
    } // namespace

    auto postSoap(net::AnyStream& stream, std::string_view authority, std::string_view target,
                  std::string_view action, std::string body)
        -> boost::cobalt::promise<std::pair<unsigned, std::string>>
    {
        namespace bh = boost::beast::http;
        PrivateBeastStreamBridge bridge{stream};
        bh::request<bh::string_body> request(bh::verb::post, target, 11);
        request.set(bh::field::host, authority);
        request.set(bh::field::content_type, "text/xml; charset=\"utf-8\"");
        request.set("SOAPAction", action);
        request.keep_alive(false);
        request.body() = std::move(body);
        request.prepare_payload();
        co_await bh::async_write(bridge, request, boost::cobalt::use_op);
        boost::beast::flat_buffer buffer;
        bh::response_parser<bh::string_body> parser;
        parser.header_limit(16384);
        parser.body_limit(65536);
        co_await bh::async_read(bridge, buffer, parser, boost::cobalt::use_op);
        co_return std::pair{parser.get().result_int(), std::move(parser.get().body())};
    }

    auto getSmallBody(net::AnyStream& stream, std::string_view authority, std::string_view target,
                      std::string_view proxy_auth)
        -> boost::cobalt::promise<std::optional<std::string>>
    {
        namespace bh = boost::beast::http;
        PrivateBeastStreamBridge bridge{stream};
        bh::request<bh::empty_body> request(bh::verb::get, target, 11);
        request.set(bh::field::host, authority);
        if (!proxy_auth.empty())
            request.set(bh::field::proxy_authorization, proxy_auth);
        request.keep_alive(false);
        co_await bh::async_write(bridge, request, boost::cobalt::use_op);
        boost::beast::flat_buffer buffer;
        bh::response_parser<bh::string_body> parser;
        parser.header_limit(16384);
        parser.body_limit(65536);
        co_await bh::async_read(bridge, buffer, parser, boost::cobalt::use_op);
        if (parser.get().result() != bh::status::ok)
            co_return std::nullopt;
        co_return std::move(parser.get().body());
    }

    auto getExactRange(net::AnyStream& stream, std::string_view authority, std::string_view target,
                       std::uint64_t size, std::uint64_t first, std::span<std::byte> out,
                       std::string_view proxy_auth, std::string_view authorization)
        -> boost::cobalt::promise<bool>
    {
        namespace bh = boost::beast::http;
        if (out.empty() || first >= size || out.size() > size - first)
            throw std::invalid_argument("Invalid HTTP byte interval");
        const auto bounds = [&]() NO_INLINE
        { return std::format("{}-{}", first, first + out.size() - 1); }();
        bh::request<bh::empty_body> request(bh::verb::get, target, 11);
        request.set(bh::field::host, authority);
        if (!proxy_auth.empty())
            request.set(bh::field::proxy_authorization, proxy_auth);
        if (!authorization.empty())
            request.set(bh::field::authorization, authorization);
        request.set(bh::field::accept_encoding, "identity");
        request.set(bh::field::range, "bytes=" + bounds);
        PrivateBeastStreamBridge bridge{stream};
        co_await bh::async_write(bridge, request, boost::cobalt::use_op);

        boost::beast::flat_buffer buffer(64 * 1024);
        // Beast normally drops undeclared trailers. Inspect them before they
        // can be discarded, so framing and representation cannot change.
        struct RangeParser final : bh::response_parser<bh::buffer_body>
        {
                void on_trailer_field_impl(bh::field name, boost::beast::string_view,
                                           boost::beast::string_view,
                                           boost::system::error_code& ec) override
                {
                    if (name == bh::field::content_range || name == bh::field::content_length ||
                        name == bh::field::transfer_encoding ||
                        name == bh::field::content_encoding || name == bh::field::connection)
                        ec = bh::error::bad_field;
                }
        };
        RangeParser parser;
        parser.header_limit(16384);
        parser.body_limit(out.size());
        co_await bh::async_read_header(bridge, buffer, parser, boost::cobalt::use_op);
        auto& msg = parser.get();
        const bool partial = msg.result() == bh::status::partial_content;
        if (partial)
        {
            if (!util::iequalsAscii(msg[bh::field::content_range],
                                    "bytes " + bounds + "/" + std::to_string(size)))
                throw std::runtime_error("HTTP range mismatch");
        }
        else if (msg.result() != bh::status::ok || first != 0 || out.size() != size)
            throw std::runtime_error("Expected HTTP partial content");

        // Check the framing before consuming a body. Do not decode or follow redirects.
        if (const auto length = parser.content_length(); length && *length != out.size())
            throw std::runtime_error("HTTP range length mismatch");
        const bool validHeaders =
            msg.count(bh::field::content_range) == (partial ? 1U : 0U) &&
            msg.count(bh::field::content_length) <= 1 &&
            (!msg.count(bh::field::transfer_encoding) ||
             (msg.count(bh::field::transfer_encoding) == 1 && parser.chunked() &&
              util::iequalsAscii(msg[bh::field::transfer_encoding], "chunked"))) &&
            (!msg.count(bh::field::content_encoding) ||
             (msg.count(bh::field::content_encoding) == 1 &&
              util::iequalsAscii(msg[bh::field::content_encoding], "identity")));
        if (!validHeaders)
            throw std::runtime_error("Invalid HTTP range headers");

        auto& body = msg.body();
        body.data = out.data();
        body.size = out.size();
        buffer.reserve(std::min<std::size_t>(buffer.max_size(), out.size()));
        co_await bh::async_read(bridge, buffer, parser, boost::cobalt::use_op);
        // No pipelining. Refuse unexpected data after the message boundary.
        if (body.size || buffer.size())
            throw std::runtime_error("Invalid HTTP range body");
        co_return parser.keep_alive();
    }

    auto getExactBytes(net::AnyStream& stream, std::string_view authority, std::string_view target,
                       std::span<std::byte> out, std::string_view proxy_auth,
                       std::string_view authorization) -> boost::cobalt::promise<bool>
    {
        namespace bh = boost::beast::http;
        if (out.empty())
            throw std::invalid_argument("Invalid HTTP response buffer");
        bh::request<bh::empty_body> request(bh::verb::get, target, 11);
        request.set(bh::field::host, authority);
        if (!proxy_auth.empty())
            request.set(bh::field::proxy_authorization, proxy_auth);
        if (!authorization.empty())
            request.set(bh::field::authorization, authorization);
        request.set(bh::field::accept_encoding, "identity");
        PrivateBeastStreamBridge bridge{stream};
        co_await bh::async_write(bridge, request, boost::cobalt::use_op);

        boost::beast::flat_buffer buffer(64 * 1024);
        bh::response_parser<bh::buffer_body> parser;
        parser.header_limit(16384);
        parser.body_limit(out.size());
        co_await bh::async_read_header(bridge, buffer, parser, boost::cobalt::use_op);
        auto& msg = parser.get();
        if (msg.result() != bh::status::ok)
            throw std::runtime_error("Expected HTTP 200 OK for BEP 17 webseed");
        if (const auto length = parser.content_length(); length && *length != out.size())
            throw std::runtime_error("HTTP BEP 17 body length mismatch");
        if (msg.count(bh::field::content_encoding) &&
            !util::iequalsAscii(msg[bh::field::content_encoding], "identity"))
            throw std::runtime_error("Unexpected HTTP content encoding");

        auto& body = msg.body();
        body.data = out.data();
        body.size = out.size();
        buffer.reserve(std::min<std::size_t>(buffer.max_size(), out.size()));
        co_await bh::async_read(bridge, buffer, parser, boost::cobalt::use_op);
        if (body.size || buffer.size())
            throw std::runtime_error("Invalid HTTP BEP 17 body");
        co_return parser.keep_alive();
    }

    struct HttpRangeStream::Impl
    {
            net::AnyStream stream_;
            boost::beast::flat_buffer read_buf_;
            std::unique_ptr<boost::beast::http::response_parser<boost::beast::http::buffer_body>>
                parser_;
            std::optional<std::uint64_t> range_total_;
            std::optional<std::uint64_t> direct_remaining_;
            std::uint64_t start_offset_ = 0U;
            std::uint32_t status_code_ = 0U;
            std::optional<std::uint64_t> content_length_;
            std::string etag_;
            std::string last_modified_;
            std::uint32_t io_timeout_sec_ = 60U;
            std::unique_ptr<ContentDecoder> content_decoder_;
            std::vector<std::byte> encoded_raw_buf_;
            std::size_t encoded_raw_offset_ = 0U;
            std::size_t encoded_raw_len_ = 0U;
#ifdef ARIA2_NEXT_HAVE_HTTP2
            std::shared_ptr<Http2StreamHandle> h2_stream_;
#endif
#ifdef ARIA2_NEXT_HAVE_HTTP3
            std::shared_ptr<Http3StreamHandle> h3_stream_;
#endif
            std::shared_ptr<HttpConnectionPool> pool_;
            PoolKey pool_key_;
            bool keep_alive_eligible_ = false;
            bool body_eof_ = false;
            bool pool_returned_ = false;

            struct TimeoutState : std::enable_shared_from_this<TimeoutState>
            {
                    net::AnyStream* stream_ = nullptr;
                    boost::asio::steady_timer timer_;
                    std::chrono::steady_clock::time_point last_activity_{};
                    std::chrono::seconds timeout_{};
                    bool timed_out_ = false;
                    bool active_ = false;

                    TimeoutState(const boost::asio::any_io_executor& ex, net::AnyStream& stream,
                                 std::chrono::seconds timeout)
                        : stream_(&stream), timer_(ex),
                          last_activity_(std::chrono::steady_clock::now()), timeout_(timeout),
                          active_(true)
                    {
                    }

                    auto arm() -> void
                    {
                        if (!active_ || stream_ == nullptr)
                        {
                            return;
                        }
                        const auto elapsed = std::chrono::steady_clock::now() - last_activity_;
                        if (elapsed >= timeout_)
                        {
                            timed_out_ = true;
                            active_ = false;
                            stream_->close();
                            return;
                        }
                        timer_.expires_after(timeout_ - elapsed);
                        timer_.async_wait(
                            [self =
                                 shared_from_this()](const boost::system::error_code& ec) noexcept
                            {
                                if (!ec && self->active_ && self->stream_ != nullptr)
                                {
                                    self->arm();
                                }
                            });
                    }

                    auto stop() noexcept -> void
                    {
                        if (active_)
                        {
                            active_ = false;
                            stream_ = nullptr;
                            timer_.cancel();
                        }
                    }
            };

            std::shared_ptr<TimeoutState> timeout_state_;

            auto touchReadDeadline() -> void
            {
                if (io_timeout_sec_ == 0U)
                {
                    return;
                }
                if (!timeout_state_ || !timeout_state_->active_)
                {
                    timeout_state_ = std::make_shared<TimeoutState>(
                        boost::cobalt::this_thread::get_executor(), stream_,
                        std::chrono::seconds(io_timeout_sec_));
                    timeout_state_->arm();
                    return;
                }
                timeout_state_->last_activity_ = std::chrono::steady_clock::now();
            }

            [[nodiscard]] auto readTimedOut() const noexcept -> bool
            {
                return timeout_state_ && timeout_state_->timed_out_;
            }

            auto releaseStream() noexcept -> void
            {
                if (pool_returned_)
                {
                    return;
                }
                pool_returned_ = true;
                if (timeout_state_)
                {
                    timeout_state_->stop();
                }
#ifdef ARIA2_NEXT_HAVE_HTTP2
                if (h2_stream_)
                {
                    h2_stream_->close();
                    h2_stream_.reset();
                    return;
                }
#endif
#ifdef ARIA2_NEXT_HAVE_HTTP3
                if (h3_stream_)
                {
                    h3_stream_->close();
                    h3_stream_.reset();
                    return;
                }
#endif
                if (body_eof_ && keep_alive_eligible_ && pool_ && stream_.valid())
                {
                    pool_->put(pool_key_, std::move(stream_));
                }
                else
                {
                    stream_.close();
                }
            }

            ~Impl() { releaseStream(); }
    };

    HttpRangeStream::HttpRangeStream() noexcept = default;

    HttpRangeStream::HttpRangeStream(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl))
    {
    }

    HttpRangeStream::~HttpRangeStream() = default;

    HttpRangeStream::HttpRangeStream(HttpRangeStream&&) noexcept = default;
    auto HttpRangeStream::operator=(HttpRangeStream&&) noexcept -> HttpRangeStream& = default;

    auto HttpRangeStream::statusCode() const noexcept -> std::uint32_t
    {
        return impl_ ? impl_->status_code_ : 0U;
    }

    auto HttpRangeStream::isPartialContent() const noexcept -> bool { return statusCode() == 206U; }

    auto HttpRangeStream::contentLength() const noexcept -> std::optional<std::uint64_t>
    {
        return impl_ ? impl_->content_length_ : std::nullopt;
    }

    auto HttpRangeStream::rangeTotal() const noexcept -> std::optional<std::uint64_t>
    {
        return impl_ ? impl_->range_total_ : std::nullopt;
    }
    auto HttpRangeStream::etag() const noexcept -> std::string_view
    {
        return impl_ ? std::string_view(impl_->etag_) : std::string_view{};
    }

    auto HttpRangeStream::lastModified() const noexcept -> std::string_view
    {
        return impl_ ? std::string_view(impl_->last_modified_) : std::string_view{};
    }

    auto HttpRangeStream::usesDirectRead() const noexcept -> bool
    {
        return impl_ && impl_->direct_remaining_.has_value();
    }

    auto HttpRangeStream::startOffset() const noexcept -> std::uint64_t
    {
        return impl_ ? impl_->start_offset_ : 0U;
    }

    auto HttpRangeStream::clampDirectRead(std::size_t max_bytes) const noexcept -> std::size_t
    {
        if (!impl_ || !impl_->direct_remaining_ || *impl_->direct_remaining_ == 0U ||
            impl_->read_buf_.size() != 0U || max_bytes == 0U)
        {
            return 0U;
        }
        return static_cast<std::size_t>(
            std::min<std::uint64_t>(*impl_->direct_remaining_, max_bytes));
    }

    auto HttpRangeStream::startDirectRead(std::span<std::byte> out,
                                          net::IoCompletionHandler handler) -> void
    {
        impl_->touchReadDeadline();
        impl_->stream_.asyncReadDirect(out, std::move(handler));
    }

    auto HttpRangeStream::finishDirectRead(boost::system::error_code ec, std::size_t got,
                                           std::size_t requested) -> std::size_t
    {
        if (ec)
        {
            if (impl_->readTimedOut())
            {
                throw std::runtime_error("HTTP read timed out");
            }
            if (ec == boost::asio::error::eof)
            {
                throw boost::system::system_error(boost::beast::http::error::partial_message);
            }
            throw boost::system::system_error(ec);
        }
        if (got == 0U || got > requested)
        {
            throw boost::system::system_error(boost::beast::http::error::partial_message);
        }
        auto& left = *impl_->direct_remaining_;
        left -= got;
        if (left == 0U && impl_->read_buf_.size() == 0U)
        {
            impl_->body_eof_ = true;
        }
        return got;
    }

    auto HttpRangeStream::asyncReadChunk(std::span<std::byte> out)
        -> boost::cobalt::promise<std::size_t>
    {
        if (!impl_ || out.empty())
        {
            co_return 0U;
        }
#ifdef ARIA2_NEXT_HAVE_HTTP2
        if (impl_->h2_stream_)
        {
            if (!impl_->content_decoder_)
            {
                co_return co_await impl_->h2_stream_->asyncReadData(out);
            }
            for (;;)
            {
                if ((impl_->encoded_raw_offset_ < impl_->encoded_raw_len_ ||
                     impl_->content_decoder_->hasPendingOutput()) &&
                    !impl_->content_decoder_->finished())
                {
                    const auto rem =
                        (impl_->encoded_raw_offset_ < impl_->encoded_raw_len_)
                            ? std::span<const std::byte>(impl_->encoded_raw_buf_)
                                  .subspan(impl_->encoded_raw_offset_,
                                           impl_->encoded_raw_len_ - impl_->encoded_raw_offset_)
                            : std::span<const std::byte>{};
                    const auto res = impl_->content_decoder_->feedTo(rem, out);
                    impl_->encoded_raw_offset_ += res.consumed_;
                    if (res.produced_ > 0U)
                    {
                        co_return res.produced_;
                    }
                    if (impl_->content_decoder_->finished())
                    {
                        co_return 0U;
                    }
                }
                if (impl_->content_decoder_->finished())
                {
                    co_return 0U;
                }
                if (impl_->encoded_raw_buf_.empty())
                {
                    impl_->encoded_raw_buf_.resize(
                        impl_->content_decoder_->preferredInputBufferSize());
                }
                const std::size_t got =
                    co_await impl_->h2_stream_->asyncReadData(impl_->encoded_raw_buf_);
                impl_->encoded_raw_offset_ = 0U;
                impl_->encoded_raw_len_ = got;
                if (got == 0U && !impl_->content_decoder_->hasPendingOutput())
                {
                    co_return 0U;
                }
            }
        }
#endif
#ifdef ARIA2_NEXT_HAVE_HTTP3
        if (impl_->h3_stream_)
        {
            if (!impl_->content_decoder_)
            {
                co_return co_await impl_->h3_stream_->asyncReadData(out);
            }
            for (;;)
            {
                if ((impl_->encoded_raw_offset_ < impl_->encoded_raw_len_ ||
                     impl_->content_decoder_->hasPendingOutput()) &&
                    !impl_->content_decoder_->finished())
                {
                    const auto rem =
                        (impl_->encoded_raw_offset_ < impl_->encoded_raw_len_)
                            ? std::span<const std::byte>(impl_->encoded_raw_buf_)
                                  .subspan(impl_->encoded_raw_offset_,
                                           impl_->encoded_raw_len_ - impl_->encoded_raw_offset_)
                            : std::span<const std::byte>{};
                    const auto res = impl_->content_decoder_->feedTo(rem, out);
                    impl_->encoded_raw_offset_ += res.consumed_;
                    if (res.produced_ > 0U)
                    {
                        co_return res.produced_;
                    }
                    if (impl_->content_decoder_->finished())
                    {
                        co_return 0U;
                    }
                }
                if (impl_->content_decoder_->finished())
                {
                    co_return 0U;
                }
                if (impl_->encoded_raw_buf_.empty())
                {
                    impl_->encoded_raw_buf_.resize(
                        impl_->content_decoder_->preferredInputBufferSize());
                }
                const std::size_t got =
                    co_await impl_->h3_stream_->asyncReadData(impl_->encoded_raw_buf_);
                impl_->encoded_raw_offset_ = 0U;
                impl_->encoded_raw_len_ = got;
                if (got == 0U && !impl_->content_decoder_->hasPendingOutput())
                {
                    co_return 0U;
                }
            }
        }
#endif
        if (!impl_->parser_)
        {
            co_return 0U;
        }

        // The header read can already contain body bytes. Consume these before
        // reading from the stream and never request bytes past the response.
        if (impl_->direct_remaining_)
        {
            auto& left = *impl_->direct_remaining_;
            if (!left)
                co_return 0U;
            const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(left, out.size()));
            auto buffer = boost::asio::buffer(out.data(), n);
            std::size_t got = 0;
            if (impl_->read_buf_.size())
            {
                got = boost::asio::buffer_copy(buffer, impl_->read_buf_.data());
                impl_->read_buf_.consume(got);
            }
            else
            {
                impl_->touchReadDeadline();
                std::exception_ptr err_ptr;
                try
                {
                    got = co_await impl_->stream_.readSome(out.first(n));
                }
                catch (const boost::system::system_error& err)
                {
                    if (impl_->readTimedOut())
                        err_ptr =
                            std::make_exception_ptr(std::runtime_error("HTTP read timed out"));
                    else if (err.code() == boost::asio::error::eof)
                        err_ptr = std::make_exception_ptr(boost::system::system_error(
                            boost::beast::http::error::partial_message));
                    else
                        err_ptr = std::current_exception();
                }
                if (err_ptr)
                    std::rethrow_exception(err_ptr);
            }
            if (!got || got > n)
                throw boost::system::system_error(boost::beast::http::error::partial_message);
            left -= got;
            if (left == 0U && impl_->read_buf_.size() == 0U)
            {
                impl_->body_eof_ = true;
            }
            co_return got;
        }
        if (impl_->content_decoder_)
        {
            for (;;)
            {
                if ((impl_->encoded_raw_offset_ < impl_->encoded_raw_len_ ||
                     impl_->content_decoder_->hasPendingOutput()) &&
                    !impl_->content_decoder_->finished())
                {
                    const auto rem =
                        (impl_->encoded_raw_offset_ < impl_->encoded_raw_len_)
                            ? std::span<const std::byte>(impl_->encoded_raw_buf_)
                                  .subspan(impl_->encoded_raw_offset_,
                                           impl_->encoded_raw_len_ - impl_->encoded_raw_offset_)
                            : std::span<const std::byte>{};
                    const auto res = impl_->content_decoder_->feedTo(rem, out);
                    impl_->encoded_raw_offset_ += res.consumed_;
                    if (res.produced_ > 0U)
                    {
                        if (impl_->parser_->is_done() &&
                            impl_->encoded_raw_offset_ >= impl_->encoded_raw_len_ &&
                            !impl_->content_decoder_->hasPendingOutput() &&
                            impl_->content_decoder_->complete() && impl_->read_buf_.size() == 0U)
                        {
                            impl_->body_eof_ = true;
                        }
                        co_return res.produced_;
                    }
                    if (impl_->content_decoder_->finished())
                    {
                        if (impl_->parser_->is_done() && impl_->read_buf_.size() == 0U)
                        {
                            impl_->body_eof_ = true;
                        }
                        co_return 0U;
                    }
                }
                if (impl_->parser_->is_done() || impl_->content_decoder_->finished())
                {
                    if (impl_->parser_->is_done() && impl_->read_buf_.size() == 0U &&
                        impl_->content_decoder_->complete())
                    {
                        impl_->body_eof_ = true;
                    }
                    co_return 0U;
                }
                if (impl_->encoded_raw_buf_.empty())
                {
                    impl_->encoded_raw_buf_.resize(
                        impl_->content_decoder_->preferredInputBufferSize());
                }
                auto& body = impl_->parser_->get().body();
                body.data = impl_->encoded_raw_buf_.data();
                body.size = impl_->encoded_raw_buf_.size();

                PrivateBeastStreamBridge bridge{impl_->stream_};
                impl_->touchReadDeadline();
                boost::system::error_code ec;
                std::exception_ptr err_ptr;
                try
                {
                    co_await boost::beast::http::async_read_some(
                        bridge, impl_->read_buf_, *impl_->parser_, boost::cobalt::use_op);
                }
                catch (const boost::system::system_error& se)
                {
                    if (impl_->readTimedOut())
                    {
                        err_ptr =
                            std::make_exception_ptr(std::runtime_error("HTTP read timed out"));
                    }
                    else
                    {
                        ec = se.code();
                        if (ec != boost::beast::http::error::need_buffer &&
                            ec != boost::beast::http::error::end_of_stream)
                        {
                            err_ptr = std::current_exception();
                        }
                    }
                }
                if (err_ptr)
                {
                    std::rethrow_exception(err_ptr);
                }

                impl_->encoded_raw_offset_ = 0U;
                impl_->encoded_raw_len_ = impl_->encoded_raw_buf_.size() - body.size;
                if (impl_->encoded_raw_len_ == 0U && !impl_->content_decoder_->hasPendingOutput() &&
                    (impl_->parser_->is_done() || ec == boost::beast::http::error::end_of_stream))
                {
                    if (impl_->parser_->is_done() && impl_->read_buf_.size() == 0U &&
                        impl_->content_decoder_->complete())
                    {
                        impl_->body_eof_ = true;
                    }
                    co_return 0U;
                }
            }
        }

        auto& body = impl_->parser_->get().body();
        PrivateBeastStreamBridge bridge{impl_->stream_};
        while (!impl_->parser_->is_done())
        {
            body.data = out.data();
            body.size = out.size();
            impl_->touchReadDeadline();
            std::exception_ptr err_ptr;
            try
            {
                co_await boost::beast::http::async_read_some(
                    bridge, impl_->read_buf_, *impl_->parser_, boost::cobalt::use_op);
            }
            catch (const boost::system::system_error& se)
            {
                if (impl_->readTimedOut())
                {
                    err_ptr = std::make_exception_ptr(std::runtime_error("HTTP read timed out"));
                }
                else if (se.code() != boost::beast::http::error::need_buffer ||
                         body.size == out.size())
                {
                    err_ptr = std::current_exception();
                }
            }
            if (err_ptr)
            {
                std::rethrow_exception(err_ptr);
            }
            // Beast can consume just the chunk header. Only a complete message signals EOF.
            if (body.size != out.size())
            {
                if (impl_->parser_->is_done() && impl_->read_buf_.size() == 0U)
                {
                    impl_->body_eof_ = true;
                }
                co_return out.size() - body.size;
            }
        }
        if (impl_->read_buf_.size() == 0U)
        {
            impl_->body_eof_ = true;
        }
        co_return 0U;
    }

    auto HttpRangeStream::close() noexcept -> void
    {
        if (impl_)
        {
            impl_->releaseStream();
        }
    }

    HttpClient::HttpClient(net::DnsResolver& resolver, net::ClientTlsContext& tls_context,
                           CookieStore& cookie_store, HttpClientConfig config,
                           std::shared_ptr<HttpConnectionPool> pool)
        : resolver_(&resolver), tls_context_(&tls_context), cookie_store_(&cookie_store),
          config_(std::move(config)),
          pool_(pool ? std::move(pool) : std::make_shared<HttpConnectionPool>())
    {
    }

    auto HttpClient::reusedConnectionCount() const noexcept -> std::size_t
    {
        return pool_ ? pool_->reused_count_.load(std::memory_order_relaxed) : 0U;
    }

    auto HttpClient::isDirectHttp(std::string_view uri) const -> bool
    {
        if (!util::iequalsAscii(uri.substr(0, 7), "http://"))
            return false;
        if (config_.http_proxy_.kind_ == net::ProxyKind::none)
            return true;
        const auto parsed = boost::urls::parse_uri(uri);
        return parsed && net::matchesNoProxy(parsed->host_address(), config_.no_proxy_);
    }

    auto HttpClient::usesFtpGetProxy(std::string_view host) const -> bool
    {
        return config_.ftp_get_proxy_.has_value() && !net::matchesNoProxy(host, config_.no_proxy_);
    }

    auto HttpClient::asyncProbe(std::string uri, std::string_view if_modified_since)
        -> boost::cobalt::promise<HttpProbeResult>
    {
        std::string current_uri = std::move(uri);
        const std::string ims_copy(if_modified_since);
        bool use_get_probe = !config_.use_head_;
        bool send_auth = !config_.http_auth_challenge_;

        for (std::uint32_t hop = 0U; hop <= config_.max_redirects_; ++hop)
        {
            const auto parsed = parseHttpUri(current_uri);
            const auto proxy = selectProxy(config_, parsed);
            const auto pool_key = makePoolKey(parsed, proxy, config_);

            net::AnyStream stream;
            bool reused = false;
#ifdef ARIA2_NEXT_HAVE_HTTP3
            if (auto [h3_session, h3_reused] = co_await tryAcquireH3Session(
                    *resolver_, config_, pool_, pool_key, parsed, proxy);
                h3_session)
            {
                const auto verb_str =
                    use_get_probe ? std::string_view("GET") : std::string_view("HEAD");
                const auto range =
                    use_get_probe
                        ? std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>>(
                              {0U, 0U})
                        : std::nullopt;
                const auto h3_hdrs = buildH2Headers(parsed, config_, *cookie_store_, range, {},
                                                    false, send_auth, ims_copy);
                std::shared_ptr<Http3StreamHandle> h3_stream;
                Http3ResponseHeaders h3_resp;
                bool ok_h3 = false;
                try
                {
                    h3_stream = h3_session->openStream(verb_str, parsed.host_header_,
                                                       parsed.target_, h3_hdrs);
                    h3_resp = co_await awaitH3Headers(*h3_stream, config_.io_timeout_sec_);
                    if (h3_reused && pool_)
                    {
                        pool_->reused_count_.fetch_add(1U, std::memory_order_relaxed);
                    }
                    ok_h3 = true;
                }
                catch (...)
                {
                    if (h3_stream)
                    {
                        h3_stream->close();
                    }
                    pool_->markAltSvcFailed(parsed);
                }
                if (ok_h3)
                {
                    for (const auto& [k, v] : h3_resp.headers_)
                    {
                        if (util::iequalsAscii(k, "set-cookie"))
                        {
                            cookie_store_->ingestSetCookie(v, parsed.host_, parsed.target_);
                        }
                        else if (util::iequalsAscii(k, "alt-svc") && pool_)
                        {
                            pool_->recordAltSvc(parsed, v);
                        }
                    }
                    h3_stream->close();
                    const std::uint32_t status = h3_resp.status_code_;
                    if (isRedirectStatus(status))
                    {
                        const auto loc = findH3Header(h3_resp, "location");
                        if (!loc.empty())
                        {
                            current_uri = resolveRedirectUri(current_uri, loc);
                            continue;
                        }
                    }
                    if (status == 401U && !send_auth && hasCredentials(parsed, config_))
                    {
                        send_auth = true;
                        continue;
                    }
                    if (status == 304U)
                    {
                        HttpProbeResult out;
                        out.final_uri_ = current_uri;
                        out.status_code_ = 304U;
                        out.etag_ = std::string(findH3Header(h3_resp, "etag"));
                        out.last_modified_ = std::string(findH3Header(h3_resp, "last-modified"));
                        co_return out;
                    }
                    if (!use_get_probe && (status == 405U || status == 501U || status == 403U))
                    {
                        use_get_probe = true;
                        continue;
                    }
                    HttpProbeResult out;
                    populateProbeFromH3Headers(out, current_uri, parsed, h3_resp,
                                               config_.content_disposition_default_utf8_);
                    if (!use_get_probe && !out.total_length_.has_value() && status >= 200U &&
                        status < 300U)
                    {
                        use_get_probe = true;
                        continue;
                    }
                    co_return out;
                }
            }
#endif
#ifdef ARIA2_NEXT_HAVE_HTTP2
            bool handled_h2 = false;
            std::shared_ptr<Http2StreamHandle> h2_stream;
            Http2ResponseHeaders h2_resp;
            if (parsed.is_https_ && config_.enable_http2_)
            {
                const auto verb_str =
                    use_get_probe ? std::string_view("GET") : std::string_view("HEAD");
                const auto range =
                    use_get_probe
                        ? std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>>(
                              {0U, 0U})
                        : std::nullopt;
                const auto h2_hdrs = buildH2Headers(parsed, config_, *cookie_store_, range, {},
                                                    false, send_auth, ims_copy);
                for (int attempt = 0; attempt < 2; ++attempt)
                {
                    std::shared_ptr<Http2Session> h2_session;
                    bool from_pool = false;
                    if (attempt == 0 && pool_)
                    {
                        h2_session = pool_->takeH2(pool_key);
                        from_pool = static_cast<bool>(h2_session);
                    }
                    if (!h2_session && attempt == 0 && config_.keep_alive_ && pool_)
                    {
                        stream = pool_->take(pool_key);
                        if (stream.valid())
                        {
                            reused = true;
                            break;
                        }
                    }
                    if (!h2_session)
                    {
                        std::string alpn;
                        stream = co_await openTransportStream(*resolver_, *tls_context_, config_,
                                                              parsed, proxy, &alpn);
                        if (alpn != "h2")
                        {
                            break;
                        }
                        h2_session = Http2Session::create(std::move(stream));
                        stream = {};
                        if (pool_)
                        {
                            pool_->putH2(pool_key, h2_session);
                        }
                    }
                    try
                    {
                        h2_stream = h2_session->openStream(verb_str, "https", parsed.host_header_,
                                                           parsed.target_, h2_hdrs);
                        h2_resp = co_await awaitH2Headers(*h2_stream, config_.io_timeout_sec_);
                        if (from_pool && pool_)
                        {
                            pool_->reused_count_.fetch_add(1U, std::memory_order_relaxed);
                        }
                        handled_h2 = true;
                        break;
                    }
                    catch (...)
                    {
                        if (h2_stream)
                        {
                            h2_stream->close();
                            h2_stream.reset();
                        }
                        if (!from_pool)
                        {
                            throw;
                        }
                    }
                }
                if (handled_h2)
                {
                    for (const auto& [k, v] : h2_resp.headers_)
                    {
                        if (util::iequalsAscii(k, "set-cookie"))
                        {
                            cookie_store_->ingestSetCookie(v, parsed.host_, parsed.target_);
                        }
    #ifdef ARIA2_NEXT_HAVE_HTTP3
                        else if (util::iequalsAscii(k, "alt-svc") && pool_)
                        {
                            pool_->recordAltSvc(parsed, v);
                        }
    #endif
                    }
                    h2_stream->close();
                    h2_stream.reset();
                    const std::uint32_t status = h2_resp.status_code_;
                    if (isRedirectStatus(status))
                    {
                        const auto loc = findH2Header(h2_resp, "location");
                        if (!loc.empty())
                        {
                            current_uri = resolveRedirectUri(current_uri, loc);
                            continue;
                        }
                    }
                    if (status == 401U && !send_auth && hasCredentials(parsed, config_))
                    {
                        send_auth = true;
                        continue;
                    }
                    if (status == 304U)
                    {
                        HttpProbeResult out;
                        out.final_uri_ = current_uri;
                        out.status_code_ = 304U;
                        out.etag_ = std::string(findH2Header(h2_resp, "etag"));
                        out.last_modified_ = std::string(findH2Header(h2_resp, "last-modified"));
                        co_return out;
                    }
                    if (!use_get_probe && (status == 405U || status == 501U || status == 403U))
                    {
                        use_get_probe = true;
                        continue;
                    }
                    HttpProbeResult out;
                    populateProbeFromH2Headers(out, current_uri, parsed, h2_resp,
                                               config_.content_disposition_default_utf8_);
                    if (!use_get_probe && !out.total_length_.has_value() && status >= 200U &&
                        status < 300U)
                    {
                        use_get_probe = true;
                        continue;
                    }
                    co_return out;
                }
            }
#endif
            boost::beast::flat_buffer read_buf;
            std::optional<boost::beast::http::response_parser<boost::beast::http::empty_body>>
                parser;

            for (int attempt = 0; attempt < 2; ++attempt)
            {
                if (attempt == 0 && !stream.valid() && !reused && config_.keep_alive_ && pool_)
                {
                    stream = pool_->take(pool_key);
                    reused = stream.valid();
                }
                if (!stream.valid())
                {
                    reused = false;
                    stream = co_await openTransportStream(*resolver_, *tls_context_, config_,
                                                          parsed, proxy);
                }

                const auto verb =
                    use_get_probe ? boost::beast::http::verb::get : boost::beast::http::verb::head;
                const auto range =
                    use_get_probe
                        ? std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>>(
                              {0U, 0U})
                        : std::nullopt;

                auto req = buildRequest(verb, parsed, current_uri, config_, *cookie_store_, proxy,
                                        range, {}, false, send_auth, ims_copy);

                read_buf.consume(read_buf.size());
                parser.emplace();
                parser->skip(true);
                PrivateBeastStreamBridge bridge{stream};
                StreamDeadline deadline{stream, config_.io_timeout_sec_};
                std::exception_ptr err_ptr;
                bool retry_stale = false;
                try
                {
                    co_await boost::beast::http::async_write(bridge, req, boost::cobalt::use_op);
                    co_await boost::beast::http::async_read_header(bridge, read_buf, *parser,
                                                                   boost::cobalt::use_op);
                }
                catch (const boost::system::system_error& se)
                {
                    if (reused && !deadline.timedOut() && isStaleConnectionError(se.code()))
                    {
                        retry_stale = true;
                    }
                    else
                    {
                        err_ptr = deadline.timedOut() ? std::make_exception_ptr(std::runtime_error(
                                                            "HTTP probe timed out"))
                                                      : std::current_exception();
                    }
                }
                catch (...)
                {
                    err_ptr =
                        deadline.timedOut()
                            ? std::make_exception_ptr(std::runtime_error("HTTP probe timed out"))
                            : std::current_exception();
                }
                deadline.finish();
                if (retry_stale)
                {
                    stream.close();
                    stream = {};
                    continue;
                }
                if (err_ptr)
                    std::rethrow_exception(err_ptr);
                if (reused && pool_)
                {
                    pool_->reused_count_.fetch_add(1U, std::memory_order_relaxed);
                }
                break;
            }

            const auto& msg = parser->get();
            for (const auto& field : msg)
            {
                if (field.name() == boost::beast::http::field::set_cookie)
                {
                    cookie_store_->ingestSetCookie(field.value(), parsed.host_, parsed.target_);
                }
#ifdef ARIA2_NEXT_HAVE_HTTP3
                else if (field.name() == boost::beast::http::field::alt_svc && pool_)
                {
                    pool_->recordAltSvc(parsed, field.value());
                }
#endif
            }

            const std::uint32_t status = msg.result_int();
            if (isRedirectStatus(status))
            {
                const auto loc = msg[boost::beast::http::field::location];
                if (!loc.empty())
                {
                    current_uri = resolveRedirectUri(current_uri, loc);
                    stream.close();
                    continue;
                }
            }

            if (status == 401U && !send_auth && hasCredentials(parsed, config_))
            {
                stream.close();
                send_auth = true;
                continue;
            }

            const bool can_pool_head =
                (!use_get_probe && config_.keep_alive_ && parser->keep_alive() &&
                 !parser->need_eof() && read_buf.size() == 0U && pool_);
            auto finish_stream = [&]() noexcept
            {
                if (can_pool_head)
                    pool_->put(pool_key, std::move(stream));
                else
                    stream.close();
            };

            if (status == 304U)
            {
                HttpProbeResult out;
                out.final_uri_ = current_uri;
                out.status_code_ = 304U;
                out.etag_ = std::string(msg[boost::beast::http::field::etag]);
                out.last_modified_ = std::string(msg[boost::beast::http::field::last_modified]);
                finish_stream();
                co_return out;
            }

            if (!use_get_probe && (status == 405U || status == 501U || status == 403U))
            {
                stream.close();
                use_get_probe = true;
                continue;
            }

            HttpProbeResult out;
            populateProbeFromMessage(out, current_uri, parsed, msg,
                                     config_.content_disposition_default_utf8_);
            finish_stream();

            if (!use_get_probe && !out.total_length_.has_value() && status >= 200U && status < 300U)
            {
                use_get_probe = true;
                continue;
            }
            co_return out;
        }

        auto msg = [&]() NO_INLINE
        { return std::format("Too many HTTP redirects while probing '{}'", current_uri); }();
        throw std::runtime_error(msg);
    }

    auto HttpClient::asyncProbeOrOpen(std::string uri, std::string_view if_modified_since,
                                      std::optional<std::uint64_t> resume_offset)
        -> boost::cobalt::promise<HttpOpenProbeResult>
    {
        if (config_.use_head_)
        {
            HttpOpenProbeResult res;
            res.probe_ = co_await asyncProbe(std::move(uri), if_modified_since);
            co_return res;
        }

        std::string current_uri = std::move(uri);
        const std::string ims_copy(if_modified_since);
        bool want_range = resume_offset.has_value() && *resume_offset > 0U;
        bool send_auth = !config_.http_auth_challenge_;

        for (std::uint32_t hop = 0U; hop <= config_.max_redirects_; ++hop)
        {
            const auto parsed = parseHttpUri(current_uri);
            const auto proxy = selectProxy(config_, parsed);
            const auto pool_key = makePoolKey(parsed, proxy, config_);

            auto impl = std::make_unique<HttpRangeStream::Impl>();
            impl->io_timeout_sec_ = config_.io_timeout_sec_;
            impl->pool_ = pool_;
            impl->pool_key_ = pool_key;

            bool reused = false;
#ifdef ARIA2_NEXT_HAVE_HTTP3
            if (auto [h3_session, h3_reused] = co_await tryAcquireH3Session(
                    *resolver_, config_, pool_, pool_key, parsed, proxy);
                h3_session)
            {
                const auto range_opt =
                    want_range
                        ? std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>>(
                              {*resume_offset, std::nullopt})
                        : std::nullopt;
                const auto h3_hdrs = buildH2Headers(parsed, config_, *cookie_store_, range_opt, {},
                                                    !want_range, send_auth, ims_copy);
                std::shared_ptr<Http3StreamHandle> h3_stream;
                Http3ResponseHeaders h3_resp;
                bool ok_h3 = false;
                try
                {
                    h3_stream =
                        h3_session->openStream("GET", parsed.host_header_, parsed.target_, h3_hdrs);
                    h3_resp = co_await awaitH3Headers(*h3_stream, config_.io_timeout_sec_);
                    if (h3_reused && pool_)
                    {
                        pool_->reused_count_.fetch_add(1U, std::memory_order_relaxed);
                    }
                    ok_h3 = true;
                }
                catch (...)
                {
                    if (h3_stream)
                    {
                        h3_stream->close();
                    }
                    pool_->markAltSvcFailed(parsed);
                }
                if (ok_h3)
                {
                    for (const auto& [k, v] : h3_resp.headers_)
                    {
                        if (util::iequalsAscii(k, "set-cookie"))
                        {
                            cookie_store_->ingestSetCookie(v, parsed.host_, parsed.target_);
                        }
                        else if (util::iequalsAscii(k, "alt-svc") && pool_)
                        {
                            pool_->recordAltSvc(parsed, v);
                        }
                    }
                    const std::uint32_t status = h3_resp.status_code_;
                    if (isRedirectStatus(status))
                    {
                        const auto loc = findH3Header(h3_resp, "location");
                        if (!loc.empty())
                        {
                            h3_stream->close();
                            current_uri = resolveRedirectUri(current_uri, loc);
                            continue;
                        }
                    }
                    if (status == 401U && !send_auth && hasCredentials(parsed, config_))
                    {
                        h3_stream->close();
                        send_auth = true;
                        continue;
                    }
                    if (status == 416U && want_range)
                    {
                        h3_stream->close();
                        want_range = false;
                        continue;
                    }
                    HttpOpenProbeResult result;
                    if (status == 304U)
                    {
                        h3_stream->close();
                        result.probe_.final_uri_ = current_uri;
                        result.probe_.status_code_ = 304U;
                        result.probe_.etag_ = std::string(findH3Header(h3_resp, "etag"));
                        result.probe_.last_modified_ =
                            std::string(findH3Header(h3_resp, "last-modified"));
                        co_return result;
                    }
                    populateProbeFromH3Headers(result.probe_, current_uri, parsed, h3_resp,
                                               config_.content_disposition_default_utf8_);
                    if (status != 200U && status != 206U)
                    {
                        h3_stream->close();
                        co_return result;
                    }
                    if (status == 206U)
                    {
                        impl->range_total_ =
                            parseContentRangeTotal(findH3Header(h3_resp, "content-range"));
                        if (want_range)
                        {
                            impl->start_offset_ = *resume_offset;
                        }
                    }
                    impl->status_code_ = status;
                    impl->etag_ = result.probe_.etag_;
                    impl->last_modified_ = result.probe_.last_modified_;
                    if (const auto cl = util::parseInt64(findH3Header(h3_resp, "content-length"));
                        cl && *cl >= 0)
                    {
                        impl->content_length_ = static_cast<std::uint64_t>(*cl);
                    }
                    const auto ce_list =
                        parseContentEncodingList(joinH3Header(h3_resp, "content-encoding"));
                    if (!ce_list.empty())
                    {
                        impl->content_decoder_ = std::make_unique<ContentDecoder>(ce_list);
                    }
                    impl->h3_stream_ = std::move(h3_stream);
                    result.stream_.emplace(HttpRangeStream(std::move(impl)));
                    co_return result;
                }
            }
#endif
#ifdef ARIA2_NEXT_HAVE_HTTP2
            if (parsed.is_https_ && config_.enable_http2_)
            {
                const auto range_opt =
                    want_range
                        ? std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>>(
                              {*resume_offset, std::nullopt})
                        : std::nullopt;
                const auto h2_hdrs = buildH2Headers(parsed, config_, *cookie_store_, range_opt, {},
                                                    !want_range, send_auth, ims_copy);
                std::shared_ptr<Http2StreamHandle> h2_stream;
                Http2ResponseHeaders h2_resp;
                bool handled_h2 = false;
                for (int attempt = 0; attempt < 2; ++attempt)
                {
                    std::shared_ptr<Http2Session> h2_session;
                    bool from_pool = false;
                    if (attempt == 0 && pool_)
                    {
                        h2_session = pool_->takeH2(pool_key);
                        from_pool = static_cast<bool>(h2_session);
                    }
                    if (!h2_session && attempt == 0 && config_.keep_alive_ && pool_)
                    {
                        impl->stream_ = pool_->take(pool_key);
                        if (impl->stream_.valid())
                        {
                            reused = true;
                            break;
                        }
                    }
                    if (!h2_session)
                    {
                        std::string alpn;
                        impl->stream_ = co_await openTransportStream(*resolver_, *tls_context_,
                                                                     config_, parsed, proxy, &alpn);
                        if (alpn != "h2")
                        {
                            break;
                        }
                        h2_session = Http2Session::create(std::move(impl->stream_));
                        impl->stream_ = {};
                        if (pool_)
                        {
                            pool_->putH2(pool_key, h2_session);
                        }
                    }
                    try
                    {
                        h2_stream = h2_session->openStream("GET", "https", parsed.host_header_,
                                                           parsed.target_, h2_hdrs);
                        h2_resp = co_await awaitH2Headers(*h2_stream, config_.io_timeout_sec_);
                        if (from_pool && pool_)
                        {
                            pool_->reused_count_.fetch_add(1U, std::memory_order_relaxed);
                        }
                        handled_h2 = true;
                        break;
                    }
                    catch (...)
                    {
                        if (h2_stream)
                        {
                            h2_stream->close();
                            h2_stream.reset();
                        }
                        if (!from_pool)
                        {
                            throw;
                        }
                    }
                }
                if (handled_h2)
                {
                    for (const auto& [k, v] : h2_resp.headers_)
                    {
                        if (util::iequalsAscii(k, "set-cookie"))
                        {
                            cookie_store_->ingestSetCookie(v, parsed.host_, parsed.target_);
                        }
    #ifdef ARIA2_NEXT_HAVE_HTTP3
                        else if (util::iequalsAscii(k, "alt-svc") && pool_)
                        {
                            pool_->recordAltSvc(parsed, v);
                        }
    #endif
                    }
                    const std::uint32_t status = h2_resp.status_code_;
                    if (isRedirectStatus(status))
                    {
                        const auto loc = findH2Header(h2_resp, "location");
                        if (!loc.empty())
                        {
                            h2_stream->close();
                            current_uri = resolveRedirectUri(current_uri, loc);
                            continue;
                        }
                    }
                    if (status == 401U && !send_auth && hasCredentials(parsed, config_))
                    {
                        h2_stream->close();
                        send_auth = true;
                        continue;
                    }
                    if (status == 416U && want_range)
                    {
                        h2_stream->close();
                        want_range = false;
                        continue;
                    }
                    HttpOpenProbeResult result;
                    if (status == 304U)
                    {
                        h2_stream->close();
                        result.probe_.final_uri_ = current_uri;
                        result.probe_.status_code_ = 304U;
                        result.probe_.etag_ = std::string(findH2Header(h2_resp, "etag"));
                        result.probe_.last_modified_ =
                            std::string(findH2Header(h2_resp, "last-modified"));
                        co_return result;
                    }
                    populateProbeFromH2Headers(result.probe_, current_uri, parsed, h2_resp,
                                               config_.content_disposition_default_utf8_);
                    if (status != 200U && status != 206U)
                    {
                        h2_stream->close();
                        co_return result;
                    }
                    if (status == 206U)
                    {
                        impl->range_total_ =
                            parseContentRangeTotal(findH2Header(h2_resp, "content-range"));
                        if (want_range)
                        {
                            impl->start_offset_ = *resume_offset;
                        }
                    }
                    impl->status_code_ = status;
                    impl->etag_ = result.probe_.etag_;
                    impl->last_modified_ = result.probe_.last_modified_;
                    if (const auto cl = util::parseInt64(findH2Header(h2_resp, "content-length"));
                        cl && *cl >= 0)
                    {
                        impl->content_length_ = static_cast<std::uint64_t>(*cl);
                    }
                    const auto ce_list =
                        parseContentEncodingList(joinH2Header(h2_resp, "content-encoding"));
                    if (!ce_list.empty())
                    {
                        impl->content_decoder_ = std::make_unique<ContentDecoder>(ce_list);
                    }
                    impl->h2_stream_ = std::move(h2_stream);
                    result.stream_.emplace(HttpRangeStream(std::move(impl)));
                    co_return result;
                }
            }
#endif
            for (int attempt = 0; attempt < 2; ++attempt)
            {
                if (attempt == 0 && !impl->stream_.valid() && config_.keep_alive_ && pool_)
                {
                    impl->stream_ = pool_->take(pool_key);
                    reused = impl->stream_.valid();
                }
                if (!impl->stream_.valid())
                {
                    reused = false;
                    impl->stream_ = co_await openTransportStream(*resolver_, *tls_context_, config_,
                                                                 parsed, proxy);
                }

                const auto range_opt =
                    want_range
                        ? std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>>(
                              {*resume_offset, std::nullopt})
                        : std::nullopt;
                auto req = buildRequest(boost::beast::http::verb::get, parsed, current_uri, config_,
                                        *cookie_store_, proxy, range_opt, {}, !want_range,
                                        send_auth, ims_copy);

                impl->read_buf_.consume(impl->read_buf_.size());
                impl->parser_ = std::make_unique<
                    boost::beast::http::response_parser<boost::beast::http::buffer_body>>();
                impl->parser_->body_limit(boost::none);

                PrivateBeastStreamBridge bridge{impl->stream_};
                StreamDeadline deadline{impl->stream_, config_.io_timeout_sec_};
                std::exception_ptr err_ptr;
                bool retry_stale = false;
                try
                {
                    co_await boost::beast::http::async_write(bridge, req, boost::cobalt::use_op);
                    co_await boost::beast::http::async_read_header(
                        bridge, impl->read_buf_, *impl->parser_, boost::cobalt::use_op);
                }
                catch (const boost::system::system_error& se)
                {
                    if (reused && !deadline.timedOut() && isStaleConnectionError(se.code()))
                    {
                        retry_stale = true;
                    }
                    else
                    {
                        err_ptr = deadline.timedOut() ? std::make_exception_ptr(std::runtime_error(
                                                            "HTTP header read timed out"))
                                                      : std::current_exception();
                    }
                }
                catch (...)
                {
                    err_ptr = deadline.timedOut() ? std::make_exception_ptr(std::runtime_error(
                                                        "HTTP header read timed out"))
                                                  : std::current_exception();
                }
                deadline.finish();
                if (retry_stale)
                {
                    impl->stream_.close();
                    impl->stream_ = {};
                    continue;
                }
                if (err_ptr)
                    std::rethrow_exception(err_ptr);
                if (reused && pool_)
                {
                    pool_->reused_count_.fetch_add(1U, std::memory_order_relaxed);
                }
                break;
            }

            const auto& msg = impl->parser_->get();
            for (const auto& field : msg)
            {
                if (field.name() == boost::beast::http::field::set_cookie)
                {
                    cookie_store_->ingestSetCookie(field.value(), parsed.host_, parsed.target_);
                }
#ifdef ARIA2_NEXT_HAVE_HTTP3
                else if (field.name() == boost::beast::http::field::alt_svc && pool_)
                {
                    pool_->recordAltSvc(parsed, field.value());
                }
#endif
            }

            const std::uint32_t status = msg.result_int();
            if (isRedirectStatus(status))
            {
                const auto loc = msg[boost::beast::http::field::location];
                if (!loc.empty())
                {
                    current_uri = resolveRedirectUri(current_uri, loc);
                    impl->releaseStream();
                    continue;
                }
            }

            if (status == 401U && !send_auth && hasCredentials(parsed, config_))
            {
                impl->releaseStream();
                send_auth = true;
                continue;
            }

            if (status == 416U && want_range)
            {
                impl->releaseStream();
                want_range = false;
                continue;
            }

            HttpOpenProbeResult result;
            if (status == 304U)
            {
                result.probe_.final_uri_ = current_uri;
                result.probe_.status_code_ = 304U;
                result.probe_.etag_ = std::string(msg[boost::beast::http::field::etag]);
                result.probe_.last_modified_ =
                    std::string(msg[boost::beast::http::field::last_modified]);
                impl->releaseStream();
                co_return result;
            }

            populateProbeFromMessage(result.probe_, current_uri, parsed, msg,
                                     config_.content_disposition_default_utf8_);
            if (status != 200U && status != 206U)
            {
                impl->releaseStream();
                co_return result;
            }

            if (status == 206U)
            {
                impl->range_total_ =
                    parseContentRangeTotal(msg[boost::beast::http::field::content_range]);
                if (want_range)
                {
                    impl->start_offset_ = *resume_offset;
                }
            }
            impl->status_code_ = status;
            impl->etag_ = result.probe_.etag_;
            impl->last_modified_ = result.probe_.last_modified_;
            if (const auto cl = impl->parser_->content_length(); cl.has_value())
            {
                impl->content_length_ = *cl;
            }
            impl->keep_alive_eligible_ =
                config_.keep_alive_ && impl->parser_->keep_alive() && !impl->parser_->need_eof();

            const auto ce = joinContentEncoding(msg);
            const auto ce_list = parseContentEncodingList(ce);
            if (!ce_list.empty())
            {
                impl->content_decoder_ = std::make_unique<ContentDecoder>(ce_list);
            }

            if (hop == 0 && !parsed.is_ftp_ && proxy.kind_ == net::ProxyKind::none &&
                !impl->parser_->chunked() && !impl->parser_->need_eof() &&
                impl->content_length_.has_value() &&
                impl->parser_->content_length_remaining() == impl->content_length_ &&
                ce_list.empty() &&
                ((status == 200U && impl->start_offset_ == 0U) ||
                 (status == 206U && impl->range_total_.has_value() &&
                  *impl->range_total_ >= impl->start_offset_ &&
                  *impl->content_length_ == *impl->range_total_ - impl->start_offset_)))
            {
                impl->direct_remaining_ = impl->content_length_;
                result.stream_.emplace(HttpRangeStream(std::move(impl)));
                co_return result;
            }

            constexpr std::uint64_t bulk_read_size = 64ULL * 1024ULL;
            impl->read_buf_.reserve(static_cast<std::size_t>(
                std::min(bulk_read_size, impl->content_length_.value_or(bulk_read_size))));

            result.stream_.emplace(HttpRangeStream(std::move(impl)));
            co_return result;
        }

        auto msg = [&]() NO_INLINE
        { return std::format("Too many HTTP redirects while opening '{}'", current_uri); }();
        throw std::runtime_error(msg);
    }

    auto HttpClient::asyncOpenRange(std::string uri, std::uint64_t range_start,
                                    std::optional<std::uint64_t> range_end_inclusive,
                                    std::string_view if_range, bool allow_direct_read)
        -> boost::cobalt::promise<HttpRangeStream>
    {
        std::string current_uri = std::move(uri);
        const bool want_range = (range_start > 0U || range_end_inclusive.has_value());
        bool send_auth = !config_.http_auth_challenge_;

        for (std::uint32_t hop = 0U; hop <= config_.max_redirects_; ++hop)
        {
            const auto parsed = parseHttpUri(current_uri);
            const auto proxy = selectProxy(config_, parsed);
            const auto pool_key = makePoolKey(parsed, proxy, config_);
            auto impl = std::make_unique<HttpRangeStream::Impl>();
            impl->io_timeout_sec_ = config_.io_timeout_sec_;
            impl->pool_ = pool_;
            impl->pool_key_ = pool_key;

            bool reused = false;
#ifdef ARIA2_NEXT_HAVE_HTTP3
            if (auto [h3_session, h3_reused] = co_await tryAcquireH3Session(
                    *resolver_, config_, pool_, pool_key, parsed, proxy);
                h3_session)
            {
                const auto range_opt =
                    want_range
                        ? std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>>(
                              {range_start, range_end_inclusive})
                        : std::nullopt;
                const auto h3_hdrs = buildH2Headers(parsed, config_, *cookie_store_, range_opt,
                                                    if_range, !want_range, send_auth, {});
                std::shared_ptr<Http3StreamHandle> h3_stream;
                Http3ResponseHeaders h3_resp;
                bool ok_h3 = false;
                try
                {
                    h3_stream =
                        h3_session->openStream("GET", parsed.host_header_, parsed.target_, h3_hdrs);
                    h3_resp = co_await awaitH3Headers(*h3_stream, config_.io_timeout_sec_);
                    if (h3_reused && pool_)
                    {
                        pool_->reused_count_.fetch_add(1U, std::memory_order_relaxed);
                    }
                    ok_h3 = true;
                }
                catch (...)
                {
                    if (h3_stream)
                    {
                        h3_stream->close();
                    }
                    pool_->markAltSvcFailed(parsed);
                }
                if (ok_h3)
                {
                    for (const auto& [k, v] : h3_resp.headers_)
                    {
                        if (util::iequalsAscii(k, "set-cookie"))
                        {
                            cookie_store_->ingestSetCookie(v, parsed.host_, parsed.target_);
                        }
                        else if (util::iequalsAscii(k, "alt-svc") && pool_)
                        {
                            pool_->recordAltSvc(parsed, v);
                        }
                    }
                    const std::uint32_t status = h3_resp.status_code_;
                    if (isRedirectStatus(status))
                    {
                        const auto loc = findH3Header(h3_resp, "location");
                        if (!loc.empty())
                        {
                            h3_stream->close();
                            current_uri = resolveRedirectUri(current_uri, loc);
                            continue;
                        }
                    }
                    if (status == 401U && !send_auth && hasCredentials(parsed, config_))
                    {
                        h3_stream->close();
                        send_auth = true;
                        continue;
                    }
                    if (status != 200U && status != 206U)
                    {
                        h3_stream->close();
                        auto err = [&]() NO_INLINE
                        {
                            return std::format("HTTP error status {} for '{}'", status,
                                               current_uri);
                        }();
                        throw std::runtime_error(err);
                    }
                    const auto content_range = findH3Header(h3_resp, "content-range");
                    if (want_range && status == 206U)
                    {
                        const auto dash = content_range.find('-');
                        const auto slash = content_range.find('/');
                        if (!content_range.starts_with("bytes ") || dash == content_range.npos ||
                            slash == content_range.npos || dash < 6 || slash <= dash)
                        {
                            h3_stream->close();
                            throw std::runtime_error("Invalid HTTP Content-Range");
                        }
                        auto begin = util::parseInt64(content_range.substr(6, dash - 6));
                        auto end =
                            util::parseInt64(content_range.substr(dash + 1, slash - dash - 1));
                        if (!begin || !end || *begin < 0 || *end < *begin ||
                            static_cast<std::uint64_t>(*begin) != range_start ||
                            (range_end_inclusive &&
                             static_cast<std::uint64_t>(*end) != *range_end_inclusive))
                        {
                            h3_stream->close();
                            throw std::runtime_error(
                                "HTTP Content-Range does not match requested segment");
                        }
                    }
                    if (status == 206U)
                    {
                        impl->range_total_ = parseContentRangeTotal(content_range);
                    }
                    impl->status_code_ = status;
                    impl->etag_ = std::string(findH3Header(h3_resp, "etag"));
                    impl->last_modified_ = std::string(findH3Header(h3_resp, "last-modified"));
                    if (const auto cl = util::parseInt64(findH3Header(h3_resp, "content-length"));
                        cl && *cl >= 0)
                    {
                        impl->content_length_ = static_cast<std::uint64_t>(*cl);
                    }
                    impl->start_offset_ = (status == 206U) ? range_start : 0U;
                    const auto ce_list =
                        parseContentEncodingList(joinH3Header(h3_resp, "content-encoding"));
                    if (!ce_list.empty())
                    {
                        impl->content_decoder_ = std::make_unique<ContentDecoder>(ce_list);
                    }
                    impl->h3_stream_ = std::move(h3_stream);
                    co_return HttpRangeStream(std::move(impl));
                }
            }
#endif
#ifdef ARIA2_NEXT_HAVE_HTTP2
            if (parsed.is_https_ && config_.enable_http2_)
            {
                const auto range_opt =
                    want_range
                        ? std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>>(
                              {range_start, range_end_inclusive})
                        : std::nullopt;
                const auto h2_hdrs = buildH2Headers(parsed, config_, *cookie_store_, range_opt,
                                                    if_range, !want_range, send_auth, {});
                std::shared_ptr<Http2StreamHandle> h2_stream;
                Http2ResponseHeaders h2_resp;
                bool handled_h2 = false;
                for (int attempt = 0; attempt < 2; ++attempt)
                {
                    std::shared_ptr<Http2Session> h2_session;
                    bool from_pool = false;
                    if (attempt == 0 && pool_)
                    {
                        h2_session = pool_->takeH2(pool_key);
                        from_pool = static_cast<bool>(h2_session);
                    }
                    if (!h2_session && attempt == 0 && config_.keep_alive_ && pool_)
                    {
                        impl->stream_ = pool_->take(pool_key);
                        if (impl->stream_.valid())
                        {
                            reused = true;
                            break;
                        }
                    }
                    if (!h2_session)
                    {
                        std::string alpn;
                        impl->stream_ = co_await openTransportStream(*resolver_, *tls_context_,
                                                                     config_, parsed, proxy, &alpn);
                        if (alpn != "h2")
                        {
                            break;
                        }
                        h2_session = Http2Session::create(std::move(impl->stream_));
                        impl->stream_ = {};
                        if (pool_)
                        {
                            pool_->putH2(pool_key, h2_session);
                        }
                    }
                    try
                    {
                        h2_stream = h2_session->openStream("GET", "https", parsed.host_header_,
                                                           parsed.target_, h2_hdrs);
                        h2_resp = co_await awaitH2Headers(*h2_stream, config_.io_timeout_sec_);
                        if (from_pool && pool_)
                        {
                            pool_->reused_count_.fetch_add(1U, std::memory_order_relaxed);
                        }
                        handled_h2 = true;
                        break;
                    }
                    catch (...)
                    {
                        if (h2_stream)
                        {
                            h2_stream->close();
                            h2_stream.reset();
                        }
                        if (!from_pool)
                        {
                            throw;
                        }
                    }
                }
                if (handled_h2)
                {
                    for (const auto& [k, v] : h2_resp.headers_)
                    {
                        if (util::iequalsAscii(k, "set-cookie"))
                        {
                            cookie_store_->ingestSetCookie(v, parsed.host_, parsed.target_);
                        }
    #ifdef ARIA2_NEXT_HAVE_HTTP3
                        else if (util::iequalsAscii(k, "alt-svc") && pool_)
                        {
                            pool_->recordAltSvc(parsed, v);
                        }
    #endif
                    }
                    const std::uint32_t status = h2_resp.status_code_;
                    if (isRedirectStatus(status))
                    {
                        const auto loc = findH2Header(h2_resp, "location");
                        if (!loc.empty())
                        {
                            h2_stream->close();
                            current_uri = resolveRedirectUri(current_uri, loc);
                            continue;
                        }
                    }
                    if (status == 401U && !send_auth && hasCredentials(parsed, config_))
                    {
                        h2_stream->close();
                        send_auth = true;
                        continue;
                    }
                    if (status != 200U && status != 206U)
                    {
                        h2_stream->close();
                        auto err = [&]() NO_INLINE
                        {
                            return std::format("HTTP error status {} for '{}'", status,
                                               current_uri);
                        }();
                        throw std::runtime_error(err);
                    }
                    const auto content_range = findH2Header(h2_resp, "content-range");
                    if (want_range && status == 206U)
                    {
                        const auto dash = content_range.find('-');
                        const auto slash = content_range.find('/');
                        if (!content_range.starts_with("bytes ") || dash == content_range.npos ||
                            slash == content_range.npos || dash < 6 || slash <= dash)
                        {
                            h2_stream->close();
                            throw std::runtime_error("Invalid HTTP Content-Range");
                        }
                        auto begin = util::parseInt64(content_range.substr(6, dash - 6));
                        auto end =
                            util::parseInt64(content_range.substr(dash + 1, slash - dash - 1));
                        if (!begin || !end || *begin < 0 || *end < *begin ||
                            static_cast<std::uint64_t>(*begin) != range_start ||
                            (range_end_inclusive &&
                             static_cast<std::uint64_t>(*end) != *range_end_inclusive))
                        {
                            h2_stream->close();
                            throw std::runtime_error(
                                "HTTP Content-Range does not match requested segment");
                        }
                    }
                    if (status == 206U)
                    {
                        impl->range_total_ = parseContentRangeTotal(content_range);
                    }
                    impl->status_code_ = status;
                    impl->etag_ = std::string(findH2Header(h2_resp, "etag"));
                    impl->last_modified_ = std::string(findH2Header(h2_resp, "last-modified"));
                    if (const auto cl = util::parseInt64(findH2Header(h2_resp, "content-length"));
                        cl && *cl >= 0)
                    {
                        impl->content_length_ = static_cast<std::uint64_t>(*cl);
                    }
                    impl->start_offset_ = (status == 206U) ? range_start : 0U;
                    const auto ce_list =
                        parseContentEncodingList(joinH2Header(h2_resp, "content-encoding"));
                    if (!ce_list.empty())
                    {
                        impl->content_decoder_ = std::make_unique<ContentDecoder>(ce_list);
                    }
                    impl->h2_stream_ = std::move(h2_stream);
                    co_return HttpRangeStream(std::move(impl));
                }
            }
#endif
            for (int attempt = 0; attempt < 2; ++attempt)
            {
                if (attempt == 0 && !impl->stream_.valid() && config_.keep_alive_ && pool_)
                {
                    impl->stream_ = pool_->take(pool_key);
                    reused = impl->stream_.valid();
                }
                if (!impl->stream_.valid())
                {
                    reused = false;
                    impl->stream_ = co_await openTransportStream(*resolver_, *tls_context_, config_,
                                                                 parsed, proxy);
                }

                const auto range_opt =
                    want_range
                        ? std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>>(
                              {range_start, range_end_inclusive})
                        : std::nullopt;
                auto req = buildRequest(boost::beast::http::verb::get, parsed, current_uri, config_,
                                        *cookie_store_, proxy, range_opt, if_range, !want_range,
                                        send_auth);

                impl->read_buf_.consume(impl->read_buf_.size());
                PrivateBeastStreamBridge bridge{impl->stream_};
                impl->parser_ = std::make_unique<
                    boost::beast::http::response_parser<boost::beast::http::buffer_body>>();
                impl->parser_->body_limit(boost::none);
                {
                    StreamDeadline deadline{impl->stream_, config_.io_timeout_sec_};
                    std::exception_ptr err_ptr;
                    bool retry_stale = false;
                    try
                    {
                        co_await boost::beast::http::async_write(bridge, req,
                                                                 boost::cobalt::use_op);
                        co_await boost::beast::http::async_read_header(
                            bridge, impl->read_buf_, *impl->parser_, boost::cobalt::use_op);
                    }
                    catch (const boost::system::system_error& se)
                    {
                        if (reused && !deadline.timedOut() && isStaleConnectionError(se.code()))
                        {
                            retry_stale = true;
                        }
                        else
                        {
                            err_ptr = deadline.timedOut()
                                          ? std::make_exception_ptr(
                                                std::runtime_error("HTTP header read timed out"))
                                          : std::current_exception();
                        }
                    }
                    catch (...)
                    {
                        err_ptr = deadline.timedOut() ? std::make_exception_ptr(std::runtime_error(
                                                            "HTTP header read timed out"))
                                                      : std::current_exception();
                    }
                    deadline.finish();
                    if (retry_stale)
                    {
                        impl->stream_.close();
                        impl->stream_ = {};
                        continue;
                    }
                    if (err_ptr)
                        std::rethrow_exception(err_ptr);
                    if (reused && pool_)
                    {
                        pool_->reused_count_.fetch_add(1U, std::memory_order_relaxed);
                    }
                    break;
                }
            }

            const auto& msg = impl->parser_->get();
            for (const auto& field : msg)
            {
                if (field.name() == boost::beast::http::field::set_cookie)
                {
                    cookie_store_->ingestSetCookie(field.value(), parsed.host_, parsed.target_);
                }
#ifdef ARIA2_NEXT_HAVE_HTTP3
                else if (field.name() == boost::beast::http::field::alt_svc && pool_)
                {
                    pool_->recordAltSvc(parsed, field.value());
                }
#endif
            }

            const std::uint32_t status = msg.result_int();
            if (isRedirectStatus(status))
            {
                const auto loc = msg[boost::beast::http::field::location];
                if (!loc.empty())
                {
                    current_uri = resolveRedirectUri(current_uri, loc);
                    impl->stream_.close();
                    continue;
                }
            }

            if (status == 401U && !send_auth && hasCredentials(parsed, config_))
            {
                impl->stream_.close();
                send_auth = true;
                continue;
            }

            if (status != 200U && status != 206U)
            {
                impl->stream_.close();
                auto err = [&]() NO_INLINE
                { return std::format("HTTP error status {} for '{}'", status, current_uri); }();
                throw std::runtime_error(err);
            }

            if (want_range && status == 206U)
            {
                const auto header = std::string_view(msg[boost::beast::http::field::content_range]);
                const auto dash = header.find('-'), slash = header.find('/');
                if (!header.starts_with("bytes ") || dash == header.npos || slash == header.npos ||
                    dash < 6 || slash <= dash)
                    throw std::runtime_error("Invalid HTTP Content-Range");
                auto begin = util::parseInt64(header.substr(6, dash - 6));
                auto end = util::parseInt64(header.substr(dash + 1, slash - dash - 1));
                if (!begin || !end || *begin < 0 || *end < *begin ||
                    static_cast<std::uint64_t>(*begin) != range_start ||
                    (range_end_inclusive &&
                     static_cast<std::uint64_t>(*end) != *range_end_inclusive))
                    throw std::runtime_error("HTTP Content-Range does not match requested segment");
            }
            if (status == 206U)
                impl->range_total_ =
                    parseContentRangeTotal(msg[boost::beast::http::field::content_range]);
            impl->status_code_ = status;
            impl->etag_ = std::string(msg[boost::beast::http::field::etag]);
            impl->last_modified_ = std::string(msg[boost::beast::http::field::last_modified]);
            if (const auto cl = impl->parser_->content_length(); cl.has_value())
            {
                impl->content_length_ = *cl;
            }
            impl->start_offset_ = (status == 206U) ? range_start : 0U;
            impl->keep_alive_eligible_ =
                config_.keep_alive_ && impl->parser_->keep_alive() && !impl->parser_->need_eof();

            const auto ce = joinContentEncoding(msg);
            const auto ce_list = parseContentEncodingList(ce);
            if (!ce_list.empty())
            {
                impl->content_decoder_ = std::make_unique<ContentDecoder>(ce_list);
            }

            // Only a validated, unencoded 206 has an exact body boundary here.
            // Keep Beast in charge of redirects, chunk framing and all other responses.
            if (allow_direct_read && hop == 0 && !parsed.is_ftp_ &&
                proxy.kind_ == net::ProxyKind::none && status == 206U && range_end_inclusive &&
                *range_end_inclusive >= range_start && impl->content_length_ &&
                *impl->content_length_ == *range_end_inclusive - range_start + 1 &&
                !impl->parser_->chunked() && !impl->parser_->need_eof() &&
                impl->parser_->content_length_remaining() == impl->content_length_ &&
                ce_list.empty())
            {
                impl->direct_remaining_ = impl->content_length_;
                co_return HttpRangeStream(std::move(impl));
            }

            // Beast sizes reads from flat_buffer capacity. Short headers otherwise
            // leave the body on 512-byte reads. Match the 64 KiB read/gzip buffers.
            constexpr std::uint64_t bulk_read_size = 64ULL * 1024ULL;
            impl->read_buf_.reserve(static_cast<std::size_t>(
                std::min(bulk_read_size, impl->content_length_.value_or(bulk_read_size))));
            co_return HttpRangeStream(std::move(impl));
        }

        auto msg = [&]() NO_INLINE
        { return std::format("Too many HTTP redirects while opening '{}'", current_uri); }();
        throw std::runtime_error(msg);
    }
} // namespace aria2_next::protocol::http
