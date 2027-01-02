#include "protocol/http/HttpClient.hpp"
#include "net/AnyStream.hpp"
#include "net/ProxyTunnel.hpp"
#include "net/StreamFacade.hpp"
#include "net/TlsStream.hpp"
#include "protocol/http/ContentDecoder.hpp"
#include "protocol/http/ContentDisposition.hpp"
#ifdef ARIA2_NEXT_HAVE_HTTP2
    #include "protocol/http/Http2Pool.hpp"
    #include "protocol/http/Http2Session.hpp"
#endif
#ifdef ARIA2_NEXT_HAVE_HTTP3
    #include "protocol/http/AltSvcCache.hpp"
    #include "protocol/http/Http3Session.hpp"
#endif
#include "protocol/http/HttpAuth.hpp"
#include "protocol/http/PoolKey.hpp"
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
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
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
#include <boost/cobalt/result.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/scope/scope_exit.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>
#include <boost/url/parse.hpp>
#include <boost/url/url.hpp>
#include <boost/variant2/variant.hpp>

#include <proxy/proxy.h>

namespace aria2_next::protocol::http
{
#ifdef ARIA2_NEXT_HTTP2_CANCEL_TEST_HOOKS
    // Only the HTTP/2 test executable links this copy of the client.
    auto onH2CancelBoundary(std::string_view stage,
                            const std::shared_ptr<Http2StreamHandle>& stream) -> void;
#endif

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

        // Only copy request settings for a protected hop outside the credential scope.
        auto strippedRedirect(const HttpClientConfig& config, const ParsedHttpUri& parsed,
                              bool secure_start) -> std::unique_ptr<HttpClientConfig>
        {
            if (!config.replacement_)
                return {};
            if (parsed.is_ftp_ || !parsed.user_.empty() || !parsed.password_.empty() ||
                (secure_start && !parsed.is_https_))
                throw std::runtime_error("Unsafe replacement redirect");
            const auto origin = (parsed.is_https_ ? "https://" : "http://") +
                                util::toLowerAscii(parsed.host_header_);
            if (origin == config.replacement_->origin_)
                return {};
            if (!config.tls_options_.client_certificate_path_.empty())
                throw std::runtime_error("Cross-origin client certificate redirect");
            auto out = std::make_unique<HttpClientConfig>(config);
            out->custom_headers_.clear();
            out->http_user_.clear();
            out->http_passwd_.clear();
            out->referer_.clear();
            out->netrc_.reset();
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

#ifdef ARIA2_NEXT_HAVE_HTTP2
        auto checkHttpCancellation(const boost::asio::cancellation_state& cancellation) -> void
        {
            if (cancellation.cancelled() != boost::asio::cancellation_type::none)
            {
                throw boost::system::system_error(boost::asio::error::operation_aborted);
            }
        }
#endif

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

#ifdef ARIA2_NEXT_HAVE_HTTP2
            if (negotiated_alpn != nullptr)
            {
                checkHttpCancellation(co_await boost::asio::this_coro::cancellation_state);
            }
#endif
            auto* ssl_ctx = co_await tls_context.asyncGet();
#ifdef ARIA2_NEXT_HAVE_HTTP2
            // The context lookup can finish on the blocking pool after the request was cancelled.
            // Do not start an eager TLS handshake that would outlive its ALPN result storage.
            if (negotiated_alpn != nullptr)
            {
    #ifdef ARIA2_NEXT_HTTP2_CANCEL_TEST_HOOKS
                onH2CancelBoundary("beforeHandshake", {});
    #endif
                checkHttpCancellation(co_await boost::asio::this_coro::cancellation_state);
            }
#endif
            net::TlsHandshakeOptions hs_opts;
            hs_opts.sni_host_ = parsed.host_;
            hs_opts.verify_peer_ = cfg.check_certificate_;
            hs_opts.split_client_hello_size_ = cfg.tls_split_size_;
            hs_opts.split_mode_ = cfg.tls_split_mode_;
            hs_opts.input_buffer_size_ = 256U * 1024U;
            // Authentication identity cannot safely be represented by a password-free key.
            if (proxy.kind_ == net::ProxyKind::none ||
                (proxy.username_.empty() && proxy.password_.empty()))
            {
                auto& key = hs_opts.session_cache_key_;
                const auto host = util::toLowerAscii(parsed.host_);
                key = "http:" + std::to_string(host.size()) + ":" + host + ":" +
                      std::to_string(parsed.port_);
                if (proxy.kind_ != net::ProxyKind::none)
                {
                    key += "|" + std::to_string(static_cast<int>(proxy.kind_)) + "|" +
                           (proxy.use_connect_tunnel_ ? "1|" : "0|") +
                           std::to_string(proxy.host_.size()) + ":" + proxy.host_ + ":" +
                           std::to_string(proxy.port_);
                }
            }
#ifdef ARIA2_NEXT_HAVE_HTTP2
            if (cfg.enable_http2_ && negotiated_alpn != nullptr)
            {
                if (!hs_opts.session_cache_key_.empty())
                {
                    hs_opts.session_cache_key_.append("|h2");
                }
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
        auto prepareTcpTls(net::ClientTlsContext* tls) -> boost::cobalt::task<void>
        {
            static_cast<void>(co_await tls->asyncGet());
            if ((co_await boost::asio::this_coro::cancellation_state).cancelled() !=
                boost::asio::cancellation_type::none)
            {
                throw boost::system::system_error(boost::asio::error::operation_aborted);
            }
        }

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

    HttpPoolResources::HttpPoolResources()
    {
#ifdef ARIA2_NEXT_HAVE_HTTP3
        alt_svc_ = std::make_shared<AltSvcCache>();
#endif
#ifdef ARIA2_NEXT_HAVE_HTTP2
        h2_budget_ = makeHttp2Budget({});
#endif
    }

#ifdef ARIA2_NEXT_HAVE_HTTP2
    HttpPoolResources::HttpPoolResources(Http2Limits limits) : HttpPoolResources()
    {
        h2_budget_ = makeHttp2Budget(limits);
    }
#endif

    struct HttpConnectionPool
    {
            explicit HttpConnectionPool(std::shared_ptr<HttpPoolResources> shared)
                : shared_(shared ? std::move(shared) : std::make_shared<HttpPoolResources>())
            {
            }
            std::shared_ptr<HttpPoolResources> shared_;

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
            std::shared_ptr<Http2Pool> h2_ = std::make_shared<Http2Pool>(shared_->h2_budget_);
#endif
#ifdef ARIA2_NEXT_HAVE_HTTP3
            struct H3Entry
            {
                    PoolKey key_;
                    std::shared_ptr<Http3Session> session_;
                    std::uint64_t route_id_;
                    std::shared_ptr<net::Http3TlsContext> tls_;
            };
            std::vector<H3Entry> h3_sessions_;
#endif
            std::atomic<std::size_t> reused_count_{0U};

#ifdef ARIA2_NEXT_HAVE_HTTP3
            static auto makeOriginKey(const ParsedHttpUri& parsed) -> std::string
            {
                return util::toLowerAscii(parsed.host_) + ':' + std::to_string(parsed.port_);
            }

            auto takeH3(const PoolKey& key, std::uint64_t route_id, const net::Http3TlsContext* tls)
                -> std::shared_ptr<Http3Session>
            {
                // Sessions are confined to this executor. Retire stale routes without
                // interrupting streams which already have a response in progress.
                std::shared_ptr<Http3Session> result;
                std::erase_if(h3_sessions_,
                              [&](const H3Entry& e)
                              {
                                  if (!e.session_->isAlive())
                                      return true;
                                  if (e.key_ != key)
                                      return false;
                                  if (e.route_id_ != route_id || !e.tls_->current())
                                  {
                                      e.session_->retire();
                                      return true;
                                  }
                                  if (e.tls_.get() == tls && e.session_->canAcceptNewStream())
                                      result = e.session_;
                                  return false;
                              });
                return result;
            }

            void recordAltSvc(const ParsedHttpUri& parsed, std::string_view header) const
            {
                if (parsed.is_https_)
                    shared_->alt_svc_->record(makeOriginKey(parsed), parsed.port_, header);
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
                {
                    std::lock_guard lock(mutex_);
                    for (auto& e : entries_)
                        e.stream_.close();
                    entries_.clear();
                }
#ifdef ARIA2_NEXT_HAVE_HTTP2
                h2_->clear();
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
#endif
            }

            ~HttpConnectionPool() { clear(); }
    };

#ifdef ARIA2_NEXT_HAVE_HTTP2
    auto http2PoolStats(const HttpConnectionPool& pool) -> Http2PoolStats
    {
        return pool.h2_->stats();
    }
#endif

    auto createHttpConnectionPool(std::shared_ptr<HttpPoolResources> shared)
        -> std::shared_ptr<HttpConnectionPool>
    {
        return std::make_shared<HttpConnectionPool>(std::move(shared));
    }

    auto clearHttpConnectionPool(HttpConnectionPool& pool) -> void { pool.clear(); }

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

#endif

#if defined(ARIA2_NEXT_HAVE_HTTP2) || defined(ARIA2_NEXT_HAVE_HTTP3)
        auto buildH2OrH3Headers(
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

#endif

#ifdef ARIA2_NEXT_HAVE_HTTP2
        auto waitUntil(Http2Pool::Clock::time_point deadline) -> boost::cobalt::promise<void>
        {
            boost::asio::steady_timer timer(boost::cobalt::this_thread::get_executor(), deadline);
            static_cast<void>(
                co_await boost::cobalt::as_tuple(timer.async_wait(boost::cobalt::use_op)));
        }

        // Lazy tasks start only after the caller has installed its cancellation/continuation link.
        auto awaitH2Headers(Http2StreamHandle& stream, Http2Pool::Clock::time_point deadline)
            -> boost::cobalt::task<Http2ResponseHeaders>
        {
            if (deadline == Http2Pool::Clock::time_point::max())
                co_return co_await stream.asyncReadHeaders();
            auto outcome =
                co_await boost::cobalt::race(stream.asyncReadHeaders(), waitUntil(deadline));
            checkHttpCancellation(co_await boost::asio::this_coro::cancellation_state);
            if (outcome.index() == 1U)
                throw boost::system::system_error(boost::asio::error::timed_out);
            co_return std::move(boost::variant2::get<0>(outcome));
        }

        struct H2Response
        {
                std::shared_ptr<Http2StreamHandle> stream_;
                Http2ResponseHeaders headers_;
        };

        // All three request paths share admission, ALPN fallback and the single stale-session
        // retry.
        auto asyncH2Request(HttpConnectionPool& pool, const PoolKey& key,
                            net::DnsResolver& resolver, net::ClientTlsContext& tls,
                            const HttpClientConfig& cfg, const ParsedHttpUri& parsed,
                            const net::ProxyConfig& proxy, std::string_view method,
                            std::span<const std::pair<std::string, std::string>> headers,
                            net::AnyStream& transport, bool& reused)
            -> boost::cobalt::task<H2Response>
        {
            const auto cancellation = co_await boost::asio::this_coro::cancellation_state;
            auto deadline = Http2Pool::Clock::time_point::max();
            auto handle =
                co_await pool.h2_->asyncOpen(key, method, parsed.host_header_, parsed.target_,
                                             headers, cfg.io_timeout_sec_, deadline);
            checkHttpCancellation(cancellation);
            if (!handle && cfg.keep_alive_)
            {
                transport = pool.take(key);
                if (transport.valid())
                {
                    reused = true;
                    co_return H2Response{};
                }
            }

            for (;;)
            {
                const bool pooled = static_cast<bool>(handle);
                if (!pooled)
                {
                    std::string alpn;
                    checkHttpCancellation(cancellation);
                    auto connected = co_await boost::cobalt::as_result(
                        openTransportStream(resolver, tls, cfg, parsed, proxy, &alpn));
    #ifdef ARIA2_NEXT_HTTP2_CANCEL_TEST_HOOKS
                    if (connected)
                    {
                        onH2CancelBoundary("afterConnect", {});
                    }
    #endif
                    // A successful TLS completion can already be queued when cancellation wins.
                    if (cancellation.cancelled() != boost::asio::cancellation_type::none)
                    {
                        if (connected)
                        {
                            connected->close();
                        }
                        throw boost::system::system_error(boost::asio::error::operation_aborted);
                    }
                    transport = std::move(connected).value();
                    if (alpn != "h2")
                        co_return H2Response{};
                    auto session = Http2Session::create(std::move(transport));
                    transport = {};
                    try
                    {
                        handle = session->openStream(method, "https", parsed.host_header_,
                                                     parsed.target_, headers);
                        pool.h2_->put(key, session);
                    }
                    catch (...)
                    {
                        session->close();
                        throw;
                    }
                }
                try
                {
    #ifdef ARIA2_NEXT_HTTP2_CANCEL_TEST_HOOKS
                    onH2CancelBoundary("beforeWait", handle);
    #endif
                    checkHttpCancellation(cancellation);
                    if (cfg.io_timeout_sec_ && deadline == Http2Pool::Clock::time_point::max())
                        deadline =
                            Http2Pool::Clock::now() + std::chrono::seconds(cfg.io_timeout_sec_);
                    auto received =
                        co_await boost::cobalt::as_result(awaitH2Headers(*handle, deadline));
                    checkHttpCancellation(cancellation);
                    auto response = std::move(received).value();
                    if (pooled)
                        pool.reused_count_.fetch_add(1U, std::memory_order_relaxed);
                    pool.h2_->received(pooled);
                    co_return H2Response{std::move(handle), std::move(response)};
                }
                catch (const boost::system::system_error& ex)
                {
                    if (!pooled || ex.code() == boost::asio::error::operation_aborted ||
                        ex.code() == boost::asio::error::timed_out)
                        throw;
                }
                catch (...)
                {
                    if (!pooled)
                        throw;
                }
                handle.reset();
                checkHttpCancellation(cancellation);
                pool.h2_->retry();
            }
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

        struct H3Attempt
        {
                std::shared_ptr<Http3Session> session_;
                std::string origin_;
                AltSvcRoute route_{};
                std::shared_ptr<net::Http3TlsContext> tls_;
                bool reused_ = false;

                H3Attempt() = default;
                H3Attempt(H3Attempt&&) noexcept = default;
                H3Attempt(const H3Attempt&) = delete;
                auto operator=(const H3Attempt&) -> H3Attempt& = delete;
                auto operator=(H3Attempt&&) -> H3Attempt& = delete;
                ~H3Attempt()
                {
                    // A one-shot connection has no pool owner on early return or cancellation.
                    if (session_ && !tls_->cacheable_)
                        session_->retire();
                }

                bool valid(AltSvcCache& cache) const
                {
                    const auto current = cache.lookup(origin_);
                    return current && current->route_id_ == route_.route_id_ && tls_->current();
                }

                auto open(std::string_view method, const ParsedHttpUri& parsed,
                          std::span<const std::pair<std::string, std::string>> headers) const
                    -> std::shared_ptr<Http3StreamHandle>
                {
                    return session_->openStream(method, parsed.host_header_, parsed.target_,
                                                headers);
                }
                void failed(AltSvcCache& cache) const
                {
                    try
                    {
                        throw;
                    }
                    catch (const boost::system::system_error& ex)
                    {
                        if (ex.code() == boost::asio::error::operation_aborted)
                            throw;
                    }
                    catch (...)
                    {
                        // QUIC and response errors may also arrive as runtime_error.
                    }
                    cache.markFailed(origin_, route_);
                }
        };

        auto tryAcquireH3Session(net::DnsResolver& resolver, net::ClientTlsContext& factory,
                                 std::shared_ptr<net::Http3TlsContext>& validated,
                                 const HttpClientConfig& cfg,
                                 const std::shared_ptr<HttpConnectionPool>& pool,
                                 const PoolKey& pool_key, const ParsedHttpUri& parsed,
                                 const net::ProxyConfig& proxy) -> boost::cobalt::promise<H3Attempt>
        {
            if (!cfg.enable_http3_ || !parsed.is_https_ || proxy.kind_ != net::ProxyKind::none)
                co_return H3Attempt{};

            auto& cache = *pool->shared_->alt_svc_;
            H3Attempt attempt;
            attempt.origin_ = HttpConnectionPool::makeOriginKey(parsed);
            const auto route = cache.lookup(attempt.origin_);
            if (!route)
            {
                if (!pool->h3_sessions_.empty())
                    pool->takeH3(pool_key, 0, nullptr);
                co_return H3Attempt{};
            }
            attempt.route_ = *route;
            if (validated && validated->current())
            {
                if (auto session = pool->takeH3(pool_key, route->route_id_, validated.get()))
                {
                    attempt.session_ = std::move(session);
                    attempt.tls_ = validated;
                    attempt.reused_ = true;
                    co_return attempt;
                }
            }
            // Verify custom files on the first use by this download and each new handshake.
            // Configuration errors propagate without marking the origin as unreachable.
            auto options = cfg.tls_options_;
            options.check_certificate_ = cfg.check_certificate_;
            attempt.tls_ = co_await factory.asyncGetHttp3(std::move(options));
            if (!attempt.valid(cache))
                co_return H3Attempt{};
            if (attempt.tls_->cacheable_)
            {
                validated = attempt.tls_;
                if (auto session = pool->takeH3(pool_key, route->route_id_, validated.get()))
                {
                    attempt.session_ = std::move(session);
                    attempt.reused_ = true;
                    co_return attempt;
                }
            }
            try
            {
                const auto tcp_eps = co_await resolver.asyncResolve(parsed.host_, route->port_);
                if (tcp_eps.empty())
                {
                    cache.markFailed(attempt.origin_, *route);
                    co_return H3Attempt{};
                }
                if (!attempt.valid(cache))
                    co_return H3Attempt{};
                const boost::asio::ip::udp::endpoint udp_ep(tcp_eps.front().address(),
                                                            route->port_);
                const std::uint32_t hs_timeout =
                    cfg.connect_timeout_sec_ ? std::min(cfg.connect_timeout_sec_, 5U) : 5U;
                attempt.session_ =
                    co_await Http3Session::connect(boost::cobalt::this_thread::get_executor(),
                                                   udp_ep, parsed.host_, attempt.tls_, hs_timeout);
                if (!attempt.valid(cache))
                {
                    attempt.session_->close();
                    co_return H3Attempt{};
                }
                if (attempt.tls_->cacheable_)
                    pool->h3_sessions_.push_back(
                        {pool_key, attempt.session_, route->route_id_, attempt.tls_});
                co_return attempt;
            }
            catch (...)
            {
                if (attempt.session_)
                    attempt.session_->close();
                attempt.failed(cache);
                co_return H3Attempt{};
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
            bool bulk_chunked_ = false;

            auto prepareBody(bool plain_get) -> void
            {
                namespace bh = boost::beast::http;
                const auto& msg = parser_->get();
                constexpr int http11 = 11;
                if (plain_get && msg.result() == bh::status::ok && msg.version() == http11 &&
                    !content_decoder_ && parser_->chunked() &&
                    msg.count(bh::field::transfer_encoding) == 1U &&
                    util::iequalsAscii(msg.at(bh::field::transfer_encoding), "chunked") &&
                    !msg.contains(bh::field::content_range))
                {
                    bulk_chunked_ = true;
                    // Parse buffered frames together. Beast still checks all framing and trailers.
                    parser_->eager(true);
                    return;
                }

                // Beast sizes reads from flat_buffer capacity. Avoid 512-byte body reads.
                constexpr std::uint64_t bulk_read_size = 64ULL * 1024ULL;
                read_buf_.reserve(static_cast<std::size_t>(
                    std::min(bulk_read_size, content_length_.value_or(bulk_read_size))));
            }

            auto parseBufferedChunks(std::span<std::byte> out) -> std::size_t
            {
                namespace bh = boost::beast::http;
                auto& body = parser_->get().body();
                body.data = out.data();
                body.size = out.size();
                // The caller may commit or reuse its cache lane as soon as we return.
                const boost::scope::scope_exit detach([&body] { body.data = nullptr; });
                boost::system::error_code error;
                const auto used = parser_->put(read_buf_.data(), error);
                read_buf_.consume(used);
                const auto produced = out.size() - body.size;
                if (error && error != bh::error::need_more &&
                    (error != bh::error::need_buffer || produced == 0U))
                {
                    throw boost::system::system_error(error);
                }
                if (!error && used == 0U && !parser_->is_done())
                {
                    throw boost::system::system_error(bh::error::bad_chunk);
                }
                if (parser_->is_done())
                {
                    body_eof_ = read_buf_.size() == 0U;
                }
                return produced;
            }

            auto readChunked(std::span<std::byte> out) -> boost::cobalt::promise<std::size_t>;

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

            [[nodiscard]] bool needsTlsFinish() const noexcept
            {
                // Reaching the requested segment end does not prove HTTP EOF.
                if (!body_eof_ || !pool_key_.is_https_ || pool_returned_ ||
                    (keep_alive_eligible_ && pool_) || !stream_.valid() || readTimedOut() ||
                    read_buf_.size() != 0U)
                {
                    return false;
                }
                if (direct_remaining_)
                {
                    return *direct_remaining_ == 0U;
                }
                return parser_ && parser_->is_done() && !parser_->need_eof() &&
                       (!content_decoder_ ||
                        (content_decoder_->complete() && !content_decoder_->hasPendingOutput() &&
                         encoded_raw_offset_ >= encoded_raw_len_));
            }

            // Called only at a verified HTTP message boundary. Keep the synchronous
            // release path for interruption, parser errors and unfinished bodies.
            auto finishResponse() -> boost::cobalt::task<void>
            {
                if (!stream_.valid())
                {
                    co_return;
                }
                if (timeout_state_)
                {
                    timeout_state_->stop();
                }
                static_cast<void>(co_await boost::cobalt::as_result(stream_.asyncFinishTls()));
                releaseStream();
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

    auto HttpRangeStream::isIdentityHttp2Body() const noexcept -> bool
    {
#ifdef ARIA2_NEXT_HAVE_HTTP2
        return impl_ && impl_->h2_stream_ && !impl_->content_decoder_ &&
               impl_->content_length_.has_value() &&
               (impl_->status_code_ == static_cast<unsigned>(boost::beast::http::status::ok) ||
                isPartialContent());
#else
        return false;
#endif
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

    auto HttpRangeStream::Impl::readChunked(std::span<std::byte> out)
        -> boost::cobalt::promise<std::size_t>
    {
        namespace bh = boost::beast::http;
        while (!parser_->is_done())
        {
            if (read_buf_.size() != 0U)
            {
                const auto produced = parseBufferedChunks(out);
                // Return available payload before waiting for another frame or a trailer.
                if (produced != 0U || parser_->is_done())
                {
                    co_return produced;
                }
            }

            // A fragmented size line or trailer must be retained and extended.
            constexpr std::size_t chunk_read_size = 64UZ * 1024U;
            if (read_buf_.size() >= chunk_read_size)
            {
                throw boost::system::system_error(bh::error::buffer_overflow);
            }
            const auto space = read_buf_.prepare(chunk_read_size - read_buf_.size());
            const std::span dest(static_cast<std::byte*>(space.data()), space.size());
            touchReadDeadline();
            std::size_t got = 0U;
            try
            {
                got = co_await stream_.readSome(dest);
            }
            catch (const boost::system::system_error& err)
            {
                if (readTimedOut())
                {
                    throw std::runtime_error("HTTP read timed out");
                }
                if (err.code() != boost::asio::error::eof)
                {
                    throw;
                }
            }
            if (got == 0U)
            {
                boost::system::error_code error;
                parser_->put_eof(error);
                throw boost::system::system_error(
                    error ? error : bh::make_error_code(bh::error::partial_message));
            }
            if (got > dest.size())
            {
                throw boost::system::system_error(bh::error::buffer_overflow);
            }
            read_buf_.commit(got);
        }
        co_return 0U;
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

        if (impl_->bulk_chunked_)
        {
            co_return co_await impl_->readChunked(out);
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

    auto HttpRangeStream::asyncFinishClean() -> boost::cobalt::task<void>
    {
        if (!impl_ || !impl_->needsTlsFinish() || !!(co_await boost::cobalt::this_coro::cancelled))
        {
            co_return;
        }
        co_await impl_->finishResponse();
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
          config_(std::move(config)), pool_(pool ? std::move(pool) : createHttpConnectionPool())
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

    namespace
    {
        auto finishProbe(HttpConnectionPool* pool, net::AnyStream& stream, const PoolKey& key,
                         bool can_pool_head, bool finish_tls) -> boost::cobalt::task<void>
        {
            if (can_pool_head)
            {
                pool->put(key, std::move(stream));
                co_return;
            }
            if (finish_tls && !(co_await boost::cobalt::this_coro::cancelled))
            {
                static_cast<void>(co_await boost::cobalt::as_result(stream.asyncFinishTls()));
            }
            stream.close();
        }
    } // namespace

    auto HttpClient::asyncProbe(std::string uri, std::string_view if_modified_since)
        -> boost::cobalt::promise<HttpProbeResult>
    {
        const bool secure_start =
            config_.replacement_ && util::iequalsAscii(uri.substr(0, 6), "https:");
        std::string current_uri = std::move(uri);
        const std::string ims_copy(if_modified_since);
        bool use_get_probe = !config_.use_head_;
        bool send_auth = !config_.http_auth_challenge_;

        for (std::uint32_t hop = 0U; hop <= config_.max_redirects_; ++hop)
        {
            const auto parsed = parseHttpUri(current_uri);
            const auto anonymous = strippedRedirect(config_, parsed, secure_start);
            const auto& request_config = anonymous ? *anonymous : config_;
            const auto proxy = selectProxy(config_, parsed);
            auto pool_key = makePoolKey(parsed, proxy, config_);

            net::AnyStream stream;
            bool reused = false;
#ifdef ARIA2_NEXT_HAVE_HTTP3
            if (auto h3 = co_await tryAcquireH3Session(*resolver_, *tls_context_, h3_tls_, config_,
                                                       pool_, pool_key, parsed, proxy);
                h3.session_ && h3.valid(*pool_->shared_->alt_svc_))
            {
                const auto verb_str =
                    use_get_probe ? std::string_view("GET") : std::string_view("HEAD");
                const auto range =
                    use_get_probe
                        ? std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>>(
                              {0U, 0U})
                        : std::nullopt;
                const auto h3_hdrs = buildH2OrH3Headers(parsed, request_config, *cookie_store_,
                                                        range, {}, false, send_auth, ims_copy);
                std::shared_ptr<Http3StreamHandle> h3_stream;
                Http3ResponseHeaders h3_resp;
                bool ok_h3 = false;
                try
                {
                    h3_stream = h3.open(verb_str, parsed, h3_hdrs);
                    h3_resp = co_await awaitH3Headers(*h3_stream, config_.io_timeout_sec_);
                    if (h3.reused_)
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
                    h3.failed(*pool_->shared_->alt_svc_);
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
                    if (status == 401U && !send_auth && hasCredentials(parsed, request_config))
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
            if (parsed.is_https_)
            {
                if (tls_context_->generation() == 0U)
                {
                    co_await prepareTcpTls(tls_context_);
                }
                pool_key.tls_generation_ = tls_context_->generation();
            }
#ifdef ARIA2_NEXT_HAVE_HTTP2
            if (parsed.is_https_ && config_.enable_http2_)
            {
                const auto verb_str =
                    use_get_probe ? std::string_view("GET") : std::string_view("HEAD");
                const auto range =
                    use_get_probe
                        ? std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>>(
                              {0U, 0U})
                        : std::nullopt;
                const auto h2_hdrs = buildH2OrH3Headers(parsed, request_config, *cookie_store_,
                                                        range, {}, false, send_auth, ims_copy);
                auto [h2_stream, h2_resp] =
                    co_await asyncH2Request(*pool_, pool_key, *resolver_, *tls_context_, config_,
                                            parsed, proxy, verb_str, h2_hdrs, stream, reused);
                if (h2_stream)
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
                    if (status == 401U && !send_auth && hasCredentials(parsed, request_config))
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

                auto req = buildRequest(verb, parsed, current_uri, request_config, *cookie_store_,
                                        proxy, range, {}, false, send_auth, ims_copy);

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

            if (status == 401U && !send_auth && hasCredentials(parsed, request_config))
            {
                stream.close();
                send_auth = true;
                continue;
            }

            const bool can_pool_head =
                (!use_get_probe && config_.keep_alive_ && parser->keep_alive() &&
                 !parser->need_eof() && read_buf.size() == 0U && pool_);
            const bool finish_tls = parsed.is_https_ && parser->is_done() && read_buf.size() == 0U;

            if (status == 304U)
            {
                HttpProbeResult out;
                out.final_uri_ = current_uri;
                out.status_code_ = 304U;
                out.etag_ = std::string(msg[boost::beast::http::field::etag]);
                out.last_modified_ = std::string(msg[boost::beast::http::field::last_modified]);
                co_await finishProbe(pool_.get(), stream, pool_key, can_pool_head, finish_tls);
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
            co_await finishProbe(pool_.get(), stream, pool_key, can_pool_head, finish_tls);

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

        const bool secure_start =
            config_.replacement_ && util::iequalsAscii(uri.substr(0, 6), "https:");
        std::string current_uri = std::move(uri);
        const std::string ims_copy(if_modified_since);
        bool want_range = resume_offset.has_value() && *resume_offset > 0U;
        bool send_auth = !config_.http_auth_challenge_;

        for (std::uint32_t hop = 0U; hop <= config_.max_redirects_; ++hop)
        {
            const auto parsed = parseHttpUri(current_uri);
            const auto anonymous = strippedRedirect(config_, parsed, secure_start);
            const auto& request_config = anonymous ? *anonymous : config_;
            const auto proxy = selectProxy(config_, parsed);
            auto pool_key = makePoolKey(parsed, proxy, config_);

            auto impl = std::make_unique<HttpRangeStream::Impl>();
            impl->io_timeout_sec_ = config_.io_timeout_sec_;
            impl->pool_ = pool_;

            bool reused = false;
#ifdef ARIA2_NEXT_HAVE_HTTP3
            if (auto h3 = co_await tryAcquireH3Session(*resolver_, *tls_context_, h3_tls_, config_,
                                                       pool_, pool_key, parsed, proxy);
                h3.session_ && h3.valid(*pool_->shared_->alt_svc_))
            {
                const auto range_opt =
                    want_range
                        ? std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>>(
                              {*resume_offset, std::nullopt})
                        : std::nullopt;
                const auto h3_hdrs =
                    buildH2OrH3Headers(parsed, request_config, *cookie_store_, range_opt, {},
                                       !want_range, send_auth, ims_copy);
                std::shared_ptr<Http3StreamHandle> h3_stream;
                Http3ResponseHeaders h3_resp;
                bool ok_h3 = false;
                try
                {
                    h3_stream = h3.open("GET", parsed, h3_hdrs);
                    h3_resp = co_await awaitH3Headers(*h3_stream, config_.io_timeout_sec_);
                    if (h3.reused_)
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
                    h3.failed(*pool_->shared_->alt_svc_);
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
                    if (status == 401U && !send_auth && hasCredentials(parsed, request_config))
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
            if (parsed.is_https_)
            {
                if (tls_context_->generation() == 0U)
                {
                    co_await prepareTcpTls(tls_context_);
                }
                pool_key.tls_generation_ = tls_context_->generation();
            }
            impl->pool_key_ = pool_key;
#ifdef ARIA2_NEXT_HAVE_HTTP2
            if (parsed.is_https_ && config_.enable_http2_)
            {
                const auto range_opt =
                    want_range
                        ? std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>>(
                              {*resume_offset, std::nullopt})
                        : std::nullopt;
                const auto h2_hdrs =
                    buildH2OrH3Headers(parsed, request_config, *cookie_store_, range_opt, {},
                                       !want_range, send_auth, ims_copy);
                auto [h2_stream, h2_resp] =
                    co_await asyncH2Request(*pool_, pool_key, *resolver_, *tls_context_, config_,
                                            parsed, proxy, "GET", h2_hdrs, impl->stream_, reused);
                if (h2_stream)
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
                    if (status == 401U && !send_auth && hasCredentials(parsed, request_config))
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
                auto req = buildRequest(boost::beast::http::verb::get, parsed, current_uri,
                                        request_config, *cookie_store_, proxy, range_opt, {},
                                        !want_range, send_auth, ims_copy);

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

            if (status == 401U && !send_auth && hasCredentials(parsed, request_config))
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

            impl->prepareBody(!want_range && hop == 0U && !parsed.is_ftp_ &&
                              proxy.kind_ == net::ProxyKind::none);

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
        const auto* policy = config_.replacement_.get();
        const ReplacementPolicy::Validator* expected = nullptr;
        if (policy && !policy->validators_.empty())
        {
            for (const auto& entry : policy->validators_)
                if (uri == entry.uri_)
                {
                    expected = &entry;
                    break;
                }
            if (!expected)
                throw std::runtime_error("Unvalidated replacement source");
            const auto& tag = expected->etag_;
            if_range = tag.size() >= 2 && tag.front() == '"' && tag.back() == '"'
                           ? std::string_view(tag)
                           : std::string_view{};
        }
        const bool secure_start =
            config_.replacement_ && util::iequalsAscii(uri.substr(0, 6), "https:");
        std::string current_uri = std::move(uri);
        const bool want_range =
            (range_start > 0U || range_end_inclusive.has_value() || (policy && policy->total_));
        bool send_auth = !config_.http_auth_challenge_;

        for (std::uint32_t hop = 0U; hop <= config_.max_redirects_; ++hop)
        {
            const auto parsed = parseHttpUri(current_uri);
            const auto anonymous = strippedRedirect(config_, parsed, secure_start);
            const auto& request_config = anonymous ? *anonymous : config_;
            const auto proxy = selectProxy(config_, parsed);
            auto pool_key = makePoolKey(parsed, proxy, config_);
            auto impl = std::make_unique<HttpRangeStream::Impl>();
            impl->io_timeout_sec_ = config_.io_timeout_sec_;
            impl->pool_ = pool_;
            auto checkReplacement = [&](std::string_view type, bool encoded)
            {
                const auto media = util::toLowerAscii(util::trim(type.substr(0, type.find(';'))));
                if (encoded || media == "text/html" || media == "application/xhtml+xml" ||
                    (policy->total_ &&
                     (impl->status_code_ != 206 || impl->range_total_ != policy->total_)) ||
                    (!if_range.empty() && impl->etag_ != if_range) ||
                    (expected &&
                     (expected->etag_ != impl->etag_ ||
                      (if_range.empty() && expected->modified_ != impl->last_modified_))) ||
                    (impl->status_code_ == 206 && range_end_inclusive && impl->content_length_ &&
                     *impl->content_length_ != *range_end_inclusive - range_start + 1))
                    throw std::runtime_error("Replacement response changed or is incompatible");
            };

            bool reused = false;
#ifdef ARIA2_NEXT_HAVE_HTTP3
            if (auto h3 = co_await tryAcquireH3Session(*resolver_, *tls_context_, h3_tls_, config_,
                                                       pool_, pool_key, parsed, proxy);
                h3.session_ && h3.valid(*pool_->shared_->alt_svc_))
            {
                const auto range_opt =
                    want_range
                        ? std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>>(
                              {range_start, range_end_inclusive})
                        : std::nullopt;
                const auto h3_hdrs =
                    buildH2OrH3Headers(parsed, request_config, *cookie_store_, range_opt, if_range,
                                       !want_range, send_auth, {});
                std::shared_ptr<Http3StreamHandle> h3_stream;
                Http3ResponseHeaders h3_resp;
                bool ok_h3 = false;
                try
                {
                    h3_stream = h3.open("GET", parsed, h3_hdrs);
                    h3_resp = co_await awaitH3Headers(*h3_stream, config_.io_timeout_sec_);
                    if (h3.reused_)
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
                    h3.failed(*pool_->shared_->alt_svc_);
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
                    if (status == 401U && !send_auth && hasCredentials(parsed, request_config))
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
                    if (policy)
                        checkReplacement(findH3Header(h3_resp, "content-type"), !ce_list.empty());
                    if (!ce_list.empty())
                    {
                        impl->content_decoder_ = std::make_unique<ContentDecoder>(ce_list);
                    }
                    impl->h3_stream_ = std::move(h3_stream);
                    co_return HttpRangeStream(std::move(impl));
                }
            }
#endif
            if (parsed.is_https_)
            {
                if (tls_context_->generation() == 0U)
                {
                    co_await prepareTcpTls(tls_context_);
                }
                pool_key.tls_generation_ = tls_context_->generation();
            }
            impl->pool_key_ = pool_key;
#ifdef ARIA2_NEXT_HAVE_HTTP2
            if (parsed.is_https_ && config_.enable_http2_)
            {
                const auto range_opt =
                    want_range
                        ? std::optional<std::pair<std::uint64_t, std::optional<std::uint64_t>>>(
                              {range_start, range_end_inclusive})
                        : std::nullopt;
                const auto h2_hdrs =
                    buildH2OrH3Headers(parsed, request_config, *cookie_store_, range_opt, if_range,
                                       !want_range, send_auth, {});
                auto [h2_stream, h2_resp] =
                    co_await asyncH2Request(*pool_, pool_key, *resolver_, *tls_context_, config_,
                                            parsed, proxy, "GET", h2_hdrs, impl->stream_, reused);
                if (h2_stream)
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
                    if (status == 401U && !send_auth && hasCredentials(parsed, request_config))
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
                    if (policy)
                        checkReplacement(findH2Header(h2_resp, "content-type"), !ce_list.empty());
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
                auto req = buildRequest(boost::beast::http::verb::get, parsed, current_uri,
                                        request_config, *cookie_store_, proxy, range_opt, if_range,
                                        !want_range, send_auth);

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

            if (status == 401U && !send_auth && hasCredentials(parsed, request_config))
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
            if (policy)
                checkReplacement(msg[boost::beast::http::field::content_type], !ce_list.empty());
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

            impl->prepareBody(!want_range && hop == 0U && !parsed.is_ftp_ &&
                              proxy.kind_ == net::ProxyKind::none);
            co_return HttpRangeStream(std::move(impl));
        }

        auto msg = [&]() NO_INLINE
        { return std::format("Too many HTTP redirects while opening '{}'", current_uri); }();
        throw std::runtime_error(msg);
    }
} // namespace aria2_next::protocol::http
