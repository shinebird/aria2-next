#include "protocol/http/HttpClient.hpp"
#include "net/AnyStream.hpp"
#include "net/ProxyTunnel.hpp"
#include "net/StreamFacade.hpp"
#include "net/TlsStream.hpp"
#include "protocol/http/ContentDecoder.hpp"
#include "protocol/http/ContentDisposition.hpp"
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
#include <unordered_set>
#include <utility>
#include <vector>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/async_result.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/steady_timer.hpp>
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
                                      const net::ProxyConfig& proxy)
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
            co_return co_await net::upgradeToTlsStream(std::move(tcp_sock), *ssl_ctx, hs_opts);
        }

        auto openTransportStream(net::DnsResolver& resolver, net::ClientTlsContext& tls_context,
                                 const HttpClientConfig& cfg, const ParsedHttpUri& parsed,
                                 const net::ProxyConfig& proxy)
            -> boost::cobalt::promise<net::AnyStream>
        {
            if (cfg.connect_timeout_sec_ == 0U)
            {
                co_return co_await openTransportStreamInner(resolver, tls_context, cfg, parsed,
                                                            proxy);
            }
            auto outcome = co_await boost::cobalt::race(
                openTransportStreamInner(resolver, tls_context, cfg, parsed, proxy),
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
            std::atomic<std::size_t> reused_count_{0U};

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
            }

            ~HttpConnectionPool() { clear(); }
    };

    auto createHttpConnectionPool() -> std::shared_ptr<HttpConnectionPool>
    {
        return std::make_shared<HttpConnectionPool>();
    }

    auto clearHttpConnectionPool(HttpConnectionPool& pool) -> void { pool.clear(); }

    namespace
    {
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
        if (!impl_ || !impl_->parser_ || out.empty())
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
            boost::beast::flat_buffer read_buf;
            std::optional<boost::beast::http::response_parser<boost::beast::http::empty_body>>
                parser;

            for (int attempt = 0; attempt < 2; ++attempt)
            {
                if (attempt == 0 && config_.keep_alive_ && pool_)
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
            for (int attempt = 0; attempt < 2; ++attempt)
            {
                if (attempt == 0 && config_.keep_alive_ && pool_)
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
            for (int attempt = 0; attempt < 2; ++attempt)
            {
                if (attempt == 0 && config_.keep_alive_ && pool_)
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
