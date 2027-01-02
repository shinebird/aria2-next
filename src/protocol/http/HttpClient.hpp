#pragma once

#include "net/AnyStream.hpp"
#include "net/CoroIoBridge.hpp"
#include "net/DnsResolver.hpp"
#include "net/HandshakeSplit.hpp"
#include "net/ProxyTunnel.hpp"
#include "net/TlsContextFactory.hpp"
#include "protocol/http/CookieStore.hpp"
#include "util/Netrc.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/system/error_code.hpp>

namespace aria2_next::protocol::http
{
    // One bounded SOAP request. Caller must distinguish UPnP faults (500) from success.
    [[nodiscard]] auto postSoap(net::AnyStream& stream, std::string_view authority,
                                std::string_view target, std::string_view action, std::string body)
        -> boost::cobalt::promise<std::pair<unsigned, std::string>>;

    // One GET on an already connected stream. No redirects, cookies or credentials.
    // Keep the stream and both strings alive until completion. Non-200 returns nullopt.
    [[nodiscard]] auto getSmallBody(net::AnyStream& stream, std::string_view authority,
                                    std::string_view target, std::string_view proxy_auth = {})
        -> boost::cobalt::promise<std::optional<std::string>>;

    // A single identity GET. On success all of out is filled and the result
    // says whether this connection may serve another request. Discard both
    // the connection and the unverified bytes on any error.
    [[nodiscard]] auto
    getExactRange(net::AnyStream& stream, std::string_view authority, std::string_view target,
                  std::uint64_t size, std::uint64_t first, std::span<std::byte> out,
                  std::string_view proxy_auth = {}, std::string_view authorization = {})
        -> boost::cobalt::promise<bool>;

    // Plain identity GET without Range header (used by BEP 17 httpseeds query endpoints).
    [[nodiscard]] auto getExactBytes(net::AnyStream& stream, std::string_view authority,
                                     std::string_view target, std::span<std::byte> out,
                                     std::string_view proxy_auth = {},
                                     std::string_view authorization = {})
        -> boost::cobalt::promise<bool>;

    struct ReplacementPolicy
    {
            std::string origin_;
            std::optional<std::uint64_t> total_;
            struct Validator
            {
                    std::string uri_, etag_, modified_;
            };
            std::vector<Validator> validators_;
    };

    struct HttpClientConfig
    {
            std::shared_ptr<const ReplacementPolicy> replacement_;
            std::string user_agent_ = "aria2-next/0.1.0";
            std::string referer_;
            std::vector<std::pair<std::string, std::string>> custom_headers_;
            std::string http_user_;
            std::string http_passwd_;
            std::shared_ptr<const util::NetrcStore> netrc_;
            bool accept_gzip_ = false;
            bool http_no_cache_ = false;
            bool http_auth_challenge_ = false;
            bool use_head_ = true;
            bool keep_alive_ = true;
            bool enable_http2_ = true;
            bool enable_http3_ = true;
            bool content_disposition_default_utf8_ = false;
            bool check_certificate_ = true;
            net::TlsContextOptions tls_options_;
            std::string tls_policy_key_;
            std::size_t tls_split_size_ = 0U;
            net::TlsSplitMode tls_split_mode_ = net::TlsSplitMode::record;
            net::ProxyConfig http_proxy_;
            std::optional<net::ProxyConfig> ftp_get_proxy_;
            net::ProxyConfig https_proxy_;
            std::string no_proxy_;
            std::uint32_t max_redirects_ = 10U;
            std::uint32_t connect_timeout_sec_ = 60U;
            std::uint32_t io_timeout_sec_ = 60U;
            std::size_t socket_recv_buffer_size_ = 0U;
    };

    struct HttpProbeResult
    {
            std::string final_uri_;
            std::uint32_t status_code_ = 0U;
            std::optional<std::uint64_t> total_length_;
            bool accept_ranges_ = false;
            std::string etag_;
            std::string last_modified_;
            std::string suggested_filename_;
            std::string content_encoding_;
            std::string content_type_;
    };

    class HttpRangeStream
    {
        public:
            HttpRangeStream() noexcept;
            ~HttpRangeStream();

            HttpRangeStream(HttpRangeStream&&) noexcept;
            auto operator=(HttpRangeStream&&) noexcept -> HttpRangeStream&;

            HttpRangeStream(const HttpRangeStream&) = delete;
            auto operator=(const HttpRangeStream&) -> HttpRangeStream& = delete;

            [[nodiscard]] auto statusCode() const noexcept -> std::uint32_t;
            [[nodiscard]] auto isPartialContent() const noexcept -> bool;
            [[nodiscard]] auto contentLength() const noexcept -> std::optional<std::uint64_t>;
            [[nodiscard]] auto rangeTotal() const noexcept -> std::optional<std::uint64_t>;
            [[nodiscard]] auto etag() const noexcept -> std::string_view;
            [[nodiscard]] auto lastModified() const noexcept -> std::string_view;

            [[nodiscard]] auto isIdentityHttp2Body() const noexcept -> bool;
            [[nodiscard]] auto usesDirectRead() const noexcept -> bool;
            [[nodiscard]] auto startOffset() const noexcept -> std::uint64_t;
            [[nodiscard]] auto clampDirectRead(std::size_t max_bytes) const noexcept -> std::size_t;
            auto startDirectRead(std::span<std::byte> out, net::IoCompletionHandler handler)
                -> void;
            auto finishDirectRead(boost::system::error_code ec, std::size_t got,
                                  std::size_t requested) -> std::size_t;

            // Returns 0 on clean EOF.
            [[nodiscard]] auto asyncReadChunk(std::span<std::byte> out)
                -> boost::cobalt::promise<std::size_t>;

            [[nodiscard]] auto asyncFinishClean() -> boost::cobalt::task<void>;
            auto close() noexcept -> void;

        private:
            friend class HttpClient;
            struct Impl;
            std::unique_ptr<Impl> impl_;
            explicit HttpRangeStream(std::unique_ptr<Impl> impl) noexcept;
    };

    struct HttpOpenProbeResult
    {
            HttpProbeResult probe_;
            std::optional<HttpRangeStream> stream_;
    };

    struct HttpConnectionPool;

#ifdef ARIA2_NEXT_HAVE_HTTP2
    struct Http2Limits
    {
            std::size_t max_idle_ = 64;
            std::size_t per_origin_ = 16;
            std::chrono::milliseconds ttl_{60000};
    };
    struct Http2PoolStats
    {
            std::size_t created_{}, active_streams_{}, idle_{}, peak_idle_{}, waiting_{};
            std::size_t expired_{}, overflow_{}, drained_{}, disconnected_{};
            std::size_t fresh_{}, reused_{}, retries_{};
    };
    struct Http2IdleBudget;
    [[nodiscard]] auto http2PoolStats(const HttpConnectionPool& pool) -> Http2PoolStats;
#endif

    class AltSvcCache;
    struct HttpPoolResources
    {
            HttpPoolResources();
#ifdef ARIA2_NEXT_HAVE_HTTP2
            explicit HttpPoolResources(Http2Limits limits);
            std::shared_ptr<Http2IdleBudget> h2_budget_;
#endif
#ifdef ARIA2_NEXT_HAVE_HTTP3
            std::shared_ptr<AltSvcCache> alt_svc_;
#endif
    };

    [[nodiscard]] auto createHttpConnectionPool(std::shared_ptr<HttpPoolResources> shared = {})
        -> std::shared_ptr<HttpConnectionPool>;
    auto clearHttpConnectionPool(HttpConnectionPool& pool) -> void;

    class HttpClient
    {
        public:
            HttpClient(net::DnsResolver& resolver, net::ClientTlsContext& tls_context,
                       CookieStore& cookie_store, HttpClientConfig config,
                       std::shared_ptr<HttpConnectionPool> pool = nullptr);

            [[nodiscard]] auto isDirectHttp(std::string_view uri) const -> bool;
            [[nodiscard]] auto usesFtpGetProxy(std::string_view host) const -> bool;
            [[nodiscard]] auto reusedConnectionCount() const noexcept -> std::size_t;

            [[nodiscard]] auto asyncProbe(std::string uri, std::string_view if_modified_since = {})
                -> boost::cobalt::promise<HttpProbeResult>;

            // When use_head_ is false, sends a single GET (with Range: bytes=<resume_offset>- if
            // given) and returns the already-open stream alongside parsed probe headers.
            [[nodiscard]] auto
            asyncProbeOrOpen(std::string uri, std::string_view if_modified_since = {},
                             std::optional<std::uint64_t> resume_offset = std::nullopt)
                -> boost::cobalt::promise<HttpOpenProbeResult>;

            [[nodiscard]] auto asyncOpenRange(std::string uri, std::uint64_t range_start,
                                              std::optional<std::uint64_t> range_end_inclusive,
                                              std::string_view if_range = {},
                                              bool allow_direct_read = false)
                -> boost::cobalt::promise<HttpRangeStream>;

        private:
            net::DnsResolver* resolver_ = nullptr;
            net::ClientTlsContext* tls_context_ = nullptr;
            CookieStore* cookie_store_ = nullptr;
            HttpClientConfig config_;
#ifdef ARIA2_NEXT_HAVE_HTTP3
            std::shared_ptr<net::Http3TlsContext> h3_tls_;
#endif
            std::shared_ptr<HttpConnectionPool> pool_;
    };
} // namespace aria2_next::protocol::http
