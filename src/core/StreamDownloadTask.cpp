#include "core/StreamDownloadTask.hpp"
#include "checksum/DigestEngine.hpp"
#include "core/BlockingPool.hpp"
#include "core/DownloadSourceValidator.hpp"
#include "core/ExitCode.hpp"
#include "core/RateLimiter.hpp"
#include "net/DnsResolver.hpp"
#include "net/HandshakeSplit.hpp"
#include "net/ProxyTunnel.hpp"
#include "net/TlsContextFactory.hpp"
#include "option/PrefId.hpp"
#include "protocol/ftp/FtpClient.hpp"
#include "protocol/ftp/FtpReply.hpp"
#include "protocol/http/ContentDecoder.hpp"
#include "protocol/http/CookieStore.hpp"
#include "protocol/http/HttpClient.hpp"
#include "protocol/sftp/SftpClient.hpp"
#include "segment/ByteRangeSet.hpp"
#include "segment/HttpSegmentGate.hpp"
#include "segment/RangeSourceFacade.hpp"
#include "segment/SegmentScheduler.hpp"
#include "segment/SegmentWorker.hpp"
#include "storage/DiskAdaptor.hpp"
#include "storage/LegacyAria2ControlReader.hpp"
#include "storage/ResumeDatabase.hpp"
#include "storage/SingleFileDiskAdaptor.hpp"
#include "storage/WriteDiskCache.hpp"
#include "util/AsyncFile.hpp"
#include "util/Compiler.hpp"
#include "util/Log.hpp"
#include "util/StringUtil.hpp"
#include "util/TimeParse.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <format>
#include <limits>
#include <memory>
#include <memory_resource>
#include <optional>
#include <random>
#include <set>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/cobalt/gather.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/this_coro.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/url/parse.hpp>

#include <proxy/proxy.h>

#ifdef _WIN32
    #include <windows.h>
#endif

namespace aria2_next::core
{
    namespace
    {
        enum class UriProtocol : std::uint8_t
        {
            http = 0,
            https = 1,
            ftp = 2,
            ftps = 3,
            sftp = 4,
        };

        struct UriRoute
        {
                UriProtocol protocol_;
                bool use_http_;
        };

        auto selectUriRoute(std::string_view uri, const protocol::http::HttpClient& http)
            -> UriRoute
        {
            const auto parsed = boost::urls::parse_uri(uri);
            if (!parsed)
            {
                throw std::invalid_argument(std::format("Invalid URI: '{}'", uri));
            }
            const auto scheme = util::toLowerAscii(parsed->scheme());
            if (scheme == "http")
            {
                return {UriProtocol::http, true};
            }
            if (scheme == "https")
            {
                return {UriProtocol::https, true};
            }
            if (scheme == "ftp")
            {
                // The probe and each selected mirror can have different proxy exclusions.
                return {UriProtocol::ftp, http.usesFtpGetProxy(parsed->host_address())};
            }
            if (scheme == "ftps" || scheme == "ftpes")
            {
                return {UriProtocol::ftps, false};
            }
            if (scheme == "sftp")
            {
                return {UriProtocol::sftp, false};
            }
            throw std::invalid_argument(std::format("Unsupported URI scheme: '{}'", scheme));
        }

        auto protocolName(UriProtocol proto) noexcept -> std::string_view
        {
            switch (proto)
            {
            case UriProtocol::http:
                return "http";
            case UriProtocol::https:
                return "https";
            case UriProtocol::ftp:
                return "ftp";
            case UriProtocol::ftps:
                return "ftps";
            case UriProtocol::sftp:
                return "sftp";
            }
            return "http";
        }

        auto toFsPath(std::string_view utf8_path) -> std::filesystem::path
        {
            const std::u8string_view u8(
                reinterpret_cast<const char8_t*>(utf8_path.data()),
                utf8_path.size()); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
            return std::filesystem::path(u8);
        }

        auto fromFsPath(const std::filesystem::path& path) -> std::string
        {
            const auto u8 = path.u8string();
            return {reinterpret_cast<const char*>(u8.data()),
                    u8.size()}; // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
        }

        auto parseCustomHeaders(std::string_view multiline)
            -> std::vector<std::pair<std::string, std::string>>
        {
            std::vector<std::pair<std::string, std::string>> out;
            std::size_t pos = 0U;
            while (pos < multiline.size())
            {
                const auto nl = multiline.find('\n', pos);
                const auto line =
                    util::trim(nl == std::string_view::npos ? multiline.substr(pos)
                                                            : multiline.substr(pos, nl - pos));
                pos = nl == std::string_view::npos ? multiline.size() : nl + 1U;
                const auto colon = line.find(':');
                if (colon != std::string_view::npos && colon > 0U)
                {
                    out.emplace_back(std::string(util::trim(line.substr(0U, colon))),
                                     std::string(util::trim(line.substr(colon + 1U))));
                }
            }
            return out;
        }

        auto resolveOutputPath(const option::OptionStore& opts, std::string_view suggested_filename,
                               bool will_resume) -> std::filesystem::path
        {
            using option::PrefId;

            std::filesystem::path dir_path = toFsPath(opts.getView(PrefId::dir));
            if (dir_path.empty())
            {
                dir_path = std::filesystem::current_path();
            }

            std::filesystem::path target;
            if (const auto out_opt = opts.getView(PrefId::out); !out_opt.empty())
            {
                const auto out_path = toFsPath(out_opt);
                target = out_path.is_absolute() ? out_path : (dir_path / out_path);
            }
            else
            {
                target = dir_path / toFsPath(suggested_filename);
            }

            if (will_resume || opts.getBool(PrefId::allow_overwrite) ||
                !std::filesystem::exists(target))
            {
                return target;
            }

            if (!opts.getBool(PrefId::auto_file_renaming))
            {
                throw std::runtime_error(
                    std::format("File already exists: '{}'", fromFsPath(target)));
            }

            for (std::uint32_t idx = 1U; idx <= 9999U; ++idx)
            {
                const std::string suffixed = fromFsPath(target) + "." + std::to_string(idx);
                auto candidate = toFsPath(suffixed);
                if (!std::filesystem::exists(candidate))
                {
                    return candidate;
                }
            }
            throw std::runtime_error("Auto file renaming exceeded 9999 attempts");
        }

        struct UnifiedProbeResult
        {
                std::string content_type_;
                UriProtocol protocol_ = UriProtocol::http;
                std::string final_uri_;
                std::optional<std::uint64_t> total_length_;
                bool accept_ranges_ = false;
                bool is_compressed_transfer_ = false;
                std::string etag_;
                std::string last_modified_;
                std::optional<std::chrono::system_clock::time_point> remote_mtime_;
                std::string suggested_filename_;
                ExitCode error_exit_code_ = ExitCode::finished;
                std::string error_message_;
        };

        class MultiProtocolRangeSource
        {
            public:
                MultiProtocolRangeSource(
                    protocol::http::HttpClient& http_client, protocol::ftp::FtpClient& ftp_client,
                    protocol::sftp::SftpClient& sftp_client, std::vector<std::string> uris,
                    std::size_t initial_uri_idx, std::string if_range,
                    segment::UriSelector& selector, DownloadRuntime* runtime,
                    std::optional<std::uint64_t> expected_length, bool* direct_read = nullptr,
                    std::optional<protocol::http::HttpRangeStream>* preopened_stream = nullptr)
                    : http_client_(&http_client), ftp_client_(&ftp_client),
                      sftp_client_(&sftp_client), uris_(std::move(uris)), uri_idx_(initial_uri_idx),
                      if_range_(std::move(if_range)), selector_(&selector), runtime_(runtime),
                      expected_length_(expected_length), direct_read_(direct_read),
                      preopened_stream_(preopened_stream)
                {
                }

                auto openRange(std::uint64_t start, std::optional<std::uint64_t> end_inclusive)
                    -> boost::cobalt::promise<bool>
                {
                    selected_ = selector_->pick(uri_idx_);
                    uri_idx_ = *selected_ + 1;
                    bytes_ = 0;
                    stream_end_offset_ = start;
                    failed_ = false;
                    started_ = std::chrono::steady_clock::now();
                    const auto& uri = uris_.at(*selected_);
                    if (runtime_)
                    {
                        auto srv = std::make_shared<ActiveServer>();
                        srv->uri_ = uris_.front();
                        srv->current_uri_ = uri;
                        srv->started_ = started_;
                        std::lock_guard lock(runtime_->metadata_mutex_);
                        runtime_->servers_.push_back(srv);
                        active_server_ = std::move(srv);
                    }
                    try
                    {
                        const auto [proto, use_http] = selectUriRoute(uri, *http_client_);

                        if (use_http)
                        {
                            active_bucket_ = (proto == UriProtocol::ftp) ? ProtocolBucket::ftp
                                                                         : ProtocolBucket::http;
                            if (*selected_ == 0 && preopened_stream_ &&
                                preopened_stream_->has_value())
                            {
                                auto pre = std::move(**preopened_stream_);
                                preopened_stream_->reset();
                                if (pre.startOffset() == start &&
                                    (!expected_length_ || !pre.rangeTotal() ||
                                     *expected_length_ == *pre.rangeTotal()))
                                {
                                    if (direct_read_)
                                        *direct_read_ = pre.usesDirectRead();
                                    const bool partial = pre.isPartialContent();
                                    active_stream_.emplace<protocol::http::HttpRangeStream>(
                                        std::move(pre));
                                    co_return partial;
                                }
                                pre.close();
                            }
                            auto stream = co_await http_client_->asyncOpenRange(
                                uri, start, end_inclusive,
                                (*selected_ == 0 &&
                                 (proto == UriProtocol::http || proto == UriProtocol::https))
                                    ? if_range_
                                    : std::string_view{},
                                direct_read_ != nullptr);
                            if (expected_length_ && stream.rangeTotal() &&
                                expected_length_ != stream.rangeTotal())
                                throw std::runtime_error("Mirror size changed");
                            const bool partial = stream.isPartialContent();
                            if (end_inclusive &&
                                (!partial ||
                                 (*selected_ == 0 && !if_range_.empty() && !stream.etag().empty() &&
                                  stream.etag() != if_range_)))
                                throw std::runtime_error(
                                    "Mirror returned incompatible range or validator");
                            if (direct_read_)
                                *direct_read_ = stream.usesDirectRead();
                            active_stream_.emplace<protocol::http::HttpRangeStream>(
                                std::move(stream));
                            co_return partial;
                        }

                        if (*selected_ != 0 && expected_length_ && !verified_.contains(*selected_))
                        {
                            std::optional<std::uint64_t> size;
                            if (proto == UriProtocol::sftp)
                                size = (co_await sftp_client_->asyncProbe(uri)).total_length_;
                            else
                                size = (co_await ftp_client_->asyncProbe(uri, {false, false}))
                                           .total_length_;
                            if (size != expected_length_)
                                throw std::runtime_error(
                                    "Mirror size does not match primary source");
                            verified_.insert(*selected_);
                        }
                        if (proto == UriProtocol::ftp || proto == UriProtocol::ftps)
                        {
                            active_bucket_ = ProtocolBucket::ftp;
                            auto stream =
                                co_await ftp_client_->asyncOpenRange(uri, start, end_inclusive);
                            const bool partial = stream.isPartialContent();
                            active_stream_.emplace<protocol::ftp::FtpRangeStream>(
                                std::move(stream));
                            co_return partial || (start == 0U);
                        }

                        active_bucket_ = ProtocolBucket::ftp;
                        auto stream =
                            co_await sftp_client_->asyncOpenRange(uri, start, end_inclusive);
                        active_stream_.emplace<protocol::sftp::SftpRangeStream>(std::move(stream));
                        co_return true;
                    }
                    catch (...)
                    {
                        failed_ = !(runtime_ && (*runtime_->stopping_ ||
                                                 (runtime_->stop_ && runtime_->stop_->load())));
                        close();
                        throw;
                    }
                }

                [[nodiscard]] auto clampDirectRead(std::size_t max_bytes) const noexcept
                    -> std::size_t
                {
                    if (const auto* hs =
                            std::get_if<protocol::http::HttpRangeStream>(&active_stream_))
                    {
                        return hs->clampDirectRead(max_bytes);
                    }
                    return 0U;
                }

                auto startDirectRead(std::span<std::byte> out, net::IoCompletionHandler handler)
                    -> void
                {
                    std::get<protocol::http::HttpRangeStream>(active_stream_)
                        .startDirectRead(out, std::move(handler));
                }

                auto finishDirectRead(boost::system::error_code ec, std::size_t got,
                                      std::size_t requested) -> std::size_t
                {
                    try
                    {
                        const auto n = std::get<protocol::http::HttpRangeStream>(active_stream_)
                                           .finishDirectRead(ec, got, requested);
                        bytes_ += n;
                        if (active_server_ && n)
                            active_server_->bytes_.fetch_add(n, std::memory_order_relaxed);
                        if (runtime_)
                            runtime_->received_ += n;
                        return n;
                    }
                    catch (...)
                    {
                        failed_ = !(runtime_ && (*runtime_->stopping_ ||
                                                 (runtime_->stop_ && runtime_->stop_->load())));
                        throw;
                    }
                }

                auto readChunk(std::span<std::byte> out) -> boost::cobalt::promise<std::size_t>
                {
                    try
                    {
                        if (auto* hs =
                                std::get_if<protocol::http::HttpRangeStream>(&active_stream_))
                        {
                            auto n = co_await hs->asyncReadChunk(out);
                            bytes_ += n;
                            if (active_server_ && n)
                                active_server_->bytes_.fetch_add(n, std::memory_order_relaxed);
                            if (runtime_)
                                runtime_->received_ += n;
                            co_return n;
                        }
                        if (auto* fs = std::get_if<protocol::ftp::FtpRangeStream>(&active_stream_))
                        {
                            auto n = co_await fs->asyncReadChunk(out);
                            bytes_ += n;
                            stream_end_offset_ += n;
                            if (active_server_ && n)
                                active_server_->bytes_.fetch_add(n, std::memory_order_relaxed);
                            if (runtime_)
                                runtime_->received_ += n;
                            co_return n;
                        }
                        if (auto* ss =
                                std::get_if<protocol::sftp::SftpRangeStream>(&active_stream_))
                        {
                            auto n = co_await ss->asyncReadChunk(out);
                            bytes_ += n;
                            stream_end_offset_ += n;
                            if (active_server_ && n)
                                active_server_->bytes_.fetch_add(n, std::memory_order_relaxed);
                            if (runtime_)
                                runtime_->received_ += n;
                            co_return n;
                        }
                    }
                    catch (...)
                    {
                        failed_ = !(runtime_ && (*runtime_->stopping_ ||
                                                 (runtime_->stop_ && runtime_->stop_->load())));
                        throw;
                    }
                    co_return 0U;
                }

                auto finishClean() -> boost::cobalt::promise<void>
                {
                    if (auto* http_stream =
                            std::get_if<protocol::http::HttpRangeStream>(&active_stream_))
                    {
                        co_await http_stream->asyncFinishClean();
                        co_return;
                    }
                    if (auto* fs = std::get_if<protocol::ftp::FtpRangeStream>(&active_stream_))
                    {
                        try
                        {
                            if (expected_length_.has_value() &&
                                stream_end_offset_ >= *expected_length_)
                            {
                                std::array<std::byte, 64> drain{};
                                if ((co_await fs->asyncReadChunk(drain)) == 0U)
                                {
                                    co_return;
                                }
                            }
                            co_await fs->asyncFinishOrAbort();
                        }
                        catch (...)
                        {
                            fs->close();
                        }
                    }
                    else if (auto* ss =
                                 std::get_if<protocol::sftp::SftpRangeStream>(&active_stream_))
                    {
                        try
                        {
                            co_await ss->asyncFinish();
                        }
                        catch (...)
                        {
                            ss->close();
                        }
                    }
                }

                auto close() noexcept -> void
                {
                    if (active_server_)
                    {
                        if (runtime_)
                        {
                            std::lock_guard lock(runtime_->metadata_mutex_);
                            std::erase(runtime_->servers_, active_server_);
                        }
                        active_server_.reset();
                    }
                    if (selected_)
                    {
                        selector_->release(*selected_, bytes_,
                                           std::chrono::steady_clock::now() - started_, failed_);
                        selected_.reset();
                    }
                    if (auto* hs = std::get_if<protocol::http::HttpRangeStream>(&active_stream_))
                    {
                        hs->close();
                    }
                    else if (auto* fs = std::get_if<protocol::ftp::FtpRangeStream>(&active_stream_))
                    {
                        fs->close();
                    }
                    else if (auto* ss =
                                 std::get_if<protocol::sftp::SftpRangeStream>(&active_stream_))
                    {
                        ss->close();
                    }
                    active_stream_.emplace<std::monostate>();
                }

                [[nodiscard]] auto protocolBucket() const noexcept -> ProtocolBucket
                {
                    return active_bucket_;
                }

            private:
                protocol::http::HttpClient* http_client_ = nullptr;
                protocol::ftp::FtpClient* ftp_client_ = nullptr;
                protocol::sftp::SftpClient* sftp_client_ = nullptr;
                std::vector<std::string> uris_;
                std::size_t uri_idx_ = 0U;
                std::string if_range_;
                segment::UriSelector* selector_;
                DownloadRuntime* runtime_;
                std::optional<std::uint64_t> expected_length_;
                bool* direct_read_;
                std::optional<protocol::http::HttpRangeStream>* preopened_stream_;
                std::set<std::size_t> verified_;
                std::optional<std::size_t> selected_;
                std::shared_ptr<ActiveServer> active_server_;
                std::chrono::steady_clock::time_point started_;
                std::uint64_t bytes_ = 0;
                std::uint64_t stream_end_offset_ = 0U;
                bool failed_ = false;
                ProtocolBucket active_bucket_ = ProtocolBucket::http;
                std::variant<std::monostate, protocol::http::HttpRangeStream,
                             protocol::ftp::FtpRangeStream, protocol::sftp::SftpRangeStream>
                    active_stream_;
        };
    } // namespace

    auto generateGid() -> std::string
    {
        static constexpr std::string_view hex = "0123456789abcdef";
        std::random_device rd;
        std::mt19937_64 gen(rd());
        std::uniform_int_distribution<std::uint64_t> dist;
        const std::uint64_t val = dist(gen);
        std::string out(16U, '0');
        for (std::size_t i = 0U; i < 16U; ++i)
        {
            out[15U - i] = hex[(val >> (i * 4U)) & 0xFU];
        }
        return out;
    }

    StreamDownloadTask::StreamDownloadTask(std::vector<std::string> uris,
                                           const option::OptionStore& options,
                                           BlockingPool& blocking_pool,
                                           storage::ResumeDatabase& resume_db,
                                           RateLimiter& rate_limiter, std::atomic<bool>& stop_flag,
                                           DownloadRuntime* runtime)
        : runtime_(runtime), uris_(std::move(uris)), options_(&options),
          blocking_pool_(&blocking_pool), resume_db_(&resume_db), rate_limiter_(&rate_limiter),
          stop_flag_(&stop_flag)
    {
    }

    auto StreamDownloadTask::asyncRun(std::allocator_arg_t, std::pmr::polymorphic_allocator<>)
        -> boost::cobalt::task<StreamDownloadResult>
    {
        using option::PrefId;

        auto stopping = [&]
        {
            return (runtime_ && *runtime_->stopping_) ||
                   stop_flag_->load(std::memory_order_relaxed);
        };
        StreamDownloadResult result;
        auto interrupted = [&]
        {
            result.exit_code_ = ExitCode::in_progress;
            return std::move(result);
        };
        if (stopping())
            co_return interrupted();
        if (uris_.empty())
        {
            result.exit_code_ = ExitCode::option_error;
            result.error_message_ = "No URIs specified";
            co_return result;
        }

        const auto& opts = *options_;

        A2_LOG_DEBUG("Download {} on I/O thread {}", opts.getView(PrefId::gid),
                     std::hash<std::thread::id>{}(std::this_thread::get_id()));
        // 1. Configure shared DNS, TLS context, Cookies, and protocol clients.
        net::DnsConfig dns_cfg;
        dns_cfg.async_dns_ = opts.getBool(PrefId::async_dns);
        dns_cfg.disable_ipv6_ = opts.getBool(PrefId::disable_ipv6);
        dns_cfg.async_dns_servers_ = std::string(opts.getView(PrefId::async_dns_server));
        dns_cfg.dns_timeout_sec_ = static_cast<std::uint32_t>(
            std::max<std::int64_t>(1, opts.getInt64(PrefId::dns_timeout)));
        net::DnsResolver dns_resolver(std::move(dns_cfg),
                                      runtime_ != nullptr ? runtime_->dns_pool_ : nullptr);

        net::TlsContextOptions tls_opts;
        tls_opts.check_certificate_ = opts.getBool(PrefId::check_certificate);
        tls_opts.min_tls_version_ = std::string(opts.getView(PrefId::min_tls_version));
        tls_opts.ca_certificate_path_ = std::string(opts.getView(PrefId::ca_certificate));
        tls_opts.client_certificate_path_ = std::string(opts.getView(PrefId::certificate));
        tls_opts.client_private_key_path_ = std::string(opts.getView(PrefId::private_key));

        protocol::http::CookieStore local_cookies;
        auto& cookie_store = runtime_ && runtime_->cookies_ ? *runtime_->cookies_ : local_cookies;
        if (const auto load_cookies = opts.getView(PrefId::load_cookies);
            !load_cookies.empty() && &cookie_store == &local_cookies)
        {
            co_await cookie_store.asyncLoadFromFile(*blocking_pool_, std::string(load_cookies));
        }

        const std::size_t tls_split_size = static_cast<std::size_t>(
            std::max<std::int64_t>(0, opts.getInt64(PrefId::tls_split_client_hello)));
        const net::TlsSplitMode tls_split_mode =
            util::iequalsAscii(opts.getView(PrefId::tls_split_mode), "tcp")
                ? net::TlsSplitMode::tcp
                : net::TlsSplitMode::record;
        const std::string no_proxy = std::string(opts.getView(PrefId::no_proxy));

        const auto all_proxy_str = opts.getView(PrefId::all_proxy);
        const auto all_proxy_user = opts.getView(PrefId::all_proxy_user);
        const auto all_proxy_pass = opts.getView(PrefId::all_proxy_passwd);

        auto resolveProxy = [&](PrefId url_pref, PrefId user_pref,
                                PrefId pass_pref) -> net::ProxyConfig
        {
            if (const auto p = opts.getView(url_pref); !p.empty())
            {
                return net::parseProxyUrl(p, opts.getView(user_pref), opts.getView(pass_pref));
            }
            if (!all_proxy_str.empty())
            {
                return net::parseProxyUrl(all_proxy_str, all_proxy_user, all_proxy_pass);
            }
            return {};
        };

        const net::ProxyConfig http_proxy =
            resolveProxy(PrefId::http_proxy, PrefId::http_proxy_user, PrefId::http_proxy_passwd);
        const net::ProxyConfig https_proxy =
            resolveProxy(PrefId::https_proxy, PrefId::https_proxy_user, PrefId::https_proxy_passwd);
        const net::ProxyConfig ftp_proxy =
            resolveProxy(PrefId::ftp_proxy, PrefId::ftp_proxy_user, PrefId::ftp_proxy_passwd);

        const auto ftp_security =
            protocol::ftp::parseFtpSecurityMode(opts.getView(PrefId::ftp_security));
        const bool ftp_via_http_get =
            (ftp_security == protocol::ftp::FtpSecurityMode::none &&
             ftp_proxy.kind_ == net::ProxyKind::http &&
             util::iequalsAscii(opts.getView(PrefId::proxy_method), "get"));

        protocol::http::HttpClientConfig http_cfg;
        if (const auto ua = opts.getView(PrefId::user_agent); !ua.empty())
        {
            http_cfg.user_agent_ = std::string(ua);
        }
        http_cfg.referer_ = std::string(opts.getView(PrefId::referer));
        http_cfg.custom_headers_ = parseCustomHeaders(opts.getView(PrefId::header));
        http_cfg.http_user_ = std::string(opts.getView(PrefId::http_user));
        http_cfg.http_passwd_ = std::string(opts.getView(PrefId::http_passwd));
        if (!opts.getBool(PrefId::no_netrc) && !opts.getView(PrefId::netrc_path).empty())
            http_cfg.netrc_ = co_await util::asyncLoadNetrc(
                *blocking_pool_, toFsPath(opts.getView(PrefId::netrc_path)));
        http_cfg.accept_gzip_ = opts.getBool(PrefId::http_accept_gzip);
        http_cfg.http_no_cache_ = opts.getBool(PrefId::http_no_cache);
        http_cfg.http_auth_challenge_ = opts.getBool(PrefId::http_auth_challenge);
        http_cfg.use_head_ = opts.getBool(PrefId::use_head);
        http_cfg.keep_alive_ = opts.getBool(PrefId::enable_http_keep_alive);
        http_cfg.enable_http2_ = opts.getBool(PrefId::enable_http2);
        http_cfg.enable_http3_ = opts.getBool(PrefId::enable_http3);
        http_cfg.content_disposition_default_utf8_ =
            opts.getBool(PrefId::content_disposition_default_utf8);
        const auto socket_recv_buffer_size = static_cast<std::size_t>(
            std::max<std::int64_t>(0, opts.getInt64(PrefId::socket_recv_buffer_size)));
        http_cfg.socket_recv_buffer_size_ = socket_recv_buffer_size;
        http_cfg.connect_timeout_sec_ = static_cast<std::uint32_t>(
            std::max<std::int64_t>(0, opts.getInt64(PrefId::connect_timeout)));
        http_cfg.io_timeout_sec_ =
            static_cast<std::uint32_t>(std::max<std::int64_t>(0, opts.getInt64(PrefId::timeout)));
        http_cfg.check_certificate_ = tls_opts.check_certificate_;
        http_cfg.tls_options_ = tls_opts;
        http_cfg.tls_policy_key_.reserve(tls_opts.min_tls_version_.size() +
                                         tls_opts.ca_certificate_path_.size() +
                                         tls_opts.client_certificate_path_.size() +
                                         tls_opts.client_private_key_path_.size() + 8U);
        http_cfg.tls_policy_key_.push_back(tls_opts.check_certificate_ ? '1' : '0');
        http_cfg.tls_policy_key_.push_back('|');
        http_cfg.tls_policy_key_.append(tls_opts.min_tls_version_);
        http_cfg.tls_policy_key_.push_back('|');
        http_cfg.tls_policy_key_.append(tls_opts.ca_certificate_path_);
        http_cfg.tls_policy_key_.push_back('|');
        http_cfg.tls_policy_key_.append(tls_opts.client_certificate_path_);
        http_cfg.tls_policy_key_.push_back('|');
        http_cfg.tls_policy_key_.append(tls_opts.client_private_key_path_);
        http_cfg.tls_split_size_ = tls_split_size;
        http_cfg.tls_split_mode_ = tls_split_mode;
        http_cfg.http_proxy_ = http_proxy;
        if (ftp_via_http_get)
            http_cfg.ftp_get_proxy_ = ftp_proxy;
        http_cfg.https_proxy_ = https_proxy;
        http_cfg.no_proxy_ = no_proxy;

        protocol::ftp::FtpClientConfig ftp_cfg;
        ftp_cfg.ftp_user_ = std::string(opts.getView(PrefId::ftp_user));
        ftp_cfg.ftp_passwd_ = std::string(opts.getView(PrefId::ftp_passwd));
        ftp_cfg.netrc_ = http_cfg.netrc_;
        ftp_cfg.pasv_ = opts.getBool(PrefId::ftp_pasv);
        ftp_cfg.reuse_connection_ = opts.getBool(PrefId::ftp_reuse_connection);
        ftp_cfg.transfer_type_ = util::iequalsAscii(opts.getView(PrefId::ftp_type), "ascii")
                                     ? protocol::ftp::FtpTransferType::ascii
                                     : protocol::ftp::FtpTransferType::binary;
        ftp_cfg.default_security_ = ftp_security;
        ftp_cfg.check_certificate_ = tls_opts.check_certificate_;
        ftp_cfg.tls_split_size_ = tls_split_size;
        ftp_cfg.tls_split_mode_ = tls_split_mode;
        ftp_cfg.proxy_ = ftp_proxy;
        ftp_cfg.no_proxy_ = no_proxy;
        ftp_cfg.socket_recv_buffer_size_ = socket_recv_buffer_size;

        protocol::sftp::SftpClientConfig sftp_cfg;
        sftp_cfg.user_ = std::string(opts.getView(PrefId::ftp_user));
        sftp_cfg.password_ = std::string(opts.getView(PrefId::ftp_passwd));
        sftp_cfg.netrc_ = http_cfg.netrc_;
        sftp_cfg.public_key_path_ = std::string(opts.getView(PrefId::certificate));
        sftp_cfg.private_key_path_ = std::string(opts.getView(PrefId::private_key));
        sftp_cfg.expected_host_key_md_ = std::string(opts.getView(PrefId::ssh_host_key_md));
        sftp_cfg.proxy_ = ftp_proxy;
        sftp_cfg.no_proxy_ = no_proxy;
        sftp_cfg.socket_recv_buffer_size_ = socket_recv_buffer_size;

        auto* validation = runtime_ ? runtime_->validation_ : nullptr;
        std::unique_ptr<ReplacementState> guarded;
        if (!validation && runtime_ && runtime_->explicit_gid_ && !opts.isBlank(PrefId::gid))
        {
            if (stopping() || !!(co_await boost::cobalt::this_coro::cancelled))
                co_return interrupted();
            auto saved =
                co_await resume_db_->asyncFindByGid(std::string(opts.getView(PrefId::gid)));
            if (stopping() || !!(co_await boost::cobalt::this_coro::cancelled))
                co_return interrupted();
            if (saved)
            {
                if (auto origin = guardOrigin(*saved))
                {
                    runtime_->replacement_origin_ = *origin;
                    if (saved->downloaded_bytes_ != saved->completed_ranges_.completedBytes() ||
                        saved->sources_.empty() ||
                        !std::ranges::equal(uris_, saved->sources_, std::ranges::equal_to{},
                                            std::identity{}, &storage::ResumeSourceEntry::uri_))
                        throw std::runtime_error(
                            "Replacement sources changed, validate the links again");
                    if (!saved->completed_ranges_.empty())
                    {
                        guarded = std::make_unique<ReplacementState>();
                        guarded->request_.uris_ = uris_;
                        guarded->origin_ = *origin;
                        guarded->record_ = std::move(saved);
                    }
                }
            }
        }
        if (runtime_ && runtime_->replacement_checkpoint_ && !guarded)
            throw std::runtime_error("Protected download checkpoint is missing");
        if (guarded)
            runtime_->replacement_checkpoint_ = true;
        if (validation || (runtime_ && !runtime_->replacement_origin_.empty()))
        {
            const auto& origin = validation ? validation->origin_ : runtime_->replacement_origin_;
            protectReplacement(http_cfg, origin, uris_);
            tls_opts = http_cfg.tls_options_;
            auto policy = std::make_shared<protocol::http::ReplacementPolicy>();
            policy->origin_ = origin;
            if (guarded)
            {
                policy->total_ = guarded->record_->total_length_;
                for (const auto& source : guarded->record_->sources_)
                    policy->validators_.push_back(
                        {source.uri_, source.etag_, source.last_modified_});
            }
            http_cfg.replacement_ = std::move(policy);
        }

        net::ClientTlsContext tls_context =
            (runtime_ && runtime_->tls_sessions_ && !http_cfg.replacement_)
                ? net::ClientTlsContext(*blocking_pool_, tls_opts, *runtime_->tls_sessions_)
                : net::ClientTlsContext(*blocking_pool_, std::move(tls_opts));
        protocol::http::HttpClient http_client(
            dns_resolver, tls_context, cookie_store, http_cfg,
            runtime_ && !http_cfg.replacement_ ? runtime_->http_pool_ : nullptr);
        if (validation || guarded)
        {
            if (stopping() || !!(co_await boost::cobalt::this_coro::cancelled))
                co_return interrupted();
            co_await compareSources(http_client, *blocking_pool_, *rate_limiter_, opts,
                                    validation ? *validation : *guarded, !validation);
            if (validation || stopping())
                co_return interrupted();
        }
        protocol::ftp::FtpClient ftp_client(dns_resolver, tls_context, ftp_cfg);
        protocol::sftp::SftpClient sftp_client(dns_resolver, sftp_cfg);

        // 2. Probe primary URI according to its protocol.
        const bool single_http = uris_.size() == 1 && http_client.isDirectHttp(uris_.front());
        segment::HttpTransferTicket ticket(single_http);
        bool identity_encoding = false;
        UnifiedProbeResult probe;
        segment::ServerStat local_stats;
        auto& stats = runtime_ && runtime_->stats_ ? *runtime_->stats_ : local_stats;
        const auto cap = static_cast<std::size_t>(
            std::max<std::int64_t>(1, opts.getInt64(PrefId::max_connection_per_server)));
        auto mode = std::string(opts.getView(PrefId::uri_selector));
        const bool reuse_uri = opts.getBool(PrefId::reuse_uri);
        const bool select_least_used_host = opts.getBool(PrefId::select_least_used_host);
        segment::UriSelector probe_selector(uris_, stats, mode, cap, reuse_uri,
                                            select_least_used_host);
        auto integrity = opts.getView(PrefId::metalink_integrity);
        std::istringstream metadata{std::string(integrity)};
        std::optional<uint64_t> declared;
        std::string size;
        if (metadata >> size && size != "-")
            declared = std::stoull(size);
        const auto preferred = guarded ? 0UZ : probe_selector.pick(0, true);
        std::rotate(uris_.begin(), uris_.begin() + static_cast<std::ptrdiff_t>(preferred),
                    uris_.end());
        const bool conditional_get = opts.getBool(PrefId::conditional_get);
        const bool dry_run_opt = opts.getBool(PrefId::dry_run);
        const bool continue_opt = opts.getBool(PrefId::continue_download);
        std::string if_modified_since;
        std::uint64_t conditional_local_size = 0U;
        std::optional<std::uint64_t> preprobe_resume_offset;
        if (!guarded)
        {
            std::string initial_name;
            if (const auto out_opt = opts.getView(PrefId::out); !out_opt.empty())
                initial_name = std::string(out_opt);
            else if (const auto parsed_url = boost::urls::parse_uri(uris_.front()); parsed_url)
            {
                const auto target = std::string_view(parsed_url->encoded_path());
                const auto slash = target.rfind('/');
                const auto base =
                    slash == std::string_view::npos ? target : target.substr(slash + 1);
                if (!base.empty())
                    initial_name = std::string(base);
            }
            std::filesystem::path inferred_path;
            bool inferred_exists = false;
            std::string inferred_norm;
            if (!initial_name.empty() && (conditional_get || (!http_cfg.use_head_ && !dry_run_opt)))
            {
                if (stopping())
                    co_return interrupted();
                struct InferredFileState
                {
                        std::string dir_;
                        std::string name_;
                        bool need_absolute_ = false;
                        bool need_conditional_ = false;
                        std::filesystem::path path_;
                        bool exists_ = false;
                        std::string norm_;
                        std::uint64_t local_size_ = 0U;
                        std::string if_modified_since_;
                };
                auto state = std::make_shared<InferredFileState>();
                state->dir_ = std::string(opts.getView(PrefId::dir));
                state->name_ = initial_name;
                state->need_absolute_ = (runtime_ != nullptr);
                state->need_conditional_ = conditional_get;
                co_await blocking_pool_->asyncRun(
                    [state]() -> void
                    {
                        std::filesystem::path dir_path = toFsPath(state->dir_);
                        if (dir_path.empty())
                            dir_path = std::filesystem::current_path();
                        const auto candidate = toFsPath(state->name_);
                        state->path_ = candidate.is_absolute() ? candidate : (dir_path / candidate);
                        std::error_code ec;
                        state->exists_ = std::filesystem::is_regular_file(state->path_, ec) && !ec;
                        if (state->exists_)
                        {
                            const auto resume_path = state->need_absolute_
                                                         ? std::filesystem::absolute(state->path_)
                                                         : state->path_;
                            state->norm_ = fromFsPath(resume_path.lexically_normal());
                            if (state->need_conditional_)
                            {
                                const auto sz = std::filesystem::file_size(state->path_, ec);
                                const auto ftime =
                                    std::filesystem::last_write_time(state->path_, ec);
                                if (!ec)
                                {
                                    state->local_size_ = sz;
                                    const auto sys_tp = std::chrono::time_point_cast<
                                        std::chrono::system_clock::duration>(
                                        ftime - std::filesystem::file_time_type::clock::now() +
                                        std::chrono::system_clock::now());
                                    state->if_modified_since_ = util::formatHttpDate(sys_tp);
                                }
                            }
                        }
                    });
                if (stopping())
                    co_return interrupted();
                inferred_path = std::move(state->path_);
                inferred_exists = state->exists_;
                inferred_norm = std::move(state->norm_);
                conditional_local_size = state->local_size_;
                if_modified_since = std::move(state->if_modified_since_);
            }
            // Match original aria2: when --use-head=false and resuming, send Range:
            // bytes=<offset>- on the initial GET instead of probing bytes 0-0.
            if (!http_cfg.use_head_ && !dry_run_opt && integrity.empty() && inferred_exists)
            {
                std::optional<storage::ResumeRecord> hint;
                if (const auto opt_gid = opts.getView(PrefId::gid); !opt_gid.empty())
                {
                    hint = co_await resume_db_->asyncFindByGid(std::string(opt_gid));
                    if (stopping() || !!(co_await boost::cobalt::this_coro::cancelled))
                    {
                        co_return interrupted();
                    }
                }
                if (!hint && !inferred_norm.empty())
                {
                    hint = co_await resume_db_->asyncFindByPrimaryPath(inferred_norm);
                    if (stopping() || !!(co_await boost::cobalt::this_coro::cancelled))
                    {
                        co_return interrupted();
                    }
                }
                if (hint && hint->total_length_ > 0U)
                {
                    const auto missing = hint->completed_ranges_.missingRanges(hint->total_length_);
                    if (!missing.empty() && missing.front().offset_ > 0U)
                    {
                        preprobe_resume_offset = missing.front().offset_;
                    }
                }
                if (!preprobe_resume_offset && continue_opt)
                {
                    const auto legacy_path = toFsPath(fromFsPath(inferred_path) + ".aria2");
                    if (const auto legacy = co_await storage::asyncLoadLegacyAria2ControlFile(
                            *blocking_pool_, legacy_path);
                        legacy.has_value() && legacy->total_length_ > 0U)
                    {
                        const auto missing =
                            legacy->completed_ranges_.missingRanges(legacy->total_length_);
                        if (!missing.empty() && missing.front().offset_ > 0U)
                        {
                            preprobe_resume_offset = missing.front().offset_;
                        }
                    }
                }
            }
        }
        std::optional<protocol::http::HttpRangeStream> preopened_http_stream;
        const auto max_file_not_found = static_cast<std::uint64_t>(
            std::max<std::int64_t>(0, opts.getInt64(PrefId::max_file_not_found)));
        const auto not_found_wait =
            std::chrono::seconds(std::max<std::int64_t>(0, opts.getInt64(PrefId::retry_wait)));
        std::uint64_t not_found_count = 0U;
        std::size_t primary = 0;
        for (; primary < uris_.size(); ++primary)
        {
            if (stopping())
                co_return interrupted();
            probe = {};
            try
            {
                const auto& uri = uris_.at(primary);
                const auto route = selectUriRoute(uri, http_client);
                probe.protocol_ = route.protocol_;
                probe.final_uri_ = uri;

                if (route.use_http_)
                {
                    preopened_http_stream.reset();
                    protocol::http::HttpProbeResult hp;
                    if (guarded)
                    {
                        const auto& source = guarded->sources_.at(primary);
                        hp.status_code_ = 206;
                        hp.total_length_ = guarded->report_.total_;
                        hp.accept_ranges_ = true;
                        hp.final_uri_ = source.uri_;
                        hp.etag_ = source.etag_;
                        hp.last_modified_ = source.last_modified_;
                    }
                    else if (dry_run_opt || http_cfg.use_head_)
                    {
                        hp = co_await http_client.asyncProbe(uri, if_modified_since);
                    }
                    else
                    {
                        auto opened = co_await http_client.asyncProbeOrOpen(uri, if_modified_since,
                                                                            preprobe_resume_offset);
                        hp = std::move(opened.probe_);
                        preopened_http_stream = std::move(opened.stream_);
                    }
                    if (conditional_get && hp.status_code_ == 304U)
                    {
                        result.exit_code_ = ExitCode::finished;
                        result.total_bytes_ = result.downloaded_bytes_ = conditional_local_size;
                        co_return result;
                    }
                    if (hp.status_code_ == 404U)
                    {
                        probe_selector.probeFailed((preferred + primary) % uris_.size());
                        result.exit_code_ = ExitCode::resource_not_found;
                        result.error_message_ = "HTTP 404 Not Found";
                        if (primary + 1 < uris_.size())
                            continue;
                        if (max_file_not_found > 0U && not_found_count < max_file_not_found)
                        {
                            ++not_found_count;
                            if (not_found_wait.count() > 0)
                            {
                                boost::asio::steady_timer wait_timer(
                                    boost::cobalt::this_thread::get_executor());
                                wait_timer.expires_after(not_found_wait);
                                static_cast<void>(co_await boost::cobalt::as_tuple(
                                    wait_timer.async_wait(boost::cobalt::use_op)));
                                if (stopping())
                                    co_return interrupted();
                            }
                            primary = 0U;
                            --primary;
                            continue;
                        }
                        co_return result;
                    }
                    if (hp.status_code_ >= 400U)
                    {
                        probe_selector.probeFailed((preferred + primary) % uris_.size());
                        result.exit_code_ = ExitCode::http_protocol_error;
                        result.error_message_ = [&]() NO_INLINE
                        { return std::format("HTTP status {}", hp.status_code_); }();
                        if (primary + 1 < uris_.size())
                            continue;
                        co_return result;
                    }
                    probe.final_uri_ = hp.final_uri_;
                    probe.content_type_ = util::toLowerAscii(util::trim(
                        std::string_view(hp.content_type_).substr(0, hp.content_type_.find(';'))));
                    probe.total_length_ = hp.total_length_;
                    probe.accept_ranges_ = hp.accept_ranges_;
                    probe.etag_ = hp.etag_;
                    probe.last_modified_ = hp.last_modified_;
                    probe.remote_mtime_ = util::parseHttpDate(hp.last_modified_);
                    probe.suggested_filename_ = hp.suggested_filename_;
                    probe.is_compressed_transfer_ =
                        protocol::http::hasCompressedEncoding(hp.content_encoding_);
                    identity_encoding = !probe.is_compressed_transfer_;
                }
                else if (probe.protocol_ == UriProtocol::ftp ||
                         probe.protocol_ == UriProtocol::ftps)
                {
                    protocol::ftp::FtpProbeOptions ftp_probe_opts;
                    ftp_probe_opts.need_mtime_ = opts.getBool(PrefId::remote_time);
                    const auto split_for_probe = static_cast<std::size_t>(
                        std::max<std::int64_t>(1, opts.getInt64(PrefId::split)));
                    ftp_probe_opts.need_rest_probe_ = (split_for_probe > 1U) || continue_opt ||
                                                      preprobe_resume_offset.has_value();
                    const auto fp = co_await ftp_client.asyncProbe(uri, ftp_probe_opts);
                    if (fp.is_ftps_)
                    {
                        probe.protocol_ = UriProtocol::ftps;
                    }
                    probe.total_length_ = fp.total_length_;
                    probe.accept_ranges_ = fp.accept_ranges_;
                    probe.remote_mtime_ = fp.remote_mtime_;
                    probe.suggested_filename_ = fp.suggested_filename_;
                }
                else
                {
                    const auto sp = co_await sftp_client.asyncProbe(uri);
                    probe.total_length_ = sp.total_length_;
                    probe.accept_ranges_ = sp.accept_ranges_;
                    probe.remote_mtime_ = sp.remote_mtime_;
                    probe.suggested_filename_ = sp.suggested_filename_;
                }

                if (declared && probe.total_length_ && !probe.is_compressed_transfer_ &&
                    declared != probe.total_length_)
                    throw std::runtime_error("Metalink mirror size mismatch");
                result.exit_code_ = ExitCode::finished;
                result.error_message_.clear();
                break;
            }
            catch (const std::exception&)
            {
                if (!stopping())
                    probe_selector.probeFailed((preferred + primary) % uris_.size());
                if (primary + 1 == uris_.size())
                    throw;
            }
        }
        uris_.erase(uris_.begin(), uris_.begin() + static_cast<std::ptrdiff_t>(primary));
        // Cobalt promises start before await_transform checks cancellation. Check between
        // setup steps so that a new operation cannot outlive the locals it borrows.
        if (stopping())
            co_return interrupted();
        if (runtime_)
        {
            std::lock_guard lock(runtime_->metadata_mutex_);
            runtime_->total_ = probe.total_length_;
        }
        std::vector<std::string> effective_uris = uris_;
        effective_uris.front() = probe.final_uri_;
        segment::UriSelector selector(effective_uris, stats, mode, cap, reuse_uri,
                                      select_least_used_host);

        const bool metalink = probe.suggested_filename_.ends_with(".meta4") ||
                              probe.suggested_filename_.ends_with(".metalink") ||
                              probe.content_type_ == "application/metalink4+xml" ||
                              probe.content_type_ == "application/metalink+xml";
#if defined(ARIA2_NEXT_ENABLE_BT)
        result.torrent_manifest_ =
            !metalink && (probe.content_type_ == "application/x-bittorrent" ||
                          util::toLowerAscii(probe.suggested_filename_).ends_with(".torrent"));
#endif
        const auto follow = opts.getView(result.torrent_manifest_ ? PrefId::follow_torrent
                                                                  : PrefId::follow_metalink);
        if (follow != "false" && (metalink || result.torrent_manifest_))
        {
            result.manifest_uri_ = probe.final_uri_;
            if (follow == "mem")
            {
                MultiProtocolRangeSource source(
                    http_client, ftp_client, sftp_client, effective_uris, 0, std::string{},
                    selector, runtime_, probe.total_length_, nullptr, &preopened_http_stream);
                co_await source.openRange(0, std::nullopt);
                std::vector<std::byte> buffer(65536);
                auto bucket = rate_limiter_->createTaskDownloadBucket(
                    opts.getInt64(PrefId::max_download_limit));
                while (!stopping())
                {
                    auto got = co_await source.readChunk(buffer);
                    if (!got)
                        break;
                    if (result.manifest_body_.size() + got >
                        (result.torrent_manifest_ ? 10000000UZ
                                                  : util::default_max_whole_file_bytes))
                        throw std::invalid_argument("Metadata document too large");
                    co_await rate_limiter_->acquireDownload(source.protocolBucket(), bucket, got);
                    result.manifest_body_.append(reinterpret_cast<const char*>(buffer.data()), got);
                    if (runtime_)
                        runtime_->bytes_ = result.manifest_body_.size();
                }
                source.close();
                result.downloaded_bytes_ = result.total_bytes_ = result.manifest_body_.size();
                const auto expected_checksum = opts.getView(PrefId::checksum);
                if (!stopping() && !expected_checksum.empty())
                {
                    auto pos = expected_checksum.find('=');
                    auto hash = checksum::DigestEngine::create(expected_checksum.substr(0, pos));
                    if (hash)
                        hash->update(std::as_bytes(std::span(result.manifest_body_)));
                    if (!hash || pos == expected_checksum.npos ||
                        !util::iequalsAscii(hash->finalizeHex(), expected_checksum.substr(pos + 1)))
                    {
                        result.exit_code_ = ExitCode::checksum_error;
                        result.error_message_ = "Metadata document checksum mismatch";
                    }
                }
                if (stopping())
                    result.exit_code_ = ExitCode::in_progress;
                co_return result;
            }
        }
        if (opts.getBool(PrefId::dry_run))
        {
            result.exit_code_ = ExitCode::finished;
            result.total_bytes_ = probe.total_length_.value_or(0U);
            co_return result;
        }
        // 3. Check ResumeDatabase or read-only legacy .aria2 migration.
        std::filesystem::path candidate_path;
        std::filesystem::path abs_candidate;
        std::filesystem::path candidate_key;
        std::string normalized_primary;
        bool candidate_exists = false;
        const bool need_reservation = runtime_ != nullptr && runtime_->active_paths_ != nullptr;
        const bool allow_overwrite = opts.getBool(PrefId::allow_overwrite);
        co_await blocking_pool_->asyncRun(
            [&]() -> void
            {
                candidate_path = guarded ? toFsPath(guarded->record_->primary_path_)
                                         : resolveOutputPath(opts, probe.suggested_filename_, true);
                abs_candidate = std::filesystem::absolute(candidate_path).lexically_normal();
                std::filesystem::path canonical_candidate;
                if (!integrity.empty())
                {
                    auto base = std::filesystem::weakly_canonical(
                        std::filesystem::absolute(toFsPath(opts.getView(PrefId::dir))));
                    canonical_candidate = std::filesystem::weakly_canonical(abs_candidate);
                    auto relative = canonical_candidate.lexically_relative(base);
                    if (relative.empty() || relative.is_absolute() || *relative.begin() == "..")
                        throw std::invalid_argument("Metalink output outside download directory");
                }
                candidate_exists = std::filesystem::exists(candidate_path);
                // Match the path stored in ResumeRecord even when a new process assigns a new GID.
                normalized_primary = fromFsPath(
                    runtime_ != nullptr ? abs_candidate : candidate_path.lexically_normal());
                if (need_reservation && !candidate_exists)
                {
                    candidate_key = canonical_candidate.empty()
                                        ? std::filesystem::weakly_canonical(abs_candidate)
                                        : std::move(canonical_candidate);
#ifdef _WIN32
                    auto native = candidate_key.native();
                    CharLowerBuffW(native.data(), static_cast<DWORD>(native.size()));
                    candidate_key = std::move(native);
#endif
                }
            });

        if (stopping())
            co_return interrupted();
        segment::ByteRangeSet completed_ranges;
        std::string gid = std::string(opts.getView(PrefId::gid));
        const bool has_explicit_gid = runtime_ != nullptr ? runtime_->explicit_gid_ : !gid.empty();
        if (gid.empty())
        {
            gid = generateGid();
        }
        std::int64_t persisted_task_id = 0;
        bool resumed = false;
        std::optional<std::filesystem::path> imported_legacy_ctrl;

        std::optional<storage::ResumeRecord> existing;
        if (has_explicit_gid)
        {
            existing = co_await resume_db_->asyncFindByGid(gid);
            if (stopping())
                co_return interrupted();
            if (existing)
            {
                bool same_path = false;
                co_await blocking_pool_->asyncRun(
                    [&]
                    {
                        auto prior = toFsPath(existing->primary_path_);
                        std::error_code ec;
                        same_path =
                            std::filesystem::equivalent(prior, candidate_path, ec) ||
                            std::filesystem::weakly_canonical(std::filesystem::absolute(prior)) ==
                                std::filesystem::weakly_canonical(abs_candidate);
                    });
                if (!same_path)
                {
                    result.exit_code_ = ExitCode::duplicate_download;
                    result.error_message_ = "GID belongs to another output file";
                    co_return result;
                }
            }
        }
        if (!existing)
            existing = co_await resume_db_->asyncFindByPrimaryPath(normalized_primary);
        if (stopping())
            co_return interrupted();
        if (guarded)
        {
            if (!existing || existing->task_id_ != guarded->record_->task_id_ ||
                guardOrigin(*existing) != guarded->origin_ ||
                existing->primary_path_ != guarded->record_->primary_path_ ||
                !std::ranges::equal(existing->sources_, guarded->record_->sources_,
                                    [](const auto& a, const auto& b)
                                    {
                                        return a.uri_ == b.uri_ && a.etag_ == b.etag_ &&
                                               a.last_modified_ == b.last_modified_;
                                    }) ||
                existing->total_length_ != guarded->report_.total_ ||
                !std::ranges::equal(existing->completed_ranges_.intervals(),
                                    guarded->record_->completed_ranges_.intervals()))
                throw std::runtime_error("Checkpoint changed before resume");
            if (stopping() || !!(co_await boost::cobalt::this_coro::cancelled))
                co_return interrupted();
            co_await checkLocalStamp(*blocking_pool_, *guarded);
        }
        else if (existing && !existing->completed_ranges_.empty() &&
                 (guardOrigin(*existing) || (runtime_ && !runtime_->replacement_origin_.empty())))
            throw std::runtime_error("Resume this protected file with its original task GID");
        std::string identity;
        if (!integrity.empty())
        {
            auto hash = checksum::DigestEngine::create("sha-256");
            hash->update(std::as_bytes(std::span(integrity)));
            hash->update(std::as_bytes(std::span(opts.getView(PrefId::checksum))));
            identity = hash->finalizeHex();
        }
        if (existing)
        {
            auto stored = std::ranges::find(existing->proto_extensions_, "metalink",
                                            &storage::ProtocolExtensionBlob::proto_ns_);
            bool compatible = stored == existing->proto_extensions_.end()
                                  ? identity.empty()
                                  : stored->payload_json_ == identity;
            if (compatible && probe.total_length_.has_value() &&
                existing->total_length_ == *probe.total_length_ && candidate_exists)
            {
                const bool etag_ok = probe.etag_.empty() || existing->sources_.empty() ||
                                     existing->sources_.front().etag_.empty() ||
                                     existing->sources_.front().etag_ == probe.etag_;
                const bool source_matches = std::ranges::any_of(
                    existing->sources_,
                    [&](const auto& source)
                    {
                        return std::ranges::find(effective_uris, source.uri_) !=
                                   effective_uris.end() ||
                               (!probe.etag_.empty() && !probe.etag_.starts_with("W/") &&
                                source.etag_ == probe.etag_);
                    });
                if (etag_ok && source_matches)
                {
                    persisted_task_id = existing->task_id_;
                    if (!runtime_)
                        gid = existing->gid_;
                    completed_ranges = existing->completed_ranges_;
                    resumed = true;
                    A2_LOG_NOTICE("Resuming from resume.db: {} ({}/{} bytes completed)",
                                  normalized_primary, completed_ranges.completedBytes(),
                                  *probe.total_length_);
                }
            }
        }
        else if (integrity.empty() && continue_opt && candidate_exists)
        {
            const auto legacy_path = toFsPath(fromFsPath(candidate_path) + ".aria2");
            if (const auto legacy =
                    co_await storage::asyncLoadLegacyAria2ControlFile(*blocking_pool_, legacy_path);
                legacy.has_value() && probe.total_length_.has_value() &&
                legacy->total_length_ == *probe.total_length_)
            {
                completed_ranges = legacy->completed_ranges_;
                resumed = true;
                imported_legacy_ctrl = legacy_path;
                A2_LOG_NOTICE("Imported legacy .aria2 control file for {} ({}/{} bytes)",
                              normalized_primary, completed_ranges.completedBytes(),
                              *probe.total_length_);
            }
        }

        if (stopping())
            co_return interrupted();
        if (guarded && !resumed)
            throw std::runtime_error("Cannot safely resume replacement file");
        auto final_path = candidate_path;
        bool final_is_abs = false;
        if (!resumed && candidate_exists)
            co_await blocking_pool_->asyncRun(
                [&] { final_path = resolveOutputPath(opts, probe.suggested_filename_, false); });
        else if (!resumed && !candidate_exists)
        {
            final_path = abs_candidate;
            final_is_abs = true;
        }
        struct Reservation
        {
                OutputReservations* paths_ = nullptr;
                std::filesystem::path key_;
                ~Reservation()
                {
                    if (paths_)
                        paths_->release(key_);
                }
        } reservation;
        if (need_reservation)
        {
            auto base = candidate_path;
            for (unsigned suffix = 0;; ++suffix)
            {
                if (stopping())
                    co_return interrupted();
                std::filesystem::path key;
                bool exists = false;
                if (suffix == 0U && !candidate_key.empty())
                {
                    key = std::move(candidate_key);
                }
                else
                {
                    co_await blocking_pool_->asyncRun(
                        [&]
                        {
                            final_path = std::filesystem::absolute(final_path).lexically_normal();
                            key = std::filesystem::weakly_canonical(final_path);
#ifdef _WIN32
                            auto native = key.native();
                            CharLowerBuffW(native.data(), static_cast<DWORD>(native.size()));
                            key = std::move(native);
#endif
                        });
                    final_is_abs = true;
                }
                if (stopping())
                    co_return interrupted();
                if (runtime_->active_paths_->acquire(key))
                {
                    reservation.key_ = std::move(key);
                    reservation.paths_ = runtime_->active_paths_;
                    const bool skip_exists = suffix == 0U && (resumed || allow_overwrite);
                    if (!skip_exists)
                    {
                        co_await blocking_pool_->asyncRun(
                            [&] { exists = std::filesystem::exists(final_path); });
                    }
                    if (!exists || skip_exists)
                        break;
                    reservation.paths_->release(reservation.key_);
                    reservation.paths_ = nullptr;
                }
                if (resumed || !opts.getBool(PrefId::auto_file_renaming) || suffix >= 9999)
                {
                    result.exit_code_ = ExitCode::duplicate_download;
                    result.error_message_ = "Output path already reserved";
                    co_return result;
                }
                final_path = toFsPath(fromFsPath(base) + "." + std::to_string(suffix + 1));
                final_is_abs = false;
            }
        }
        if (stopping())
            co_return interrupted();
        if (runtime_ && !final_is_abs)
            co_await blocking_pool_->asyncRun(
                [&] { final_path = std::filesystem::absolute(final_path).lexically_normal(); });
        if (stopping())
            co_return interrupted();
        const std::string final_path_str = fromFsPath(final_path.lexically_normal());
        result.output_path_ = final_path_str;
        if (runtime_)
        {
            std::lock_guard lock(runtime_->metadata_mutex_);
            runtime_->output_path_ = final_path_str;
        }

        // 4. Open DiskAdaptor + WriteDiskCache.
        auto sync_policy = storage::FileSyncPolicy::shared;
#if defined(_WIN32) && defined(BOOST_ASIO_HAS_FILE)
        if (probe.protocol_ == UriProtocol::http || probe.protocol_ == UriProtocol::https)
        {
            sync_policy = storage::FileSyncPolicy::isolated;
        }
#endif
        auto disk_adaptor =
            storage::SingleFileDiskAdaptor::makeProxy(final_path, *blocking_pool_, sync_policy);
        const std::uint64_t initial_len =
            probe.is_compressed_transfer_ ? 0U : probe.total_length_.value_or(0U);
        co_await disk_adaptor->openOrCreate(initial_len, !resumed);
        if (stopping())
            co_return interrupted();
        if (initial_len > 0U && !resumed)
        {
            const auto alloc_mode =
                storage::parseFileAllocMode(opts.getView(PrefId::file_allocation));
            const auto no_alloc_limit = static_cast<std::uint64_t>(
                std::max<std::int64_t>(0, opts.getInt64(PrefId::no_file_allocation_limit)));
            co_await disk_adaptor->allocateSpace(alloc_mode, no_alloc_limit);
        }

        if (stopping())
            co_return interrupted();
        if (resumed && !integrity.empty() && initial_len && !completed_ranges.empty())
        {
            std::istringstream fields{std::string(integrity)};
            std::string size_field, algorithm, expected;
            uint64_t length = 0;
            if (fields >> size_field >> length >> algorithm && length)
            {
                segment::ByteRangeSet verified;
                std::vector<std::byte> buffer(65536);
                uint64_t offset = 0;
                while (offset < initial_len && fields >> expected)
                {
                    auto count = std::min(length, initial_len - offset);
                    if (completed_ranges.contains(offset, count))
                    {
                        auto hash = checksum::DigestEngine::create(algorithm);
                        if (!hash)
                            throw std::invalid_argument("Unknown Metalink digest");
                        uint64_t done = 0;
                        while (done < count && !stopping())
                        {
                            auto dest = std::span(buffer).first(
                                std::min<uint64_t>(count - done, buffer.size()));
                            auto got = co_await disk_adaptor->readAt(offset + done, dest);
                            if (!got)
                                break;
                            hash->update(dest.first(got));
                            done += got;
                        }
                        if (done == count && hash->finalizeHex() == expected)
                            verified.add(offset, count);
                    }
                    offset += count;
                }
                completed_ranges = std::move(verified);
            }
        }
        if (stopping())
            co_return interrupted();
        const auto cache_bytes =
            static_cast<std::size_t>(std::max<std::int64_t>(0, opts.getInt64(PrefId::disk_cache)));
        storage::WriteDiskCache disk_cache(disk_adaptor, cache_bytes);
        disk_cache.seedCommittedRanges(completed_ranges);

        auto task_bucket = rate_limiter_->createTaskDownloadBucket(static_cast<std::uint64_t>(
            std::max<std::int64_t>(0, opts.getInt64(PrefId::max_download_limit))));

        auto buildResumeRecord = [&](storage::PersistedTaskState state,
                                     const segment::ByteRangeSet& ranges,
                                     std::uint64_t total_len) -> storage::ResumeRecord
        {
            storage::ResumeRecord rec;
            rec.task_id_ = persisted_task_id;
            rec.gid_ = gid;
            rec.protocol_ = std::string(protocolName(probe.protocol_));
            rec.state_ = state;
            rec.base_dir_ = fromFsPath(final_path.parent_path());
            rec.primary_path_ = final_path_str;
            rec.total_length_ = total_len;
            rec.downloaded_bytes_ = ranges.completedBytes();
            rec.completed_ranges_ = ranges;
            if (!identity.empty())
                rec.proto_extensions_.push_back({"metalink", 1, {}, identity});
            if (guarded)
            {
                rec.proto_extensions_.push_back({replacement_ns, 1, {}, guarded->origin_});
                rec.sources_ = guarded->sources_;
                return rec;
            }
            if (runtime_ && !runtime_->replacement_origin_.empty())
                rec.proto_extensions_.push_back(
                    {replacement_ns, 1, {}, runtime_->replacement_origin_});
            for (const auto& u : effective_uris)
            {
                rec.sources_.push_back({u, probe.etag_, probe.last_modified_});
            }
            return rec;
        };

        std::atomic<std::uint64_t> live_bytes{completed_ranges.completedBytes()};

        // 5. Execute download (multi-segment if length known & Range supported, else single
        // stream).
        if (!probe.is_compressed_transfer_ && probe.total_length_.has_value() &&
            *probe.total_length_ > 0U && probe.accept_ranges_)
        {
            const std::uint64_t total_len = *probe.total_length_;
            result.total_bytes_ = total_len;

            const auto min_split = static_cast<std::uint64_t>(
                std::max<std::int64_t>(1024, opts.getInt64(PrefId::min_split_size)));
            const auto piece_selector =
                segment::parsePieceSelectorMode(opts.getView(PrefId::stream_piece_selector));
            const bool eta_tail_split = opts.getBool(PrefId::enable_eta_tail_split);
            segment::SegmentScheduler scheduler(total_len, min_split, completed_ranges,
                                                piece_selector, eta_tail_split);
            if (runtime_)
            {
                runtime_->eta_tail_split_.store(eta_tail_split, std::memory_order_relaxed);
                scheduler.setEtaTailSplitFlag(&runtime_->eta_tail_split_);
            }

            const bool eager_persist = resumed || existing.has_value() ||
                                       imported_legacy_ctrl.has_value() ||
                                       opts.getBool(PrefId::force_save);
            if (eager_persist)
            {
                persisted_task_id = co_await resume_db_->asyncUpsertTask(buildResumeRecord(
                    storage::PersistedTaskState::active, completed_ranges, total_len));
            }
            if (imported_legacy_ctrl.has_value() && opts.getBool(PrefId::remove_control_file))
            {
                co_await blocking_pool_->asyncRun(
                    [&]() -> void
                    {
                        std::error_code ec;
                        std::filesystem::remove(*imported_legacy_ctrl, ec);
                    });
                imported_legacy_ctrl.reset();
            }

            if (stopping())
                co_return interrupted();
            const auto split_opt =
                static_cast<std::size_t>(std::max<std::int64_t>(1, opts.getInt64(PrefId::split)));
            const std::size_t max_possible_splits =
                static_cast<std::size_t>(std::max<std::uint64_t>(1U, total_len / min_split));
            const std::size_t worker_count =
                std::min({split_opt, selector.capacity(), max_possible_splits});

            constexpr std::size_t mib = 1024UZ * 1024;
            constexpr auto default_cache_size = 16 * mib;
            constexpr auto large_file_size = 64 * mib;
            const bool direct =
                single_http && !resumed && identity_encoding && probe.final_uri_ == uris_.front() &&
                cache_bytes == default_cache_size && min_split >= mib && worker_count > 0 &&
                worker_count <= segment::HttpSegmentGate::max_workers;
            if (uris_.size() == 1 && !resumed && identity_encoding &&
                probe.final_uri_ == uris_.front() && cache_bytes == default_cache_size &&
                !eager_persist && worker_count >= 2 &&
                worker_count <= storage::WriteDiskCache::max_coordinated_writers_ &&
                total_len >= large_file_size && min_split == mib &&
                piece_selector == segment::PieceSelectorMode::default_largest &&
                preopened_http_stream && preopened_http_stream->isIdentityHttp2Body())
            {
                disk_cache.enableCoordination(total_len);
            }
            const bool non_http_lane_borrow =
                !resumed && cache_bytes >= mib && worker_count > 0 &&
                worker_count <= segment::HttpSegmentGate::max_workers &&
                (probe.protocol_ == UriProtocol::ftp || probe.protocol_ == UriProtocol::ftps ||
                 probe.protocol_ == UriProtocol::sftp);
            if (!direct)
                ticket.release();
            std::optional<segment::HttpSegmentGate> gate;
            if (direct && worker_count > 1 && ticket.concurrent())
            {
                gate.emplace(worker_count, total_len, min_split,
                             boost::cobalt::this_thread::get_executor());
            }
            std::array<bool, segment::HttpSegmentGate::max_workers> direct_reads{};
            segment::WorkerContext worker_ctx;
            worker_ctx.gate_ = gate ? &*gate : nullptr;
            worker_ctx.allow_large_direct_read_ = (worker_count > 1U);
            worker_ctx.allow_lane_borrow_ = non_http_lane_borrow;
            worker_ctx.scheduler_ = &scheduler;
            worker_ctx.disk_cache_ = &disk_cache;
            worker_ctx.rate_limiter_ = rate_limiter_;
            worker_ctx.task_download_bucket_ = task_bucket;
            worker_ctx.stop_flag_ = stop_flag_;
            worker_ctx.task_stopping_ = runtime_ ? runtime_->stopping_.get() : nullptr;
            worker_ctx.live_bytes_counter_ = runtime_ ? &runtime_->bytes_ : &live_bytes;
            worker_ctx.live_bytes_counter_->store(completed_ranges.completedBytes());
            worker_ctx.options_.max_tries_ = static_cast<std::uint32_t>(
                std::max<std::int64_t>(0, opts.getInt64(PrefId::max_tries)));
            worker_ctx.options_.retry_wait_sec_ = static_cast<std::uint32_t>(
                std::max<std::int64_t>(0, opts.getInt64(PrefId::retry_wait)));
            worker_ctx.options_.lowest_speed_limit_ = static_cast<std::uint64_t>(
                std::max<std::int64_t>(0, opts.getInt64(PrefId::lowest_speed_limit)));

            std::atomic<bool> workers_done{false};
            const auto auto_save_sec =
                std::max<std::int64_t>(0, opts.getInt64(PrefId::auto_save_interval));

            boost::asio::steady_timer autosave_timer(boost::cobalt::this_thread::get_executor());
            auto auto_saver = [&]() -> boost::cobalt::promise<void>
            {
                if (auto_save_sec <= 0)
                {
                    co_return;
                }
                std::uint64_t last_saved_version = disk_cache.flushedVersion();
                while (!workers_done.load(std::memory_order_relaxed) && !stopping())
                {
                    autosave_timer.expires_after(std::chrono::seconds(auto_save_sec));
                    try
                    {
                        co_await autosave_timer.async_wait(boost::cobalt::use_op);
                    }
                    catch (...)
                    {
                        co_return;
                    }
                    if (!workers_done.load(std::memory_order_relaxed))
                    {
                        const auto cur_ver = disk_cache.flushedVersion();
                        if (cur_ver == last_saved_version)
                        {
                            continue;
                        }
                        auto checkpoint = disk_cache.committedRanges();
                        co_await disk_adaptor->syncData();
                        if (persisted_task_id > 0)
                        {
                            co_await resume_db_->asyncUpdateProgress(
                                persisted_task_id, checkpoint.completedBytes(), 0U, checkpoint);
                        }
                        else
                        {
                            persisted_task_id =
                                co_await resume_db_->asyncUpsertTask(buildResumeRecord(
                                    storage::PersistedTaskState::active, checkpoint, total_len));
                        }
                        last_saved_version = cur_ver;
                    }
                }
            };

            std::vector<boost::cobalt::promise<void>> tasks;
            tasks.reserve(worker_count);
            for (std::size_t i = 0U; i < worker_count; ++i)
            {
                bool* direct_read = direct ? &direct_reads[i] : nullptr;
                auto* preopened = (i == 0U && preopened_http_stream.has_value())
                                      ? &preopened_http_stream
                                      : nullptr;
                worker_ctx.slot_ = i;
                worker_ctx.direct_read_ = direct_read;
                auto source = pro::make_proxy<segment::RangeSourceFacade, MultiProtocolRangeSource>(
                    http_client, ftp_client, sftp_client, effective_uris, i, probe.etag_, selector,
                    runtime_, probe.total_length_, direct_read, preopened);
                tasks.push_back(segment::runSegmentWorker(std::move(source), worker_ctx));
            }

            auto autosave_task = auto_saver();
            auto outcomes = co_await boost::cobalt::gather(std::move(tasks));
            // A late stop must not detach an eager flush or close while the blocking
            // pool still borrows the disk adaptor. Finish the checkpoint before returning.
            co_await boost::asio::this_coro::reset_cancellation_state(
                boost::asio::disable_cancellation{});
            if (gate)
                gate->close();
            ticket.release();
            workers_done.store(true, std::memory_order_relaxed);
            autosave_timer.cancel();
            std::exception_ptr autosave_error;
            try
            {
                co_await autosave_task;
            }
            catch (...)
            {
                autosave_error = std::current_exception();
            }

            co_await disk_cache.flush();
            co_await disk_adaptor->flushAndClose();
            if (autosave_error)
            {
                try
                {
                    std::rethrow_exception(autosave_error);
                }
                catch (const std::exception& ex)
                {
                    A2_LOG_WARN("Periodic resume checkpoint failed: {}", ex.what());
                }
            }

            result.downloaded_bytes_ = scheduler.completedBytes();

            const bool complete = scheduler.isComplete();
            if (!complete)
            {
                auto checkpoint = buildResumeRecord(storage::PersistedTaskState::paused,
                                                    disk_cache.committedRanges(), total_len);
                if (runtime_ && !runtime_->replacement_origin_.empty())
                    co_await blocking_pool_->asyncRun([&checkpoint]
                                                      { updatePausedStamp(checkpoint); });
                persisted_task_id = co_await resume_db_->asyncUpsertTask(std::move(checkpoint));
            }
            co_await boost::asio::this_coro::reset_cancellation_state();
            if (stopping())
            {
                co_return interrupted();
            }
            if (!complete)
            {
                for (const auto& outcome : outcomes)
                {
                    if (outcome.has_error())
                    {
                        try
                        {
                            std::rethrow_exception(outcome.error());
                        }
                        catch (const std::exception& ex)
                        {
                            result.error_message_ = ex.what();
                            break;
                        }
                    }
                }
                result.exit_code_ =
                    (probe.protocol_ == UriProtocol::ftp || probe.protocol_ == UriProtocol::ftps)
                        ? ExitCode::ftp_protocol_error
                        : ExitCode::network_problem;
                co_return result;
            }
        }
        else
        {
            ticket.release();
            // Single-stream fallback (unknown length, gzipped transfer, or server without Range).
            auto source = pro::make_proxy<segment::RangeSourceFacade, MultiProtocolRangeSource>(
                http_client, ftp_client, sftp_client, effective_uris, 0U, std::string{}, selector,
                runtime_, probe.total_length_, nullptr, &preopened_http_stream);
            (void)co_await source->openRange(0U, std::nullopt);

            storage::WriteDiskCache::Lane lane;
            std::vector<std::byte> buf;
            std::optional<boost::asio::steady_timer> rate_timer;
            std::uint64_t offset = 0U;
            const bool borrowed = lane.borrow(disk_cache, offset);
            if (!borrowed)
                buf.resize(256U * 1024U);
            const auto bucket = source->protocolBucket();
            constexpr std::uint64_t large_chunk_min_rate = 32ULL * 1024ULL * 1024ULL;
            std::exception_ptr read_error;
            try
            {
                while (!stopping())
                {
                    const auto eff_limit =
                        rate_limiter_->effectiveDownloadLimit(bucket, task_bucket);
                    const bool unlimited = (eff_limit == 0ULL);
                    const std::size_t want =
                        (borrowed && (unlimited || eff_limit >= large_chunk_min_rate))
                            ? (1024UZ * 1024UZ)
                            : (256U * 1024U);
                    auto dest = borrowed ? lane.writable(want) : std::span(buf).first(want);
                    const std::size_t got = co_await source->readChunk(dest);
                    if (got == 0U)
                    {
                        break;
                    }
                    if (!unlimited)
                    {
                        const auto wait_ns =
                            rate_limiter_->reserveDownload(bucket, task_bucket, got);
                        if (wait_ns > std::chrono::nanoseconds::zero())
                        {
                            if (!rate_timer)
                                rate_timer.emplace(boost::cobalt::this_thread::get_executor());
                            rate_timer->expires_after(wait_ns);
                            co_await rate_timer->async_wait(boost::cobalt::use_op);
                        }
                    }
                    if (borrowed)
                    {
                        if (!lane.tryCommit(offset, got))
                            co_await lane.commit(offset, got);
                    }
                    else
                    {
                        co_await disk_cache.write(offset, dest.first(got));
                    }
                    offset += got;
                    if (runtime_)
                        runtime_->bytes_ = offset;
                }
            }
            catch (...)
            {
                read_error = std::current_exception();
            }
            lane.release();
            co_await boost::asio::this_coro::reset_cancellation_state();
            if (!stopping() && !read_error)
            {
                try
                {
                    co_await source->finishClean();
                }
                catch (...)
                {
                }
            }
            source->close();
            // Keep protocol shutdown cancellable. Only shield the outstanding disk work.
            co_await boost::asio::this_coro::reset_cancellation_state(
                boost::asio::disable_cancellation{});
            co_await disk_cache.flush();
            co_await disk_adaptor->flushAndClose();
            co_await boost::asio::this_coro::reset_cancellation_state();

            if (read_error && !stopping())
                std::rethrow_exception(read_error);
            result.total_bytes_ = offset;
            result.downloaded_bytes_ = offset;

            if (stopping())
            {
                result.exit_code_ = ExitCode::in_progress;
                co_return result;
            }
        }

        if (declared && *declared != result.downloaded_bytes_)
            throw std::runtime_error("Metalink download size mismatch");
        uint64_t piece_length;
        std::string algorithm;
        if (metadata >> piece_length >> algorithm)
        {
            if (!piece_length || !checksum::DigestEngine::isSupported(algorithm))
                throw std::invalid_argument("Invalid Metalink piece information");
            storage::SingleFileDiskAdaptor file(final_path, *blocking_pool_);
            co_await file.openOrCreate(result.downloaded_bytes_, false);
            std::vector<std::byte> buffer(65536);
            std::string expected;
            uint64_t offset = 0;
            while (metadata >> expected)
            {
                if (offset >= result.downloaded_bytes_)
                    throw std::invalid_argument("Excess Metalink piece hashes");
                auto count = std::min(piece_length, result.downloaded_bytes_ - offset);
                auto hash = checksum::DigestEngine::create(algorithm);
                for (uint64_t done = 0; done < count;)
                {
                    auto dest =
                        std::span(buffer).first(std::min<uint64_t>(count - done, buffer.size()));
                    auto n = co_await file.readAt(offset + done, dest);
                    if (!n)
                        throw std::runtime_error("Short Metalink verification read");
                    hash->update(dest.first(n));
                    done += n;
                }
                bool valid = hash->finalizeHex() == expected;
                auto limit = opts.getInt64(PrefId::max_tries);
                for (size_t attempt = 0;
                     !valid && (limit == 0 || attempt < static_cast<size_t>(limit)); ++attempt)
                {
                    if (stopping())
                    {
                        result.exit_code_ = ExitCode::in_progress;
                        co_return result;
                    }
                    auto& url = effective_uris[(attempt + 1) % effective_uris.size()];
                    std::vector<std::string> mirror{url};
                    segment::UriSelector one(mirror, stats, "inorder", 1);
                    MultiProtocolRangeSource source(http_client, ftp_client, sftp_client, mirror, 0,
                                                    {}, one, runtime_, probe.total_length_);
                    try
                    {
                        if (!(co_await source.openRange(offset, offset + count - 1)) && offset)
                            throw std::runtime_error("Mirror cannot repair a partial range");
                        hash = checksum::DigestEngine::create(algorithm);
                        for (uint64_t done = 0; done < count;)
                        {
                            auto dest = std::span(buffer).first(
                                std::min<uint64_t>(count - done, buffer.size()));
                            auto n = co_await source.readChunk(dest);
                            if (!n)
                                throw std::runtime_error("Short Metalink repair read");
                            co_await rate_limiter_->acquireDownload(source.protocolBucket(),
                                                                    task_bucket, n);
                            hash->update(dest.first(n));
                            co_await file.writeAt(offset + done, dest.first(n));
                            done += n;
                        }
                        valid = hash->finalizeHex() == expected;
                    }
                    catch (const std::exception&)
                    {
                        if (stopping())
                            throw;
                    }
                    source.close();
                }
                if (!valid)
                {
                    result.exit_code_ = ExitCode::checksum_error;
                    result.error_message_ = "Metalink piece verification failed";
                    co_return result;
                }
                offset += count;
            }
            co_await file.flushAndClose();
            if (offset != result.downloaded_bytes_)
                throw std::invalid_argument("Missing Metalink piece hashes");
        }
        // 6. Apply --remote-time if enabled and timestamp was provided by server.
        if (opts.getBool(PrefId::remote_time) && probe.remote_mtime_.has_value())
        {
            co_await blocking_pool_->asyncRun(
                [&] { disk_adaptor->applyRemoteTime(*probe.remote_mtime_); });
        }

        // 7. Verify --checksum if configured.
        if (const auto checksum_spec = opts.getView(PrefId::checksum); !checksum_spec.empty())
        {
            const bool matched = co_await checksum::DigestEngine::asyncVerifyFile(
                *blocking_pool_, final_path, checksum_spec);
            if (!matched)
            {
                result.exit_code_ = ExitCode::checksum_error;
                result.error_message_ = [&]() NO_INLINE
                { return std::format("Checksum verification failed for '{}'", checksum_spec); }();
                co_return result;
            }
        }

        // 8. Cleanup resume DB entry and save cookies if requested.
        if (persisted_task_id > 0LL)
        {
            co_await resume_db_->asyncDeleteTask(persisted_task_id);
        }
        if (const auto save_cookies = opts.getView(PrefId::save_cookies);
            !save_cookies.empty() && &cookie_store == &local_cookies)
        {
            co_await cookie_store.asyncSaveToNetscapeFile(*blocking_pool_,
                                                          std::string(save_cookies));
        }

        A2_LOG_NOTICE("Download complete [{}]: '{}' ({} bytes)", protocolName(probe.protocol_),
                      final_path_str, result.downloaded_bytes_);
        result.exit_code_ = ExitCode::finished;
        co_return result;
    }
} // namespace aria2_next::core
