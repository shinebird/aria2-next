#include "protocol/ftp/FtpClient.hpp"
#include "net/AnyStream.hpp"
#include "net/ProxyTunnel.hpp"
#include "net/TlsStream.hpp"
#include "protocol/ftp/FtpReply.hpp"
#include "util/Compiler.hpp"
#include "util/Netrc.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

#include <boost/asio/buffer.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/write.hpp>
#include <boost/cobalt/join.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/error_code.hpp>

namespace aria2_next::protocol::ftp
{
    namespace
    {
        auto selectProxy(const FtpClientConfig& cfg, std::string_view host) -> net::ProxyConfig
        {
            if (net::matchesNoProxy(host, cfg.no_proxy_))
            {
                return {};
            }
            net::ProxyConfig proxy = cfg.proxy_;
            if (proxy.kind_ == net::ProxyKind::http)
            {
                proxy.use_connect_tunnel_ = true;
            }
            return proxy;
        }

        auto resolveCredentials(const ParsedFtpUri& uri, const FtpClientConfig& cfg)
            -> std::pair<std::string, std::string>
        {
            if (!uri.user_.empty())
            {
                return {uri.user_, uri.password_};
            }
            if (!cfg.ftp_user_.empty())
            {
                return {cfg.ftp_user_, cfg.ftp_passwd_};
            }
            if (cfg.netrc_)
            {
                if (const auto netrc = cfg.netrc_->lookup(uri.host_))
                {
                    return {netrc->username_, netrc->password_};
                }
            }
            return {"anonymous", "ARIA2USER@"};
        }

        auto isThreeDigits(std::string_view line) noexcept -> bool
        {
            return line.size() >= 3U && line[0] >= '0' && line[0] <= '9' && line[1] >= '0' &&
                   line[1] <= '9' && line[2] >= '0' && line[2] <= '9';
        }

        auto parseCode(std::string_view line) noexcept -> std::uint16_t
        {
            return static_cast<std::uint16_t>((line[0] - '0') * 100 + (line[1] - '0') * 10 +
                                              (line[2] - '0'));
        }

        // Plain-socket line reader used ONLY before Explicit FTPS AUTH TLS upgrade.
        auto readPlainLine(net::CobaltTcpSocket& sock, std::string& rx_buf)
            -> boost::cobalt::promise<std::string>
        {
            const std::size_t n = co_await boost::asio::async_read_until(
                sock, boost::asio::dynamic_buffer(rx_buf), "\n", boost::cobalt::use_op);
            std::string line = rx_buf.substr(0U, n);
            rx_buf.erase(0U, n);
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n'))
            {
                line.pop_back();
            }
            co_return line;
        }

        auto readPlainReply(net::CobaltTcpSocket& sock, std::string& rx_buf)
            -> boost::cobalt::promise<FtpReply>
        {
            std::string first = co_await readPlainLine(sock, rx_buf);
            if (!isThreeDigits(first))
            {
                auto msg = [&]() NO_INLINE
                { return std::format("Malformed FTP reply line: '{}'", first); }();
                throw std::runtime_error(msg);
            }
            const std::uint16_t code = parseCode(first);
            std::string body = first.size() > 4U ? first.substr(4U) : std::string{};
            if (first.size() >= 4U && first[3] == '-')
            {
                const std::string end_prefix = first.substr(0U, 3U) + " ";
                while (true)
                {
                    std::string next = co_await readPlainLine(sock, rx_buf);
                    if (next.starts_with(end_prefix))
                    {
                        body = next.size() > 4U ? next.substr(4U) : std::string{};
                        break;
                    }
                }
            }
            co_return FtpReply{code, std::move(body)};
        }

        struct FtpSessionKey
        {
                std::string host_;
                std::uint16_t port_ = 21U;
                std::string user_;
                FtpSecurityMode security_ = FtpSecurityMode::none;
                FtpTransferType type_ = FtpTransferType::binary;

                [[nodiscard]] auto operator==(const FtpSessionKey&) const noexcept
                    -> bool = default;
        };

        struct FtpControlSession
        {
                FtpSessionKey key_;
                net::AnyStream control_;
                std::string rx_buf_;
                net::TlsSessionSlot tls_session_slot_;
                boost::asio::ip::address local_addr_;
                boost::asio::ip::address remote_addr_;
                std::string initial_pwd_;
                std::vector<std::string> current_dir_segments_;
                bool current_is_root_ = false;
                bool epsv_supported_ = true;
                bool eprt_supported_ = true;

                auto readLine() -> boost::cobalt::promise<std::string>
                {
                    while (true)
                    {
                        if (const auto nl = rx_buf_.find('\n'); nl != std::string::npos)
                        {
                            std::string line = rx_buf_.substr(0U, nl);
                            rx_buf_.erase(0U, nl + 1U);
                            if (!line.empty() && line.back() == '\r')
                            {
                                line.pop_back();
                            }
                            co_return line;
                        }
                        std::array<std::byte, 4096> chunk{};
                        const std::size_t got = co_await control_.readSomeOrEof(chunk);
                        if (got == 0U)
                        {
                            throw std::runtime_error("FTP control connection closed unexpectedly");
                        }
                        rx_buf_.append(reinterpret_cast<const char*>(chunk.data()),
                                       got); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                    }
                }

                auto readReply() -> boost::cobalt::promise<FtpReply>
                {
                    std::string first = co_await readLine();
                    if (!isThreeDigits(first))
                    {
                        auto msg = [&]() NO_INLINE
                        { return std::format("Malformed FTP reply: '{}'", first); }();
                        throw std::runtime_error(msg);
                    }
                    const std::uint16_t code = parseCode(first);
                    std::string body = first.size() > 4U ? first.substr(4U) : std::string{};
                    if (first.size() >= 4U && first[3] == '-')
                    {
                        const std::string end_prefix = first.substr(0U, 3U) + " ";
                        while (true)
                        {
                            std::string next = co_await readLine();
                            if (next.starts_with(end_prefix))
                            {
                                body = next.size() > 4U ? next.substr(4U) : std::string{};
                                break;
                            }
                        }
                    }
                    co_return FtpReply{code, std::move(body)};
                }

                auto sendCommand(std::string_view cmd) -> boost::cobalt::promise<FtpReply>
                {
                    std::string wire;
                    wire.reserve(cmd.size() + 2U);
                    wire.append(cmd);
                    wire.append("\r\n");
                    co_await control_.writeAll(std::as_bytes(std::span<const char>(wire)));
                    co_return co_await readReply();
                }

                auto ensureDirectory(bool is_abs_root, const std::vector<std::string>& segments)
                    -> boost::cobalt::promise<void>
                {
                    if (current_is_root_ == is_abs_root && current_dir_segments_ == segments)
                    {
                        co_return;
                    }

                    if (is_abs_root)
                    {
                        const auto r = co_await sendCommand("CWD /");
                        if (r.code_ != 250U)
                        {
                            auto msg = [&]() NO_INLINE
                            {
                                return std::format("FTP CWD / failed ({} {})", r.code_, r.message_);
                            }();
                            throw std::runtime_error(msg);
                        }
                    }
                    else if (!initial_pwd_.empty() &&
                             (!current_dir_segments_.empty() || current_is_root_))
                    {
                        const auto cwd_cmd = [&]() NO_INLINE
                        { return std::format("CWD {}", initial_pwd_); }();
                        const auto r = co_await sendCommand(cwd_cmd);
                        if (r.code_ != 250U)
                        {
                            auto msg = [&]() NO_INLINE
                            {
                                return std::format("FTP CWD {} failed ({} {})", initial_pwd_,
                                                   r.code_, r.message_);
                            }();
                            throw std::runtime_error(msg);
                        }
                    }

                    for (const auto& seg : segments)
                    {
                        const auto cwd_cmd = [&]() NO_INLINE
                        { return std::format("CWD {}", seg); }();
                        const auto r = co_await sendCommand(cwd_cmd);
                        if (r.code_ != 250U)
                        {
                            auto msg = [&]() NO_INLINE
                            {
                                return std::format("FTP CWD '{}' failed ({} {})", seg, r.code_,
                                                   r.message_);
                            }();
                            throw std::runtime_error(msg);
                        }
                    }

                    current_is_root_ = is_abs_root;
                    current_dir_segments_ = segments;
                }

                auto close() noexcept -> void { control_.close(); }
        };
    } // namespace

    struct FtpClient::Impl
    {
            net::DnsResolver* resolver_ = nullptr;
            net::ClientTlsContext* tls_context_ = nullptr;
            FtpClientConfig config_;
            std::vector<std::unique_ptr<FtpControlSession>> idle_sessions_;
            std::unordered_set<std::string> no_epsv_hosts_;

            [[nodiscard]] static auto makeHostPortKey(const ParsedFtpUri& uri) -> std::string
            {
                return util::toLowerAscii(uri.host_) + ":" + std::to_string(uri.port_);
            }

            auto takeIdleSession(const FtpSessionKey& key, bool require_initial_pwd)
                -> std::unique_ptr<FtpControlSession>
            {
                if (!config_.reuse_connection_)
                {
                    return nullptr;
                }
                for (auto it = idle_sessions_.begin(); it != idle_sessions_.end(); ++it)
                {
                    const auto& s = *it;
                    const bool pwd_ok = !require_initial_pwd || !s->initial_pwd_.empty() ||
                                        (!s->current_is_root_ && s->current_dir_segments_.empty());
                    if (s->key_ == key && pwd_ok)
                    {
                        auto sess = std::move(*it);
                        idle_sessions_.erase(it);
                        return sess;
                    }
                }
                return nullptr;
            }

            auto returnIdleSession(std::unique_ptr<FtpControlSession> sess) -> void
            {
                if (config_.reuse_connection_ && sess && sess->control_.valid())
                {
                    idle_sessions_.push_back(std::move(sess));
                }
            }

            auto connectNewSession(const ParsedFtpUri& uri, FtpTransferType xfer_type)
                -> boost::cobalt::promise<std::unique_ptr<FtpControlSession>>
            {
                const auto [user, pass] = resolveCredentials(uri, config_);
                const auto proxy = selectProxy(config_, uri.host_);

                auto* ssl_ctx = uri.security_ == FtpSecurityMode::none
                                    ? nullptr
                                    : co_await tls_context_->asyncGet();
                auto tcp_sock =
                    co_await net::connectThroughProxy(*resolver_, proxy, uri.host_, uri.port_);
                if (proxy.kind_ == net::ProxyKind::none)
                {
                    boost::system::error_code nodelay_ec;
                    tcp_sock.set_option(boost::asio::ip::tcp::no_delay(true), nodelay_ec);
                }

                auto sess = std::make_unique<FtpControlSession>();
                sess->key_ = FtpSessionKey{uri.host_, uri.port_, user, uri.security_, xfer_type};

                boost::system::error_code ep_ec;
                const auto local_ep = tcp_sock.local_endpoint(ep_ec);
                if (!ep_ec)
                {
                    sess->local_addr_ = local_ep.address();
                }
                const auto remote_ep = tcp_sock.remote_endpoint(ep_ec);
                if (!ep_ec)
                {
                    sess->remote_addr_ = remote_ep.address();
                }

                auto makeControlTlsOpts = [&]() -> net::TlsHandshakeOptions
                {
                    net::TlsHandshakeOptions hs;
                    hs.sni_host_ = uri.host_;
                    hs.verify_peer_ = config_.check_certificate_;
                    hs.split_client_hello_size_ = config_.tls_split_size_;
                    hs.split_mode_ = config_.tls_split_mode_;
                    hs.session_slot_ = &sess->tls_session_slot_;
                    hs.bind_control_session_ = true;
                    hs.session_cache_key_ = makeHostPortKey(uri) + "|ftps";
                    return hs;
                };

                if (uri.security_ == FtpSecurityMode::implicit_tls)
                {
                    sess->control_ = co_await net::upgradeToTlsStream(std::move(tcp_sock), *ssl_ctx,
                                                                      makeControlTlsOpts());
                    const auto greet = co_await sess->readReply();
                    if (greet.code_ != 220U)
                    {
                        auto msg = [&]() NO_INLINE
                        {
                            return std::format("Unexpected FTPS greeting ({} {})", greet.code_,
                                               greet.message_);
                        }();
                        throw std::runtime_error(msg);
                    }
                }
                else if (uri.security_ == FtpSecurityMode::explicit_tls)
                {
                    std::string pre_rx;
                    const auto greet = co_await readPlainReply(tcp_sock, pre_rx);
                    if (greet.code_ != 220U)
                    {
                        auto msg = [&]() NO_INLINE
                        {
                            return std::format("Unexpected FTP greeting ({} {})", greet.code_,
                                               greet.message_);
                        }();
                        throw std::runtime_error(msg);
                    }

                    constexpr std::string_view auth_tls = "AUTH TLS\r\n";
                    co_await boost::asio::async_write(tcp_sock, boost::asio::buffer(auth_tls),
                                                      boost::cobalt::use_op);
                    auto auth_rep = co_await readPlainReply(tcp_sock, pre_rx);
                    if (auth_rep.code_ != 234U)
                    {
                        constexpr std::string_view auth_ssl = "AUTH SSL\r\n";
                        co_await boost::asio::async_write(tcp_sock, boost::asio::buffer(auth_ssl),
                                                          boost::cobalt::use_op);
                        auth_rep = co_await readPlainReply(tcp_sock, pre_rx);
                        if (auth_rep.code_ != 234U)
                        {
                            auto msg = [&]() NO_INLINE
                            {
                                return std::format("FTPS AUTH TLS rejected ({} {})", auth_rep.code_,
                                                   auth_rep.message_);
                            }();
                            throw std::runtime_error(msg);
                        }
                    }

                    sess->control_ = co_await net::upgradeToTlsStream(std::move(tcp_sock), *ssl_ctx,
                                                                      makeControlTlsOpts());
                }
                else
                {
                    sess->control_ = net::wrapTcpSocket(std::move(tcp_sock));
                    const auto greet = co_await sess->readReply();
                    if (greet.code_ != 220U)
                    {
                        auto msg = [&]() NO_INLINE
                        {
                            return std::format("Unexpected FTP greeting ({} {})", greet.code_,
                                               greet.message_);
                        }();
                        throw std::runtime_error(msg);
                    }
                }

                // Login USER / PASS
                const auto user_cmd = [&]() NO_INLINE { return std::format("USER {}", user); }();
                const auto user_rep = co_await sess->sendCommand(user_cmd);
                if (user_rep.code_ == 331U)
                {
                    const auto pass_cmd = [&]() NO_INLINE
                    { return std::format("PASS {}", pass); }();
                    const auto pass_rep = co_await sess->sendCommand(pass_cmd);
                    if (pass_rep.code_ != 230U)
                    {
                        auto msg = [&]() NO_INLINE
                        {
                            return std::format("FTP login failed ({} {})", pass_rep.code_,
                                               pass_rep.message_);
                        }();
                        throw std::runtime_error(msg);
                    }
                }
                else if (user_rep.code_ != 230U)
                {
                    auto msg = [&]() NO_INLINE
                    {
                        return std::format("FTP USER rejected ({} {})", user_rep.code_,
                                           user_rep.message_);
                    }();
                    throw std::runtime_error(msg);
                }

                // FTPS data channel protection (RFC 4217)
                if (uri.security_ != FtpSecurityMode::none)
                {
                    const auto pbsz = co_await sess->sendCommand("PBSZ 0");
                    if (pbsz.code_ != 200U)
                    {
                        auto msg = [&]() NO_INLINE
                        {
                            return std::format("FTPS PBSZ 0 failed ({} {})", pbsz.code_,
                                               pbsz.message_);
                        }();
                        throw std::runtime_error(msg);
                    }
                    const auto prot = co_await sess->sendCommand("PROT P");
                    if (prot.code_ != 200U)
                    {
                        auto msg = [&]() NO_INLINE
                        {
                            return std::format("FTPS PROT P failed ({} {})", prot.code_,
                                               prot.message_);
                        }();
                        throw std::runtime_error(msg);
                    }
                }

                // Representation type
                const std::string_view type_cmd =
                    (xfer_type == FtpTransferType::ascii) ? "TYPE A" : "TYPE I";
                const auto type_rep = co_await sess->sendCommand(type_cmd);
                if (type_rep.code_ != 200U)
                {
                    auto msg = [&]() NO_INLINE
                    {
                        return std::format("FTP {} failed ({} {})", type_cmd, type_rep.code_,
                                           type_rep.message_);
                    }();
                    throw std::runtime_error(msg);
                }

                // Record initial PWD only when session reuse may need to return from a relative
                // dir.
                if (config_.reuse_connection_ && !uri.is_absolute_root_)
                {
                    const auto pwd_rep = co_await sess->sendCommand("PWD");
                    if (pwd_rep.code_ == 257U)
                    {
                        if (const auto pwd = parsePwdReply(pwd_rep.message_))
                        {
                            sess->initial_pwd_ = *pwd;
                        }
                    }
                }

                co_return sess;
            }

            auto acquireSession(const ParsedFtpUri& uri, FtpTransferType xfer_type)
                -> boost::cobalt::promise<std::unique_ptr<FtpControlSession>>
            {
                const auto [user, _] = resolveCredentials(uri, config_);
                const FtpSessionKey key{uri.host_, uri.port_, user, uri.security_, xfer_type};
                if (auto pooled = takeIdleSession(key, !uri.is_absolute_root_))
                {
                    try
                    {
                        co_await pooled->ensureDirectory(uri.is_absolute_root_, uri.dir_segments_);
                        co_return pooled;
                    }
                    catch (...)
                    {
                        pooled->close();
                    }
                }

                auto fresh = co_await connectNewSession(uri, xfer_type);
                co_await fresh->ensureDirectory(uri.is_absolute_root_, uri.dir_segments_);
                co_return fresh;
            }
    };

    struct FtpRangeStream::Impl
    {
            std::shared_ptr<FtpClient::Impl> client_impl_;
            std::unique_ptr<FtpControlSession> session_;
            net::AnyStream data_stream_;
            bool is_partial_ = false;
            bool reached_eof_ = false;
            bool finalized_ = false;
    };

    FtpRangeStream::FtpRangeStream() noexcept = default;
    FtpRangeStream::FtpRangeStream(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
    FtpRangeStream::~FtpRangeStream() { close(); }
    FtpRangeStream::FtpRangeStream(FtpRangeStream&&) noexcept = default;
    auto FtpRangeStream::operator=(FtpRangeStream&&) noexcept -> FtpRangeStream& = default;

    auto FtpRangeStream::isPartialContent() const noexcept -> bool
    {
        return impl_ != nullptr && impl_->is_partial_;
    }

    auto FtpRangeStream::asyncReadChunk(std::span<std::byte> out)
        -> boost::cobalt::promise<std::size_t>
    {
        if (!impl_ || !impl_->data_stream_.valid() || out.empty() || impl_->reached_eof_)
        {
            co_return 0U;
        }
        const std::size_t got = co_await impl_->data_stream_.readSomeOrEof(out);
        if (got == 0U)
        {
            impl_->reached_eof_ = true;
            impl_->data_stream_.close();
            if (impl_->session_ && !impl_->finalized_)
            {
                impl_->finalized_ = true;
                try
                {
                    const auto done_rep = co_await impl_->session_->readReply();
                    if (done_rep.code_ == 226U || done_rep.code_ == 250U)
                    {
                        impl_->client_impl_->returnIdleSession(std::move(impl_->session_));
                    }
                    else
                    {
                        impl_->session_->close();
                    }
                }
                catch (...)
                {
                    if (impl_->session_)
                    {
                        impl_->session_->close();
                    }
                }
            }
        }
        co_return got;
    }

    auto FtpRangeStream::asyncFinishOrAbort() -> boost::cobalt::promise<void>
    {
        if (!impl_ || impl_->finalized_)
        {
            co_return;
        }
        impl_->finalized_ = true;
        impl_->data_stream_.close();
        if (impl_->session_)
        {
            if (impl_->client_impl_->config_.reuse_connection_)
            {
                try
                {
                    const auto abor_rep = co_await impl_->session_->sendCommand("ABOR");
                    if (abor_rep.code_ == 426U)
                    {
                        const auto second = co_await impl_->session_->readReply();
                        if (second.code_ == 226U || second.code_ == 225U)
                        {
                            impl_->client_impl_->returnIdleSession(std::move(impl_->session_));
                            co_return;
                        }
                    }
                    else if (abor_rep.code_ == 226U || abor_rep.code_ == 225U)
                    {
                        // Guard against the server having emitted 226 Transfer complete before
                        // seeing ABOR, leaving a second 226/225 reply queued on the control stream.
                        auto sync_rep = co_await impl_->session_->sendCommand("NOOP");
                        if (sync_rep.code_ == 226U || sync_rep.code_ == 225U ||
                            sync_rep.code_ == 426U)
                        {
                            sync_rep = co_await impl_->session_->readReply();
                        }
                        if (sync_rep.code_ == 200U || sync_rep.code_ == 500U ||
                            sync_rep.code_ == 502U)
                        {
                            impl_->client_impl_->returnIdleSession(std::move(impl_->session_));
                            co_return;
                        }
                    }
                }
                catch (...)
                {
                }
            }
            impl_->session_->close();
            impl_->session_.reset();
        }
    }

    auto FtpRangeStream::close() noexcept -> void
    {
        if (!impl_)
        {
            return;
        }
        impl_->data_stream_.close();
        if (impl_->session_)
        {
            impl_->session_->close();
            impl_->session_.reset();
        }
        impl_->finalized_ = true;
    }

    FtpClient::FtpClient(net::DnsResolver& resolver, net::ClientTlsContext& tls_context,
                         FtpClientConfig config)
        : impl_(std::make_shared<Impl>())
    {
        impl_->resolver_ = &resolver;
        impl_->tls_context_ = &tls_context;
        impl_->config_ = std::move(config);
    }

    FtpClient::~FtpClient() = default;

    auto FtpClient::asyncProbe(std::string uri, FtpProbeOptions options)
        -> boost::cobalt::promise<FtpProbeResult>
    {
        const auto parsed = parseFtpUri(uri, impl_->config_.default_security_);
        const FtpTransferType xfer_type =
            parsed.uri_type_override_.value_or(impl_->config_.transfer_type_);

        auto sess = co_await impl_->acquireSession(parsed, xfer_type);

        FtpProbeResult out;
        out.suggested_filename_ = parsed.filename_;
        out.is_ftps_ = (parsed.security_ != FtpSecurityMode::none);

        // Optional MDTM for --remote-time
        if (options.need_mtime_)
        {
            const auto mdtm_cmd = [&]() NO_INLINE
            { return std::format("MDTM {}", parsed.filename_); }();
            const auto mdtm_rep = co_await sess->sendCommand(mdtm_cmd);
            if (mdtm_rep.code_ == 213U)
            {
                out.remote_mtime_ = parseMdtmReply(mdtm_rep.message_);
            }
        }

        // SIZE for total length
        const auto size_cmd = [&]() NO_INLINE
        { return std::format("SIZE {}", parsed.filename_); }();
        const auto size_rep = co_await sess->sendCommand(size_cmd);
        if (size_rep.code_ == 213U)
        {
            out.total_length_ = parseSizeReply(size_rep.message_);
        }
        else if (size_rep.code_ == 550U)
        {
            sess->close();
            auto msg = [&]() NO_INLINE
            {
                return std::format("FTP resource not found: '{}' ({} {})", parsed.filename_,
                                   size_rep.code_, size_rep.message_);
            }();
            throw std::runtime_error(msg);
        }

        // Verify REST support (binary mode only per RFC 3659)
        if (options.need_rest_probe_ && xfer_type == FtpTransferType::binary &&
            out.total_length_.has_value() && *out.total_length_ > 0U)
        {
            const auto rest1 = co_await sess->sendCommand("REST 1");
            if (rest1.code_ == 350U)
            {
                const auto rest0 = co_await sess->sendCommand("REST 0");
                if (rest0.code_ == 350U)
                {
                    out.accept_ranges_ = true;
                }
            }
        }

        impl_->returnIdleSession(std::move(sess));
        co_return out;
    }

    auto FtpClient::asyncOpenRange(std::string uri, std::uint64_t range_start,
                                   std::optional<std::uint64_t> /*range_end_inclusive*/)
        -> boost::cobalt::promise<FtpRangeStream>
    {
        const auto parsed = parseFtpUri(uri, impl_->config_.default_security_);
        const FtpTransferType xfer_type =
            parsed.uri_type_override_.value_or(impl_->config_.transfer_type_);
        const auto proxy = selectProxy(impl_->config_, parsed.host_);

        auto sess = co_await impl_->acquireSession(parsed, xfer_type);
        net::CobaltTcpSocket data_tcp(boost::cobalt::this_thread::get_executor());

        if (impl_->config_.pasv_ || proxy.kind_ != net::ProxyKind::none)
        {
            std::optional<PasvEndpoint> pasv_ep;
            const auto host_port_key = FtpClient::Impl::makeHostPortKey(parsed);
            if (sess->epsv_supported_ && !impl_->no_epsv_hosts_.contains(host_port_key))
            {
                const auto epsv_rep = co_await sess->sendCommand("EPSV");
                if (epsv_rep.code_ == 229U)
                {
                    pasv_ep = parseEpsvReply(epsv_rep.message_);
                }
                else
                {
                    sess->epsv_supported_ = false;
                    impl_->no_epsv_hosts_.insert(host_port_key);
                }
            }

            if (!pasv_ep.has_value())
            {
                const auto pasv_rep = co_await sess->sendCommand("PASV");
                if (pasv_rep.code_ != 227U)
                {
                    auto msg = [&]() NO_INLINE
                    {
                        return std::format("FTP PASV failed ({} {})", pasv_rep.code_,
                                           pasv_rep.message_);
                    }();
                    throw std::runtime_error(msg);
                }
                pasv_ep = parsePasvReply(pasv_rep.message_);
            }

            if (!pasv_ep.has_value())
            {
                throw std::runtime_error("Failed to parse FTP EPSV/PASV endpoint");
            }

            std::string data_host = pasv_ep->host_;
            if (data_host.empty())
            {
                data_host = parsed.host_;
            }
            else if (isPrivateOrZeroIpv4(data_host) && !sess->remote_addr_.is_unspecified() &&
                     sess->remote_addr_.is_v4() &&
                     !isPrivateOrZeroIpv4(sess->remote_addr_.to_string()))
            {
                // NAT-safe fallback: server advertised private/zero IPv4 in PASV reply.
                data_host = parsed.host_;
            }

            data_tcp = co_await net::connectThroughProxy(*impl_->resolver_, proxy, data_host,
                                                         pasv_ep->port_,
                                                         impl_->config_.socket_recv_buffer_size_);

            if (range_start > 0U)
            {
                const auto rest_cmd = [&]() NO_INLINE
                { return std::format("REST {}", range_start); }();
                const auto rest_rep = co_await sess->sendCommand(rest_cmd);
                if (rest_rep.code_ != 350U)
                {
                    auto msg = [&]() NO_INLINE
                    {
                        return std::format("FTP REST {} rejected ({} {})", range_start,
                                           rest_rep.code_, rest_rep.message_);
                    }();
                    throw std::runtime_error(msg);
                }
            }

            const auto retr_cmd = [&]() NO_INLINE
            { return std::format("RETR {}", parsed.filename_); }();
            const auto retr_rep = co_await sess->sendCommand(retr_cmd);
            if (retr_rep.code_ != 150U && retr_rep.code_ != 125U)
            {
                auto msg = [&]() NO_INLINE
                {
                    return std::format("FTP RETR '{}' failed ({} {})", parsed.filename_,
                                       retr_rep.code_, retr_rep.message_);
                }();
                throw std::runtime_error(msg);
            }
        }
        else
        {
            // Active mode: EPRT (fallback PORT for IPv4)
            const auto bind_addr =
                sess->local_addr_.is_unspecified()
                    ? boost::asio::ip::address(boost::asio::ip::make_address_v4("127.0.0.1"))
                    : sess->local_addr_;
            boost::asio::ip::tcp::acceptor acceptor(boost::cobalt::this_thread::get_executor(),
                                                    boost::asio::ip::tcp::endpoint(bind_addr, 0U));
            const auto listen_port = acceptor.local_endpoint().port();

            bool active_ok = false;
            if (sess->eprt_supported_)
            {
                const int proto_num = bind_addr.is_v6() ? 2 : 1;
                const auto eprt_cmd = [&]() NO_INLINE
                {
                    return std::format("EPRT |{}|{}|{}|", proto_num, bind_addr.to_string(),
                                       listen_port);
                }();
                const auto eprt_rep = co_await sess->sendCommand(eprt_cmd);
                if (eprt_rep.code_ == 200U)
                {
                    active_ok = true;
                }
                else
                {
                    sess->eprt_supported_ = false;
                }
            }

            if (!active_ok)
            {
                if (!bind_addr.is_v4())
                {
                    throw std::runtime_error("FTP active mode PORT requires IPv4 when EPRT fails");
                }
                const auto b = bind_addr.to_v4().to_bytes();
                const auto port_cmd = [&]() NO_INLINE
                {
                    return std::format("PORT {},{},{},{},{},{}", b[0], b[1], b[2], b[3],
                                       (listen_port >> 8U) & 0xFFU, listen_port & 0xFFU);
                }();
                const auto port_rep = co_await sess->sendCommand(port_cmd);
                if (port_rep.code_ != 200U)
                {
                    auto msg = [&]() NO_INLINE
                    {
                        return std::format("FTP PORT failed ({} {})", port_rep.code_,
                                           port_rep.message_);
                    }();
                    throw std::runtime_error(msg);
                }
            }

            if (range_start > 0U)
            {
                const auto rest_cmd = [&]() NO_INLINE
                { return std::format("REST {}", range_start); }();
                const auto rest_rep = co_await sess->sendCommand(rest_cmd);
                if (rest_rep.code_ != 350U)
                {
                    auto msg = [&]() NO_INLINE
                    {
                        return std::format("FTP REST {} rejected ({} {})", range_start,
                                           rest_rep.code_, rest_rep.message_);
                    }();
                    throw std::runtime_error(msg);
                }
            }

            const auto retr_cmd = [&]() NO_INLINE
            { return std::format("RETR {}", parsed.filename_); }();

            auto accept_coro = [&]() -> boost::cobalt::promise<void>
            { co_await acceptor.async_accept(data_tcp, boost::cobalt::use_op); };
            auto retr_coro = [&]() -> boost::cobalt::promise<FtpReply>
            { co_return co_await sess->sendCommand(retr_cmd); };

            const auto [_, retr_rep] = co_await boost::cobalt::join(accept_coro(), retr_coro());
            net::applySocketRecvBufferSize(data_tcp, impl_->config_.socket_recv_buffer_size_);
            if (retr_rep.code_ != 150U && retr_rep.code_ != 125U)
            {
                auto msg = [&]() NO_INLINE
                {
                    return std::format("FTP RETR '{}' failed ({} {})", parsed.filename_,
                                       retr_rep.code_, retr_rep.message_);
                }();
                throw std::runtime_error(msg);
            }
        }

        net::AnyStream data_stream;
        if (parsed.security_ != FtpSecurityMode::none)
        {
            net::TlsHandshakeOptions data_hs;
            data_hs.sni_host_ = parsed.host_;
            data_hs.verify_peer_ = impl_->config_.check_certificate_;
            data_hs.split_client_hello_size_ = impl_->config_.tls_split_size_;
            data_hs.split_mode_ = impl_->config_.tls_split_mode_;
            data_hs.session_slot_ = &sess->tls_session_slot_;
            data_hs.reuse_control_session_ = true;
            data_hs.input_buffer_size_ = 256U * 1024U;
            auto* ssl_ctx = co_await impl_->tls_context_->asyncGet();
            data_stream = co_await net::upgradeToTlsStream(std::move(data_tcp), *ssl_ctx, data_hs);
        }
        else
        {
            data_stream = net::wrapTcpSocket(std::move(data_tcp));
        }

        auto stream_impl = std::make_unique<FtpRangeStream::Impl>();
        stream_impl->client_impl_ = impl_;
        stream_impl->session_ = std::move(sess);
        stream_impl->data_stream_ = std::move(data_stream);
        stream_impl->is_partial_ = (range_start > 0U);
        co_return FtpRangeStream(std::move(stream_impl));
    }
} // namespace aria2_next::protocol::ftp
