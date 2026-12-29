#include "protocol/sftp/SftpClient.hpp"
#include "net/AnyStream.hpp"
#include "net/ProxyTunnel.hpp"
#include "protocol/http/ContentDisposition.hpp"
#include "util/Compiler.hpp"
#include "util/Netrc.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <format>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/write.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>
#include <boost/url/parse.hpp>

#include <libssh2.h>
#include <libssh2_sftp.h>

namespace aria2_next::protocol::sftp
{
    namespace
    {
        struct Libssh2GlobalInit
        {
                Libssh2GlobalInit() { libssh2_init(0); }
                ~Libssh2GlobalInit() { libssh2_exit(); }
        };

        auto ensureLibssh2Initialized() -> void
        {
            static const Libssh2GlobalInit guard;
            (void)guard;
        }

        struct ParsedSftpUri
        {
                std::string host_;
                std::uint16_t port_ = 22U;
                std::string user_;
                std::string password_;
                std::string remote_path_;
                std::string filename_;
        };

        auto hexVal(char ch) noexcept -> int
        {
            if (ch >= '0' && ch <= '9')
            {
                return ch - '0';
            }
            if (ch >= 'a' && ch <= 'f')
            {
                return 10 + (ch - 'a');
            }
            if (ch >= 'A' && ch <= 'F')
            {
                return 10 + (ch - 'A');
            }
            return -1;
        }

        auto percentDecode(std::string_view encoded) -> std::string
        {
            std::string out;
            out.reserve(encoded.size());
            for (std::size_t i = 0U; i < encoded.size(); ++i)
            {
                if (encoded[i] == '%' && i + 2U < encoded.size())
                {
                    const int hi = hexVal(encoded[i + 1U]);
                    const int lo = hexVal(encoded[i + 2U]);
                    if (hi >= 0 && lo >= 0)
                    {
                        out.push_back(static_cast<char>((hi << 4) | lo));
                        i += 2U;
                        continue;
                    }
                }
                out.push_back(encoded[i]);
            }
            return out;
        }

        auto parseSftpUri(std::string_view uri) -> ParsedSftpUri
        {
            const auto parsed = boost::urls::parse_uri(uri);
            if (!parsed)
            {
                throw std::invalid_argument(std::format("Invalid SFTP URI: '{}'", uri));
            }
            const auto scheme = util::toLowerAscii(parsed->scheme());
            if (scheme != "sftp")
            {
                throw std::invalid_argument(std::format("Unsupported SFTP scheme: '{}'", scheme));
            }

            ParsedSftpUri out;
            out.host_ = std::string(parsed->host_address());
            if (out.host_.empty())
            {
                throw std::invalid_argument(std::format("SFTP URI missing host: '{}'", uri));
            }
            out.port_ =
                (parsed->has_port() && parsed->port_number() != 0U) ? parsed->port_number() : 22U;
            if (parsed->has_userinfo())
            {
                out.user_ = parsed->user();
                out.password_ = parsed->password();
            }

            // RFC / curl / aria2 convention:
            //   sftp://host/dir/file       -> relative "dir/file"
            //   sftp://host/%2Fabs/file    -> absolute "/abs/file"
            //   sftp://host//abs/file      -> absolute "/abs/file"
            std::string_view enc = parsed->encoded_path();
            if (!enc.empty() && enc.front() == '/')
            {
                enc.remove_prefix(1U);
            }
            out.remote_path_ = percentDecode(enc);
            if (out.remote_path_.empty())
            {
                throw std::invalid_argument(std::format("SFTP URI missing file path: '{}'", uri));
            }
            out.filename_ = http::extractFilenameFromUrlPath(out.remote_path_);
            return out;
        }

        auto selectProxy(const SftpClientConfig& cfg, std::string_view host) -> net::ProxyConfig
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

        auto getEnvString(const char* name) -> std::string
        {
#ifdef _WIN32
            char* buf = nullptr;
            std::size_t len = 0U;
            if (_dupenv_s(&buf, &len, name) == 0 && buf != nullptr)
            {
                std::string val(buf);
                std::free(buf);
                return val;
            }
            return {};
#else
            const char* val = std::getenv(name);
            return val != nullptr ? std::string(val) : std::string{};
#endif
        }

        auto resolveCredentials(const ParsedSftpUri& uri, const SftpClientConfig& cfg)
            -> std::pair<std::string, std::string>
        {
            if (!uri.user_.empty())
            {
                return {uri.user_, uri.password_};
            }
            if (!cfg.user_.empty())
            {
                return {cfg.user_, cfg.password_};
            }
            if (cfg.netrc_)
            {
                if (const auto netrc = cfg.netrc_->lookup(uri.host_))
                {
                    return {netrc->username_, netrc->password_};
                }
            }
            std::string env_user = getEnvString("USER");
            if (env_user.empty())
            {
                env_user = getEnvString("USERNAME");
            }
            return {env_user, cfg.password_};
        }

        auto bytesToLowerHex(const unsigned char* data, std::size_t len) -> std::string
        {
            static constexpr std::string_view hex = "0123456789abcdef";
            std::string out;
            out.reserve(len * 2U);
            for (std::size_t i = 0U; i < len; ++i)
            {
                const unsigned char b =
                    data[i]; // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                out.push_back(hex[(b >> 4U) & 0xFU]);
                out.push_back(hex[b & 0xFU]);
            }
            return out;
        }

        auto verifyHostKeyDigest(LIBSSH2_SESSION* session, std::string_view expected_spec) -> void
        {
            if (expected_spec.empty())
            {
                return;
            }
            const auto eq = expected_spec.find('=');
            if (eq == std::string_view::npos)
            {
                throw std::invalid_argument(
                    std::format("Invalid --ssh-host-key-md specification: '{}'", expected_spec));
            }

            const auto alg = util::toLowerAscii(util::trim(expected_spec.substr(0U, eq)));
            const auto raw_expected = util::trim(expected_spec.substr(eq + 1U));
            std::string norm_expected;
            norm_expected.reserve(raw_expected.size());
            for (const char ch : raw_expected)
            {
                if (ch != ':')
                {
                    norm_expected.push_back(
                        static_cast<char>((ch >= 'A' && ch <= 'F') ? (ch - 'A' + 'a') : ch));
                }
            }

            int hash_type = 0;
            std::size_t hash_len = 0U;
            if (alg == "sha-256" || alg == "sha256")
            {
                hash_type = LIBSSH2_HOSTKEY_HASH_SHA256;
                hash_len = 32U;
            }
            else if (alg == "sha-1" || alg == "sha1")
            {
                hash_type = LIBSSH2_HOSTKEY_HASH_SHA1;
                hash_len = 20U;
            }
            else if (alg == "md5")
            {
                hash_type = LIBSSH2_HOSTKEY_HASH_MD5;
                hash_len = 16U;
            }
            else
            {
                throw std::invalid_argument(
                    std::format("Unsupported SSH host key digest algorithm: '{}'", alg));
            }

            const char* raw_hash = libssh2_hostkey_hash(session, hash_type);
            if (raw_hash == nullptr)
            {
                throw std::runtime_error("Failed to compute SSH server host key fingerprint");
            }
            const std::string actual =
                bytesToLowerHex(reinterpret_cast<const unsigned char*>(raw_hash),
                                hash_len); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
            if (actual != norm_expected)
            {
                throw std::runtime_error(
                    std::format("SSH host key fingerprint mismatch ({}): expected {}, got {}", alg,
                                norm_expected, actual));
            }
        }

        struct SshStreamBio
        {
                static constexpr std::size_t max_tx_stage = 262144U;
                static constexpr std::size_t rx_buf_capacity = 262144U;
                std::vector<std::byte> tx_buf_;
                std::unique_ptr<std::byte[]> rx_buf_ =
                    std::make_unique_for_overwrite<std::byte[]>(rx_buf_capacity);
                std::size_t rx_offset_ = 0U;
                std::size_t rx_size_ = 0U;
                bool rx_eof_ = false;
                std::string kbdint_password_;

                [[nodiscard]] auto rxAvailable() const noexcept -> std::size_t
                {
                    return rx_size_ - rx_offset_;
                }
        };

        auto sshSendCallback(libssh2_socket_t /*sock*/, const void* buffer, size_t length,
                             int /*flags*/, void** abstract) -> ssize_t
        {
            auto* bio = static_cast<SshStreamBio*>(*abstract);
            if (bio == nullptr)
            {
                return -1;
            }
            if (bio->tx_buf_.size() >= SshStreamBio::max_tx_stage)
            {
                return -EAGAIN;
            }
            const std::size_t take =
                std::min(length, SshStreamBio::max_tx_stage - bio->tx_buf_.size());
            const auto* src = static_cast<const std::byte*>(buffer);
            bio->tx_buf_.insert(
                bio->tx_buf_.end(), src,
                src + take); // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
            return static_cast<ssize_t>(take);
        }

        auto sshRecvCallback(libssh2_socket_t /*sock*/, void* buffer, size_t length, int /*flags*/,
                             void** abstract) -> ssize_t
        {
            auto* bio = static_cast<SshStreamBio*>(*abstract);
            if (bio == nullptr)
            {
                return -1;
            }
            const std::size_t avail = bio->rxAvailable();
            if (avail == 0U)
            {
                return bio->rx_eof_ ? 0 : -EAGAIN;
            }
            const std::size_t take = std::min(length, avail);
            std::memcpy(
                buffer,
                bio->rx_buf_.get() +
                    bio->rx_offset_, // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                take);
            bio->rx_offset_ += take;
            if (bio->rx_offset_ == bio->rx_size_)
            {
                bio->rx_offset_ = 0U;
                bio->rx_size_ = 0U;
            }
            return static_cast<ssize_t>(take);
        }

        auto kbdIntCallback(const char* /*name*/, int /*name_len*/, const char* /*instruction*/,
                            int /*instruction_len*/, int num_prompts,
                            const LIBSSH2_USERAUTH_KBDINT_PROMPT* /*prompts*/,
                            LIBSSH2_USERAUTH_KBDINT_RESPONSE* responses, void** abstract) -> void
        {
            auto* bio = static_cast<SshStreamBio*>(*abstract);
            if (bio == nullptr || num_prompts <= 0)
            {
                return;
            }
            for (int i = 0; i < num_prompts; ++i)
            {
                const std::size_t len = bio->kbdint_password_.size();
                auto* copy = static_cast<char*>(std::malloc(len + 1U));
                if (copy != nullptr)
                {
                    std::memcpy(copy, bio->kbdint_password_.c_str(), len + 1U);
                    responses[i].text =
                        copy; // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                    responses[i].length = static_cast<unsigned int>(
                        len); // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                }
            }
        }

        auto pumpSshIo(net::CobaltTcpSocket& socket, LIBSSH2_SESSION* session, SshStreamBio& bio)
            -> boost::cobalt::promise<void>
        {
            if (!bio.tx_buf_.empty())
            {
                co_await boost::asio::async_write(
                    socket, boost::asio::buffer(bio.tx_buf_.data(), bio.tx_buf_.size()),
                    boost::cobalt::use_op);
                bio.tx_buf_.clear();
            }

            const int dirs = libssh2_session_block_directions(session);
            if ((dirs & LIBSSH2_SESSION_BLOCK_INBOUND) != 0 && bio.rxAvailable() == 0U &&
                !bio.rx_eof_)
            {
                bio.rx_offset_ = 0U;
                bio.rx_size_ = 0U;
                boost::system::error_code ec;
                std::size_t n = 0U;
                try
                {
                    n = co_await socket.async_read_some(
                        boost::asio::buffer(bio.rx_buf_.get(), SshStreamBio::rx_buf_capacity),
                        boost::cobalt::use_op);
                }
                catch (const boost::system::system_error& se)
                {
                    ec = se.code();
                }

                if (ec == boost::asio::error::eof || (!ec && n == 0U))
                {
                    bio.rx_eof_ = true;
                }
                else if (ec)
                {
                    throw boost::system::system_error(ec);
                }
                else
                {
                    bio.rx_size_ = n;
                }
            }
        }

        struct SftpSessionKey
        {
                std::string host_;
                std::uint16_t port_ = 22U;
                std::string user_;
                std::string password_;
                net::ProxyKind proxy_kind_ = net::ProxyKind::none;
                std::string proxy_host_;
                std::uint16_t proxy_port_ = 0U;

                [[nodiscard]] auto operator==(const SftpSessionKey&) const noexcept
                    -> bool = default;
        };

        auto makeSessionKey(const SftpClientConfig& cfg, const ParsedSftpUri& uri) -> SftpSessionKey
        {
            const auto [user, password] = resolveCredentials(uri, cfg);
            const auto proxy = selectProxy(cfg, uri.host_);
            return SftpSessionKey{
                .host_ = util::toLowerAscii(uri.host_),
                .port_ = uri.port_,
                .user_ = user,
                .password_ = password,
                .proxy_kind_ = proxy.kind_,
                .proxy_host_ = proxy.kind_ == net::ProxyKind::none
                                   ? std::string{}
                                   : util::toLowerAscii(proxy.host_),
                .proxy_port_ =
                    proxy.kind_ == net::ProxyKind::none ? std::uint16_t{0U} : proxy.port_,
            };
        }

        struct SftpSessionBox
        {
                SftpSessionKey key_;
                net::CobaltTcpSocket socket_;
                std::unique_ptr<SshStreamBio> bio_;
                LIBSSH2_SESSION* session_ = nullptr;
                LIBSSH2_SFTP* sftp_ = nullptr;
                LIBSSH2_SFTP_HANDLE* handle_ = nullptr;

                explicit SftpSessionBox(net::CobaltTcpSocket socket) noexcept
                    : socket_(std::move(socket)), bio_(std::make_unique<SshStreamBio>())
                {
                }

                auto closeAll() noexcept -> void
                {
                    if (handle_ != nullptr)
                    {
                        libssh2_sftp_close_handle(handle_);
                        handle_ = nullptr;
                    }
                    if (sftp_ != nullptr)
                    {
                        libssh2_sftp_shutdown(sftp_);
                        sftp_ = nullptr;
                    }
                    if (session_ != nullptr)
                    {
                        libssh2_session_disconnect(session_, "Normal shutdown");
                        libssh2_session_free(session_);
                        session_ = nullptr;
                    }
                    boost::system::error_code ignored;
                    socket_.shutdown(boost::asio::ip::tcp::socket::shutdown_both, ignored);
                    socket_.close(ignored);
                }

                ~SftpSessionBox() { closeAll(); }
        };

        auto formatLibssh2Error(LIBSSH2_SESSION* session, int rc, std::string_view context)
            -> std::string
        {
            char* errmsg = nullptr;
            int errmsg_len = 0;
            libssh2_session_last_error(session, &errmsg, &errmsg_len, 0);
            const std::string_view detail =
                (errmsg != nullptr && errmsg_len > 0)
                    ? std::string_view(errmsg, static_cast<std::size_t>(errmsg_len))
                    : std::string_view("unknown error");
            return std::format("{} failed (libssh2 rc={}: {})", context, rc, detail);
        }

        auto discoverDefaultPrivateKeys() -> std::vector<std::filesystem::path>
        {
            std::vector<std::filesystem::path> out;
            std::string home = getEnvString("USERPROFILE");
            if (home.empty())
            {
                home = getEnvString("HOME");
            }
            if (home.empty())
            {
                return out;
            }
            const std::filesystem::path ssh_dir = std::filesystem::path(home) / ".ssh";
            for (const std::string_view name : {"id_ed25519", "id_ecdsa", "id_rsa"})
            {
                const auto candidate = ssh_dir / name;
                std::error_code ec;
                if (std::filesystem::exists(candidate, ec))
                {
                    out.push_back(candidate);
                }
            }
            return out;
        }

        auto connectAndAuthenticateSftp(net::DnsResolver& resolver, const SftpClientConfig& cfg,
                                        const ParsedSftpUri& uri)
            -> boost::cobalt::promise<std::unique_ptr<SftpSessionBox>>
        {
            ensureLibssh2Initialized();

            const auto proxy = selectProxy(cfg, uri.host_);
            auto tcp_sock = co_await net::connectThroughProxy(resolver, proxy, uri.host_, uri.port_,
                                                              cfg.socket_recv_buffer_size_);
            if (proxy.kind_ == net::ProxyKind::none)
            {
                boost::system::error_code nodelay_ec;
                tcp_sock.set_option(boost::asio::ip::tcp::no_delay(true), nodelay_ec);
            }
            boost::system::error_code nb_ec;
            tcp_sock.non_blocking(true, nb_ec);

            auto box = std::make_unique<SftpSessionBox>(std::move(tcp_sock));
            box->key_ = makeSessionKey(cfg, uri);
            box->session_ = libssh2_session_init_ex(nullptr, nullptr, nullptr, box->bio_.get());
            if (box->session_ == nullptr)
            {
                throw std::runtime_error("libssh2_session_init_ex failed");
            }

            libssh2_session_set_blocking(box->session_, 0);
            libssh2_session_callback_set2(
                box->session_, LIBSSH2_CALLBACK_SEND,
                reinterpret_cast<libssh2_cb_generic*>(
                    &sshSendCallback)); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
            libssh2_session_callback_set2(
                box->session_, LIBSSH2_CALLBACK_RECV,
                reinterpret_cast<libssh2_cb_generic*>(
                    &sshRecvCallback)); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)

            // 1. SSH2 Transport Handshake
            while (true)
            {
                const int rc = libssh2_session_handshake(
                    box->session_, static_cast<libssh2_socket_t>(box->socket_.native_handle()));
                if (rc == 0)
                {
                    break;
                }
                if (rc == LIBSSH2_ERROR_EAGAIN)
                {
                    co_await pumpSshIo(box->socket_, box->session_, *box->bio_);
                    continue;
                }
                auto msg = [&]() NO_INLINE
                { return formatLibssh2Error(box->session_, rc, "SSH handshake"); }();
                throw std::runtime_error(msg);
            }

            // 2. Host key fingerprint verification (--ssh-host-key-md)
            verifyHostKeyDigest(box->session_, cfg.expected_host_key_md_);

            // 3. Query supported userauth methods
            const auto [user, password] = resolveCredentials(uri, cfg);
            box->bio_->kbdint_password_ = password;

            std::string auth_methods;
            while (true)
            {
                const char* list = libssh2_userauth_list(box->session_, user.c_str(),
                                                         static_cast<unsigned int>(user.size()));
                if (list != nullptr)
                {
                    auth_methods = list;
                    break;
                }
                const int rc = libssh2_session_last_errno(box->session_);
                if (rc == LIBSSH2_ERROR_EAGAIN)
                {
                    co_await pumpSshIo(box->socket_, box->session_, *box->bio_);
                    continue;
                }
                if (libssh2_userauth_authenticated(box->session_) != 0)
                {
                    break;
                }
                auto msg = [&]() NO_INLINE
                { return formatLibssh2Error(box->session_, rc, "SSH userauth_list"); }();
                throw std::runtime_error(msg);
            }

            // 4. Authenticate: publickey -> password -> keyboard-interactive
            bool authenticated = (libssh2_userauth_authenticated(box->session_) != 0);

            if (!authenticated && auth_methods.find("publickey") != std::string::npos)
            {
                std::vector<std::filesystem::path> priv_keys;
                if (!cfg.private_key_path_.empty())
                {
                    priv_keys.emplace_back(cfg.private_key_path_);
                }
                else if (password.empty())
                {
                    priv_keys = discoverDefaultPrivateKeys();
                }

                const char* pub_ptr =
                    cfg.public_key_path_.empty() ? nullptr : cfg.public_key_path_.c_str();
                const char* pass_ptr = password.empty() ? nullptr : password.c_str();

                for (const auto& priv_path : priv_keys)
                {
                    const std::string priv_str = priv_path.string();
                    while (true)
                    {
                        const int rc = libssh2_userauth_publickey_fromfile_ex(
                            box->session_, user.c_str(), static_cast<unsigned int>(user.size()),
                            pub_ptr, priv_str.c_str(), pass_ptr);
                        if (rc == 0)
                        {
                            authenticated = true;
                            break;
                        }
                        if (rc == LIBSSH2_ERROR_EAGAIN)
                        {
                            co_await pumpSshIo(box->socket_, box->session_, *box->bio_);
                            continue;
                        }
                        break;
                    }
                    if (authenticated)
                    {
                        break;
                    }
                }
            }

            if (!authenticated && !password.empty() &&
                auth_methods.find("password") != std::string::npos)
            {
                while (true)
                {
                    const int rc = libssh2_userauth_password_ex(
                        box->session_, user.c_str(), static_cast<unsigned int>(user.size()),
                        password.c_str(), static_cast<unsigned int>(password.size()), nullptr);
                    if (rc == 0)
                    {
                        authenticated = true;
                        break;
                    }
                    if (rc == LIBSSH2_ERROR_EAGAIN)
                    {
                        co_await pumpSshIo(box->socket_, box->session_, *box->bio_);
                        continue;
                    }
                    break;
                }
            }

            if (!authenticated && !password.empty() &&
                auth_methods.find("keyboard-interactive") != std::string::npos)
            {
                while (true)
                {
                    const int rc = libssh2_userauth_keyboard_interactive_ex(
                        box->session_, user.c_str(), static_cast<unsigned int>(user.size()),
                        &kbdIntCallback);
                    if (rc == 0)
                    {
                        authenticated = true;
                        break;
                    }
                    if (rc == LIBSSH2_ERROR_EAGAIN)
                    {
                        co_await pumpSshIo(box->socket_, box->session_, *box->bio_);
                        continue;
                    }
                    break;
                }
            }

            if (!authenticated)
            {
                auto msg = [&]() NO_INLINE
                {
                    return std::format("SSH authentication failed for user '{}' (methods: {})",
                                       user, auth_methods);
                }();
                throw std::runtime_error(msg);
            }

            // 5. Initialize SFTP subsystem
            while (true)
            {
                box->sftp_ = libssh2_sftp_init(box->session_);
                if (box->sftp_ != nullptr)
                {
                    break;
                }
                const int rc = libssh2_session_last_errno(box->session_);
                if (rc == LIBSSH2_ERROR_EAGAIN)
                {
                    co_await pumpSshIo(box->socket_, box->session_, *box->bio_);
                    continue;
                }
                auto msg = [&]() NO_INLINE
                { return formatLibssh2Error(box->session_, rc, "SFTP subsystem init"); }();
                throw std::runtime_error(msg);
            }

            co_return box;
        }
    } // namespace

    struct SftpClient::Impl
    {
            static constexpr std::size_t max_idle_sessions = 8U;

            net::DnsResolver* resolver_ = nullptr;
            SftpClientConfig config_;
            std::vector<std::unique_ptr<SftpSessionBox>> idle_sessions_;

            auto takeIdleSession(const SftpSessionKey& key) -> std::unique_ptr<SftpSessionBox>
            {
                for (auto it = idle_sessions_.begin(); it != idle_sessions_.end(); ++it)
                {
                    if ((*it)->key_ == key)
                    {
                        auto box = std::move(*it);
                        idle_sessions_.erase(it);
                        return box;
                    }
                }
                return nullptr;
            }

            auto returnIdleSession(std::unique_ptr<SftpSessionBox> box) -> void
            {
                if (!box || box->handle_ != nullptr || box->sftp_ == nullptr ||
                    box->session_ == nullptr || !box->socket_.is_open() || box->bio_->rx_eof_)
                {
                    return;
                }
                if (idle_sessions_.size() >= max_idle_sessions)
                {
                    idle_sessions_.erase(idle_sessions_.begin());
                }
                idle_sessions_.push_back(std::move(box));
            }
    };

    struct SftpRangeStream::Impl
    {
            std::shared_ptr<SftpClient::Impl> client_impl_;
            std::unique_ptr<SftpSessionBox> box_;
            std::optional<std::uint64_t> max_bytes_;
            std::uint64_t bytes_read_ = 0U;
            bool reached_eof_ = false;
    };

    SftpRangeStream::SftpRangeStream() noexcept = default;
    SftpRangeStream::SftpRangeStream(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl))
    {
    }
    SftpRangeStream::~SftpRangeStream() { close(); }
    SftpRangeStream::SftpRangeStream(SftpRangeStream&&) noexcept = default;
    auto SftpRangeStream::operator=(SftpRangeStream&&) noexcept -> SftpRangeStream& = default;

    auto SftpRangeStream::asyncReadChunk(std::span<std::byte> out)
        -> boost::cobalt::promise<std::size_t>
    {
        if (!impl_ || !impl_->box_ || impl_->box_->handle_ == nullptr || out.empty() ||
            impl_->reached_eof_)
        {
            co_return 0U;
        }

        std::size_t want = out.size();
        if (impl_->max_bytes_.has_value())
        {
            if (impl_->bytes_read_ >= *impl_->max_bytes_)
            {
                co_return 0U;
            }
            want = static_cast<std::size_t>(
                std::min<std::uint64_t>(want, *impl_->max_bytes_ - impl_->bytes_read_));
        }

        std::size_t total = 0U;
        while (total < want)
        {
            const ssize_t rc = libssh2_sftp_read(
                impl_->box_->handle_,
                reinterpret_cast<char*>(
                    out.data() + total), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast,
                                         // cppcoreguidelines-pro-bounds-pointer-arithmetic)
                want - total);
            if (rc > 0)
            {
                const auto got = static_cast<std::size_t>(rc);
                total += got;
                impl_->bytes_read_ += got;
                continue;
            }
            if (rc == 0)
            {
                impl_->reached_eof_ = true;
                co_return total;
            }
            if (rc == LIBSSH2_ERROR_EAGAIN)
            {
                if (total > 0U)
                {
                    co_return total;
                }
                co_await pumpSshIo(impl_->box_->socket_, impl_->box_->session_, *impl_->box_->bio_);
                continue;
            }
            auto msg = [&]() NO_INLINE
            {
                return formatLibssh2Error(impl_->box_->session_, static_cast<int>(rc), "SFTP read");
            }();
            throw std::runtime_error(msg);
        }
        co_return total;
    }

    auto SftpRangeStream::asyncFinish() -> boost::cobalt::promise<void>
    {
        if (!impl_ || !impl_->box_)
        {
            co_return;
        }
        auto box = std::move(impl_->box_);
        if (box->handle_ != nullptr && box->session_ != nullptr && box->sftp_ != nullptr &&
            impl_->client_impl_ != nullptr)
        {
            try
            {
                while (true)
                {
                    const int rc = libssh2_sftp_close_handle(box->handle_);
                    if (rc == 0)
                    {
                        box->handle_ = nullptr;
                        break;
                    }
                    if (rc == LIBSSH2_ERROR_EAGAIN)
                    {
                        co_await pumpSshIo(box->socket_, box->session_, *box->bio_);
                        continue;
                    }
                    box->handle_ = nullptr;
                    box->closeAll();
                    co_return;
                }
                impl_->client_impl_->returnIdleSession(std::move(box));
                co_return;
            }
            catch (...)
            {
                box->handle_ = nullptr;
            }
        }
        box->closeAll();
    }

    auto SftpRangeStream::close() noexcept -> void
    {
        if (impl_ && impl_->box_)
        {
            impl_->box_->closeAll();
            impl_->box_.reset();
        }
    }

    SftpClient::SftpClient(net::DnsResolver& resolver, SftpClientConfig config)
        : impl_(std::make_shared<Impl>())
    {
        impl_->resolver_ = &resolver;
        impl_->config_ = std::move(config);
    }

    SftpClient::~SftpClient() = default;

    auto SftpClient::asyncProbe(std::string uri) -> boost::cobalt::promise<SftpProbeResult>
    {
        const auto parsed = parseSftpUri(uri);
        const auto key = makeSessionKey(impl_->config_, parsed);
        auto box = impl_->takeIdleSession(key);
        const bool reused = (box != nullptr);
        if (!box)
        {
            box = co_await connectAndAuthenticateSftp(*impl_->resolver_, impl_->config_, parsed);
        }

        LIBSSH2_SFTP_ATTRIBUTES attrs{};
        auto runStat = [&](bool allow_stale_retry) -> boost::cobalt::promise<bool>
        {
            while (true)
            {
                const int rc =
                    libssh2_sftp_stat_ex(box->sftp_, parsed.remote_path_.c_str(),
                                         static_cast<unsigned int>(parsed.remote_path_.size()),
                                         LIBSSH2_SFTP_STAT, &attrs);
                if (rc == 0)
                {
                    co_return true;
                }
                if (rc == LIBSSH2_ERROR_EAGAIN)
                {
                    co_await pumpSshIo(box->socket_, box->session_, *box->bio_);
                    continue;
                }
                if (allow_stale_retry && rc != LIBSSH2_ERROR_SFTP_PROTOCOL)
                {
                    co_return false;
                }
                const unsigned long fx_err = libssh2_sftp_last_error(box->sftp_);
                auto msg = [&]() NO_INLINE
                {
                    return std::format("SFTP stat '{}' failed (rc={}, fx_err={})",
                                       parsed.remote_path_, rc, fx_err);
                }();
                throw std::runtime_error(msg);
            }
        };

        bool stated = false;
        try
        {
            stated = co_await runStat(reused);
        }
        catch (...)
        {
            if (!reused)
            {
                throw;
            }
            stated = false;
        }
        if (!stated)
        {
            box->closeAll();
            box = co_await connectAndAuthenticateSftp(*impl_->resolver_, impl_->config_, parsed);
            (void)co_await runStat(false);
        }

        SftpProbeResult out;
        out.suggested_filename_ = parsed.filename_;
        out.accept_ranges_ = true;
        if ((attrs.flags & LIBSSH2_SFTP_ATTR_SIZE) != 0UL)
        {
            out.total_length_ = static_cast<std::uint64_t>(attrs.filesize);
        }
        if ((attrs.flags & LIBSSH2_SFTP_ATTR_ACMODTIME) != 0UL)
        {
            out.remote_mtime_ =
                std::chrono::system_clock::time_point(std::chrono::seconds(attrs.mtime));
        }
        impl_->returnIdleSession(std::move(box));
        co_return out;
    }

    auto SftpClient::asyncOpenRange(std::string uri, std::uint64_t range_start,
                                    std::optional<std::uint64_t> range_end_inclusive)
        -> boost::cobalt::promise<SftpRangeStream>
    {
        const auto parsed = parseSftpUri(uri);
        const auto key = makeSessionKey(impl_->config_, parsed);
        auto box = impl_->takeIdleSession(key);
        const bool reused = (box != nullptr);
        if (!box)
        {
            box = co_await connectAndAuthenticateSftp(*impl_->resolver_, impl_->config_, parsed);
        }

        auto openHandle = [&]() -> boost::cobalt::promise<bool>
        {
            while (true)
            {
                box->handle_ =
                    libssh2_sftp_open_ex(box->sftp_, parsed.remote_path_.c_str(),
                                         static_cast<unsigned int>(parsed.remote_path_.size()),
                                         LIBSSH2_FXF_READ, 0L, LIBSSH2_SFTP_OPENFILE);
                if (box->handle_ != nullptr)
                {
                    co_return true;
                }
                const int rc = libssh2_session_last_errno(box->session_);
                if (rc == LIBSSH2_ERROR_EAGAIN)
                {
                    co_await pumpSshIo(box->socket_, box->session_, *box->bio_);
                    continue;
                }
                if (reused && rc != LIBSSH2_ERROR_SFTP_PROTOCOL)
                {
                    co_return false;
                }
                const unsigned long fx_err = libssh2_sftp_last_error(box->sftp_);
                auto msg = [&]() NO_INLINE
                {
                    return std::format("SFTP open '{}' failed (rc={}, fx_err={})",
                                       parsed.remote_path_, rc, fx_err);
                }();
                throw std::runtime_error(msg);
            }
        };

        bool opened = false;
        try
        {
            opened = co_await openHandle();
        }
        catch (...)
        {
            if (!reused)
            {
                throw;
            }
            opened = false;
        }
        if (!opened)
        {
            box->closeAll();
            box = co_await connectAndAuthenticateSftp(*impl_->resolver_, impl_->config_, parsed);
            while (true)
            {
                box->handle_ =
                    libssh2_sftp_open_ex(box->sftp_, parsed.remote_path_.c_str(),
                                         static_cast<unsigned int>(parsed.remote_path_.size()),
                                         LIBSSH2_FXF_READ, 0L, LIBSSH2_SFTP_OPENFILE);
                if (box->handle_ != nullptr)
                {
                    break;
                }
                const int rc = libssh2_session_last_errno(box->session_);
                if (rc == LIBSSH2_ERROR_EAGAIN)
                {
                    co_await pumpSshIo(box->socket_, box->session_, *box->bio_);
                    continue;
                }
                const unsigned long fx_err = libssh2_sftp_last_error(box->sftp_);
                auto msg = [&]() NO_INLINE
                {
                    return std::format("SFTP open '{}' failed (rc={}, fx_err={})",
                                       parsed.remote_path_, rc, fx_err);
                }();
                throw std::runtime_error(msg);
            }
        }

        if (range_start > 0U)
        {
            libssh2_sftp_seek64(box->handle_, static_cast<libssh2_uint64_t>(range_start));
        }

        auto stream_impl = std::make_unique<SftpRangeStream::Impl>();
        stream_impl->client_impl_ = impl_;
        stream_impl->box_ = std::move(box);
        if (range_end_inclusive.has_value() && *range_end_inclusive >= range_start)
        {
            stream_impl->max_bytes_ = (*range_end_inclusive - range_start) + 1U;
        }
        co_return SftpRangeStream(std::move(stream_impl));
    }
} // namespace aria2_next::protocol::sftp
