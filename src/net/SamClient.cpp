#include "net/SamClient.hpp"
#include "net/DnsResolver.hpp"
#include "net/ProxyTunnel.hpp"
#include "util/StringUtil.hpp"

#include <cctype>
#include <cstddef>
#include <random>
#include <stdexcept>
#include <utility>

#include <boost/asio/buffer.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/write.hpp>
#include <boost/cobalt/op.hpp>

namespace aria2_next::net
{
    namespace asio = boost::asio;
    namespace co = boost::cobalt;

    namespace
    {
        constexpr std::size_t max_sam_line_bytes = 8192U;

        auto makeSessionId() -> std::string
        {
            static constexpr char hex[] = "0123456789abcdef";
            std::random_device rd;
            std::string id = "aria2next-";
            id.reserve(26U);
            for (int i = 0; i < 8; ++i)
            {
                const auto v = rd();
                id.push_back(hex[(v >> 4) & 0x0FU]);
                id.push_back(hex[v & 0x0FU]);
            }
            return id;
        }

        auto looksLikeBase64Destination(std::string_view value) noexcept -> bool
        {
            return value.size() >= 512U && !value.ends_with(".i2p") && !value.ends_with(".I2P");
        }

        auto asyncReadLine(CobaltTcpSocket& socket) -> co::promise<std::string>
        {
            std::string line;
            line.reserve(128U);
            char ch = '\0';
            while (line.size() < max_sam_line_bytes)
            {
                co_await asio::async_read(socket, asio::buffer(&ch, 1U), co::use_op);
                if (ch == '\n')
                {
                    if (!line.empty() && line.back() == '\r')
                    {
                        line.pop_back();
                    }
                    co_return line;
                }
                line.push_back(ch);
            }
            throw std::runtime_error("SAMv3 reply line exceeded limit");
        }

        auto asyncSendCommand(CobaltTcpSocket& socket, std::string command)
            -> co::promise<std::pair<std::string, std::map<std::string, std::string>>>
        {
            if (command.empty() || command.back() != '\n')
            {
                command.push_back('\n');
            }
            co_await asio::async_write(socket, asio::buffer(command), co::use_op);
            const auto line = co_await asyncReadLine(socket);
            co_return parseSamReplyLine(line);
        }

        auto asyncHello(CobaltTcpSocket& socket) -> co::promise<void>
        {
            const auto [verb, kv] =
                co_await asyncSendCommand(socket, "HELLO VERSION MIN=3.0 MAX=3.1");
            const auto res = kv.find("RESULT");
            if (verb != "HELLO REPLY" || res == kv.end() || res->second != "OK")
            {
                throw std::runtime_error("SAMv3 HELLO handshake failed");
            }
        }
    } // namespace

    auto parseSamEndpoint(std::string_view spec) -> SamEndpoint
    {
        auto s = util::trim(spec);
        if (s.empty())
        {
            throw std::invalid_argument("SAM endpoint must not be empty");
        }
        if (util::iequalsAscii(s.substr(0, 6), "sam://"))
        {
            s.remove_prefix(6);
        }
        if (const auto slash = s.find('/'); slash != std::string_view::npos)
        {
            s = s.substr(0, slash);
        }
        SamEndpoint out;
        std::string_view port_part;
        if (s.starts_with('['))
        {
            const auto close = s.find(']');
            if (close == std::string_view::npos)
            {
                throw std::invalid_argument("Invalid IPv6 SAM endpoint");
            }
            out.host_ = std::string(s.substr(1, close - 1));
            const auto rest = s.substr(close + 1);
            if (!rest.empty())
            {
                if (!rest.starts_with(':'))
                {
                    throw std::invalid_argument("Invalid port separator in SAM endpoint");
                }
                port_part = rest.substr(1);
            }
        }
        else if (const auto colon = s.rfind(':');
                 colon != std::string_view::npos && s.find(':') == colon)
        {
            out.host_ = std::string(s.substr(0, colon));
            port_part = s.substr(colon + 1);
        }
        else
        {
            out.host_ = std::string(s);
        }
        if (out.host_.empty())
        {
            throw std::invalid_argument("SAM endpoint host must not be empty");
        }
        if (!port_part.empty())
        {
            const auto parsed = util::parseInt64(port_part);
            if (!parsed || *parsed < 1 || *parsed > 65535)
            {
                throw std::invalid_argument("Invalid SAM endpoint port");
            }
            out.port_ = static_cast<std::uint16_t>(*parsed);
        }
        return out;
    }

    auto isI2pHost(std::string_view host) noexcept -> bool
    {
        if (host.size() <= 4U)
        {
            return false;
        }
        return util::iequalsAscii(host.substr(host.size() - 4U), ".i2p");
    }

    auto parseSamReplyLine(std::string_view line)
        -> std::pair<std::string, std::map<std::string, std::string>>
    {
        line = util::trim(line);
        std::size_t pos = 0;
        std::string verb;
        int verb_words = 0;
        while (pos < line.size() && verb_words < 2)
        {
            while (pos < line.size() && std::isspace(static_cast<unsigned char>(line[pos])))
            {
                ++pos;
            }
            const auto start = pos;
            while (pos < line.size() && !std::isspace(static_cast<unsigned char>(line[pos])))
            {
                ++pos;
            }
            if (pos > start)
            {
                if (!verb.empty())
                {
                    verb.push_back(' ');
                }
                verb.append(line.substr(start, pos - start));
                ++verb_words;
            }
        }

        std::map<std::string, std::string> kv;
        while (pos < line.size())
        {
            while (pos < line.size() && std::isspace(static_cast<unsigned char>(line[pos])))
            {
                ++pos;
            }
            if (pos >= line.size())
            {
                break;
            }
            const auto eq = line.find('=', pos);
            if (eq == std::string_view::npos)
            {
                break;
            }
            const auto key = std::string(line.substr(pos, eq - pos));
            pos = eq + 1;
            std::string val;
            if (pos < line.size() && line[pos] == '"')
            {
                ++pos;
                while (pos < line.size() && line[pos] != '"')
                {
                    if (line[pos] == '\\' && pos + 1 < line.size())
                    {
                        ++pos;
                    }
                    val.push_back(line[pos++]);
                }
                if (pos < line.size() && line[pos] == '"')
                {
                    ++pos;
                }
            }
            else
            {
                const auto start = pos;
                while (pos < line.size() && !std::isspace(static_cast<unsigned char>(line[pos])))
                {
                    ++pos;
                }
                val.assign(line.substr(start, pos - start));
            }
            kv[key] = std::move(val);
        }
        return {std::move(verb), std::move(kv)};
    }

    struct SamClient::Impl
    {
            explicit Impl(SamEndpoint bridge, std::string session_id)
                : bridge_(std::move(bridge)),
                  session_id_(session_id.empty() ? makeSessionId() : std::move(session_id))
            {
            }

            SamEndpoint bridge_;
            std::string session_id_;
            std::string local_destination_;
            std::optional<CobaltTcpSocket> control_;
            bool session_ready_{false};
    };

    SamClient::SamClient(SamEndpoint bridge, std::string session_id)
        : impl_(std::make_unique<Impl>(std::move(bridge), std::move(session_id)))
    {
    }

    SamClient::~SamClient() = default;

    void SamClient::close() noexcept
    {
        impl_->session_ready_ = false;
        impl_->local_destination_.clear();
        if (impl_->control_)
        {
            boost::system::error_code ignored;
            impl_->control_->close(ignored);
            impl_->control_.reset();
        }
    }

    auto SamClient::asyncEnsureSession() -> co::promise<std::string>
    {
        if (impl_->session_ready_ && impl_->control_)
        {
            co_return impl_->local_destination_;
        }
        DnsResolver resolver;
        auto sock = co_await connectTcpDirect(resolver, impl_->bridge_.host_, impl_->bridge_.port_);
        co_await asyncHello(sock);
        std::string cmd = "SESSION CREATE STYLE=STREAM ID=";
        cmd.append(impl_->session_id_);
        cmd.append(" DESTINATION=TRANSIENT");
        const auto [verb, kv] = co_await asyncSendCommand(sock, std::move(cmd));
        const auto res = kv.find("RESULT");
        const auto dest = kv.find("DESTINATION");
        if (verb != "SESSION STATUS" || res == kv.end() || res->second != "OK" ||
            dest == kv.end() || dest->second.empty())
        {
            throw std::runtime_error("SAMv3 SESSION CREATE failed");
        }
        impl_->local_destination_ = dest->second;
        impl_->control_.emplace(std::move(sock));
        impl_->session_ready_ = true;
        co_return impl_->local_destination_;
    }

    auto SamClient::asyncNamingLookup(std::string_view name) -> co::promise<std::string>
    {
        if (name.empty() || name.find_first_of(" \r\n\t") != std::string_view::npos)
        {
            throw std::invalid_argument("Invalid I2P host name");
        }
        co_await asyncEnsureSession();
        std::string cmd = "NAMING LOOKUP NAME=";
        cmd.append(name);
        const auto [verb, kv] = co_await asyncSendCommand(*impl_->control_, std::move(cmd));
        const auto res = kv.find("RESULT");
        const auto val = kv.find("VALUE");
        if (verb != "NAMING REPLY" || res == kv.end() || res->second != "OK" || val == kv.end() ||
            val->second.empty())
        {
            throw std::runtime_error("SAMv3 NAMING LOOKUP failed");
        }
        co_return val->second;
    }

    auto SamClient::asyncConnectStream(std::string_view destination_or_host)
        -> co::promise<AnyStream>
    {
        co_await asyncEnsureSession();
        std::string dest = looksLikeBase64Destination(destination_or_host)
                               ? std::string(destination_or_host)
                               : co_await asyncNamingLookup(destination_or_host);
        DnsResolver resolver;
        auto data = co_await connectTcpDirect(resolver, impl_->bridge_.host_, impl_->bridge_.port_);
        co_await asyncHello(data);
        std::string cmd = "STREAM CONNECT ID=";
        cmd.append(impl_->session_id_);
        cmd.append(" DESTINATION=");
        cmd.append(dest);
        cmd.append(" SILENT=false");
        const auto [verb, kv] = co_await asyncSendCommand(data, std::move(cmd));
        const auto res = kv.find("RESULT");
        if (verb != "STREAM STATUS" || res == kv.end() || res->second != "OK")
        {
            throw std::runtime_error("SAMv3 STREAM CONNECT failed");
        }
        co_return wrapTcpSocket(std::move(data));
    }

    auto SamClient::asyncAcceptStream() -> co::promise<SamAccepted>
    {
        co_await asyncEnsureSession();
        DnsResolver resolver;
        auto data = co_await connectTcpDirect(resolver, impl_->bridge_.host_, impl_->bridge_.port_);
        co_await asyncHello(data);
        std::string cmd = "STREAM ACCEPT ID=";
        cmd.append(impl_->session_id_);
        cmd.append(" SILENT=false");
        const auto [verb, kv] = co_await asyncSendCommand(data, std::move(cmd));
        const auto res = kv.find("RESULT");
        if (verb != "STREAM STATUS" || res == kv.end() || res->second != "OK")
        {
            throw std::runtime_error("SAMv3 STREAM ACCEPT failed");
        }
        // With SILENT=false, the SAM bridge sends the remote peer base64 destination line next.
        const auto remote_line = co_await asyncReadLine(data);
        if (remote_line.empty())
        {
            throw std::runtime_error("SAMv3 STREAM ACCEPT missing remote destination");
        }
        const auto space = remote_line.find(' ');
        const auto remote_dest =
            (space == std::string::npos) ? remote_line : remote_line.substr(0, space);
        co_return SamAccepted{wrapTcpSocket(std::move(data)), remote_dest};
    }
} // namespace aria2_next::net
