#include "protocol/bt/native/BtHttpConnection.hpp"

#include "net/AnyStream.hpp"
#include "net/TlsContextFactory.hpp"
#include "net/TlsStream.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"

#include <optional>
#include <stdexcept>
#include <utility>

#include <boost/asio/connect.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/url/parse.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace asio = boost::asio;
        namespace co = boost::cobalt;

        // Apply the WebSeed policy to every resolved address, including alternate
        // answers tried by async_connect, without restricting tracker queries.
        auto allowedWebSeed(asio::ip::address addr, bool query) -> bool
        {
            if (addr.is_v6() && addr.to_v6().is_v4_mapped())
                addr = asio::ip::make_address_v4(asio::ip::v4_mapped, addr.to_v6());
            if (addr.is_unspecified() || addr.is_multicast())
                return false;
            if (addr.is_v6())
            {
                const auto v6 = addr.to_v6();
                const auto first = v6.to_bytes()[0];
                return !query || !(v6.is_loopback() || v6.is_link_local() || v6.is_site_local() ||
                                   (first & 0xfe) == 0xfc);
            }
            const auto v4 = addr.to_v4();
            if (v4 == asio::ip::address_v4::broadcast())
                return false;
            const auto b = v4.to_bytes();
            return !query ||
                   !(v4.is_loopback() || b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                     (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254) ||
                     (b[0] == 100 && b[1] >= 64 && b[1] <= 127));
        }
    } // namespace

    struct BtHttpConnection::State
    {
            asio::ip::tcp::resolver resolver_{co::this_thread::get_executor()};
            net::CobaltTcpSocket socket_{co::this_thread::get_executor()};
            asio::steady_timer timer_{co::this_thread::get_executor()};
            std::optional<co::promise<void>> alarm_;
            std::optional<co::promise<net::AnyStream>> handshake_;
            net::AnyStream stream_;
            bool stopped_{};

            void check() const
            {
                if (stopped_)
                    throw ProtocolError("BT HTTP request stopped");
            }

            void stop() noexcept
            {
                stopped_ = true;
                resolver_.cancel();
                boost::system::error_code ignored;
                socket_.close(ignored);
                if (handshake_)
                    handshake_->cancel();
                stream_.close();
            }

            auto deadline() -> co::promise<void>
            {
                const auto [ec] = co_await co::as_tuple(timer_.async_wait(co::use_op));
                if (!ec)
                    stop();
            }
    };

    BtHttpConnection::BtHttpConnection(std::string_view url, Role role, BtHttpTls tls)
        : tls_(tls), role_(role)
    {
        const auto parsed = boost::urls::parse_uri(url);
        https_ = parsed && parsed->scheme_id() == boost::urls::scheme::https;
        if (!parsed || (!https_ && parsed->scheme_id() != boost::urls::scheme::http) ||
            !parsed->has_authority() || parsed->has_userinfo() || parsed->has_fragment() ||
            (parsed->has_port() && !parsed->port_number()))
            throw ProtocolError("Expected an HTTP or HTTPS URL");
        host_ = parsed->host_address();
        if (host_.empty() || host_.contains(char{}))
            throw ProtocolError("Invalid BT HTTP host");
        service_ =
            parsed->has_port() ? std::to_string(parsed->port_number()) : (https_ ? "443" : "80");
        authority_ = std::string(parsed->encoded_authority());
        path_ = std::string(parsed->encoded_path());
        if (path_.empty())
            path_ = "/";
        if (parsed->has_query())
            query_ = "?" + std::string(parsed->encoded_query());
    }

    BtHttpConnection::~BtHttpConnection() = default;

    void BtHttpConnection::begin(std::chrono::milliseconds timeout)
    {
        if (state_ && state_->alarm_)
            throw std::logic_error("Overlapping BT HTTP requests");
        if (!state_)
            state_ = std::make_unique<State>();
        state_->timer_.expires_after(timeout);
        state_->alarm_.emplace(state_->deadline());
    }

    auto BtHttpConnection::resolve(std::string_view host, std::string_view service)
        -> co::promise<asio::ip::tcp::resolver::results_type>
    {
        state_->check();
        auto results = co_await state_->resolver_.async_resolve(host, service, co::use_op);
        state_->check();
        co_return results;
    }

    auto BtHttpConnection::connect() -> co::promise<net::AnyStream*>
    {
        auto& s = *state_;
        s.check();
        if (s.stream_.valid())
            co_return &s.stream_;
        asio::ssl::context* context = nullptr;
        if (https_)
        {
            if (!tls_.context_)
                throw ProtocolError("Missing BT HTTPS context");
            context = co_await tls_.context_->asyncGet();
            s.check();
        }
        const auto endpoints = co_await resolve(host_, service_);
        co_await asio::async_connect(
            s.socket_, endpoints,
            [&](const boost::system::error_code&, const asio::ip::tcp::endpoint& ep)
            {
                return !s.stopped_ &&
                       (role_ != Role::web_seed || allowedWebSeed(ep.address(), !query_.empty()));
            },
            co::use_op);
        s.check();
        if (context)
        {
            net::TlsHandshakeOptions hs;
            hs.sni_host_ = host_;
            hs.verify_peer_ = tls_.verify_;
            hs.split_client_hello_size_ = tls_.split_size_;
            hs.split_mode_ = tls_.split_mode_;
            s.handshake_.emplace(
                net::upgradeToTlsStream(std::move(s.socket_), *context, std::move(hs)));
            s.stream_ = co_await *s.handshake_;
            s.handshake_.reset();
            s.check();
        }
        else
            s.stream_ = net::wrapTcpSocket(std::move(s.socket_));
        co_return &s.stream_;
    }

    auto BtHttpConnection::finish(bool keepAlive) -> co::promise<void>
    {
        state_->timer_.cancel();
        co_await *state_->alarm_;
        state_->alarm_.reset();
        const bool stopped = state_->stopped_;
        if (stopped || !keepAlive)
        {
            state_->stream_.close();
            state_.reset();
        }
        if (stopped)
            throw ProtocolError("BT HTTP request timed out or cancelled");
    }

    void BtHttpConnection::cancel() noexcept
    {
        if (state_ && state_->alarm_)
            state_->stop();
        else
            state_.reset();
    }
} // namespace aria2_next::bt::native
