#include "protocol/bt/native/HttpTracker.hpp"

#include "net/AnyStream.hpp"
#include "net/TlsStream.hpp"
#include "protocol/http/HttpClient.hpp"

#include <exception>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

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

        auto escape(const InfoHash& bytes) -> std::string
        {
            constexpr char digits[] = "0123456789ABCDEF";
            std::string text;
            text.reserve(bytes.size() * 3);
            for (auto b : bytes)
            {
                const auto n = std::to_integer<unsigned>(b);
                text.push_back('%');
                text.push_back(digits[n >> 4]);
                text.push_back(digits[n & 15]);
            }
            return text;
        }
    } // namespace

    struct HttpTracker::Exchange
    {
            asio::ip::tcp::resolver resolver_{co::this_thread::get_executor()};
            net::CobaltTcpSocket socket_{co::this_thread::get_executor()};
            asio::steady_timer timer_{co::this_thread::get_executor()};
            std::optional<co::promise<net::AnyStream>> handshake_;
            net::AnyStream stream_;
            bool stopped_{};

            void checkStopped() const
            {
                if (stopped_)
                    throw ProtocolError("Tracker stopped");
            }

            void stop() noexcept
            {
                stopped_ = true;
                resolver_.cancel();
                boost::system::error_code ignored;
                socket_.close(ignored);
                // The handshake takes ownership of the connected socket. After
                // it settles, the stream owns all outstanding HTTP operations.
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
            auto request(const HttpTracker& tracker, const std::string& target, bool discover)
                -> co::promise<TrackerReply>
            {
                asio::ssl::context* context = nullptr;
                if (tracker.https_)
                {
                    if (!tracker.tls_.context_)
                        throw ProtocolError("Missing HTTPS tracker context");
                    context = co_await tracker.tls_.context_->asyncGet();
                    checkStopped();
                }
                const auto endpoints =
                    co_await resolver_.async_resolve(tracker.host_, tracker.service_, co::use_op);
                checkStopped();
                co_await asio::async_connect(socket_, endpoints, co::use_op);
                checkStopped();
                if (context)
                {
                    net::TlsHandshakeOptions hs;
                    hs.sni_host_ = tracker.host_;
                    hs.verify_peer_ = tracker.tls_.verify_;
                    hs.split_client_hello_size_ = tracker.tls_.split_size_;
                    hs.split_mode_ = tracker.tls_.split_mode_;
                    handshake_.emplace(
                        net::upgradeToTlsStream(std::move(socket_), *context, std::move(hs)));
                    stream_ = co_await *handshake_;
                    handshake_.reset();
                    checkStopped();
                }
                else
                    stream_ = net::wrapTcpSocket(std::move(socket_));
                auto body =
                    co_await protocol::http::getSmallBody(stream_, tracker.authority_, target);
                checkStopped();
                if (!body)
                    throw ProtocolError("Tracker HTTP error");
                std::vector<TrackerHost> hosts;
                auto reply = decodeTrackerReply(*body, discover ? &hosts : nullptr);
                if (hosts.empty())
                    co_return reply;

                // DNS shares the original deadline and cancellation with the HTTP exchange.
                TrackerPeers peers;
                for (const auto& host : hosts)
                {
                    checkStopped();
                    const auto [ec, results] =
                        co_await co::as_tuple(resolver_.async_resolve(host.name_, "0", co::use_op));
                    checkStopped();
                    if (ec)
                        continue;
                    for (const auto& endpoint : results)
                        for (const auto port : host.ports_)
                            peers.add(endpoint.endpoint().address(), port);
                }
                reply = peers.finish(reply.interval_.count());
                if (reply.peers_.empty())
                    throw ProtocolError("No resolved tracker addresses");
                co_return reply;
            }
    };

    HttpTracker::HttpTracker(std::string_view url, const InfoHash& hash, const PeerId& id,
                             std::uint16_t port, TrackerTls tls)
        : tls_(tls)
    {
        const auto parsed = boost::urls::parse_uri(url);
        https_ = parsed && parsed->scheme_id() == boost::urls::scheme::https;
        if (!parsed || (!https_ && parsed->scheme_id() != boost::urls::scheme::http) ||
            !parsed->has_authority() || parsed->has_userinfo() || parsed->has_fragment() ||
            parsed->host_address().empty() || (parsed->has_port() && !parsed->port_number()) ||
            !port)
            throw ProtocolError("Expected an HTTP or HTTPS tracker URL and announce port");
        host_ = parsed->host_address();
        service_ =
            parsed->has_port() ? std::to_string(parsed->port_number()) : (https_ ? "443" : "80");
        authority_ = std::string(parsed->encoded_authority());
        target_ = std::string(parsed->encoded_path());
        if (target_.empty())
            target_ = "/";
        target_ += '?';
        if (!parsed->encoded_query().empty())
            target_ += std::string(parsed->encoded_query()) + "&";
        target_ += "info_hash=" + escape(hash) + "&peer_id=" + escape(id) +
                   "&port=" + std::to_string(port) + "&compact=1&numwant=64";
    }
    HttpTracker::~HttpTracker() = default;
    void HttpTracker::cancel() noexcept
    {
        if (active_)
            active_->stop();
    }
    auto HttpTracker::announce(std::string_view event, std::uint64_t downloaded, std::uint64_t left,
                               std::chrono::milliseconds timeout, std::uint64_t uploaded)
        -> co::promise<TrackerReply>
    {
        if (active_)
            throw std::logic_error("Overlapping tracker requests");
        auto target = target_ + "&uploaded=" + std::to_string(uploaded) +
                      "&downloaded=" + std::to_string(downloaded) + "&left=" + std::to_string(left);
        if (!event.empty())
            target += "&event=" + std::string(event);
        active_ = std::make_unique<Exchange>();
        active_->timer_.expires_after(timeout);
        auto timer = active_->deadline();
        TrackerReply result;
        std::exception_ptr error;
        try
        {
            result = co_await active_->request(*this, target, event.empty() || event == "started");
        }
        catch (...)
        {
            error = std::current_exception();
        }
        active_->timer_.cancel();
        co_await timer;
        const bool stopped = active_->stopped_;
        active_.reset();
        if (stopped)
            throw ProtocolError("Tracker timed out or cancelled");
        if (error)
            std::rethrow_exception(error);
        co_return result;
    }
} // namespace aria2_next::bt::native
