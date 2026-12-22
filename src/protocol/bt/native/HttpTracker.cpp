#include "protocol/bt/native/HttpTracker.hpp"

#include "net/AnyStream.hpp"

#include <exception>
#include <stdexcept>

#include <boost/asio/connect.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/beast/core/flat_buffer.hpp>
#include <boost/beast/http.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/url/parse.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace asio = boost::asio;
        namespace http = boost::beast::http;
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
            bool stopped_{};

            void stop() noexcept
            {
                stopped_ = true;
                resolver_.cancel();
                boost::system::error_code ignored;
                socket_.close(ignored);
            }
            auto deadline() -> co::promise<void>
            {
                const auto [ec] = co_await co::as_tuple(timer_.async_wait(co::use_op));
                if (!ec)
                    stop();
            }
            auto request(const HttpTracker& tracker, const std::string& target)
                -> co::promise<TrackerReply>
            {
                const auto endpoints =
                    co_await resolver_.async_resolve(tracker.host_, tracker.service_, co::use_op);
                if (stopped_)
                    throw ProtocolError("Tracker stopped");
                co_await asio::async_connect(socket_, endpoints, co::use_op);
                if (stopped_)
                    throw ProtocolError("Tracker stopped");
                http::request<http::empty_body> request(http::verb::get, target, 11);
                request.set(http::field::host, tracker.authority_);
                request.keep_alive(false);
                co_await http::async_write(socket_, request, co::use_op);
                boost::beast::flat_buffer buffer;
                http::response_parser<http::string_body> parser;
                parser.header_limit(16384);
                parser.body_limit(65536);
                co_await http::async_read(socket_, buffer, parser, co::use_op);
                if (parser.get().result() != http::status::ok)
                    throw ProtocolError("Tracker HTTP error");
                co_return decodeTrackerReply(parser.get().body());
            }
    };

    HttpTracker::HttpTracker(std::string_view url, const InfoHash& hash, const PeerId& id,
                             std::uint16_t port)
    {
        const auto parsed = boost::urls::parse_uri(url);
        if (!parsed || parsed->scheme_id() != boost::urls::scheme::http ||
            !parsed->has_authority() || parsed->has_userinfo() || parsed->has_fragment() ||
            parsed->host_address().empty() || (parsed->has_port() && !parsed->port_number()) ||
            !port)
            throw ProtocolError("Expected an HTTP tracker URL and announce port");
        host_ = parsed->host_address();
        service_ = parsed->has_port() ? std::to_string(parsed->port_number()) : "80";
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
            result = co_await active_->request(*this, target);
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
