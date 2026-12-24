#include "protocol/bt/upnp/Client.hpp"

#include "protocol/http/HttpClient.hpp"

#include <array>
#include <exception>
#include <stdexcept>
#include <string>
#include <utility>

#include <boost/asio/ip/multicast.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>

namespace aria2_next::bt::upnp
{
    namespace
    {
        namespace asio = boost::asio;
        namespace co = boost::cobalt;
        using namespace std::chrono_literals;

        constexpr std::string_view search =
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
            "MAN: \"ssdp:discover\"\r\nMX: 1\r\n"
            "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    } // namespace

    Client::Client(Route route)
        : route_(std::move(route)), udp_(co::this_thread::get_executor()),
          tcp_(co::this_thread::get_executor()), timer_(co::this_thread::get_executor())
    {
    }

    void Client::cancel() noexcept
    {
        interrupted_ = true;
        boost::system::error_code ignored;
        udp_.close(ignored);
        tcp_.close(ignored);
        stream_.close();
    }

    auto Client::deadline(std::chrono::milliseconds timeout) -> co::promise<void>
    {
        interrupted_ = false;
        timer_.expires_after(timeout);
        const auto [ec] = co_await co::as_tuple(timer_.async_wait(co::use_op));
        if (!ec)
            cancel();
    }

    auto Client::finish(co::promise<void>& alarm) -> co::promise<void>
    {
        timer_.cancel();
        co_await alarm;
        const bool interrupted = interrupted_;
        cancel();
        stream_ = {};
        if (interrupted)
            throw std::runtime_error("Gateway exchange interrupted");
    }

    auto Client::connect(const Target& to) -> co::promise<void>
    {
        if (interrupted_)
            throw std::runtime_error("Gateway exchange interrupted");
        tcp_ = net::CobaltTcpSocket(co::this_thread::get_executor());
        tcp_.open(asio::ip::tcp::v4());
        tcp_.bind({route_.local_, 0});
        co_await tcp_.async_connect({route_.gateway_, to.port_}, co::use_op);
        if (interrupted_)
            throw std::runtime_error("Gateway exchange interrupted");
        stream_ = net::wrapTcpSocket(std::move(tcp_));
    }

    auto Client::discover() -> co::promise<Control>
    {
        auto alarm = deadline(3s);
        Control result;
        std::exception_ptr failure;
        try
        {
            udp_.open(asio::ip::udp::v4());
            udp_.bind({route_.local_, 0});
            if (route_.discovery_.address().is_multicast())
            {
                udp_.set_option(asio::ip::multicast::outbound_interface(route_.local_));
                udp_.set_option(asio::ip::multicast::hops(1));
            }
            co_await udp_.async_send_to(asio::buffer(search), route_.discovery_, co::use_op);
            const auto host = route_.gateway_.to_string();
            std::array<char, 4097> buffer;
            asio::ip::udp::endpoint from;
            std::string url;
            Target description;
            for (unsigned i = 0; i < 32; ++i)
            {
                const auto size =
                    co_await udp_.async_receive_from(asio::buffer(buffer), from, co::use_op);
                if (from.address() != route_.gateway_)
                    continue;
                try
                {
                    auto candidate = location({buffer.data(), size});
                    description = target(candidate, host);
                    url = std::move(candidate);
                    break;
                }
                catch (const std::runtime_error&)
                {
                }
            }
            if (url.empty())
                throw std::runtime_error("Missing gateway location");
            co_await connect(description);
            auto xml = co_await protocol::http::getSmallBody(stream_, description.authority_,
                                                             description.path_);
            if (!xml)
                throw std::runtime_error("Gateway description rejected");
            result = control(*xml, url, host);
        }
        catch (...)
        {
            failure = std::current_exception();
        }
        co_await finish(alarm);
        if (failure)
            std::rethrow_exception(failure);
        co_return result;
    }

    auto Client::request(const Control& service, std::string_view action, Key key,
                         std::string_view owner) -> co::promise<Reply>
    {
        auto alarm = deadline(1800ms);
        Reply result;
        std::exception_ptr failure;
        try
        {
            const auto& to = service.endpoint_;
            co_await connect(to);
            const auto header = "\"" + service.service_ + "#" + std::string(action) + "\"";
            auto message =
                envelope(service.service_, action, key, route_.local_.to_string(), owner);
            auto [status, body] = co_await protocol::http::postSoap(
                stream_, to.authority_, to.path_, header, std::move(message));
            result = parseReply(status, body, service.service_, action);
        }
        catch (...)
        {
            failure = std::current_exception();
        }
        co_await finish(alarm);
        if (failure)
            std::rethrow_exception(failure);
        co_return result;
    }
} // namespace aria2_next::bt::upnp
