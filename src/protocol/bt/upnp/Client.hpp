#pragma once

#include "net/AnyStream.hpp"
#include "protocol/bt/upnp/Gateway.hpp"
#include "protocol/bt/upnp/Protocol.hpp"

#include <chrono>
#include <string_view>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::upnp
{
    // Serial exchanges. Every operation drains its timer before returning.
    class Client
    {
        public:
            explicit Client(Route route);
            void cancel() noexcept;
            auto discover() -> boost::cobalt::promise<Control>;
            auto request(const Control& service, std::string_view action, Key key,
                         std::string_view owner) -> boost::cobalt::promise<Reply>;
            const Route route_;

        private:
            boost::asio::ip::udp::socket udp_;
            net::CobaltTcpSocket tcp_;
            net::AnyStream stream_;
            boost::asio::steady_timer timer_;
            bool interrupted_{};
            auto connect(const Target& to) -> boost::cobalt::promise<void>;
            auto deadline(std::chrono::milliseconds timeout) -> boost::cobalt::promise<void>;
            auto finish(boost::cobalt::promise<void>& alarm) -> boost::cobalt::promise<void>;
    };
} // namespace aria2_next::bt::upnp
