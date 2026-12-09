#pragma once

#include "net/AnyStream.hpp"
#include "net/HandshakeSplit.hpp"

#include <cstddef>
#include <string>

#include <boost/asio/ssl/context.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::net
{
    struct TlsHandshakeOptions
    {
            std::string sni_host_;
            bool verify_peer_ = true;
            std::size_t split_client_hello_size_ = 0U;
            TlsSplitMode split_mode_ = TlsSplitMode::record;
    };

    [[nodiscard]] auto upgradeToTlsStream(CobaltTcpSocket socket,
                                          boost::asio::ssl::context& ssl_ctx,
                                          TlsHandshakeOptions options)
        -> boost::cobalt::promise<AnyStream>;
} // namespace aria2_next::net
