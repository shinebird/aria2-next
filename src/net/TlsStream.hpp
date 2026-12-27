#pragma once

#include "net/AnyStream.hpp"
#include "net/HandshakeSplit.hpp"

#include <cstddef>
#include <memory>
#include <string>
#include <vector>

#include <boost/asio/ssl/context.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::net
{
    struct TlsHandshakeOptions;

    class TlsSessionSlot
    {
        public:
            TlsSessionSlot();
            ~TlsSessionSlot();

            TlsSessionSlot(TlsSessionSlot&&) noexcept;
            auto operator=(TlsSessionSlot&&) noexcept -> TlsSessionSlot&;

            TlsSessionSlot(const TlsSessionSlot&) = delete;
            auto operator=(const TlsSessionSlot&) -> TlsSessionSlot& = delete;

        private:
            friend auto upgradeToTlsStream(CobaltTcpSocket socket,
                                           boost::asio::ssl::context& ssl_ctx,
                                           TlsHandshakeOptions options)
                -> boost::cobalt::promise<AnyStream>;
            struct Impl;
            std::shared_ptr<Impl> impl_;
    };

    struct TlsHandshakeOptions
    {
            std::string sni_host_;
            bool verify_peer_ = true;
            std::size_t split_client_hello_size_ = 0U;
            TlsSplitMode split_mode_ = TlsSplitMode::record;
            TlsSessionSlot* session_slot_ = nullptr;
            bool bind_control_session_ = false;
            bool reuse_control_session_ = false;
            std::size_t input_buffer_size_ = 0U;
            std::size_t output_buffer_size_ = 0U;
            std::string session_cache_key_;
            std::vector<std::string> alpn_protocols_;
            std::string* negotiated_alpn_ = nullptr;
    };

    [[nodiscard]] auto upgradeToTlsStream(CobaltTcpSocket socket,
                                          boost::asio::ssl::context& ssl_ctx,
                                          TlsHandshakeOptions options)
        -> boost::cobalt::promise<AnyStream>;
} // namespace aria2_next::net
