#pragma once

#include <string>

#include <boost/asio/ssl/context.hpp>

namespace aria2_next::net
{
    struct TlsContextOptions
    {
            bool check_certificate_ = true;
            std::string min_tls_version_ = "TLSv1.2";
            std::string ca_certificate_path_;
            std::string client_certificate_path_;
            std::string client_private_key_path_;
    };

    [[nodiscard]] auto createClientTlsContext(const TlsContextOptions& options)
        -> boost::asio::ssl::context;
} // namespace aria2_next::net
