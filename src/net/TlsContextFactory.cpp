#include "net/TlsContextFactory.hpp"
#include "util/StringUtil.hpp"

#include <format>
#include <stdexcept>
#include <string>

#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/verify_mode.hpp>

#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#ifdef _WIN32
    #include <windows.h>

    #include <wincrypt.h>
#endif

namespace aria2_next::net
{
    namespace
    {
        auto loadSystemRootCertificates(boost::asio::ssl::context& ctx) -> void
        {
            ctx.set_default_verify_paths();
#ifdef _WIN32
            HCERTSTORE store = CertOpenSystemStoreW(0U, L"ROOT");
            if (store == nullptr)
            {
                return;
            }
            X509_STORE* x509_store = SSL_CTX_get_cert_store(ctx.native_handle());
            if (x509_store != nullptr)
            {
                const CERT_CONTEXT* cert_ctx = nullptr;
                while ((cert_ctx = CertEnumCertificatesInStore(store, cert_ctx)) != nullptr)
                {
                    const unsigned char* encoded = cert_ctx->pbCertEncoded;
                    X509* x509 =
                        d2i_X509(nullptr, &encoded, static_cast<long>(cert_ctx->cbCertEncoded));
                    if (x509 != nullptr)
                    {
                        X509_STORE_add_cert(x509_store, x509);
                        X509_free(x509);
                    }
                }
            }
            CertCloseStore(store, 0U);
#endif
        }

        auto parseMinTlsVersion(const std::string& version_str) -> int
        {
            const auto lower = util::toLowerAscii(version_str);
            if (lower == "tlsv1.3" || lower == "tls1.3" || lower == "1.3")
            {
                return TLS1_3_VERSION;
            }
            if (lower == "tlsv1.2" || lower == "tls1.2" || lower == "1.2" || lower.empty())
            {
                return TLS1_2_VERSION;
            }
            if (lower == "tlsv1.1" || lower == "tls1.1" || lower == "1.1")
            {
                return TLS1_1_VERSION;
            }
            if (lower == "tlsv1" || lower == "tlsv1.0" || lower == "tls1.0" || lower == "1.0")
            {
                return TLS1_VERSION;
            }
            throw std::invalid_argument(
                std::format("Unsupported min TLS version: '{}'", version_str));
        }
    } // namespace

    auto createClientTlsContext(const TlsContextOptions& options) -> boost::asio::ssl::context
    {
        boost::asio::ssl::context ctx(boost::asio::ssl::context::tls_client);
        ctx.set_options(boost::asio::ssl::context::default_workarounds |
                        boost::asio::ssl::context::no_sslv2 | boost::asio::ssl::context::no_sslv3);

        const int min_ver = parseMinTlsVersion(options.min_tls_version_);
        if (SSL_CTX_set_min_proto_version(ctx.native_handle(), min_ver) != 1)
        {
            throw std::runtime_error("Failed to set OpenSSL minimum TLS protocol version");
        }

        if (options.check_certificate_)
        {
            ctx.set_verify_mode(boost::asio::ssl::verify_peer);
            if (!options.ca_certificate_path_.empty())
            {
                ctx.load_verify_file(options.ca_certificate_path_);
            }
            else
            {
                loadSystemRootCertificates(ctx);
            }
        }
        else
        {
            ctx.set_verify_mode(boost::asio::ssl::verify_none);
        }

        if (!options.client_certificate_path_.empty())
        {
            ctx.use_certificate_chain_file(options.client_certificate_path_);
        }
        if (!options.client_private_key_path_.empty())
        {
            ctx.use_private_key_file(options.client_private_key_path_,
                                     boost::asio::ssl::context::pem);
        }

        return ctx;
    }
} // namespace aria2_next::net
