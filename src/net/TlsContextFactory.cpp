#include "net/TlsContextFactory.hpp"
#include "core/BlockingPool.hpp"
#include "util/StringUtil.hpp"

#include <cstddef>
#include <format>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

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
#ifdef _WIN32
        struct CachedRoot
        {
                std::unique_ptr<X509, decltype(&X509_free)> certificate_;
                std::size_t generation_;
        };

        // Cache parsing only. A new store gets exactly the certificates enumerated
        // this time, even if a previously trusted root has been removed.
        auto addWindowsRoots(X509_STORE* target) -> void
        {
            const auto close = [](HCERTSTORE store) { CertCloseStore(store, 0U); };
            std::unique_ptr<void, decltype(close)> store(CertOpenSystemStoreW(0U, L"ROOT"), close);
            if (!store)
            {
                return;
            }

            static std::mutex mutex;
            static std::map<std::string, CachedRoot, std::less<>> roots;
            static std::size_t generation = 0;
            const std::lock_guard lock(mutex);
            ++generation;
            std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)> current(
                nullptr, &CertFreeCertificateContext);
            for (;;)
            {
                // CertEnumCertificatesInStore consumes the previous context.
                current.reset(CertEnumCertificatesInStore(store.get(), current.release()));
                if (!current)
                {
                    break;
                }
                const unsigned char* encoded = current->pbCertEncoded;
                // The Wincrypt context owns exactly cbCertEncoded bytes until the next enumeration.
                const auto* bytes = reinterpret_cast<const char*>(
                    encoded); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                const std::string_view der(bytes, current->cbCertEncoded);
                auto entry = roots.find(der);
                if (entry == roots.end())
                {
                    std::unique_ptr<X509, decltype(&X509_free)> parsed(
                        d2i_X509(nullptr, &encoded, static_cast<long>(der.size())), &X509_free);
                    if (!parsed)
                    {
                        continue;
                    }
                    entry = roots.emplace(der, CachedRoot{std::move(parsed), generation}).first;
                }
                entry->second.generation_ = generation;
                // OpenSSL takes its own reference for this task's store.
                X509_STORE_add_cert(target, entry->second.certificate_.get());
            }
            std::erase_if(roots,
                          [](const auto& entry) { return entry.second.generation_ != generation; });
        }
#endif

        auto loadSystemRootCertificates(boost::asio::ssl::context& ctx) -> void
        {
            ctx.set_default_verify_paths();
#ifdef _WIN32
            if (auto* store = SSL_CTX_get_cert_store(ctx.native_handle()))
            {
                addWindowsRoots(store);
            }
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

    ClientTlsContext::ClientTlsContext(core::BlockingPool& pool, TlsContextOptions options)
        : pool_(&pool), state_(std::make_shared<State>(std::move(options)))
    {
    }

    auto ClientTlsContext::asyncGet() -> boost::cobalt::promise<boost::asio::ssl::context*>
    {
        // Only the task executor accesses ready_. Concurrent first requests may
        // reach different blocking workers before the first completion returns.
        if (!ready_)
        {
            auto state = state_;
            co_await pool_->asyncRun(
                [state = std::move(state)]
                {
                    std::call_once(
                        state->once_, [&state]
                        { state->context_.emplace(createClientTlsContext(state->options_)); });
                });
            ready_ = true;
        }
        co_return &state_->context_.value();
    }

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
