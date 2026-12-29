#pragma once

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

#include <boost/asio/ssl/context.hpp>
#include <boost/cobalt/promise.hpp>

#include <openssl/ssl.h>

namespace aria2_next::core
{
    class BlockingPool;
}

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

    struct TlsSessionCache;

    struct SharedClientTlsContext
    {
            TlsContextOptions options_;
            std::shared_ptr<TlsSessionCache> shared_cache_;
            std::once_flag once_;
            std::atomic<bool> ready_{false};
            std::optional<boost::asio::ssl::context> context_;

            SharedClientTlsContext(TlsContextOptions options,
                                   std::shared_ptr<TlsSessionCache> shared_cache)
                : options_(std::move(options)), shared_cache_(std::move(shared_cache))
            {
            }
    };

    class TlsSessionCacheRegistry
    {
        public:
            static constexpr std::chrono::seconds kSystemRootTtl{60};

            TlsSessionCacheRegistry();
            ~TlsSessionCacheRegistry();

            TlsSessionCacheRegistry(const TlsSessionCacheRegistry&) = delete;
            auto operator=(const TlsSessionCacheRegistry&) -> TlsSessionCacheRegistry& = delete;

            [[nodiscard]] auto getOrCreate(const TlsContextOptions& options)
                -> std::shared_ptr<TlsSessionCache>;
            [[nodiscard]] auto getOrCreateContext(const TlsContextOptions& options)
                -> std::shared_ptr<SharedClientTlsContext>;

        private:
            friend class ClientTlsContext;
            struct Impl;
            std::shared_ptr<Impl> impl_;
    };

    [[nodiscard]] auto
    createClientTlsContext(const TlsContextOptions& options,
                           std::shared_ptr<TlsSessionCache> shared_cache = nullptr)
        -> boost::asio::ssl::context;

    // Helpers for per-SSL_CTX client session resumption (TLS 1.2 & TLS 1.3 tickets).
    auto attachTlsSessionCache(SSL_CTX* ctx,
                               std::shared_ptr<TlsSessionCache> shared_cache = nullptr) -> void;
    auto setTlsSessionCacheKey(SSL* ssl, std::string key) -> void;
    [[nodiscard]] auto acquireCachedTlsSession(SSL_CTX* ctx, std::string_view key) noexcept
        -> SSL_SESSION*;

    // Owned by one download. Its HTTP and FTP segments run on the same I/O executor.
    class ClientTlsContext
    {
        public:
            ClientTlsContext(core::BlockingPool& pool, TlsContextOptions options,
                             std::shared_ptr<TlsSessionCache> shared_cache = nullptr);
            ClientTlsContext(core::BlockingPool& pool, const TlsContextOptions& options,
                             TlsSessionCacheRegistry& registry);
            [[nodiscard]] auto asyncGet() -> boost::cobalt::promise<boost::asio::ssl::context*>;

        private:
            core::BlockingPool* pool_;
            std::shared_ptr<SharedClientTlsContext> state_;
            std::shared_ptr<TlsSessionCacheRegistry::Impl> registry_impl_;
            std::optional<TlsContextOptions> pending_options_;
            bool ready_ = false;
    };
} // namespace aria2_next::net
