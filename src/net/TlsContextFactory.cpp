#include "net/TlsContextFactory.hpp"
#include "core/BlockingPool.hpp"
#include "util/StringUtil.hpp"

#include <cstddef>
#include <deque>
#include <format>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/verify_mode.hpp>

#include <openssl/crypto.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#ifdef _WIN32
    #include <windows.h>

    #include <wincrypt.h>
#endif

namespace aria2_next::net
{
    struct TlsSessionCache
    {
            static constexpr std::size_t max_entries = 128U;
            static constexpr std::size_t max_tickets_per_key = 4U;

            std::mutex mutex_;
            std::unordered_map<std::string, std::deque<SSL_SESSION*>> by_key_;
            std::unordered_map<SSL_SESSION*, std::string> by_ptr_;

            ~TlsSessionCache()
            {
                std::lock_guard lock(mutex_);
                for (auto& [k, queue] : by_key_)
                {
                    for (SSL_SESSION* s : queue)
                    {
                        ::SSL_SESSION_free(s);
                    }
                }
                by_key_.clear();
                by_ptr_.clear();
            }

            auto store(const std::string& key, SSL_SESSION* session) noexcept -> bool
            {
                if (session == nullptr || key.empty())
                {
                    return false;
                }
                std::lock_guard lock(mutex_);
                if (by_ptr_.contains(session))
                {
                    return false;
                }
                auto it = by_key_.find(key);
                if (it == by_key_.end())
                {
                    if (by_key_.size() >= max_entries)
                    {
                        auto victim = by_key_.begin();
                        for (SSL_SESSION* s : victim->second)
                        {
                            by_ptr_.erase(s);
                            ::SSL_SESSION_free(s);
                        }
                        by_key_.erase(victim);
                    }
                    it = by_key_.emplace(key, std::deque<SSL_SESSION*>{}).first;
                }
                auto& queue = it->second;
                if (queue.size() >= max_tickets_per_key)
                {
                    SSL_SESSION* oldest = queue.front();
                    queue.pop_front();
                    by_ptr_.erase(oldest);
                    ::SSL_SESSION_free(oldest);
                }
                queue.push_back(session);
                by_ptr_.insert_or_assign(session, key);
                return true;
            }

            auto remove(SSL_SESSION* session) noexcept -> void
            {
                if (session == nullptr)
                {
                    return;
                }
                std::lock_guard lock(mutex_);
                const auto ptr_it = by_ptr_.find(session);
                if (ptr_it == by_ptr_.end())
                {
                    return;
                }
                if (const auto key_it = by_key_.find(ptr_it->second); key_it != by_key_.end())
                {
                    std::erase(key_it->second, session);
                    if (key_it->second.empty())
                    {
                        by_key_.erase(key_it);
                    }
                }
                by_ptr_.erase(ptr_it);
                ::SSL_SESSION_free(session);
            }

            [[nodiscard]] auto acquire(std::string_view key) noexcept -> SSL_SESSION*
            {
                if (key.empty())
                {
                    return nullptr;
                }
                std::lock_guard lock(mutex_);
                const auto it = by_key_.find(std::string(key));
                if (it == by_key_.end())
                {
                    return nullptr;
                }
                auto& queue = it->second;
                while (!queue.empty())
                {
                    SSL_SESSION* cand = queue.front();
                    if (cand == nullptr || ::SSL_SESSION_is_resumable(cand) != 1)
                    {
                        queue.pop_front();
                        if (cand != nullptr)
                        {
                            by_ptr_.erase(cand);
                            ::SSL_SESSION_free(cand);
                        }
                        continue;
                    }
                    // Consume oldest TLS 1.3 ticket (RFC 8446 single-use) so concurrent handshakes
                    // and FTPS control->data reuse do not collide on the same ticket.
                    if (::SSL_SESSION_get_protocol_version(cand) >= TLS1_3_VERSION)
                    {
                        queue.pop_front();
                        by_ptr_.erase(cand);
                        if (queue.empty())
                        {
                            by_key_.erase(it);
                        }
                        return cand;
                    }
                    ::SSL_SESSION_up_ref(cand);
                    return cand;
                }
                by_key_.erase(it);
                return nullptr;
            }
    };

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

        auto freeSessionCacheHolder(void* /*parent*/, void* ptr, CRYPTO_EX_DATA* /*ad*/,
                                    int /*idx*/, long /*argl*/, void* /*argp*/) -> void
        {
            delete static_cast<std::shared_ptr<TlsSessionCache>*>(ptr);
        }

        auto freeSessionKeyHolder(void* /*parent*/, void* ptr, CRYPTO_EX_DATA* /*ad*/, int /*idx*/,
                                  long /*argl*/, void* /*argp*/) -> void
        {
            delete static_cast<std::string*>(ptr);
        }

        auto sessionCacheExIndex() noexcept -> int
        {
            static const int idx = CRYPTO_get_ex_new_index(
                CRYPTO_EX_INDEX_SSL_CTX, 0, nullptr, nullptr, nullptr, &freeSessionCacheHolder);
            return idx;
        }

        auto sessionKeyExIndex() noexcept -> int
        {
            static const int idx = CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_SSL, 0, nullptr, nullptr,
                                                           nullptr, &freeSessionKeyHolder);
            return idx;
        }

        auto getCtxSessionCache(SSL_CTX* ctx) noexcept -> TlsSessionCache*
        {
            if (ctx == nullptr)
            {
                return nullptr;
            }
            const int idx = sessionCacheExIndex();
            if (idx < 0)
            {
                return nullptr;
            }
            auto* holder =
                static_cast<std::shared_ptr<TlsSessionCache>*>(::SSL_CTX_get_ex_data(ctx, idx));
            return holder ? holder->get() : nullptr;
        }

        auto onNewClientSession(SSL* ssl, SSL_SESSION* session) -> int
        {
            if (ssl == nullptr || session == nullptr)
            {
                return 0;
            }
            auto* cache = getCtxSessionCache(::SSL_get_SSL_CTX(ssl));
            const int kidx = sessionKeyExIndex();
            if (cache == nullptr || kidx < 0)
            {
                return 0;
            }
            auto* key = static_cast<std::string*>(::SSL_get_ex_data(ssl, kidx));
            if (key == nullptr || key->empty())
            {
                return 0;
            }
            return cache->store(*key, session) ? 1 : 0;
        }

        auto onRemoveClientSession(SSL_CTX* ctx, SSL_SESSION* session) -> void
        {
            if (auto* cache = getCtxSessionCache(ctx); cache != nullptr)
            {
                cache->remove(session);
            }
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

    struct TlsSessionCacheRegistry::Impl
    {
            struct ConfigKey
            {
                    bool check_certificate_ = true;
                    std::string min_tls_version_;
                    std::string ca_certificate_path_;
                    std::string client_certificate_path_;
                    std::string client_private_key_path_;

                    auto operator==(const ConfigKey&) const -> bool = default;
            };

            struct ConfigKeyHash
            {
                    auto operator()(const ConfigKey& k) const noexcept -> std::size_t
                    {
                        std::size_t seed = std::hash<bool>{}(k.check_certificate_);
                        auto combine = [&](const std::string& s)
                        {
                            seed ^= std::hash<std::string>{}(s) + 0x9e3779b97f4a7c15ULL +
                                    (seed << 6U) + (seed >> 2U);
                        };
                        combine(k.min_tls_version_);
                        combine(k.ca_certificate_path_);
                        combine(k.client_certificate_path_);
                        combine(k.client_private_key_path_);
                        return seed;
                    }
            };

            struct Entry
            {
                    std::shared_ptr<TlsSessionCache> session_cache_;
                    std::shared_ptr<SharedClientTlsContext> context_;
                    std::chrono::steady_clock::time_point created_at_{};
            };

            std::mutex mutex_;
            std::unordered_map<ConfigKey, Entry, ConfigKeyHash> entries_;
    };

    TlsSessionCacheRegistry::TlsSessionCacheRegistry() : impl_(std::make_unique<Impl>()) {}
    TlsSessionCacheRegistry::~TlsSessionCacheRegistry() = default;

    auto TlsSessionCacheRegistry::getOrCreate(const TlsContextOptions& options)
        -> std::shared_ptr<TlsSessionCache>
    {
        Impl::ConfigKey key{options.check_certificate_, options.min_tls_version_,
                            options.ca_certificate_path_, options.client_certificate_path_,
                            options.client_private_key_path_};
        std::lock_guard lock(impl_->mutex_);
        auto& slot = impl_->entries_[std::move(key)];
        if (!slot.session_cache_)
        {
            slot.session_cache_ = std::make_shared<TlsSessionCache>();
        }
        return slot.session_cache_;
    }

    auto TlsSessionCacheRegistry::getOrCreateContext(const TlsContextOptions& options)
        -> std::shared_ptr<SharedClientTlsContext>
    {
        Impl::ConfigKey key{options.check_certificate_, options.min_tls_version_,
                            options.ca_certificate_path_, options.client_certificate_path_,
                            options.client_private_key_path_};
        const bool uses_system_roots =
            options.check_certificate_ && options.ca_certificate_path_.empty();
        const auto now = std::chrono::steady_clock::now();
        std::lock_guard lock(impl_->mutex_);
        auto& slot = impl_->entries_[std::move(key)];
        if (!slot.session_cache_)
        {
            slot.session_cache_ = std::make_shared<TlsSessionCache>();
        }
        if (!slot.context_ || (uses_system_roots && (now - slot.created_at_ >= kSystemRootTtl)))
        {
            slot.context_ = std::make_shared<SharedClientTlsContext>(options, slot.session_cache_);
            slot.created_at_ = now;
        }
        return slot.context_;
    }

    ClientTlsContext::ClientTlsContext(core::BlockingPool& pool, TlsContextOptions options,
                                       std::shared_ptr<TlsSessionCache> shared_cache)
        : pool_(&pool), state_(std::make_shared<SharedClientTlsContext>(std::move(options),
                                                                        std::move(shared_cache)))
    {
    }

    ClientTlsContext::ClientTlsContext(core::BlockingPool& pool, const TlsContextOptions& options,
                                       TlsSessionCacheRegistry& registry)
        : pool_(&pool), state_(registry.getOrCreateContext(options))
    {
    }

    auto ClientTlsContext::asyncGet() -> boost::cobalt::promise<boost::asio::ssl::context*>
    {
        // Only the task executor accesses ready_. Shared contexts skip BlockingPool once ready.
        if (!ready_)
        {
            if (!state_->ready_.load(std::memory_order_acquire))
            {
                auto state = state_;
                co_await pool_->asyncRun(
                    [state = std::move(state)]
                    {
                        std::call_once(state->once_,
                                       [&state]
                                       {
                                           state->context_.emplace(createClientTlsContext(
                                               state->options_, state->shared_cache_));
                                           state->ready_.store(true, std::memory_order_release);
                                       });
                    });
            }
            ready_ = true;
        }
        co_return &state_->context_.value();
    }

    auto attachTlsSessionCache(SSL_CTX* ctx, std::shared_ptr<TlsSessionCache> shared_cache) -> void
    {
        if (ctx == nullptr)
        {
            return;
        }
        if (const int cidx = sessionCacheExIndex(); cidx >= 0)
        {
            auto* holder = new std::shared_ptr<TlsSessionCache>(
                shared_cache ? std::move(shared_cache) : std::make_shared<TlsSessionCache>());
            ::SSL_CTX_set_ex_data(ctx, cidx, holder);
            ::SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT |
                                                      SSL_SESS_CACHE_NO_INTERNAL_STORE);
            ::SSL_CTX_sess_set_new_cb(ctx, &onNewClientSession);
            ::SSL_CTX_sess_set_remove_cb(ctx, &onRemoveClientSession);
        }
    }

    auto setTlsSessionCacheKey(SSL* ssl, std::string key) -> void
    {
        if (ssl == nullptr || key.empty())
        {
            return;
        }
        const int idx = sessionKeyExIndex();
        if (idx < 0)
        {
            return;
        }
        auto* prev = static_cast<std::string*>(::SSL_get_ex_data(ssl, idx));
        delete prev;
        ::SSL_set_ex_data(ssl, idx, new std::string(std::move(key)));
    }

    auto acquireCachedTlsSession(SSL_CTX* ctx, std::string_view key) noexcept -> SSL_SESSION*
    {
        auto* cache = getCtxSessionCache(ctx);
        return cache ? cache->acquire(key) : nullptr;
    }

    auto createClientTlsContext(const TlsContextOptions& options,
                                std::shared_ptr<TlsSessionCache> shared_cache)
        -> boost::asio::ssl::context
    {
        boost::asio::ssl::context ctx(boost::asio::ssl::context::tls_client);
        ctx.set_options(boost::asio::ssl::context::default_workarounds |
                        boost::asio::ssl::context::no_sslv2 | boost::asio::ssl::context::no_sslv3);

        attachTlsSessionCache(ctx.native_handle(), std::move(shared_cache));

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
