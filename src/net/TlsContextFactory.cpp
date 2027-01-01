#include "net/TlsContextFactory.hpp"
#include "core/BlockingPool.hpp"
#include "util/PathUtil.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <deque>
#include <format>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

#include <boost/asio/ssl/context.hpp>
#include <boost/asio/ssl/verify_mode.hpp>

#include <openssl/crypto.h>
#include <openssl/evp.h>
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
        using Ticket = std::unique_ptr<SSL_SESSION, decltype(&SSL_SESSION_free)>;

        struct ClientSessionBinding
        {
                std::string key_;
                Ticket pending_{nullptr, &SSL_SESSION_free};
                bool finished_ = false;
        };

        // Check on publication and use. SSL_SESSION_is_resumable alone is not a clock check.
        bool ticketExpired(const SSL_SESSION* session) noexcept
        {
            if (::SSL_SESSION_get_protocol_version(session) != TLS1_3_VERSION)
            {
                return false;
            }
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
            const auto issued = ::SSL_SESSION_get_time_ex(session);
#else
            const auto issued = ::SSL_SESSION_get_time(session);
#endif
            const auto timeout = ::SSL_SESSION_get_timeout(session);
            const auto hint = ::SSL_SESSION_get_ticket_lifetime_hint(session);
            const auto now = std::time(nullptr);
            if (timeout <= 0 || hint == 0 || now == std::time_t(-1) || now < issued)
            {
                return true;
            }
            const auto ttl = std::min({static_cast<unsigned long>(timeout), hint, 604800UL});
            return std::difftime(now, issued) >= static_cast<double>(ttl);
        }
    } // namespace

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
            try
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
                auto index = by_ptr_.emplace(session, key).first;
                try
                {
                    queue.push_back(session);
                }
                catch (...)
                {
                    by_ptr_.erase(index);
                    throw;
                }
                return true;
            }
            catch (...)
            {
                return false;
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
            try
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
                    if (cand == nullptr || ::SSL_SESSION_is_resumable(cand) != 1 ||
                        (key.starts_with("http:") && ticketExpired(cand)))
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
            catch (...)
            {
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
            const std::unique_ptr<ClientSessionBinding> binding(
                static_cast<ClientSessionBinding*>(ptr));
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

        void publishTicket(ClientSessionBinding& binding, TlsSessionCache& cache) noexcept
        {
            auto ticket = std::move(binding.pending_);
            if (ticket && ::SSL_SESSION_is_resumable(ticket.get()) == 1 &&
                !ticketExpired(ticket.get()) && cache.store(binding.key_, ticket.get()))
            {
                // The cache now owns the reference supplied by the OpenSSL callback.
                [[maybe_unused]] auto* stored = ticket.release();
            }
        }

        auto onNewClientSession(SSL* ssl, SSL_SESSION* session) noexcept -> int
        {
            if (ssl == nullptr || session == nullptr)
            {
                return 0;
            }
            auto* cache = getCtxSessionCache(::SSL_get_SSL_CTX(ssl));
            const int idx = sessionKeyExIndex();
            if (cache == nullptr || idx < 0)
            {
                return 0;
            }
            auto* binding = static_cast<ClientSessionBinding*>(::SSL_get_ex_data(ssl, idx));
            if (binding == nullptr || binding->finished_ || binding->key_.empty())
            {
                return 0;
            }
            if (binding->key_.starts_with("http:") &&
                ::SSL_SESSION_get_protocol_version(session) == TLS1_3_VERSION)
            {
                if (ticketExpired(session))
                {
                    return 0;
                }
                // OpenSSL can invalidate the current ticket at SSL_free. Keep only that
                // ticket private until a successor arrives or a successful close commits it.
                publishTicket(*binding, *cache);
                binding->pending_.reset(session);
                return 1;
            }
            return cache->store(binding->key_, session) ? 1 : 0;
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
        using DigestBytes = std::array<unsigned char, 32>;
        constexpr std::uint64_t kMaxHashedTlsFileBytes = 16ULL * 1024ULL * 1024ULL;

        auto usesCustomCa(const TlsContextOptions& options) noexcept -> bool
        {
            return options.check_certificate_ && !options.ca_certificate_path_.empty();
        }

        auto hasCustomTlsFiles(const TlsContextOptions& options) noexcept -> bool
        {
            return usesCustomCa(options) || !options.client_certificate_path_.empty() ||
                   !options.client_private_key_path_.empty();
        }

        auto hashCustomTlsFiles(const TlsContextOptions& options) -> std::optional<DigestBytes>
        {
            using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&::EVP_MD_CTX_free)>;
            MdCtxPtr ctx(::EVP_MD_CTX_new(), &::EVP_MD_CTX_free);
            if (!ctx || ::EVP_DigestInit_ex(ctx.get(), ::EVP_sha256(), nullptr) != 1)
            {
                return std::nullopt;
            }

            std::array<char, 16384> buf{};
            std::uint64_t total = 0;
            auto feedFile = [&](unsigned char tag, const std::string& utf8_path) -> bool
            {
                if (utf8_path.empty())
                {
                    return true;
                }
                std::ifstream in(util::pathFromUtf8(utf8_path), std::ios::binary | std::ios::ate);
                if (!in.is_open())
                {
                    return false;
                }
                const auto end = in.tellg();
                if (end < 0)
                {
                    return false;
                }
                const auto size = static_cast<std::uint64_t>(end);
                if (size > kMaxHashedTlsFileBytes || total > kMaxHashedTlsFileBytes - size)
                {
                    return false;
                }
                total += size;
                in.seekg(0);

                std::array<unsigned char, 9> header{};
                header[0] = tag;
                for (std::size_t i = 0; i < 8; ++i)
                {
                    header[1 + i] = static_cast<unsigned char>((size >> (i * 8U)) & 0xFFU);
                }
                if (::EVP_DigestUpdate(ctx.get(), header.data(), header.size()) != 1)
                {
                    return false;
                }

                while (in)
                {
                    in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
                    const auto n = in.gcount();
                    if (n > 0 &&
                        ::EVP_DigestUpdate(ctx.get(), buf.data(), static_cast<std::size_t>(n)) != 1)
                    {
                        return false;
                    }
                }
                return !in.bad();
            };

            if ((usesCustomCa(options) && !feedFile('C', options.ca_certificate_path_)) ||
                !feedFile('T', options.client_certificate_path_) ||
                !feedFile('K', options.client_private_key_path_))
            {
                return std::nullopt;
            }

            DigestBytes digest{};
            unsigned int out_len = 0;
            if (::EVP_DigestFinal_ex(ctx.get(), digest.data(), &out_len) != 1 ||
                out_len != digest.size())
            {
                return std::nullopt;
            }
            return digest;
        }
#ifdef ARIA2_NEXT_HAVE_HTTP3
        auto createHttp3Context(const TlsContextOptions& options,
                                std::shared_ptr<TlsSessionCache> shared_cache = nullptr)
            -> std::shared_ptr<Http3TlsContext>
        {
            auto state = std::make_shared<Http3TlsContext>();
            state->ctx_.reset(::SSL_CTX_new(::TLS_client_method()), ::SSL_CTX_free);
            auto* ctx = state->ctx_.get();
            if (ctx == nullptr || SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1)
                throw std::runtime_error("Failed to prepare HTTP/3 TLS 1.3 context");

            state->check_certificate_ = options.check_certificate_;
            ::SSL_CTX_set_verify(
                ctx, options.check_certificate_ ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, nullptr);
            if (usesCustomCa(options))
            {
                if (::SSL_CTX_load_verify_locations(ctx, options.ca_certificate_path_.c_str(),
                                                    nullptr) != 1)
                    throw std::runtime_error("Failed to load HTTP/3 CA certificate");
            }
            else if (options.check_certificate_)
            {
                if (::SSL_CTX_set_default_verify_paths(ctx) != 1)
                    throw std::runtime_error("Failed to load HTTP/3 root certificates");
    #ifdef _WIN32
                if (auto* store = ::SSL_CTX_get_cert_store(ctx))
                {
                    addWindowsRoots(store);
                }
    #endif
                state->expires_ =
                    std::chrono::steady_clock::now() + TlsSessionCacheRegistry::kSystemRootTtl;
            }
            const auto& cert = options.client_certificate_path_;
            if (!cert.empty())
            {
                if (::SSL_CTX_use_certificate_chain_file(ctx, cert.c_str()) != 1)
                    throw std::runtime_error("Failed to load HTTP/3 client certificate");
                const auto& key = options.client_private_key_path_.empty()
                                      ? cert
                                      : options.client_private_key_path_;
                if (::SSL_CTX_use_PrivateKey_file(ctx, key.c_str(), SSL_FILETYPE_PEM) != 1 ||
                    ::SSL_CTX_check_private_key(ctx) != 1)
                    throw std::runtime_error("Invalid HTTP/3 client private key");
            }
            // Custom-identity replacements pass nullptr so they never inherit older tickets.
            attachTlsSessionCache(ctx, std::move(shared_cache));
            return state;
        }
#endif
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

            static auto makeConfigKey(const TlsContextOptions& options) -> ConfigKey
            {
                return ConfigKey{
                    options.check_certificate_, options.min_tls_version_,
                    usesCustomCa(options) ? options.ca_certificate_path_ : std::string{},
                    options.client_certificate_path_, options.client_private_key_path_};
            }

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
                    std::shared_ptr<SharedClientTlsContext> context_;
                    std::chrono::steady_clock::time_point created_at_{};
            };

            std::mutex mutex_;
            std::unordered_map<ConfigKey, Entry, ConfigKeyHash> entries_;

#ifdef ARIA2_NEXT_HAVE_HTTP3
            struct Http3Slot
            {
                    std::shared_ptr<Http3TlsContext> state_;
                    std::shared_ptr<TlsSessionCache> session_cache_;
                    std::optional<DigestBytes> digest_;
            };
            std::unordered_map<ConfigKey, Http3Slot, ConfigKeyHash> http3_;

            auto lookupHttp3(const ConfigKey& key) -> Http3Slot
            {
                std::lock_guard lock(mutex_);
                auto it = http3_.find(key);
                return it == http3_.end() ? Http3Slot{} : it->second;
            }

            auto resolveHttp3(const TlsContextOptions& options) -> std::shared_ptr<Http3TlsContext>
            {
                const auto key = makeConfigKey(options);
                const bool custom = hasCustomTlsFiles(options);
                for (int attempt = 0; attempt < 3; ++attempt)
                {
                    const auto before = lookupHttp3(key);
                    const auto digest = custom ? hashCustomTlsFiles(options) : std::nullopt;
                    if ((!custom || digest) && before.state_ && before.digest_ == digest &&
                        before.state_->current())
                        return before.state_;

                    std::shared_ptr<TlsSessionCache> cache;
                    if (!custom)
                    {
                        cache = before.session_cache_ ? before.session_cache_
                                                      : std::make_shared<TlsSessionCache>();
                    }
                    auto candidate = createHttp3Context(options, cache);
                    if (custom && !digest)
                    {
                        candidate->cacheable_ = false;
                        return candidate;
                    }
                    if (custom && hashCustomTlsFiles(options) != digest)
                        continue;

                    std::lock_guard lock(mutex_);
                    auto& slot = http3_[key];
                    // Concurrent builds may complete out of order. Re-read on a conflict.
                    if (slot.state_ != before.state_)
                    {
                        if (slot.digest_ == digest && slot.state_->current())
                            return slot.state_;
                        continue;
                    }
                    if (slot.state_)
                        slot.state_->current_.store(false, std::memory_order_release);
                    slot = {candidate, custom ? nullptr : std::move(cache), digest};
                    return candidate;
                }
                throw std::runtime_error("HTTP/3 TLS configuration changed during loading");
            }
#endif

            static auto resolveContext(Impl& impl, const TlsContextOptions& options)
                -> std::shared_ptr<SharedClientTlsContext>
            {
                const bool custom = hasCustomTlsFiles(options);
                const std::optional<DigestBytes> digest =
                    custom ? hashCustomTlsFiles(options) : std::nullopt;
                const bool uses_system_roots =
                    options.check_certificate_ && options.ca_certificate_path_.empty();
                const auto now = std::chrono::steady_clock::now();

                if (custom && !digest)
                    return std::make_shared<SharedClientTlsContext>(
                        options, std::make_shared<TlsSessionCache>());
                std::lock_guard lock(impl.mutex_);
                auto& slot = impl.entries_[makeConfigKey(options)];
                if (!slot.context_ || (custom && slot.context_->file_digest_ != digest) ||
                    (uses_system_roots &&
                     now - slot.created_at_ >= TlsSessionCacheRegistry::kSystemRootTtl))
                {
                    // Keep tickets attached to exactly one generation, including late
                    // callbacks from a retired context.
                    auto cache = std::make_shared<TlsSessionCache>();
                    auto state = std::make_shared<SharedClientTlsContext>(options, cache);
                    state->file_digest_ = digest;
                    slot.context_ = std::move(state);
                    slot.created_at_ = now;
                }
                return slot.context_;
            }
    };

    TlsSessionCacheRegistry::TlsSessionCacheRegistry() : impl_(std::make_shared<Impl>()) {}
    TlsSessionCacheRegistry::~TlsSessionCacheRegistry() = default;

    auto TlsSessionCacheRegistry::getOrCreate(const TlsContextOptions& options)
        -> std::shared_ptr<TlsSessionCache>
    {
        return getOrCreateContext(options)->shared_cache_;
    }

    auto TlsSessionCacheRegistry::getOrCreateContext(const TlsContextOptions& options)
        -> std::shared_ptr<SharedClientTlsContext>
    {
        return Impl::resolveContext(*impl_, options);
    }

    ClientTlsContext::ClientTlsContext(core::BlockingPool& pool, TlsContextOptions options,
                                       std::shared_ptr<TlsSessionCache> shared_cache)
        : pool_(&pool), state_(std::make_shared<SharedClientTlsContext>(std::move(options),
                                                                        std::move(shared_cache)))
    {
    }

    ClientTlsContext::ClientTlsContext(core::BlockingPool& pool, const TlsContextOptions& options,
                                       TlsSessionCacheRegistry& registry)
        : pool_(&pool), registry_impl_(registry.impl_)
    {
        if (hasCustomTlsFiles(options))
        {
            pending_options_ = options;
        }
        else
        {
            state_ = registry.getOrCreateContext(options);
        }
    }

#ifdef ARIA2_NEXT_HAVE_HTTP3
    auto ClientTlsContext::asyncGetHttp3(TlsContextOptions options)
        -> boost::cobalt::promise<std::shared_ptr<Http3TlsContext>>
    {
        using Registry = TlsSessionCacheRegistry::Impl;
        if (!registry_impl_)
            registry_impl_ = std::make_shared<Registry>();
        if (!hasCustomTlsFiles(options))
        {
            const auto slot = registry_impl_->lookupHttp3(Registry::makeConfigKey(options));
            if (slot.state_ && slot.state_->current())
                co_return slot.state_;
        }

        auto result = std::make_shared<std::shared_ptr<Http3TlsContext>>();
        co_await pool_->asyncRun([registry = registry_impl_, result, options = std::move(options)]
                                 { *result = registry->resolveHttp3(options); });
        co_return std::move(*result);
    }
#endif

    auto ClientTlsContext::asyncGet() -> boost::cobalt::promise<boost::asio::ssl::context*>
    {
        // Only the task executor accesses ready_. Shared contexts skip BlockingPool once ready.
        if (!ready_)
        {
            if (!state_)
            {
                auto out = std::make_shared<std::shared_ptr<SharedClientTlsContext>>();
                auto impl = registry_impl_;
                auto opts = *pending_options_;
                co_await pool_->asyncRun(
                    [out, impl = std::move(impl), opts = std::move(opts)]
                    {
                        auto ctx_state = TlsSessionCacheRegistry::Impl::resolveContext(*impl, opts);
                        std::call_once(ctx_state->once_,
                                       [&ctx_state]
                                       {
                                           auto ctx = createClientTlsContext(
                                               ctx_state->options_, ctx_state->shared_cache_);
                                           if (ctx_state->file_digest_ &&
                                               hashCustomTlsFiles(ctx_state->options_) !=
                                                   ctx_state->file_digest_)
                                               throw std::runtime_error(
                                                   "TLS configuration changed during loading");
                                           ctx_state->context_.emplace(std::move(ctx));
                                           ctx_state->ready_.store(true, std::memory_order_release);
                                       });
                        *out = std::move(ctx_state);
                    });
                if (!state_)
                {
                    state_ = std::move(*out);
                    pending_options_.reset();
                }
            }
            else if (!state_->ready_.load(std::memory_order_acquire))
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
            auto holder = std::make_unique<std::shared_ptr<TlsSessionCache>>(
                shared_cache ? std::move(shared_cache) : std::make_shared<TlsSessionCache>());
            if (::SSL_CTX_set_ex_data(ctx, cidx, holder.get()) != 1)
                throw std::runtime_error("Could not attach TLS session cache");
            static_cast<void>(holder.release());
            ::SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT |
                                                      SSL_SESS_CACHE_NO_INTERNAL_STORE);
            ::SSL_CTX_sess_set_new_cb(ctx, &onNewClientSession);
            ::SSL_CTX_sess_set_remove_cb(ctx, &onRemoveClientSession);
        }
    }

    void finishTlsTickets(SSL* ssl, bool success) noexcept
    {
        const int idx = sessionKeyExIndex();
        if (ssl == nullptr || idx < 0)
        {
            return;
        }
        auto* binding = static_cast<ClientSessionBinding*>(::SSL_get_ex_data(ssl, idx));
        if (binding == nullptr || binding->finished_)
        {
            return;
        }
        binding->finished_ = true;
        if (auto* cache = getCtxSessionCache(::SSL_get_SSL_CTX(ssl)); success && cache != nullptr)
        {
            publishTicket(*binding, *cache);
        }
        binding->pending_.reset();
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
        auto entry = std::make_unique<ClientSessionBinding>();
        entry->key_ = std::move(key);
        auto* prev = static_cast<ClientSessionBinding*>(::SSL_get_ex_data(ssl, idx));
        if (::SSL_set_ex_data(ssl, idx, entry.get()) != 1)
            throw std::runtime_error("Could not bind TLS session cache");
        static_cast<void>(entry.release());
        const std::unique_ptr<ClientSessionBinding> previous(prev);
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
