#include "net/DnsResolver.hpp"
#include "util/Compiler.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <format>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/error_code.hpp>

#include <ares.h>

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
#else
    #include <netdb.h>
    #include <netinet/in.h>
#endif

namespace aria2_next::net
{
    namespace
    {
        struct AresLibraryGuard
        {
                AresLibraryGuard() { ares_library_init(ARES_LIB_INIT_ALL); }
                ~AresLibraryGuard() { ares_library_cleanup(); }
        };

        auto ensureAresInitialized() -> void
        {
            static const AresLibraryGuard guard;
            (void)guard;
        }

        struct AresResolveResult
        {
                int status_ = ARES_SUCCESS;
                std::vector<boost::asio::ip::tcp::endpoint> endpoints_;
        };

        struct AresResolveContext
        {
                boost::cobalt::executor resume_exec_;
                boost::cobalt::completion_handler<AresResolveResult> complete_;
                std::uint16_t port_ = 0U;
                std::atomic<bool> completed_{false};

                AresResolveContext(boost::cobalt::executor resume_exec,
                                   boost::cobalt::completion_handler<AresResolveResult> complete,
                                   std::uint16_t port) noexcept
                    : resume_exec_(resume_exec), complete_(std::move(complete)), port_(port)
                {
                }
        };

        auto aresAddrInfoCallback(void* arg, int status, int /*timeouts*/, ares_addrinfo* result)
            -> void
        {
            std::unique_ptr<std::shared_ptr<AresResolveContext>> holder(
                static_cast<std::shared_ptr<AresResolveContext>*>(arg));
            auto ctx = std::move(*holder);

            AresResolveResult out;
            out.status_ = status;

            if (!ctx->completed_.exchange(true, std::memory_order_acq_rel))
            {
                if (status == ARES_SUCCESS && result != nullptr)
                {
                    for (const ares_addrinfo_node* node = result->nodes; node != nullptr;
                         node = node->ai_next)
                    {
                        if (node->ai_family == AF_INET &&
                            node->ai_addrlen >= static_cast<ares_socklen_t>(sizeof(sockaddr_in)))
                        {
                            const auto* sin = reinterpret_cast<const sockaddr_in*>(
                                node->ai_addr); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                            boost::asio::ip::address_v4::bytes_type bytes{};
                            std::memcpy(bytes.data(), &sin->sin_addr, bytes.size());
                            out.endpoints_.emplace_back(boost::asio::ip::make_address_v4(bytes),
                                                        ctx->port_);
                        }
                        else if (node->ai_family == AF_INET6 &&
                                 node->ai_addrlen >=
                                     static_cast<ares_socklen_t>(sizeof(sockaddr_in6)))
                        {
                            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(
                                node->ai_addr); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                            boost::asio::ip::address_v6::bytes_type bytes{};
                            std::memcpy(bytes.data(), &sin6->sin6_addr, bytes.size());
                            out.endpoints_.emplace_back(
                                boost::asio::ip::make_address_v6(bytes, sin6->sin6_scope_id),
                                ctx->port_);
                        }
                    }
                }

                const auto exec = ctx->resume_exec_;
                boost::asio::post(exec,
                                  [ctx = std::move(ctx), out = std::move(out)]() mutable -> void
                                  {
                                      auto slot = ctx->complete_.get_cancellation_slot();
                                      if (slot.is_connected())
                                          slot.clear();
                                      ctx->complete_(std::move(out));
                                  });
            }

            if (result != nullptr)
            {
                ares_freeaddrinfo(result);
            }
        }

        struct AresResolveOp final : boost::cobalt::op<AresResolveResult>
        {
                ares_channel_t* channel_ = nullptr;
                std::string host_;
                std::uint16_t port_ = 0U;
                bool disable_ipv6_ = false;
                boost::cobalt::executor resume_exec_;

                AresResolveOp(ares_channel_t* channel, std::string host, std::uint16_t port,
                              bool disable_ipv6, boost::cobalt::executor resume_exec) noexcept
                    : channel_(channel), host_(std::move(host)), port_(port),
                      disable_ipv6_(disable_ipv6), resume_exec_(resume_exec)
                {
                }

                auto initiate(boost::cobalt::completion_handler<AresResolveResult> complete)
                    -> void override
                {
                    auto ctx = std::make_shared<AresResolveContext>(resume_exec_,
                                                                    std::move(complete), port_);

                    // Cancel only this query logically so concurrent queries on the
                    // shared c-ares channel are never aborted by ares_cancel().
                    auto slot = ctx->complete_.get_cancellation_slot();
                    if (slot.is_connected())
                        slot.assign(
                            [weak = std::weak_ptr<AresResolveContext>(ctx)](
                                boost::asio::cancellation_type type)
                            {
                                if (type == boost::asio::cancellation_type::none)
                                    return;
                                auto active = weak.lock();
                                if (!active ||
                                    active->completed_.exchange(true, std::memory_order_acq_rel))
                                    return;
                                const auto exec = active->resume_exec_;
                                boost::asio::post(
                                    exec,
                                    [active = std::move(active)]() mutable -> void
                                    {
                                        auto cslot = active->complete_.get_cancellation_slot();
                                        if (cslot.is_connected())
                                            cslot.clear();
                                        active->complete_(AresResolveResult{ARES_ECANCELLED, {}});
                                    });
                            });

                    ares_addrinfo_hints hints{};
                    hints.ai_family = disable_ipv6_ ? AF_INET : AF_UNSPEC;
                    hints.ai_socktype = SOCK_STREAM;

                    auto* holder = new std::shared_ptr<AresResolveContext>(std::move(ctx));
                    ares_getaddrinfo(channel_, host_.c_str(), nullptr, &hints,
                                     &aresAddrInfoCallback, holder);
                }
        };
        struct SystemResolveOp final
            : boost::cobalt::op<boost::system::error_code,
                                std::vector<boost::asio::ip::tcp::endpoint>>
        {
                boost::asio::ip::tcp::resolver resolver_;
                std::string host_;
                std::string port_str_;
                bool disable_ipv6_ = false;

                SystemResolveOp(boost::cobalt::executor exec, std::string host,
                                std::string port_str, bool disable_ipv6)
                    : resolver_(exec), host_(std::move(host)), port_str_(std::move(port_str)),
                      disable_ipv6_(disable_ipv6)
                {
                }

                auto initiate(
                    boost::cobalt::completion_handler<boost::system::error_code,
                                                      std::vector<boost::asio::ip::tcp::endpoint>>
                        complete) -> void override
                {
                    auto slot = complete.get_cancellation_slot();
                    if (slot.is_connected())
                        slot.assign(
                            [this](boost::asio::cancellation_type type)
                            {
                                if (type != boost::asio::cancellation_type::none)
                                    resolver_.cancel();
                            });
                    const bool skip_v6 = disable_ipv6_;
                    resolver_.async_resolve(
                        host_, port_str_,
                        [complete = std::move(complete), skip_v6](
                            const boost::system::error_code& ec,
                            const boost::asio::ip::tcp::resolver::results_type& results) mutable
                            -> void
                        {
                            std::vector<boost::asio::ip::tcp::endpoint> out;
                            if (!ec)
                            {
                                for (const auto& entry : results)
                                {
                                    if (skip_v6 && entry.endpoint().address().is_v6())
                                    {
                                        continue;
                                    }
                                    out.push_back(entry.endpoint());
                                }
                            }
                            auto slot = complete.get_cancellation_slot();
                            if (slot.is_connected())
                                slot.clear();
                            complete(ec, std::move(out));
                        });
                }
        };
    } // namespace

    struct DnsResolver::Impl
    {
            DnsConfig config_;
            ares_channel_t* channel_ = nullptr;

            struct CacheKey
            {
                    std::string host_;
                    std::uint16_t port_ = 0U;

                    auto operator==(const CacheKey&) const -> bool = default;
            };

            struct CacheKeyHash
            {
                    auto operator()(const CacheKey& k) const noexcept -> std::size_t
                    {
                        const std::size_t h1 = std::hash<std::string>{}(k.host_);
                        const std::size_t h2 = std::hash<std::uint16_t>{}(k.port_);
                        return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6U) + (h1 >> 2U));
                    }
            };

            struct CacheEntry
            {
                    std::vector<boost::asio::ip::tcp::endpoint> endpoints_;
                    std::chrono::steady_clock::time_point expires_at_{};
            };

            static constexpr auto dns_cache_ttl = std::chrono::seconds(60);
            static constexpr std::size_t dns_cache_max_entries = 512U;

            std::mutex cache_mutex_;
            std::unordered_map<CacheKey, CacheEntry, CacheKeyHash> cache_;

            [[nodiscard]] auto lookupCache(const CacheKey& key)
                -> std::optional<std::vector<boost::asio::ip::tcp::endpoint>>
            {
                const auto now = std::chrono::steady_clock::now();
                std::lock_guard lock(cache_mutex_);
                const auto it = cache_.find(key);
                if (it == cache_.end())
                {
                    return std::nullopt;
                }
                if (it->second.expires_at_ <= now)
                {
                    cache_.erase(it);
                    return std::nullopt;
                }
                return it->second.endpoints_;
            }

            auto storeCache(CacheKey key,
                            const std::vector<boost::asio::ip::tcp::endpoint>& endpoints) -> void
            {
                if (endpoints.empty())
                {
                    return;
                }
                const auto now = std::chrono::steady_clock::now();
                std::lock_guard lock(cache_mutex_);
                if (cache_.size() >= dns_cache_max_entries && !cache_.contains(key))
                {
                    std::erase_if(cache_, [now](const auto& item)
                                  { return item.second.expires_at_ <= now; });
                    if (cache_.size() >= dns_cache_max_entries)
                    {
                        auto oldest = cache_.begin();
                        for (auto it = cache_.begin(); it != cache_.end(); ++it)
                        {
                            if (it->second.expires_at_ < oldest->second.expires_at_)
                            {
                                oldest = it;
                            }
                        }
                        if (oldest != cache_.end())
                        {
                            cache_.erase(oldest);
                        }
                    }
                }
                cache_.insert_or_assign(std::move(key), CacheEntry{endpoints, now + dns_cache_ttl});
            }

            explicit Impl(DnsConfig config) : config_(std::move(config)) {}

            // A channel owns a c-ares event thread. Pooled connections and literal
            // addresses need neither the thread nor system DNS configuration.
            auto ensureChannel() -> ares_channel_t*
            {
                if (!config_.async_dns_)
                {
                    return nullptr;
                }
                std::call_once(channel_once_, &Impl::initChannel, this);
                return channel_;
            }

        private:
            std::once_flag channel_once_;

            auto initChannel() -> void
            {
                ensureAresInitialized();

                ares_options opts{};
                opts.evsys = ARES_EVSYS_DEFAULT;
                opts.timeout =
                    static_cast<int>(std::max<std::uint32_t>(1U, config_.dns_timeout_sec_) * 1000U);
                opts.tries = 1;
                const int optmask = ARES_OPT_EVENT_THREAD | ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES;
                if (ares_init_options(&channel_, &opts, optmask) != ARES_SUCCESS)
                {
                    channel_ = nullptr;
                    return;
                }

                if (!config_.async_dns_servers_.empty())
                {
                    ares_set_servers_csv(channel_, config_.async_dns_servers_.c_str());
                }
            }

        public:
            ~Impl()
            {
                if (channel_ != nullptr)
                {
                    ares_destroy(channel_);
                    channel_ = nullptr;
                }
            }
    };

    DnsResolver::DnsResolver(DnsConfig config) : impl_(std::make_shared<Impl>(std::move(config))) {}

    DnsResolver::~DnsResolver() = default;

    auto DnsResolver::asyncResolve(std::string_view host, std::uint16_t port)
        -> boost::cobalt::promise<std::vector<boost::asio::ip::tcp::endpoint>>
    {
        // Fast path: literal IP address (strip IPv6 brackets if present).
        std::string_view clean_host = host;
        if (clean_host.size() >= 2U && clean_host.front() == '[' && clean_host.back() == ']')
        {
            clean_host = clean_host.substr(1U, clean_host.size() - 2U);
        }

        boost::system::error_code ip_ec;
        const auto literal_addr = boost::asio::ip::make_address(clean_host, ip_ec);
        if (!ip_ec)
        {
            if (impl_->config_.disable_ipv6_ && literal_addr.is_v6())
            {
                auto msg = [&]() NO_INLINE
                { return std::format("IPv6 disabled for literal address '{}'", clean_host); }();
                throw std::runtime_error(msg);
            }
            co_return std::vector<boost::asio::ip::tcp::endpoint>{
                boost::asio::ip::tcp::endpoint(literal_addr, port)};
        }

        const Impl::CacheKey cache_key{util::toLowerAscii(clean_host), port};
        if (auto cached = impl_->lookupCache(cache_key); cached.has_value())
        {
            co_return std::move(*cached);
        }

        if (!!(co_await boost::cobalt::this_coro::cancelled))
        {
            throw boost::system::system_error(boost::asio::error::operation_aborted);
        }

        // Keep the channel and cache alive across both asynchronous backends.
        const auto impl = impl_;
        if (auto* channel = impl->ensureChannel())
        {
            auto res = co_await AresResolveOp{channel, std::string(clean_host), port,
                                              impl->config_.disable_ipv6_,
                                              boost::cobalt::this_thread::get_executor()};
            if (res.status_ == ARES_ECANCELLED)
                throw boost::system::system_error(boost::asio::error::operation_aborted);
            if (res.status_ == ARES_ETIMEOUT)
            {
                auto msg = [&]() NO_INLINE
                { return std::format("DNS resolution timed out for '{}'", clean_host); }();
                throw std::runtime_error(msg);
            }
            if (res.status_ == ARES_SUCCESS && !res.endpoints_.empty())
            {
                impl->storeCache(cache_key, res.endpoints_);
                co_return std::move(res.endpoints_);
            }
            // Fall through to system resolver for localhost / hosts-file edge cases.
        }

        if (!!(co_await boost::cobalt::this_coro::cancelled))
        {
            throw boost::system::system_error(boost::asio::error::operation_aborted);
        }
        const auto port_str = [&]() NO_INLINE { return std::format("{}", port); }();
        auto out = co_await SystemResolveOp{boost::cobalt::this_thread::get_executor(),
                                            std::string(clean_host), port_str,
                                            impl->config_.disable_ipv6_};

        if (out.empty())
        {
            auto msg = [&]() NO_INLINE
            { return std::format("Failed to resolve host '{}'", clean_host); }();
            throw std::runtime_error(msg);
        }
        impl->storeCache(cache_key, out);
        co_return out;
    }
} // namespace aria2_next::net
