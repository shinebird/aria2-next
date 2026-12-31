#include "net/DnsResolver.hpp"
#include "util/Compiler.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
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
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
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
        using Clock = std::chrono::steady_clock;
        constexpr auto dns_cache_ttl = std::chrono::seconds(60);

        // Limit retained event threads across all executors. Private G1 channels
        // remain available when the pool is full.
        auto pooledChannels() noexcept -> std::atomic_uint32_t&
        {
            static constinit std::atomic_uint32_t count{0};
            return count;
        }

        class DnsPoolPermit
        {
                bool acquired_ = false;

            public:
                explicit DnsPoolPermit(bool pooled) noexcept
                {
                    if (!pooled)
                    {
                        return;
                    }
                    constexpr std::uint32_t max_retained = 16;
                    auto& count = pooledChannels();
                    auto used = count.load(std::memory_order_relaxed);
                    while (used < max_retained)
                    {
                        if (count.compare_exchange_weak(used, used + 1, std::memory_order_relaxed))
                        {
                            acquired_ = true;
                            return;
                        }
                    }
                }
                DnsPoolPermit(const DnsPoolPermit&) = delete;
                DnsPoolPermit(DnsPoolPermit&& other) noexcept
                    : acquired_(std::exchange(other.acquired_, false))
                {
                }
                auto operator=(const DnsPoolPermit&) -> DnsPoolPermit& = delete;
                auto operator=(DnsPoolPermit&&) -> DnsPoolPermit& = delete;
                ~DnsPoolPermit()
                {
                    if (acquired_)
                    {
                        pooledChannels().fetch_sub(1, std::memory_order_relaxed);
                    }
                }
                [[nodiscard]] auto acquired() const noexcept -> bool { return acquired_; }
        };
        struct ChannelState
        {
                std::atomic_uint32_t pending_{0};
                // A server response closes the current burst. Only the owner may
                // open another one after draining all leases and resetting RTTs.
                std::atomic_bool sealed_{false};
                std::atomic_bool failed_{false};
                std::atomic_uint32_t callbacks_{0};
        };

        struct AresChannel
        {
                ares_channel_t* handle_ = nullptr;
                ChannelState state_;

            private:
                DnsPoolPermit permit_;

            public:
                [[nodiscard]] auto pooled() const noexcept -> bool { return permit_.acquired(); }

                explicit AresChannel(DnsPoolPermit permit) noexcept : permit_(std::move(permit)) {}
                AresChannel(const AresChannel&) = delete;
                AresChannel(AresChannel&&) = delete;
                auto operator=(AresChannel&&) -> AresChannel& = delete;
                auto operator=(const AresChannel&) -> AresChannel& = delete;
                ~AresChannel()
                {
                    // ares_destroy drains outstanding callbacks while state_ is still alive.
                    if (handle_ != nullptr)
                    {
                        ares_destroy(handle_);
                    }
                }
        };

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

#ifdef ARES_SERV_STATE_UDP
        // A real reply can change c-ares' adaptive timeout. Share only the initial
        // burst; a completed lookup must not shorten a later task's timeout.
        auto onServerState(const char* /*server*/, ares_bool_t success, int /*flags*/,
                           void* data) noexcept -> void
        {
            auto& state = *static_cast<ChannelState*>(data);
            if (success == ARES_FALSE)
            {
                state.failed_.store(true, std::memory_order_release);
            }
            state.sealed_.store(true, std::memory_order_release);
        }
#endif

        [[nodiscard]] auto openChannel(const DnsConfig& config, bool pooled)
            -> std::shared_ptr<AresChannel>
        {
            DnsPoolPermit permit(pooled);
            if (pooled && !permit.acquired())
            {
                return {};
            }
            auto channel = std::make_shared<AresChannel>(std::move(permit));
            ensureAresInitialized();
            ares_options opts{};
            opts.evsys = ARES_EVSYS_DEFAULT;
            const std::chrono::milliseconds timeout =
                std::chrono::seconds(std::max(1U, config.dns_timeout_sec_));
            opts.timeout = static_cast<int>(timeout.count());
            opts.tries = 1;
            // Share transport resources only. The resolver bounds its own result cache by DNS TTL.
            opts.qcache_max_ttl = 0;
            constexpr int mask =
                ARES_OPT_EVENT_THREAD | ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES | ARES_OPT_QUERY_CACHE;
            if (ares_init_options(&channel->handle_, &opts, mask) != ARES_SUCCESS)
            {
                channel->handle_ = nullptr;
                if (!config.async_dns_servers_.empty())
                {
                    throw std::runtime_error("Unable to initialize configured DNS server");
                }
                return {};
            }

            if (!config.async_dns_servers_.empty() &&
                ares_set_servers_csv(channel->handle_, config.async_dns_servers_.c_str()) !=
                    ARES_SUCCESS)
            {
                throw std::runtime_error("Invalid async DNS server list");
            }
#ifdef ARES_SERV_STATE_UDP
            if (pooled)
            {
                ares_set_server_state_callback(channel->handle_, &onServerState, &channel->state_);
            }
#endif
            return channel;
        }

// Only 1.34.5 has been checked for removal of RTT samples with the server.
// Other implementations must continue to retire after the first burst.
#if defined(ARES_SERV_STATE_UDP) && ARES_VERSION_MAJOR == 1 && ARES_VERSION_MINOR == 34 &&         \
    ARES_VERSION_PATCH == 5
        [[nodiscard]] auto singleServer(std::string_view text) -> bool
        {
            if (text.empty() ||
                text.find_first_not_of("0123456789abcdefABCDEF:.[]") != std::string_view::npos)
            {
                return false;
            }
            auto host = text;
            const auto separator = text.find(':');
            std::string_view suffix;
            if (text.front() == '[')
            {
                const auto end = text.find(']');
                if (end == std::string_view::npos)
                {
                    return false;
                }
                host = text.substr(1, end - 1);
                suffix = text.substr(end + 1);
            }
            else if (separator != std::string_view::npos && separator == text.rfind(':'))
            {
                host = text.substr(0, separator);
                suffix = text.substr(host.size());
            }
            if (!suffix.empty())
            {
                if (suffix.front() != ':')
                {
                    return false;
                }
                suffix.remove_prefix(1);
                std::uint16_t port{};
                const auto* last = std::to_address(suffix.end());
                const auto result = std::from_chars(std::to_address(suffix.begin()), last, port);
                if (result.ec != std::errc{} || result.ptr != last || port == 0)
                {
                    return false;
                }
            }
            boost::system::error_code error;
            (void)boost::asio::ip::make_address(host, error);
            return !error;
        }
        using ServerList = std::unique_ptr<char, decltype(&ares_free_string)>;
        [[nodiscard]] auto serverList(ares_channel_t* channel) -> ServerList
        {
            return {ares_get_servers_csv(channel), &ares_free_string};
        }
        [[nodiscard]] auto validatedServer(ares_channel_t* channel, const DnsConfig& config)
            -> std::string
        {
            int version = 0;
            if (singleServer(config.async_dns_servers_))
            {
                (void)ares_version(&version);
                if (version == ARES_VERSION)
                {
                    const auto servers = serverList(channel);
                    // Require the same explicit endpoint. An ambiguous spelling simply
                    // uses the existing first-burst policy.
                    if (servers && (config.async_dns_servers_ == servers.get() ||
                                    config.async_dns_servers_ + ":53" == servers.get()))
                    {
                        return servers.get();
                    }
                }
            }
            return {};
        }
        [[nodiscard]] auto resetServers(AresChannel& channel, const DnsConfig& config,
                                        std::string_view expected) -> bool
        {
            auto* handle = channel.handle_;
            // On this version the queue check also takes the channel lock, synchronizing
            // with the final server notification and callback before replacing servers.
            if (ares_queue_active_queries(handle) != 0 ||
                channel.state_.callbacks_.load(std::memory_order_acquire) != 0 ||
                channel.state_.failed_.load(std::memory_order_acquire) ||
                ares_set_servers_csv(handle, "") != ARES_SUCCESS)
            {
                return false;
            }
            const auto empty = serverList(handle);
            if (!empty || *empty != '\0' ||
                ares_set_servers_csv(handle, config.async_dns_servers_.c_str()) != ARES_SUCCESS)
            {
                return false;
            }
            const auto restored = serverList(handle);
            return restored && expected == restored.get();
        }
#else
        [[nodiscard]] auto validatedServer(ares_channel_t*, const DnsConfig&) -> std::string
        {
            return {};
        }
        [[nodiscard]] auto resetServers(AresChannel&, const DnsConfig&, std::string_view) -> bool
        {
            return false;
        }
#endif
    } // namespace

    class DnsChannelPool : public std::enable_shared_from_this<DnsChannelPool>
    {
            using ChannelPtr = std::shared_ptr<AresChannel>;
            static constexpr auto idle_limit_ = std::chrono::seconds(30);
            static constexpr auto age_limit_ = std::chrono::seconds(120);

            struct Entry
            {
                    DnsConfig config_;
                    ChannelPtr channel_;
                    Clock::time_point created_;
                    Clock::time_point last_use_;

                private:
                    // Empty for system DNS, multiple servers and unverified c-ares versions.
                    std::string server_;

                public:
                    Entry(const DnsConfig& config, const ChannelPtr& channel, Clock::time_point now)
                        : config_(config), channel_(channel), created_(now), last_use_(now),
                          server_(validatedServer(channel->handle_, config))
                    {
                    }
                    [[nodiscard]] auto exhausted() const -> bool
                    {
                        const auto& state = channel_->state_;
                        return state.failed_.load(std::memory_order_acquire) ||
                               (server_.empty() && state.sealed_.load(std::memory_order_acquire));
                    }
                    // All shared leases belong to the single owner executor. No external
                    // operation can acquire a lease between the check and the synchronous reset.
                    [[nodiscard]] auto canRestart() const -> bool
                    {
                        return !server_.empty() && channel_.use_count() == 1 &&
                               channel_->state_.pending_.load(std::memory_order_acquire) == 0 &&
                               channel_->state_.callbacks_.load(std::memory_order_acquire) == 0;
                    }
                    [[nodiscard]] auto restart() const -> bool
                    {
                        if (!resetServers(*channel_, config_, server_))
                        {
                            return false;
                        }
                        channel_->state_.sealed_.store(false, std::memory_order_release);
                        return true;
                    }
                    [[nodiscard]] auto matches(const DnsConfig& config) const -> bool
                    {
                        return config_.disable_ipv6_ == config.disable_ipv6_ &&
                               config_.dns_timeout_sec_ == config.dns_timeout_sec_ &&
                               config_.async_dns_servers_ == config.async_dns_servers_;
                    }
                    [[nodiscard]] auto expiry() const -> Clock::time_point
                    {
                        return std::min(created_ + age_limit_, last_use_ + idle_limit_);
                    }
            };
            boost::cobalt::executor owner_;
            // Arm only for the earliest expiry. A lookup refreshes last_use_ without
            // cancelling a timer or posting a new handler on every hit.
            std::optional<boost::asio::steady_timer> expiry_;
            std::array<std::optional<Entry>, 2> entries_;
            bool closed_ = false;

            // Only the owner accesses the entries. A coroutine holds a strong lease
            // until completion, even after retirement, timeout, or cancellation.
            auto prune(Clock::time_point now) -> void
            {
                for (auto& entry : entries_)
                {
                    if (!entry)
                    {
                        continue;
                    }
                    if (now >= entry->expiry() || entry->exhausted())
                    {
                        entry.reset();
                    }
                }
            }

            auto scheduleExpiry() -> void
            {
                auto next = Clock::time_point::max();
                for (const auto& entry : entries_)
                {
                    if (entry)
                    {
                        next = std::min(next, entry->expiry());
                    }
                }
                if (next == Clock::time_point::max() || (expiry_ && expiry_->expiry() <= next))
                {
                    return;
                }
                expiry_.emplace(owner_, next);
                expiry_->async_wait(
                    [weak = weak_from_this()](const boost::system::error_code& error)
                    {
                        if (error)
                        {
                            return;
                        }
                        if (auto pool = weak.lock())
                        {
                            pool->expiry_.reset();
                            pool->prune(Clock::now());
                            pool->scheduleExpiry();
                        }
                    });
            }

        public:
            explicit DnsChannelPool(boost::cobalt::executor owner) : owner_(std::move(owner)) {}
            auto acquire(const DnsConfig& config) -> ChannelPtr
            {
                if (owner_ != boost::cobalt::this_thread::get_executor() || closed_)
                {
                    return {};
                }

                // A worker can be preempted between admission and ares_getaddrinfo.
                // Bound the older lookups even before the first server notification:
                // two A requests or one A/AAAA pair. Inline hosts lookups free
                // their slot immediately and do not consume this budget.
                const std::uint32_t pending_limit = config.disable_ipv6_ ? 3U : 2U;
                const auto now = Clock::now();
                prune(now);
                std::optional<Entry>* available = nullptr;
                for (auto& entry : entries_)
                {
                    if (!entry)
                    {
                        available = &entry;
                        continue;
                    }
                    if (!entry->matches(config))
                    {
                        continue;
                    }
                    auto& state = entry->channel_->state_;
                    if (state.pending_.load(std::memory_order_acquire) >= pending_limit)
                    {
                        continue;
                    }
                    if (state.failed_.load(std::memory_order_acquire))
                    {
                        continue;
                    }
                    if (state.sealed_.load(std::memory_order_acquire))
                    {
                        if (!entry->canRestart())
                        {
                            continue;
                        }
                        // No suspension or DNS submission between clear and restore.
                        // Never hand out a partially configured channel.
                        if (!entry->restart())
                        {
                            entry.reset();
                            available = &entry;
                            continue;
                        }
                    }
                    entry->last_use_ = now;
                    return entry->channel_;
                }
                if (available == nullptr)
                {
                    return {};
                }
                auto channel = openChannel(config, true);
                if (channel)
                {
                    available->emplace(config, channel, now);
                    scheduleExpiry();
                }
                return channel;
            }
            auto release(const AresChannel& channel) -> void
            {
                for (auto& entry : entries_)
                {
                    if (entry && entry->channel_.get() == &channel)
                    {
                        if (entry->exhausted())
                        {
                            entry.reset();
                        }
                        return;
                    }
                }
            }
            auto close() -> void
            {
                closed_ = true;
                expiry_.reset();
                entries_ = {};
            }
    };

    auto makeDnsChannelPool(boost::cobalt::executor owner) -> std::shared_ptr<DnsChannelPool>
    {
#ifdef ARES_SERV_STATE_UDP
        return std::make_shared<DnsChannelPool>(std::move(owner));
#else
        // Older c-ares versions cannot expose the first server result.
        (void)owner;
        return {};
#endif
    }

    auto closeDnsChannelPool(DnsChannelPool& pool) -> void { pool.close(); }

    namespace
    {
        struct AresResolveResult
        {
                int status_ = ARES_SUCCESS;
                std::vector<boost::asio::ip::tcp::endpoint> endpoints_;
                Clock::time_point expires_at_;
        };

        struct AresResolveContext
        {
                boost::cobalt::executor resume_exec_;
                boost::cobalt::completion_handler<AresResolveResult> complete_;
                std::uint16_t port_ = 0U;
                std::atomic<bool> completed_{false};
                // The native callback runs before ares_destroy returns. The coroutine
                // holds the lease through logical completion. Neither path owns the channel.
                ChannelState* state_;
                std::thread::id submitter_ = std::this_thread::get_id();
                // Only the winner can move the handler. A late callback retains no
                // reference to the completed coroutine's cancellation slot.
                auto finish(AresResolveResult result) -> void
                {
                    const auto exec = resume_exec_;
                    boost::asio::post(
                        exec,
                        [complete = std::move(complete_), result = std::move(result)]() mutable
                        {
                            auto slot = complete.get_cancellation_slot();
                            if (slot.is_connected())
                            {
                                slot.clear();
                            }
                            complete(std::move(result));
                        });
                }

                AresResolveContext(boost::cobalt::executor resume_exec,
                                   boost::cobalt::completion_handler<AresResolveResult> complete,
                                   std::uint16_t port, ChannelState& state) noexcept
                    : resume_exec_(std::move(resume_exec)), complete_(std::move(complete)),
                      port_(port), state_(&state)
                {
                }
        };

        [[nodiscard]] auto aliasTtl(const ares_addrinfo& result) -> std::chrono::seconds
        {
            auto ttl = dns_cache_ttl;
            for (const auto* alias = result.cnames; alias != nullptr; alias = alias->next)
            {
                ttl = std::min(ttl, std::chrono::seconds(alias->ttl));
            }
            return ttl;
        }

        auto aresAddrInfoCallback(void* arg, int status, int timeouts, ares_addrinfo* result)
            -> void
        {
            std::unique_ptr<std::shared_ptr<AresResolveContext>> holder(
                static_cast<std::shared_ptr<AresResolveContext>*>(arg));
            auto ctx = std::move(*holder);

            auto& state = *ctx->state_;
            state.callbacks_.fetch_add(1, std::memory_order_relaxed);
            if (status != ARES_SUCCESS || timeouts != 0 || result == nullptr)
            {
                state.failed_.store(true, std::memory_order_release);
            }
            const bool from_network = ctx->submitter_ != std::this_thread::get_id();
            if (from_network)
            {
                state.sealed_.store(true, std::memory_order_release);
            }
            // A borrower seeing the freed slot must also see retirement.
            state.pending_.fetch_sub(1, std::memory_order_release);

            AresResolveResult out;
            out.status_ = status;

            if (!ctx->completed_.exchange(true, std::memory_order_acq_rel))
            {
                if (status == ARES_SUCCESS && result != nullptr)
                {
                    // Hosts-file answers complete inline. With the c-ares query cache disabled,
                    // asynchronous answers come from the event thread, including zero TTLs.
                    auto ttl = from_network ? aliasTtl(*result) : dns_cache_ttl;
                    for (const ares_addrinfo_node* node = result->nodes; node != nullptr;
                         node = node->ai_next)
                    {
                        if (from_network)
                        {
                            ttl = std::min(ttl, std::chrono::seconds(node->ai_ttl));
                        }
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
                    // Base expiry on the answer, not on the executor eventually resuming.
                    out.expires_at_ = Clock::now() + ttl;
                }

                ctx->finish(std::move(out));
            }

            if (result != nullptr)
            {
                ares_freeaddrinfo(result);
            }
            state.callbacks_.fetch_sub(1, std::memory_order_release);
        }

        struct AresResolveOp final : boost::cobalt::op<AresResolveResult>
        {
                AresChannel* channel_ = nullptr;
                std::string host_;
                std::uint16_t port_ = 0U;
                bool disable_ipv6_ = false;
                boost::cobalt::executor resume_exec_;

                AresResolveOp(AresChannel* channel, std::string host, std::uint16_t port,
                              bool disable_ipv6, boost::cobalt::executor resume_exec) noexcept
                    : channel_(channel), host_(std::move(host)), port_(port),
                      disable_ipv6_(disable_ipv6), resume_exec_(resume_exec)
                {
                }

                auto initiate(boost::cobalt::completion_handler<AresResolveResult> complete)
                    -> void override
                {
                    auto ctx = std::make_shared<AresResolveContext>(
                        resume_exec_, std::move(complete), port_, channel_->state_);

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
                                active->state_->failed_.store(true, std::memory_order_release);
                                active->state_->sealed_.store(true, std::memory_order_release);
                                active->finish(AresResolveResult{ARES_ECANCELLED, {}, {}});
                            });

                    ares_addrinfo_hints hints{};
                    hints.ai_family = disable_ipv6_ ? AF_INET : AF_UNSPEC;
                    hints.ai_socktype = SOCK_STREAM;

                    auto* holder = new std::shared_ptr<AresResolveContext>(std::move(ctx));
                    channel_->state_.pending_.fetch_add(1, std::memory_order_relaxed);

                    ares_getaddrinfo(channel_->handle_, host_.c_str(), nullptr, &hints,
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
            std::shared_ptr<DnsChannelPool> pool_;
            std::shared_ptr<AresChannel> private_channel_;
            std::once_flag channel_once_;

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
                            const std::vector<boost::asio::ip::tcp::endpoint>& endpoints,
                            Clock::time_point expires_at = Clock::now() + dns_cache_ttl) -> void
            {
                const auto now = Clock::now();
                if (endpoints.empty() || expires_at <= now)
                {
                    return;
                }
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
                cache_.insert_or_assign(std::move(key), CacheEntry{endpoints, expires_at});
            }

            Impl(DnsConfig config, std::shared_ptr<DnsChannelPool> pool)
                : config_(std::move(config)), pool_(std::move(pool))
            {
            }
            auto acquire() -> std::shared_ptr<AresChannel>
            {
                if (!config_.async_dns_)
                {
                    return {};
                }
                if (pool_)
                {
                    if (auto channel = pool_->acquire(config_))
                    {
                        return channel;
                    }
                }
                // Budget misses must not warm up an unmonitored private channel
                // across successive lookups on this resolver.
                if (pool_ && !config_.async_dns_servers_.empty())
                {
                    return openChannel(config_, false);
                }
                std::call_once(channel_once_,
                               [this] { private_channel_ = openChannel(config_, false); });
                return private_channel_;
            }
    };

    DnsResolver::DnsResolver(DnsConfig config, std::shared_ptr<DnsChannelPool> pool)
        : impl_(std::make_shared<Impl>(std::move(config), std::move(pool)))
    {
    }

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
        if (auto channel = impl->acquire())
        {
            if (!!(co_await boost::cobalt::this_coro::cancelled))
            {
                if (channel->pooled())
                {
                    channel->state_.failed_.store(true, std::memory_order_release);
                    impl->pool_->release(*channel);
                }
                throw boost::system::system_error(boost::asio::error::operation_aborted);
            }

            auto res = co_await AresResolveOp{channel.get(), cache_key.host_, port,
                                              impl->config_.disable_ipv6_,
                                              boost::cobalt::this_thread::get_executor()};

            // Retired channels with outstanding peers stay alive through their own leases.
            const bool cancelled = !!(co_await boost::cobalt::this_coro::cancelled);
            if (cancelled)
            {
                channel->state_.failed_.store(true, std::memory_order_release);
            }
            if (channel->pooled() && (channel->state_.sealed_.load(std::memory_order_acquire) ||
                                      channel->state_.failed_.load(std::memory_order_acquire)))
            {
                impl->pool_->release(*channel);
            }
            if (res.status_ == ARES_ECANCELLED || res.status_ == ARES_EDESTRUCTION || cancelled)
                throw boost::system::system_error(boost::asio::error::operation_aborted);
            if (res.status_ == ARES_ETIMEOUT)
            {
                auto msg = [&]() NO_INLINE
                { return std::format("DNS resolution timed out for '{}'", cache_key.host_); }();
                throw std::runtime_error(msg);
            }
            if (res.status_ == ARES_SUCCESS && !res.endpoints_.empty())
            {
                impl->storeCache(cache_key, res.endpoints_, res.expires_at_);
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
                                            cache_key.host_, port_str, impl->config_.disable_ipv6_};

        if (!!(co_await boost::cobalt::this_coro::cancelled))
        {
            throw boost::system::system_error(boost::asio::error::operation_aborted);
        }
        if (out.empty())
        {
            auto msg = [&]() NO_INLINE
            { return std::format("Failed to resolve host '{}'", cache_key.host_); }();
            throw std::runtime_error(msg);
        }
        impl->storeCache(cache_key, out);
        co_return out;
    }
} // namespace aria2_next::net
