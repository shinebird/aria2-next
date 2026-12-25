#include "protocol/bt/native/NativeDht.hpp"

#include "net/DnsResolver.hpp"
#include "option/OptionStore.hpp"
#include "pal/Platform.hpp"
#include "protocol/bt/native/SeedListener.hpp"
#include "protocol/bt/native/V1Payload.hpp"
#include "util/Log.hpp"
#include "util/PathUtil.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <bitset>
#include <exception>
#include <filesystem>
#include <optional>
#include <stdexcept>

#include <boost/asio/error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/join.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_coro.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/scope/scope_exit.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace asio = boost::asio;
        namespace co = boost::cobalt;
        using namespace std::chrono_literals;
        using Udp = asio::ip::udp;
        using option::OptionStore;
        using option::PrefId;
        using Clock = std::chrono::steady_clock;

        auto ports(const OptionStore& opts, std::uint16_t reserved) -> std::vector<std::uint16_t>
        {
            auto ranges = util::parseIntSegments(opts.getView(PrefId::dht_listen_port), {1, 65535});
            if (!ranges)
                throw std::invalid_argument("Invalid DHT listen ports");
            std::bitset<65536> allowed;
            for (auto [first, last] : *ranges)
                for (auto i = first; i <= last; ++i)
                    allowed.set(static_cast<std::size_t>(i));
            allowed.reset(reserved);
            std::vector<std::uint16_t> result;
            // libtorrent tries the lower end of its TCP/UDP range first.
            for (auto i = 65535; i > 0; --i)
                if (allowed.test(static_cast<std::size_t>(i)))
                    result.push_back(static_cast<std::uint16_t>(i));
            if (result.empty())
                throw std::runtime_error("DHT port reserved by libtorrent");
            return result;
        }
        auto binding(const OptionStore& opts, Udp::endpoint ep) -> DhtBinding
        {
            const bool v6 = ep.address().is_v6();
            const auto key = v6 ? PrefId::dht_file_path6 : PrefId::dht_file_path;
            auto path = util::pathFromUtf8(opts.getView(key));
            // The platform fallback can be the original aria2 user's .aria2 directory.
            // Keep explicit CLI paths, including an explicit choice of the legacy name.
            const auto* layer = &opts;
            while (layer->parent() && !layer->isDefinedLocal(key))
                layer = layer->parent().get();
            if (path.empty() || layer->parent() || opts.getView(key) != pal::defaultDhtFilePath(v6))
                return {ep, std::move(path)};
            path.replace_filename(v6 ? "native-dht6.dat" : "native-dht.dat");
            return {ep, std::move(path), true};
        }

        NO_INLINE void warning(std::exception_ptr error, const char* phase = "session")
        {
            if (!error)
                return;
            try
            {
                std::rethrow_exception(error);
            }
            catch (const std::exception& e)
            {
                A2_LOG_WARN("Native DHT {}: {}", phase, e.what());
            }
        }
    } // namespace

    struct NativeDht::Impl
    {
            std::function<void(std::uint16_t)> observer_;
            std::unique_ptr<DhtSession> session_;
            std::optional<co::promise<void>> startup_;
            asio::steady_timer ready_{co::this_thread::get_executor(), Clock::time_point::max()};
            asio::steady_timer bound_{co::this_thread::get_executor(), Clock::time_point::max()};
            std::vector<asio::steady_timer*> timers_;
            net::DnsConfig dns_;
            std::array<DhtNodes, 2> entries_;
            Clock::time_point retryAfter_{};
            bool boundDone_{}, readyDone_{}, retrying_{}, closing_{};
            std::uint16_t port_{};

            auto resolve(const DhtNodes& nodes, std::optional<bool> configured)
                -> co::promise<std::vector<Udp::endpoint>>
            {
                net::DnsResolver resolver(dns_);
                std::vector<Udp::endpoint> result;
                for (const auto& [host, port] : nodes)
                {
                    if (closing_ || result.size() >= 16)
                        break;
                    if ((co_await co::this_coro::cancelled) != asio::cancellation_type::none)
                        break;
                    try
                    {
                        for (const auto& ep : co_await resolver.asyncResolve(host, port))
                        {
                            const auto addr = ep.address();
                            const bool v6 = addr.is_v6();
                            if (!session_->routes(v6 ? Udp::v6() : Udp::v4()) ||
                                !validDhtAddress(addr))
                                continue;
                            if (configured ? v6 != *configured : !entries_[v6].empty())
                                continue;
                            const Udp::endpoint seed{addr, port};
                            if (!std::ranges::contains(result, seed))
                                result.push_back(seed);
                            if (result.size() == 16)
                                break;
                        }
                    }
                    catch (...)
                    {
                        if (!closing_)
                            warning(std::current_exception(), "entry point");
                    }
                }
                co_return result;
            }

            auto needsBootstrap(bool v6, bool first) const -> bool
            {
                const auto* table = session_->routes(v6 ? Udp::v6() : Udp::v4());
                return table && (first || table->closest({}, 1).empty());
            }

            // Reuse a single attempt when several tasks wake on the same empty table.
            // Initial waiters stay asleep until open() finishes cache verification.
            auto bootstrapEntries(bool first) -> co::promise<void>
            {
                if (retrying_)
                {
                    static_cast<void>(co_await co::as_tuple(ready_.async_wait(co::use_op)));
                    co_return;
                }
                if (Clock::now() < retryAfter_)
                    co_return;
                retryAfter_ = Clock::now() + 1min;
                retrying_ = !first;
                const boost::scope::scope_exit done(
                    [&]
                    {
                        if (std::exchange(retrying_, false))
                            ready_.cancel();
                    });
                std::vector<Udp::endpoint> seeds;
                for (bool v6 : {false, true})
                {
                    if (entries_[v6].empty() || !needsBootstrap(v6, first))
                        continue;
                    auto extra = co_await resolve(entries_[v6], v6);
                    seeds.insert(seeds.end(), extra.begin(), extra.end());
                }
                if (!closing_ && !seeds.empty() &&
                    (co_await co::this_coro::cancelled) == asio::cancellation_type::none)
                    co_await session_->bootstrap(std::move(seeds));
            }

            auto open(core::BlockingPool& pool, OptionStore opts, std::uint16_t reserved)
                -> co::promise<void>
            {
                const boost::scope::scope_exit done(
                    [&]
                    {
                        boundDone_ = readyDone_ = true;
                        bound_.cancel();
                        ready_.cancel();
                    });
                try
                {
                    const bool ipv4 = opts.getBool(PrefId::enable_dht),
                               ipv6 = !opts.getBool(PrefId::disable_ipv6) &&
                                      opts.getBool(PrefId::enable_dht6);
                    dns_ = {opts.getBool(PrefId::async_dns), !ipv6,
                            std::string(opts.getView(PrefId::async_dns_server))};
                    std::vector<DhtBinding> bindings;
                    DhtTiming timing;
                    timing.timeout_ =
                        std::chrono::seconds(opts.getInt64(PrefId::dht_message_timeout));
                    timing.enforce_bep42_ = opts.getBool(PrefId::bt_dht_enforce_bep42);
                    if (ipv4)
                        bindings.push_back(binding(opts, {Udp::v4(), 0}));
                    if (ipv6)
                    {
                        const auto ip = opts.getView(PrefId::dht_listen_addr6);
                        const auto addr = ip.empty() ? asio::ip::address_v6::any()
                                                     : asio::ip::make_address_v6(ip);
                        bindings.push_back(binding(opts, {addr, 0}));
                    }
                    auto list = ports(opts, reserved);
                    session_ = co_await DhtSession::open(pool, std::move(bindings), timing,
                                                         std::move(list));
                    port_ =
                        session_->routes(ipv4 ? Udp::v4() : Udp::v6())->local().endpoint_.port();
                    if (ipv4 && !closing_ && observer_)
                        observer_(port_);
                    boundDone_ = true;
                    bound_.cancel();
                    warning(session_->error());
                    for (bool v6 : {false, true})
                    {
                        if (!(v6 ? ipv6 : ipv4))
                            continue;
                        const auto host = opts.getView(v6 ? PrefId::dht_entry_point_host6
                                                          : PrefId::dht_entry_point_host);
                        if (host.empty())
                            continue;
                        const auto port = opts.getInt64(v6 ? PrefId::dht_entry_point_port6
                                                           : PrefId::dht_entry_point_port);
                        entries_[v6].emplace_back(host, static_cast<std::uint16_t>(port));
                    }
                    co_await bootstrapEntries(true);
                    if (!closing_)
                        co_await session_->waitForRoutes();
                }
                catch (...)
                {
                    if (!closing_)
                        warning(std::current_exception(), "startup");
                }
            }
    };

    NativeDht::NativeDht() = default;
    NativeDht::~NativeDht() = default;

    void NativeDht::start(core::BlockingPool& pool, const OptionStore& opts)
    {
        if (impl_)
            return;
        impl_ = std::make_unique<Impl>();
        impl_->observer_ = observer_;
        impl_->startup_.emplace(impl_->open(pool, opts, reserved_));
    }

    auto NativeDht::reserveLegacy(OptionStore& opts) -> co::promise<void>
    {
        const auto range = util::parseIntSegments(opts.getView(PrefId::listen_port), {1, 65535});
        if (!range || range->size() != 1)
            co_return;
        const auto [first, last] = range->front();
        reserved_ = static_cast<std::uint16_t>(first);
        if (!impl_ || impl_->closing_)
            co_return;
        if (!impl_->boundDone_)
            static_cast<void>(co_await co::as_tuple(impl_->bound_.async_wait(co::use_op)));
        const auto port = impl_->port_;
        if (port < first || port > last)
            co_return;
        if (first == last)
        {
            A2_LOG_WARN("Native DHT yielding sole UDP port {} to libtorrent", port);
            co_await shutdown();
        }
        else
        {
            opts.put(PrefId::listen_port, std::to_string(first == port ? first + 1 : first) + "-" +
                                              std::to_string(first == port ? last : port - 1));
        }
    }

    void NativeDht::observePort(std::function<void(std::uint16_t)> callback)
    {
        observer_ = std::move(callback);
    }

    auto NativeDht::shutdown() -> co::promise<void>
    {
        if (!impl_ || impl_->closing_)
            co_return;
        auto& state = *impl_;
        state.closing_ = true;
        if (observer_)
            observer_(0);
        // A legacy session can take the only UDP port while a task waits for peers.
        for (auto* timer : state.timers_)
            timer->cancel();
        if (state.startup_)
        {
            if (!state.startup_->ready())
                state.startup_->cancel();
            static_cast<void>(co_await co::as_tuple(*state.startup_));
            state.startup_.reset();
        }
        if (state.session_)
        {
            co_await state.session_->shutdown();
            warning(state.session_->error());
        }
    }

    auto DhtSchedule::next(bool searching) const -> Clock::time_point
    {
        return searching ? std::min(lookup_, announce_) : announce_;
    }

    void DhtSchedule::completed(Clock::time_point now, bool announceDue, bool announced)
    {
        lookup_ = now + 1min;
        if (announceDue)
            announce_ = announced ? now + 15min : lookup_;
    }

    DhtAnnounce::DhtAnnounce(NativeDht& owner, const DhtNodes& nodes, const V1Payload& file)
        : DhtAnnounce(owner, nodes, file.info_hash_)
    {
        if (file.v2_ && !file.pureV2())
        {
            primary_.mode_ = V2Mode::offer_upgrade;
            secondary_.emplace(Route{file.identity().prefix(), V2Mode::direct});
        }
    }

    void DhtAnnounce::search(bool needed)
    {
        if (std::exchange(searching_, needed) == needed)
            return;
        if (primary_.timer_)
            primary_.timer_->cancel();
        if (secondary_ && secondary_->timer_)
            secondary_->timer_->cancel();
    }

    void DhtAnnounce::releasePort() noexcept
    {
        if (primary_.announcing_)
            primary_.announcing_->cancel();
        if (secondary_ && secondary_->announcing_)
            secondary_->announcing_->cancel();
    }

    auto DhtAnnounce::run(SeedListener* listener, Receive receive) -> co::promise<void>
    {
        return runRoute(primary_, listener, std::move(receive));
    }

    auto DhtAnnounce::runContent(SeedListener* listener, ContentReceive receive)
        -> co::promise<void>
    {
        // A fast empty result cannot exhaust discovery while the other first lookup
        // is outstanding. Forward usable peers immediately, even before that lookup ends.
        unsigned pending = secondary_ ? 2 : 1;
        const auto deliver = [&](V2Mode mode) -> Receive
        {
            if (!receive)
                return {};
            return [&, mode, first = true](TrackerReply reply) mutable
            {
                if (std::exchange(first, false))
                    --pending;
                receive(std::move(reply), mode, pending != 0);
            };
        };
        auto first = runRoute(primary_, listener, deliver(primary_.mode_));
        if (secondary_)
            co_await co::join(std::move(first),
                              runRoute(*secondary_, listener, deliver(secondary_->mode_)));
        else
            co_await first;
    }

    // Torrent-provided bootstrap nodes populate the same routing tables for both hashes.
    auto DhtAnnounce::bootstrapNodes() -> co::promise<void>
    {
        if (bootstrapping_)
        {
            static_cast<void>(co_await co::as_tuple(bootstrapping_->async_wait(co::use_op)));
            co_return;
        }
        auto& state = *owner_.impl_;
        asio::steady_timer ready(co::this_thread::get_executor(), Clock::time_point::max());
        bootstrapping_ = &ready;
        const boost::scope::scope_exit done(
            [&]
            {
                bootstrapping_ = nullptr;
                ready.cancel();
            });
        auto seeds = co_await state.resolve(nodes_, std::nullopt);
        if (!state.closing_ && !seeds.empty() &&
            (co_await co::this_coro::cancelled) == asio::cancellation_type::none)
            co_await state.session_->bootstrap(std::move(seeds));
    }

    auto DhtAnnounce::runRoute(Route& route, SeedListener* listener, Receive receive)
        -> co::promise<void>
    {
        auto& state = *owner_.impl_;
        bool delivered = false;
        std::exception_ptr failure;
        try
        {
            if (!state.readyDone_)
                static_cast<void>(co_await co::as_tuple(state.ready_.async_wait(co::use_op)));
            if (!state.closing_ && state.session_ &&
                (co_await co::this_coro::cancelled) == asio::cancellation_type::none)
            {
                auto& session = *state.session_;
                asio::steady_timer timer(co::this_thread::get_executor());
                state.timers_.push_back(&timer);
                route.timer_ = &timer;
                const boost::scope::scope_exit remove(
                    [&]
                    {
                        std::erase(state.timers_, &timer);
                        route.timer_ = nullptr;
                    });
                while (!state.closing_ &&
                       (co_await co::this_coro::cancelled) == asio::cancellation_type::none)
                {
                    const auto due = route.schedule_.next(searching_);
                    const auto now = Clock::now();
                    if (now < due)
                    {
                        // A repair can restart discovery before the next permitted announce.
                        // No first lookup is in flight in this case.
                        if (receive && !delivered)
                        {
                            delivered = true;
                            receive({});
                        }
                        timer.expires_at(due);
                        const auto [ec] = co_await co::as_tuple(timer.async_wait(co::use_op));
                        if (ec && ec != asio::error::operation_aborted)
                            throw boost::system::system_error(ec);
                        // Demand, cancellation and shutdown all invalidate the old deadline.
                        continue;
                    }
                    const bool first = route.schedule_.lookup_ == Clock::time_point{};
                    if (!first && (!state.entries_[0].empty() || !state.entries_[1].empty()))
                        co_await state.bootstrapEntries(false);
                    if (!nodes_.empty() &&
                        ((state.entries_[0].empty() && state.needsBootstrap(false, first)) ||
                         (state.entries_[1].empty() && state.needsBootstrap(true, first))))
                        co_await bootstrapNodes();
                    if (state.closing_ ||
                        (co_await co::this_coro::cancelled) != asio::cancellation_type::none)
                        break;
                    const bool announceDue = Clock::now() >= route.schedule_.announce_;
                    const std::uint16_t port = listener && announceDue ? listener->port() : 0;
                    auto query = session.getPeers(route.hash_, port);
                    route.announcing_ = port ? &query : nullptr;
                    const boost::scope::scope_exit clear([&] { route.announcing_ = nullptr; });
                    auto [error, result] = co_await co::as_tuple(query);
                    if (state.closing_ ||
                        (co_await co::this_coro::cancelled) != asio::cancellation_type::none)
                        break;
                    if (error)
                    {
                        if (port && !listener->port())
                            continue;
                        std::rethrow_exception(error);
                    }
                    if (first && result.nodes_.empty())
                        A2_LOG_WARN("Native DHT has no responding nodes");
                    route.schedule_.completed(Clock::now(), announceDue, result.announced_ != 0);
                    if (scrape_callback_ && (result.scrape_seeders_ || result.scrape_leechers_))
                        scrape_callback_(result.scrape_seeders_.value_or(0U),
                                         result.scrape_leechers_.value_or(0U));
                    if (receive)
                    {
                        delivered = true;
                        receive({std::move(result.peers_), {}});
                    }
                }
            }
        }
        catch (...)
        {
            failure = std::current_exception();
        }
        if (failure && !state.closing_ &&
            (co_await co::this_coro::cancelled) == asio::cancellation_type::none)
            warning(failure, "lookup");
        if (receive && !delivered)
            receive({});
    }
} // namespace aria2_next::bt::native
