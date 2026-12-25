#include "protocol/bt/native/DhtSession.hpp"

#include "core/BlockingPool.hpp"
#include "protocol/bt/native/DhtResponder.hpp"
#include "protocol/bt/native/DhtRoutingFile.hpp"
#include "protocol/bt/native/DhtRpc.hpp"

#include <array>
#include <deque>
#include <optional>
#include <stdexcept>
#include <utility>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/detached.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_coro.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/system_error.hpp>

#include <openssl/rand.h>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace asio = boost::asio;
        namespace co = boost::cobalt;
        using Udp = asio::ip::udp;
        using Clock = DhtRoutingTable::Clock;
        using namespace std::chrono_literals;

        auto randomId() -> NodeId
        {
            NodeId id;
            if (RAND_bytes(reinterpret_cast<unsigned char*>(id.data()),
                           static_cast<int>(id.size())) != 1)
                throw std::runtime_error("Cannot generate DHT ID");
            return id;
        }

        using Cached = std::array<std::deque<DhtNode>, 2>;

        struct Startup
        {
                std::vector<DhtBinding> bindings_;
                std::vector<DhtNode> local_;
                Cached cached_;
                std::exception_ptr error_;

                void load()
                {
                    for (auto& binding : bindings_)
                    {
                        const auto ep = binding.endpoint_;
                        auto id = randomId();
                        if (!binding.file_.empty())
                        {
                            try
                            {
                                if (binding.create_parent_)
                                    std::filesystem::create_directories(
                                        binding.file_.parent_path());
                                if (auto data = DhtRoutingFile::read(binding.file_, ep.protocol()))
                                {
                                    id = data->id_;
                                    for (const auto& node : data->nodes_)
                                        if (ep.address().is_unspecified() ||
                                            dhtReferralAllowed(ep.address(),
                                                               node.endpoint_.address()))
                                            cached_[ep.address().is_v6() ? 1 : 0].push_back(node);
                                }
                            }
                            catch (const std::exception&)
                            {
                                // A broken file disables persistence for this family, not the other
                                // socket.
                                error_ = std::current_exception();
                                binding.file_.clear();
                            }
                        }
                        local_.push_back({id, ep});
                    }
                }
        };
    } // namespace

    struct DhtSession::Impl
    {
            DhtRpc rpc_;
            core::BlockingPool& pool_;
            DhtTiming timing_;
            std::vector<DhtBinding> bindings_;
            Cached cached_;
            std::exception_ptr error_;
            DhtLookup lookup_;
            asio::steady_timer wake_{co::this_thread::get_executor(), Clock::time_point::max()};
            asio::steady_timer maintenance_{co::this_thread::get_executor()};
            asio::steady_timer save_{co::this_thread::get_executor()};
            asio::steady_timer drained_{co::this_thread::get_executor(), Clock::time_point::max()};
            asio::steady_timer restored_{co::this_thread::get_executor()};
            DhtResponder responder_;
            unsigned running_{};
            bool stopped_{}, closing_{}, closed_{};

            Impl(core::BlockingPool& pool, DhtTiming timing, Startup&& startup)
                : rpc_(startup.local_), pool_(pool), timing_(timing),
                  bindings_(std::move(startup.bindings_)), cached_(std::move(startup.cached_)),
                  error_(startup.error_), lookup_(rpc_, timing_.timeout_),
                  responder_(lookup_, &wake_)
            {
                rpc_.serve(responder_);
            }

            struct Activity
            {
                    std::shared_ptr<Impl> owner_;
                    explicit Activity(std::shared_ptr<Impl> owner) : owner_(std::move(owner))
                    {
                        ++owner_->running_;
                    }
                    ~Activity()
                    {
                        if (!--owner_->running_)
                            owner_->drained_.cancel();
                    }
            };

            void stop()
            {
                if (stopped_)
                    return;
                stopped_ = true;
                restored_.cancel();
                wake_.cancel();
                maintenance_.cancel();
                save_.cancel();
                rpc_.stop();
            }

            // Separate lanes keep a slow cache from blocking the other family or new senders.
            auto verify(std::deque<DhtNode>* cache = nullptr) -> co::promise<void>
            {
                while (!stopped_)
                {
                    if (cache && cache->empty())
                        break;
                    const auto candidate =
                        cache ? std::optional(cache->front()) : responder_.pending();
                    if (!candidate)
                    {
                        static_cast<void>(co_await co::as_tuple(wake_.async_wait(co::use_op)));
                        continue;
                    }
                    const auto& node = *candidate;
                    auto& table = *lookup_.routes(node.endpoint_.protocol());
                    if (table.accepts(node) && !table.fresh(node, Clock::now()))
                    {
                        try
                        {
                            auto reply = co_await rpc_.query(node.endpoint_, {DhtMethod::ping},
                                                             timing_.timeout_, node.id_);
                            if (!reply.error_ && !stopped_)
                                table.confirm(node, Clock::now());
                        }
                        catch (const boost::system::system_error& e)
                        {
                            if (e.code() == asio::error::operation_aborted)
                                throw;
                        }
                        catch (const std::length_error&)
                        {
                            // Verification is opportunistic. Never displace an active lookup.
                        }
                    }
                    if (stopped_)
                        break;
                    if (cache)
                    {
                        cache->pop_front();
                        restored_.cancel();
                    }
                    else
                        responder_.completed();
                }
            }

            auto maintain() -> co::promise<void>
            {
                while (!stopped_)
                {
                    maintenance_.expires_after(timing_.maintenance_);
                    co_await maintenance_.async_wait(co::use_op);
                    if (stopped_)
                        break;
                    responder_.expire(Clock::now());
                    co_await lookup_.probeReplacements();
                    for (const auto& binding : bindings_)
                    {
                        if (stopped_)
                            break;
                        const auto family = binding.endpoint_.protocol();
                        auto& table = *lookup_.routes(family);
                        if (auto target = table.refreshTarget(Clock::now(), randomId()))
                            co_await lookup_.refresh(family, *target);
                    }
                }
            }

            auto save() -> co::promise<void>
            {
                for (const auto& binding : bindings_)
                {
                    if (binding.file_.empty())
                        continue;
                    const auto family = binding.endpoint_.protocol();
                    const auto& table = *lookup_.routes(family);
                    const DhtRoutingFile data{table.local().id_, table.snapshot(Clock::now())};
                    // Do not lose the last snapshot if stopped in the middle of startup.
                    if (!cached_[family == Udp::v6() ? 1 : 0].empty())
                        continue;
                    try
                    {
                        co_await pool_.asyncRun([&] { data.save(binding.file_, family); });
                    }
                    catch (const std::exception&)
                    {
                        error_ = std::current_exception();
                    }
                }
            }

            auto autosave() -> co::promise<void>
            {
                while (!stopped_)
                {
                    save_.expires_after(timing_.save_);
                    co_await save_.async_wait(co::use_op);
                    if (!stopped_)
                        co_await save();
                }
            }

            static auto run(std::shared_ptr<Impl> self, co::promise<void> work) -> co::detached
            {
                Activity active(self);
                try
                {
                    co_await work;
                }
                catch (...)
                {
                    if (!self->stopped_)
                    {
                        self->error_ = std::current_exception();
                        self->stop();
                    }
                }
            }
    };

    DhtSession::DhtSession(std::shared_ptr<Impl> impl) : impl_(std::move(impl)) {}
    DhtSession::~DhtSession() { impl_->stop(); }

    auto DhtSession::open(core::BlockingPool& pool, std::vector<DhtBinding> bindings,
                          DhtTiming timing, std::vector<std::uint16_t> ports)
        -> co::promise<std::unique_ptr<DhtSession>>
    {
        if (bindings.empty() || bindings.size() > 2 || timing.timeout_ <= 0ms ||
            timing.maintenance_ <= 0ms || timing.save_ <= 0ms)
            throw std::invalid_argument("Invalid DHT session configuration");
        if (bindings.size() == 2 &&
            (bindings[0].endpoint_.protocol() == bindings[1].endpoint_.protocol() ||
             (!bindings[0].file_.empty() &&
              bindings[0].file_.lexically_normal() == bindings[1].file_.lexically_normal())))
            throw std::invalid_argument("Duplicate DHT family or routing path");
        Startup startup;
        startup.bindings_ = std::move(bindings);
        co_await pool.asyncRun([&] { startup.load(); });
        if ((co_await co::this_coro::cancelled) != asio::cancellation_type::none)
            throw boost::system::system_error(asio::error::operation_aborted);
        // Bind both families before consuming the loaded snapshot. A busy port does
        // not require re-reading either file, and a failed pair retains no sockets.
        std::shared_ptr<Impl> state;
        for (std::size_t i = 0;; ++i)
        {
            if (!ports.empty())
                for (auto& node : startup.local_)
                    node.endpoint_.port(ports[i]);
            try
            {
                state = std::make_shared<Impl>(pool, timing, std::move(startup));
                break;
            }
            catch (const boost::system::system_error& e)
            {
                if (i + 1 >= ports.size() || (e.code() != asio::error::address_in_use &&
                                              e.code() != asio::error::access_denied))
                    throw;
            }
            if (i % 32 == 31)
            {
                asio::steady_timer yield(co::this_thread::get_executor(), 0ms);
                co_await yield.async_wait(co::use_op);
            }
        }
        auto session = std::unique_ptr<DhtSession>(new DhtSession(state));
        for (auto fam : {Udp::v4(), Udp::v6()})
            if (auto* table = state->lookup_.routes(fam))
                table->setEnforceBep42(timing.enforce_bep42_);
        for (auto& cache : state->cached_)
            if (!cache.empty())
                Impl::run(state, state->verify(&cache));
        Impl::run(state, state->verify());
        Impl::run(state, state->maintain());
        Impl::run(state, state->autosave());
        co_return session;
    }

    auto DhtSession::routes(Udp family) const -> const DhtRoutingTable*
    {
        return impl_->lookup_.routes(family);
    }
    auto DhtSession::error() const -> std::exception_ptr { return impl_->error_; }

    auto DhtSession::waitForRoutes() -> co::promise<void>
    {
        auto state = impl_;
        Impl::Activity active(state);
        state->restored_.expires_after(state->timing_.timeout_);
        while (!state->stopped_ && (!state->cached_[0].empty() || !state->cached_[1].empty()))
        {
            for (auto family : {Udp::v4(), Udp::v6()})
                if (auto* table = routes(family); table && !table->closest({}, 1).empty())
                    co_return;
            const auto [ec] = co_await co::as_tuple(state->restored_.async_wait(co::use_op));
            if (!ec || (co_await co::this_coro::cancelled) != asio::cancellation_type::none)
                break;
        }
    }

    auto DhtSession::bootstrap(std::vector<Udp::endpoint> seeds) -> co::promise<DhtLookupResult>
    {
        if (impl_->stopped_)
            throw boost::system::system_error(asio::error::operation_aborted);
        Impl::Activity active(impl_);
        co_return co_await active.owner_->lookup_.bootstrap(std::move(seeds));
    }

    auto DhtSession::getPeers(InfoHash hash, std::uint16_t listenPort)
        -> co::promise<DhtLookupResult>
    {
        if (impl_->stopped_)
            throw boost::system::system_error(asio::error::operation_aborted);
        Impl::Activity active(impl_);
        co_return co_await active.owner_->lookup_.getPeers(hash, listenPort);
    }

    auto DhtSession::shutdown() -> co::promise<void>
    {
        auto state = impl_;
        co_await asio::this_coro::reset_cancellation_state(asio::disable_cancellation{});
        if (state->closing_)
        {
            while (!state->closed_)
                static_cast<void>(co_await co::as_tuple(state->drained_.async_wait(co::use_op)));
            co_return;
        }
        state->closing_ = true;
        state->stop();
        co_await state->rpc_.shutdown();
        while (state->running_)
            static_cast<void>(co_await co::as_tuple(state->drained_.async_wait(co::use_op)));
        co_await state->save();
        state->closed_ = true;
        state->drained_.cancel();
    }
} // namespace aria2_next::bt::native
