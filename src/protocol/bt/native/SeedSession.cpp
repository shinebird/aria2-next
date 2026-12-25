#include "protocol/bt/native/SeedSession.hpp"

#include "protocol/bt/native/LpdSession.hpp"
#include "protocol/bt/native/NativeDht.hpp"
#include "protocol/bt/native/SeedListener.hpp"
#include "protocol/bt/native/SeedPeer.hpp"
#include "protocol/bt/native/VerifiedPieces.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <exception>
#include <limits>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>

namespace aria2_next::bt::native
{
    namespace co = boost::cobalt;
    namespace asio = boost::asio;
    using Clock = std::chrono::steady_clock;

    struct SeedSession::Impl
    {
            struct Slot
            {
                    std::optional<SeedPeer> peer_;
                    std::optional<co::promise<void>> task_;
            };
            SeedOptions options_;
            SeedSwarm swarm_;
            std::unique_ptr<PeerExchange> exchange_;
            std::unique_ptr<HolePunchState> holepunch_;
            std::unique_ptr<SuperSeeder> super_seeder_;
            std::optional<SeedChokeScheduler> seed_choke_;
            Clock::time_point last_rechoke_{};
            std::vector<Slot> slots_;
            asio::steady_timer update_{co::this_thread::get_executor()};
            std::unique_ptr<ContentTrackers> tracker_;
            std::optional<co::promise<void>> dht_;
            bool advertising_{};
            std::exception_ptr failure_;
            Clock::time_point since_{Clock::now()};
            std::uint64_t previous_{};
            bool used_{}, stopping_{};

            Impl(const SeedSource& source, SeedOptions options)
                : options_(std::move(options)),
                  swarm_{.source_ = source,
                         .options_ = options_,
                         .fail_ = [this](std::exception_ptr e) { stop(e); },
                         .changed_ = [this] { publish(); },
                         .waiters_ = {}},
                  slots_(
                      std::min<std::size_t>(std::max<std::uint32_t>(1, options_.max_peers_), 254))
            {
                if (options_.peer_timeout_.count() <= 0 || options_.tracker_timeout_.count() <= 0 ||
                    !options_.max_peers_)
                    throw std::invalid_argument("Invalid seed options");
            }

            void publish()
            {
                auto* status = options_.status_;
                if (!status)
                    return;
                status->peers_.clear();
                for (auto& slot : slots_)
                    if (slot.peer_ && slot.peer_->active())
                        status->peers_.push_back(slot.peer_->stats_);
                status->connections_ = static_cast<int>(status->peers_.size());
            }

            void sample(Clock::time_point now)
            {
                if (swarm_.budget_ && swarm_.budget_->seedPressure(now) == SeedPressure::critical)
                {
                    int dropped = 0;
                    for (auto& slot : slots_)
                    {
                        if (dropped >= 2)
                            break;
                        if (slot.peer_ && slot.peer_->active() && slot.peer_->idleForUpload())
                        {
                            slot.peer_->stop();
                            ++dropped;
                        }
                    }
                }
                if (seed_choke_ && (last_rechoke_ == Clock::time_point{} ||
                                    now - last_rechoke_ >= ChokeScheduler::kRechokeInterval))
                {
                    last_rechoke_ = now;
                    std::vector<SeedChokeScheduler::PeerMetrics> metrics;
                    metrics.reserve(slots_.size());
                    for (std::size_t i = 0; i < slots_.size(); ++i)
                    {
                        if (slots_[i].peer_ && slots_[i].peer_->active())
                        {
                            metrics.push_back({.slot_ = i,
                                               .interested_ = slots_[i].peer_->interested(),
                                               .upload_rate_ = static_cast<std::uint64_t>(
                                                   std::max(0, slots_[i].peer_->stats_.up_)),
                                               .progress_ = 0.0});
                        }
                    }
                    const auto unchoked = seed_choke_->evaluate(metrics, now);
                    for (std::size_t i = 0; i < slots_.size(); ++i)
                    {
                        if (slots_[i].peer_ && slots_[i].peer_->active())
                        {
                            const bool allow = std::ranges::find(unchoked, i) != unchoked.end();
                            slots_[i].peer_->setAllowUnchoke(allow);
                        }
                    }
                }
                if (!options_.status_ || now <= since_)
                    return;
                for (auto& slot : slots_)
                    if (slot.peer_)
                        slot.peer_->sample(now);
                publish();
                const auto speed = static_cast<double>(swarm_.uploaded_ - previous_) /
                                   std::chrono::duration<double>(now - since_).count();
                options_.status_->upload_speed_ =
                    static_cast<int>(std::min<double>(std::numeric_limits<int>::max(), speed));
                since_ = now;
                previous_ = swarm_.uploaded_;
            }

            void stop(std::exception_ptr failure = {}) noexcept
            {
                if (failure && !failure_)
                    failure_ = failure;
                if (std::exchange(stopping_, true))
                    return;
                if (std::exchange(advertising_, false))
                    options_.lpd_->detach(swarm_.source_.payload().info_hash_);
                update_.cancel();
                if (dht_ && !dht_->ready())
                    dht_->cancel();
                if (tracker_)
                    tracker_->cancel();
                for (auto& slot : slots_)
                    if (slot.peer_)
                        slot.peer_->stop();
            }

            auto serve(SeedPeer& peer, std::size_t size) -> co::promise<void>
            {
                try
                {
                    co_await peer.run();
                }
                catch (...)
                {
                    stop(std::current_exception());
                }
                swarm_.budget_->release(size);
                publish();
            }

            auto freeSlot() -> Slot*
            {
                if (!stopping_)
                    for (std::size_t i = 0;
                         i < std::min<std::size_t>(slots_.size(), options_.max_peers_); ++i)
                        if (!slots_[i].task_ || slots_[i].task_->ready())
                            return &slots_[i];
                return nullptr;
            }

            void accept(std::unique_ptr<PeerWire> wire, const Handshake& hello,
                        const asio::ip::tcp::endpoint& remote)
            {
                const auto& file = swarm_.source_.payload();
                const auto& expected = swarm_.alias_ && hello.info_hash_ == *swarm_.alias_
                                           ? *swarm_.alias_
                                           : file.info_hash_;
                validateHandshake(hello, expected, options_.peer_id_);
                auto* slot = freeSlot();
                if (!slot || swarm_.budget_->seedPressure() != SeedPressure::normal ||
                    !swarm_.budget_->acquire(file.piece_size_))
                    return;
                try
                {
                    slot->peer_.emplace(swarm_, std::move(wire), hello, remote,
                                        static_cast<std::size_t>(slot - slots_.data()));
                    publish();
                    slot->task_.emplace(serve(*slot->peer_, file.piece_size_));
                }
                catch (...)
                {
                    swarm_.budget_->release(file.piece_size_);
                    stop(std::current_exception());
                }
            }

            auto update(TrackerSession& session, AnnounceStats stats) -> co::promise<void>
            {
                try
                {
                    co_await session.announce(stats);
                }
                catch (...)
                {
                    // A failed identity has its own backoff. Keep serving both.
                }
                update_.cancel();
            }

            auto scrape(TrackerSession& session) -> co::promise<void>
            {
                try
                {
                    const auto res = co_await session.scrape();
                    if (!stopping_ && res.valid_ && options_.scrape_updated_)
                        options_.scrape_updated_(res);
                }
                catch (...)
                {
                }
                update_.cancel();
            }

            auto announce(std::uint64_t downloaded, std::uint64_t left) -> co::promise<void>
            {
                while (!stopping_)
                {
                    auto next = Clock::time_point::max();
                    for (auto& route : tracker_->routes())
                    {
                        if (route.busy())
                            continue;
                        const auto now = Clock::now();
                        if (route.session_.next() <= now)
                            route.pending_.emplace(
                                update(route.session_, {downloaded, left, swarm_.uploaded_}));
                        else if (options_.scrape_updated_ && route.session_.nextScrape() <= now)
                            route.pending_.emplace(scrape(route.session_));
                        if (!route.busy())
                        {
                            next = std::min(next, route.session_.next());
                            if (options_.scrape_updated_)
                                next = std::min(next, route.session_.nextScrape());
                        }
                    }
                    update_.expires_at(next);
                    static_cast<void>(co_await co::as_tuple(update_.async_wait(co::use_op)));
                }
            }

            auto runCommitted(SeedListener& listener, TrackerHandoff handoff,
                              const VerifiedPieces& verified) -> co::promise<std::uint64_t>
            {
                const auto& file = swarm_.source_.payload();
                const auto left = file.length_ - verified.bytes();
                swarm_.verified_ = &verified;
                swarm_.budget_ = &listener.uploads_;
                if (options_.pex_)
                {
                    exchange_ = std::make_unique<PeerExchange>(listener.port());
                    swarm_.exchange_ = exchange_.get();
                    swarm_.notify_pex_ = [this]
                    {
                        for (auto& slot : slots_)
                            if (slot.peer_ && slot.peer_->active())
                                slot.peer_->notifyPex();
                    };
                }
                if (options_.tit_for_tat_)
                    seed_choke_.emplace(ChokeScheduler::kDefaultUnchoked,
                                        options_.choking_algorithm_);
                if (options_.holepunch_)
                {
                    holepunch_ = std::make_unique<HolePunchState>();
                    swarm_.holepunch_ = holepunch_.get();
                    swarm_.relay_holepunch_ =
                        [this](std::size_t from_slot, std::span<const std::byte> body)
                    {
                        if (from_slot >= slots_.size() || !slots_[from_slot].peer_ ||
                            !slots_[from_slot].peer_->active() || !holepunch_)
                            return;
                        const auto msg = decodeHolePunch(body);
                        if (msg.type_ != HolePunchMsgType::rendezvous)
                            return;
                        if (!holepunch_->allowRelay(static_cast<std::uint8_t>(from_slot),
                                                    Clock::now()))
                            return;
                        auto& requester = *slots_[from_slot].peer_;
                        SeedPeer* target = nullptr;
                        for (auto& slot : slots_)
                        {
                            if (slot.peer_ && slot.peer_->active() &&
                                slot.peer_->endpoint() == msg.endpoint_)
                            {
                                target = &*slot.peer_;
                                break;
                            }
                        }
                        const bool supports = target && target->supportsHolePunch();
                        const auto decision = HolePunchState::decideRelay(
                            requester.endpoint(), msg.endpoint_, target != nullptr, supports);
                        if (decision.relay_)
                        {
                            target->queueHolePunch(encodeHolePunch(
                                {HolePunchMsgType::connect, requester.endpoint(), 0U}));
                            requester.queueHolePunch(
                                encodeHolePunch({HolePunchMsgType::connect, msg.endpoint_, 0U}));
                        }
                        else
                        {
                            requester.queueHolePunch(
                                encodeHolePunch({HolePunchMsgType::error, msg.endpoint_,
                                                 static_cast<std::uint32_t>(decision.error_)}));
                        }
                    };
                }
                if (options_.super_seeding_)
                {
                    super_seeder_ = std::make_unique<SuperSeeder>(verified.count(), slots_.size());
                    swarm_.super_seeder_ = super_seeder_.get();
                    swarm_.notify_super_ = [this](std::size_t idx)
                    {
                        if (idx >= slots_.size() || !slots_[idx].peer_ ||
                            !slots_[idx].peer_->active() || !super_seeder_)
                            return;
                        if (const auto next = super_seeder_->assignNext(idx))
                            slots_[idx].peer_->queueSuperHave(*next);
                    };
                }
                previous_ = swarm_.uploaded_ = handoff.uploaded_;
                tracker_ = std::move(handoff.session_);
                if (!tracker_ && !options_.tracker_.empty())
                {
                    const std::array urls{
                        TrackerUrl{options_.tracker_, 0}
                    };
                    tracker_ = std::make_unique<ContentTrackers>(
                        file, urls, options_.peer_id_, listener.port(), options_.tracker_timeout_,
                        options_.tracker_tls_, options_.tracker_interval_);
                }
                // A WebSeed disappears at handoff. Direct peers can still use the
                // listening port without a tracker, DHT or local discovery.
                if (!tracker_ && !options_.dht_ && !options_.lpd_ && !options_.incoming_only_)
                    throw ProtocolError("No seed discovery source");
                bool attached = false;
                try
                {
                    if (!stopping_)
                    {
                        if (swarm_.source_.hashes() && !file.pureV2())
                            swarm_.alias_ = file.identity().prefix();
                        listener.attachSeed(
                            file.info_hash_, swarm_.alias_,
                            [this](std::unique_ptr<PeerWire> wire, const Handshake& hello,
                                   const asio::ip::tcp::endpoint& remote)
                            { accept(std::move(wire), hello, remote); },
                            [this]
                            {
                                return !stopping_ &&
                                       swarm_.budget_->seedPressure() == SeedPressure::normal &&
                                       freeSlot() != nullptr;
                            },
                            swarm_.fail_, {}, options_.crypto_);
                        attached = true;
                        if (auto* lpd = options_.lpd_)
                        {
                            lpd->setPort(listener.port());
                            lpd->attach(file.info_hash_, swarm_.alias_);
                            advertising_ = true;
                        }
                        if (options_.dht_)
                            dht_.emplace(options_.dht_->runContent(&listener));
                        since_ = Clock::now();
                        if (tracker_)
                            co_await announce(handoff.downloaded_, left);
                        else if (!stopping_)
                        {
                            // Incoming peers and the seed policy remain active without a tracker.
                            update_.expires_at(Clock::time_point::max());
                            static_cast<void>(
                                co_await co::as_tuple(update_.async_wait(co::use_op)));
                        }
                    }
                }
                catch (...)
                {
                    if (!stopping_)
                        stop(std::current_exception());
                }
                stop();
                if (tracker_)
                    co_await tracker_->drain();
                if (dht_)
                    static_cast<void>(co_await co::as_tuple(*dht_));
                if (attached)
                    listener.detachSeed(file.info_hash_, swarm_.alias_);
                for (auto& slot : slots_)
                    if (slot.task_)
                        co_await *slot.task_;
                if (tracker_ && tracker_->started())
                    co_await tracker_->report("stopped",
                                              {handoff.downloaded_, left, swarm_.uploaded_});
                if (failure_)
                    std::rethrow_exception(failure_);
                co_return swarm_.uploaded_;
            }

            auto run() -> co::promise<std::uint64_t>
            {
                co_await swarm_.source_.verify(stopping_);
                if (stopping_)
                    co_return 0;
                // Standalone sessions verify the entire source before opening a port.
                VerifiedPieces verified(swarm_.source_.payload());
                for (std::uint32_t i = 0; i < verified.count(); ++i)
                    verified.mark(i);
                SeedListener listener;
                listener.open(options_);
                std::exception_ptr error;
                try
                {
                    co_await runCommitted(listener, {}, verified);
                }
                catch (...)
                {
                    error = std::current_exception();
                }
                co_await listener.close();
                if (error)
                    std::rethrow_exception(error);
                co_return swarm_.uploaded_;
            }
    };

    SeedSession::SeedSession(const SeedSource& source, SeedOptions options)
        : impl_(std::make_unique<Impl>(source, std::move(options)))
    {
    }
    SeedSession::~SeedSession() = default;
    auto SeedSession::run() -> co::promise<std::uint64_t>
    {
        if (std::exchange(impl_->used_, true))
            throw std::logic_error("Seed session already used");
        return impl_->run();
    }
    auto SeedSession::runCommitted(SeedListener& listener, TrackerHandoff handoff,
                                   const VerifiedPieces& verified) -> co::promise<std::uint64_t>
    {
        if (std::exchange(impl_->used_, true))
            throw std::logic_error("Seed session already used");
        return impl_->runCommitted(listener, std::move(handoff), verified);
    }
    void SeedSession::sample(Clock::time_point now) { impl_->sample(now); }
    void SeedSession::cancel() noexcept { impl_->stop(); }
} // namespace aria2_next::bt::native
