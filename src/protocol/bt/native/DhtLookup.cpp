#include "protocol/bt/native/DhtLookup.hpp"

#include "protocol/bt/native/TrackerReply.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <exception>
#include <iterator>
#include <stdexcept>
#include <string>
#include <utility>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_coro.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/container/static_vector.hpp>
#include <boost/scope/scope_exit.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace asio = boost::asio;
        namespace co = boost::cobalt;
        using Udp = asio::ip::udp;
        using Clock = DhtRoutingTable::Clock;
        using Milliseconds = std::chrono::milliseconds;
        constexpr std::size_t alpha = 3, max_candidates = 64, max_queries = 32;
        constexpr auto k = DhtRoutingTable::k;

        enum class Phase
        {
            seeds,
            lookup,
            announce,
            probe
        };
        enum class Step
        {
            again,
            wait,
            finished
        };

        enum class Status
        {
            untried,
            pending,
            failed,
            verified
        };

        struct Candidate
        {
                DhtNode node_;
                Status status_{Status::untried};
                std::string token_{};
        };

        struct Slot
        {
                DhtNode remote_{};
                std::optional<co::promise<DhtReply>> job_;
                bool shortened_{};
        };

        struct Lane
        {
                DhtRoutingTable* routes_;
                NodeId target_;
                std::vector<Udp::endpoint> seeds_;
                std::vector<Candidate> candidates_;
                std::array<Slot, alpha> slots_{};
                std::optional<DhtRoutingTable::Probe> probe_;
                std::size_t issued_{}, cursor_{}, attempts_{};

                Lane(DhtRoutingTable* routes, const NodeId& target, bool bootstrap)
                    : routes_(routes), target_(bootstrap && routes ? routes->local().id_ : target)
                {
                }

                void seed(const Udp::endpoint& ep)
                {
                    if (!routes_ || seeds_.size() >= k || !ep.port() ||
                        ep == routes_->local().endpoint_ || !validDhtAddress(ep.address()) ||
                        std::ranges::contains(seeds_, ep))
                        return;
                    seeds_.push_back(ep);
                }

                void offer(const DhtNode& node)
                {
                    if (!routes_ || !routes_->accepts(node))
                        return;
                    auto& list = candidates_;
                    if (std::ranges::any_of(list,
                                            [&](const Candidate& c)
                                            {
                                                return node.id_ == c.node_.id_ ||
                                                       node.endpoint_ == c.node_.endpoint_;
                                            }))
                        return;
                    const auto before = [&](const NodeId& a, const NodeId& b)
                    { return DhtRoutingTable::closer(a, b, target_); };
                    // Retain every attempted contact, including failures, to break referral cycles.
                    if (list.size() == max_candidates)
                    {
                        const auto last =
                            std::find_if(list.rbegin(), list.rend(), [](const Candidate& c)
                                         { return c.status_ == Status::untried; });
                        if (last == list.rend() || !before(node.id_, last->node_.id_))
                            return;
                        list.erase(std::prev(last.base()));
                    }
                    const auto pos = std::lower_bound(list.begin(), list.end(), node.id_,
                                                      [&](const Candidate& c, const NodeId& id)
                                                      { return before(c.node_.id_, id); });
                    list.insert(pos, Candidate{node});
                }

                auto next() -> Candidate*
                {
                    if (issued_ >= max_queries)
                        return nullptr;
                    std::size_t rank = 0;
                    for (auto& c : candidates_)
                    {
                        if (c.status_ == Status::failed)
                            continue;
                        if (++rank > k)
                            break;
                        if (c.status_ == Status::untried)
                            return &c;
                    }
                    return nullptr;
                }

                auto verified() const -> boost::container::static_vector<const Candidate*, k>
                {
                    boost::container::static_vector<const Candidate*, k> result;
                    for (const auto& c : candidates_)
                        if (c.status_ == Status::verified)
                        {
                            result.push_back(&c);
                            if (result.size() == k)
                                break;
                        }
                    return result;
                }
        };
    } // namespace

    struct DhtLookup::Round
    {
            DhtLookup& owner_;
            Phase phase_;
            DhtMethod method_;
            const bool bootstrap_;
            const std::uint16_t listen_;
            const Clock::time_point end_;
            asio::steady_timer wake_;
            std::array<Lane, 2> lanes_;
            TrackerPeers peers_;
            DhtLookupResult result_;

            Round(DhtLookup& owner, Phase phase, DhtMethod method, const NodeId& target,
                  std::uint16_t listen, std::optional<Udp> only)
                : owner_(owner), phase_(phase), method_(method), bootstrap_(phase == Phase::seeds),
                  listen_(listen), end_(Clock::now() + owner.total_),
                  wake_(co::this_thread::get_executor(), end_),
                  lanes_{Lane(owner.routes(Udp::v4()), target, bootstrap_),
                         Lane(owner.routes(Udp::v6()), target, bootstrap_)}
            {
                for (auto& lane : lanes_)
                {
                    if (only && lane.routes_ && lane.routes_->local().endpoint_.protocol() != *only)
                        lane.routes_ = nullptr;
                    if (!lane.routes_)
                        continue;
                    if (phase == Phase::probe)
                        lane.probe_ = lane.routes_->probe(Clock::now());
                    else
                        for (const auto& node : lane.routes_->closest(lane.target_, max_candidates))
                            lane.offer(node);
                }
            }

            auto laneFor(const Udp::endpoint& ep) -> Lane&
            {
                return lanes_[ep.address().is_v6() ? 1 : 0];
            }

            auto query(const Slot& slot, DhtQuery request, Milliseconds timeout)
                -> co::promise<DhtReply>
            {
                const boost::scope::scope_exit notify([&] { wake_.cancel(); });
                std::optional<NodeId> expected;
                if (phase_ != Phase::seeds)
                    expected = slot.remote_.id_;
                co_return co_await owner_.rpc_.query(slot.remote_.endpoint_, std::move(request),
                                                     timeout, expected);
            }

            void start(Lane& lane, Slot& slot)
            {
                const auto left = std::chrono::ceil<Milliseconds>(end_ - Clock::now());
                if (left.count() <= 0)
                {
                    result_.deadline_reached_ = true;
                    return;
                }
                DhtQuery request{DhtMethod::ping};
                switch (phase_)
                {
                case Phase::seeds:
                    if (lane.cursor_ >= lane.seeds_.size())
                        return;
                    slot.remote_ = {{}, lane.seeds_[lane.cursor_++]};
                    break;
                case Phase::lookup:
                {
                    auto* c = lane.next();
                    if (!c)
                        return;
                    slot.remote_ = c->node_;
                    c->status_ = Status::pending;
                    ++lane.issued_;
                    request = {method_, lane.target_};
                    request.want_both_ = bootstrap_ && owner_.v4_ && owner_.v6_;
                    request.scrape_ = (method_ == DhtMethod::get_peers);
                    break;
                }
                case Phase::announce:
                {
                    const auto best = lane.verified();
                    if (lane.cursor_ >= best.size())
                        return;
                    const auto& c = *best[lane.cursor_++];
                    slot.remote_ = c.node_;
                    request = {DhtMethod::announce_peer, lane.target_, listen_, c.token_};
                    break;
                }
                case Phase::probe:
                    if (!lane.probe_ || lane.attempts_ >= 2 ||
                        std::ranges::any_of(lane.slots_,
                                            [](const auto& s) { return s.job_.has_value(); }))
                        return;
                    slot.remote_ = lane.probe_->node_;
                    ++lane.attempts_;
                    break;
                }
                slot.shortened_ = left < owner_.timeout_;
                slot.job_.emplace(query(slot, std::move(request), std::min(left, owner_.timeout_)));
            }

            void complete(Lane& lane, Slot& slot)
            {
                // A sorted candidate list can move while another RPC is in flight.
                Candidate* candidate = nullptr;
                if (phase_ == Phase::lookup)
                {
                    const auto it = std::ranges::find_if(
                        lane.candidates_, [&](const Candidate& c)
                        { return c.node_.endpoint_ == slot.remote_.endpoint_; });
                    assert(it != lane.candidates_.end());
                    candidate = &*it;
                    candidate->status_ = Status::failed;
                }
                DhtReply reply;
                try
                {
                    reply = slot.job_->get();
                }
                catch (const std::length_error&)
                {
                    result_.rpc_full_ = true;
                    return;
                }
                catch (const boost::system::system_error& e)
                {
                    if (e.code() == asio::error::operation_aborted)
                        throw;
                    if (phase_ == Phase::probe)
                    {
                        if (e.code() == asio::error::timed_out && !slot.shortened_ &&
                            Clock::now() < end_)
                        {
                            if (lane.attempts_ == 1)
                                return;
                            lane.routes_->replace(*lane.probe_, Clock::now());
                        }
                        lane.probe_.reset();
                    }
                    return;
                }
                if (phase_ == Phase::probe)
                    lane.probe_.reset();
                const DhtNode responder{reply.id_, slot.remote_.endpoint_};
                if (reply.error_ || !lane.routes_->confirm(responder, Clock::now()))
                    return;
                if (phase_ == Phase::seeds)
                    lane.offer(responder);
                else if (phase_ == Phase::announce)
                    ++result_.announced_;
                else if (candidate)
                {
                    candidate->status_ = Status::verified;
                    candidate->token_ = std::move(reply.token_);
                    if (reply.seeders_)
                        result_.scrape_seeders_ =
                            std::max(result_.scrape_seeders_.value_or(0U), *reply.seeders_);
                    if (reply.leechers_)
                        result_.scrape_leechers_ =
                            std::max(result_.scrape_leechers_.value_or(0U), *reply.leechers_);
                    const auto source = responder.endpoint_.address();
                    for (const auto& peer : reply.peers_)
                    {
                        const auto* routes = owner_.routes(
                            peer.protocol() == asio::ip::tcp::v4() ? Udp::v4() : Udp::v6());
                        if (routes && dhtReferralAllowed(source, peer.address()) &&
                            !(peer.port() == listen_ &&
                              peer.address() == routes->local().endpoint_.address()))
                            peers_.add(peer.address(), peer.port());
                    }
                    for (const auto& node : reply.nodes_)
                        if (dhtReferralAllowed(source, node.endpoint_.address()))
                            laneFor(node.endpoint_).offer(node);
                }
            }

            // Consume all ready replies before choosing the next closest contacts.
            // A synchronous failure can finish before async_wait has been armed.
            auto step() -> Step
            {
                for (auto& lane : lanes_)
                    for (auto& slot : lane.slots_)
                        if (slot.job_ && slot.job_->ready())
                        {
                            complete(lane, slot);
                            slot.job_.reset();
                        }
                bool pending = false, ready = false;
                for (auto& lane : lanes_)
                    for (auto& slot : lane.slots_)
                    {
                        if (!slot.job_ && !result_.rpc_full_)
                            start(lane, slot);
                        pending |= slot.job_.has_value();
                        ready |= slot.job_ && slot.job_->ready();
                    }
                if (!pending)
                {
                    if (phase_ == Phase::seeds)
                        phase_ = Phase::lookup;
                    else if (phase_ == Phase::lookup && listen_)
                        phase_ = Phase::announce;
                    else
                        return Step::finished;
                    for (auto& lane : lanes_)
                        lane.cursor_ = 0;
                }
                return !pending || ready ? Step::again : Step::wait;
            }

            static auto run(DhtLookup& owner, Phase phase, DhtMethod method, NodeId target,
                            std::uint16_t listen = 0, std::vector<Udp::endpoint> seeds = {},
                            std::optional<Udp> only = {}) -> co::promise<DhtLookupResult>
            {
                Round round(owner, phase, method, target, listen, only);
                for (const auto& ep : seeds)
                    round.laneFor(ep).seed(ep);
                std::exception_ptr failure;
                try
                {
                    for (;;)
                    {
                        if ((co_await co::this_coro::cancelled) != asio::cancellation_type::none)
                            throw boost::system::system_error(asio::error::operation_aborted);
                        if (Clock::now() >= round.end_)
                        {
                            round.result_.deadline_reached_ = true;
                            break;
                        }
                        const auto step = round.step();
                        if (step == Step::again)
                            continue;
                        if (step == Step::finished)
                            break;
                        static_cast<void>(
                            co_await co::as_tuple(round.wake_.async_wait(co::use_op)));
                    }
                }
                catch (...)
                {
                    failure = std::current_exception();
                }
                // Never cancel the shared UDP sockets. Drain this round before releasing its
                // timers.
                co_await asio::this_coro::reset_cancellation_state(asio::disable_cancellation{});
                for (auto& lane : round.lanes_)
                    for (auto& slot : lane.slots_)
                        if (slot.job_ && !slot.job_->ready())
                            slot.job_->cancel();
                for (auto& lane : round.lanes_)
                    for (auto& slot : lane.slots_)
                        if (slot.job_ && !slot.job_->ready())
                            static_cast<void>(co_await co::as_tuple(*slot.job_));
                if (failure)
                    std::rethrow_exception(failure);
                for (const auto& lane : round.lanes_)
                    for (const auto* c : lane.verified())
                        round.result_.nodes_.push_back(c->node_);
                round.result_.peers_ = round.peers_.finish(0).peers_;
                co_return std::move(round.result_);
            }
    };

    DhtLookup::DhtLookup(DhtRpc& rpc, Milliseconds timeout, Milliseconds total)
        : rpc_(rpc), timeout_(timeout), total_(total)
    {
        if (timeout.count() <= 0 || total.count() <= 0)
            throw std::invalid_argument("Invalid DHT lookup timeout");
        if (auto local = rpc.localNode(Udp::v4()))
            v4_.emplace(*local);
        if (auto local = rpc.localNode(Udp::v6()))
            v6_.emplace(*local);
        if (!v4_ && !v6_)
            throw std::invalid_argument("No active DHT channel");
    }

    auto DhtLookup::routes(Udp family) -> DhtRoutingTable*
    {
        auto& table = family == Udp::v4() ? v4_ : v6_;
        return table ? &*table : nullptr;
    }

    auto DhtLookup::bootstrap(std::vector<Udp::endpoint> seeds) -> co::promise<DhtLookupResult>
    {
        return Round::run(*this, Phase::seeds, DhtMethod::find_node, {}, 0, std::move(seeds));
    }

    auto DhtLookup::findNode(NodeId target) -> co::promise<DhtLookupResult>
    {
        return Round::run(*this, Phase::lookup, DhtMethod::find_node, target);
    }

    auto DhtLookup::refresh(Udp family, NodeId target) -> co::promise<DhtLookupResult>
    {
        return Round::run(*this, Phase::lookup, DhtMethod::find_node, target, 0, {}, family);
    }

    auto DhtLookup::getPeers(InfoHash hash, std::uint16_t listenPort)
        -> co::promise<DhtLookupResult>
    {
        return Round::run(*this, Phase::lookup, DhtMethod::get_peers, hash, listenPort);
    }

    auto DhtLookup::probeReplacements() -> co::promise<DhtLookupResult>
    {
        return Round::run(*this, Phase::probe, DhtMethod::ping, {});
    }
} // namespace aria2_next::bt::native
