#include "protocol/bt/native/SwarmDownload.hpp"
#include "net/SamClient.hpp"
#include "net/UtpContext.hpp"

#include "protocol/bt/native/BudgetSlot.hpp"
#include "protocol/bt/native/ContentTrackers.hpp"
#include "protocol/bt/native/G2Scheduler.hpp"
#include "protocol/bt/native/HolePunch.hpp"
#include "protocol/bt/native/IpFilter.hpp"
#include "protocol/bt/native/LpdSession.hpp"
#include "protocol/bt/native/NativeDht.hpp"
#include "protocol/bt/native/PeerExchange.hpp"
#include "protocol/bt/native/PeerPriority.hpp"
#include "protocol/bt/native/PeerWire.hpp"
#include "protocol/bt/native/PieceWindow.hpp"
#include "protocol/bt/native/SeedPeer.hpp"
#include "protocol/bt/native/SeedSession.hpp"
#include "protocol/bt/native/SeedSource.hpp"
#include "protocol/bt/native/SingleFileDownload.hpp"
#include "protocol/bt/native/VerifiedPieces.hpp"
#include "protocol/bt/native/WebSeed.hpp"

#include <algorithm>
#include <bit>
#include <cassert>
#include <cstddef>
#include <deque>
#include <exception>
#include <map>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/asio/error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/endian/conversion.hpp>
#include <boost/scope/scope_exit.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace co = boost::cobalt;
        namespace asio = boost::asio;
        using Clock = G2Scheduler::Clock;
        using Endpoint = asio::ip::tcp::endpoint;
        using Disk = pro::proxy<storage::DiskAdaptorFacade>;

        enum class Failure : std::uint8_t
        {
            none,
            connect,
            handshake
        };

        struct Candidate
        {
                Endpoint endpoint_;
                V2Mode mode_;
                bool alternate_{}, pex_{}, retried_{};
                Failure failure_{};
                std::string i2p_host_{};
                auto operator==(const Endpoint& ep) const -> bool
                {
                    return i2p_host_.empty() && endpoint_ == ep;
                }
        };

        struct Incoming
        {
                std::unique_ptr<PeerWire> wire_;
                Handshake hello_;
                Endpoint endpoint_;
        };

        struct Peer
        {
                explicit Peer(std::uint8_t slot, std::size_t pieces)
                    : slot_(slot), bits_((pieces + 7) / 8)
                {
                    wake_.expires_at(Clock::time_point::max());
                }
                void notify()
                {
                    if (std::exchange(waiting_, false))
                        wake_.cancel();
                }
                ~Peer()
                {
                    if (upload_)
                        upload_->releaseBuffer();
                    if (budget_)
                        budget_->release(reserved_);
                }
                auto settled() const -> bool
                {
                    return !alive_ && (!reader_ || reader_->ready()) &&
                           (!writer_ || writer_->ready()) && (!preparing_ || preparing_->ready());
                }
                const std::uint8_t slot_;
                std::uint64_t tag_{};
                std::vector<std::byte> bits_;
                net::CobaltTcpSocket socket_{co::this_thread::get_executor()};
                net::UtpConnectCancel utp_cancel_;
                std::unique_ptr<PeerWire> wire_;
                std::deque<std::string> holepunch_out_;
                std::deque<BlockRequest> pending_cancels_;
                std::vector<std::byte> out_batch_;
                std::vector<BlockRequest> endgame_sent_;
                std::vector<std::uint32_t> allowed_fast_;
                std::vector<std::uint32_t> suggested_pieces_;
                std::optional<UploadQueue> upload_;
                UploadBudget* budget_{};
                std::size_t reserved_{};
                std::optional<co::promise<void>> preparing_;
                std::optional<BlockRequest> request_;
                // Writes commit in ascending missing-piece order. Two cursors and the
                // bitfield sent at handshake suffice even when a receiver is very slow.
                std::vector<std::byte> initial_;
                std::uint32_t next_have_{}, end_have_{};
                bool advertising_{}, sending_have_{};
                std::uint64_t complement_{};
                asio::steady_timer wake_{co::this_thread::get_executor()};
                Clock::time_point progress_ = Clock::now();
                Clock::time_point last_sent_ = Clock::now();
                Clock::time_point last_piece_at_ = Clock::now();
                std::uint64_t recent_received_{};
                std::uint32_t pending_{}, endgame_pending_{}, rejected_{}, choked_rejections_{};
                Endpoint endpoint_;
                SwarmPeer state_;
                std::size_t available_{};
                bool pacing_{};
                bool alive_{true}, handshaken_{}, choked_{true}, announced_{}, waiting_{},
                    snubbed_{};
                std::optional<co::promise<void>> reader_, writer_;
        };

        class Transfer
        {
            public:
                Transfer(SessionBudget& session, core::BlockingPool& pool, const V1Payload& file,
                         const SwarmOptions& options, Disk& disk)
                    : pool_(pool), file_(file), options_(options), disk_(disk), slot_(session),
                      task_rate_(options.task_rate_), pieces_(file, slot_.limits().piece_bytes_),
                      scheduler_(slot_.limits().requests_,
                                 std::max<std::size_t>(
                                     1, std::min(slot_.limits().peers_, options.max_peers_))),
                      mirrors_(options.web_seeds_, !options.web_paths_.empty(),
                               options.tracker_tls_, options.http_seeds_, file.info_hash_,
                               file.piece_size_),
                      peers_(std::max<std::size_t>(
                          1, std::min(slot_.limits().peers_, options.max_peers_)))
                {
                    if (!options.web_seeds_.empty())
                    {
                        const bool multi = !options.web_paths_.empty();
                        if (multi &&
                            (!options.upload_ ||
                             options.upload_->source_.fileCount() != options.web_paths_.size() ||
                             options.upload_->source_.layout().size() != file.length_))
                            throw ProtocolError("Inconsistent WebSeed layout");
                        if (options.web_name_.empty() ||
                            (!multi && file.selection_ &&
                             (!file.pureV2() || file.partial() || !options.upload_ ||
                              options.upload_->source_.fileCount() != 1)))
                            throw ProtocolError("Missing original WebSeed paths");
                    }
                    if (!options.check_only_)
                    {
                        if (!options.trackers_.empty())
                            tracker_ = std::make_unique<ContentTrackers>(
                                file, options.trackers_, options.peer_id_, options.announce_port_,
                                options.tracker_timeout_, options.tracker_tls_,
                                options.tracker_interval_);
                        else if (!options.upload_ || (!options.upload_->options_.dht_ &&
                                                      !options.upload_->options_.lpd_))
                        {
                            const bool has_i2p_peers = options.sam_ && !options.i2p_peers_.empty();
                            if (!mirrors_.available() && options.initial_peers_.empty() &&
                                !has_i2p_peers)
                            {
                                // Allow passive incoming-only mode when a listening port is open.
                                if (!options.upload_ || !options.upload_->listening_)
                                    throw ProtocolError("No peer discovery source");
                            }
                            else
                            {
                                web_only_ = options.initial_peers_.empty() && !has_i2p_peers;
                            }
                        }
                    }
                    if (!web_only_ && options.upload_ && options.upload_->options_.pex_ &&
                        !options.anonymous_mode_)
                    {
                        const auto port = options.upload_->listening_
                                              ? options.upload_->listener_.port()
                                              : std::uint16_t{};
                        exchange_ = std::make_unique<PeerExchange>(port);
                    }
                    if (!web_only_ && options.enable_holepunch_ && !options.anonymous_mode_)
                        holepunch_ = std::make_unique<HolePunchState>();
                    if (options.rarest_first_)
                    {
                        pieces_.setRarestFirst(true);
                        piece_availability_.assign(file_.pieceCount(), 0U);
                    }
                    if (!options.piece_priorities_.empty())
                        pieces_.setPiecePriorities(options.piece_priorities_);
                    if (options.enable_tit_for_tat_)
                        choke_scheduler_.emplace(ChokeScheduler::kDefaultUnchoked);
                    if (!disk || !options.max_peers_ || !options.max_discoveries_ ||
                        options.max_discoveries_ > 16 || options.peer_timeout_.count() <= 0 ||
                        options.tracker_timeout_.count() <= 0 || options.retry_delay_.count() < 0 ||
                        options.retry_delay_ > std::chrono::hours(1) ||
                        options.peer_timeout_ > std::chrono::hours(1) ||
                        options.tracker_timeout_ > std::chrono::hours(1))
                        throw std::invalid_argument("Invalid swarm options");
                }

                auto addTracker(std::string_view url, int tier) -> bool
                {
                    if (!tracker_)
                        return false;
                    const bool added = tracker_->addTracker(url, tier);
                    if (added)
                    {
                        if (refreshing_)
                            refresh_timer_.cancel();
                        else
                            event_.cancel();
                    }
                    return added;
                }

                auto removeTracker(std::string_view url) -> bool
                {
                    if (!tracker_)
                        return false;
                    return tracker_->removeTracker(url);
                }

                void cancel() noexcept
                {
                    if (cancelled_ || committed_)
                        return;
                    cancelled_ = true;
                    endLpd();
                    slot_.wake();
                    mirrors_.cancel();
                    if (dht_ && !dht_->ready())
                        dht_->cancel();
                    if (tracker_)
                        tracker_->cancel();
                    refresh_timer_.cancel();
                    closeAll();
                    event_.cancel();
                }

                auto run() -> co::promise<SwarmResult>
                {
                    const auto capacity = web_only_ ? webCapacity() : pieces_.bytes();
                    if (!options_.check_only_)
                    {
                        co_await slot_.acquire(capacity, cancelled_);
                        check();
                    }
                    bool opened = false;
                    std::exception_ptr failure;
                    try
                    {
                        const auto* existing = options_.existing_;
                        for (unsigned repair = 0;; ++repair)
                        {
                            verified_ = std::make_shared<VerifiedPieces>(file_);
                            // V2 alignment gaps only occupy tails of real pieces.
                            if (!file_.v2_ && !file_.offsets().empty())
                            {
                                co_await pool_.asyncRun(
                                    [&] { verified_->verifyPadding(file_.pieceHashes()); });
                                check();
                            }
                            bool missingEmpty = false;
                            if (existing)
                            {
                                missingEmpty =
                                    options_.skip_verify_
                                        ? co_await existing->assumeComplete(*verified_, cancelled_)
                                        : co_await existing->scan(*verified_, cancelled_);
                                check();
                            }
                            result_.written_ = verified_->completedBytes();
                            if (options_.ready_)
                            {
                                co_await options_.ready_(verified_);
                                check();
                            }
                            if (options_.check_only_)
                                co_return result_;
                            if (missingEmpty ||
                                (existing && result_.written_ < file_.targetLength()))
                            {
                                co_await disk_->openOrCreate(file_.length_, false);
                                opened = true;
                                check();
                            }
                            if (result_.written_ == file_.targetLength())
                            {
                                // A repaired transfer already synced and closed before scanning.
                                committed_ = repair && !opened;
                                break;
                            }
                            if (web_only_)
                            {
                                co_await collectWeb(capacity, opened);
                                break;
                            }
                            pieces_.allocate(*verified_, options_.priority_pieces_);
                            attach();
                            startLpd();
                            if (!repair || candidates_.empty())
                                co_await discover();
                            check();
                            if (!opened && !mirrors_.available())
                            {
                                co_await disk_->openOrCreate(file_.length_, true);
                                opened = true;
                                check();
                            }
                            startRefresh();
                            co_await collect(opened);
                            co_await endRefresh(true);
                            co_await endDht();
                            detach();
                            co_await drain();
                            check();
                            if (!stale_)
                                break;

                            // A previously advertised range changed during the transfer.
                            // All connections must forget their bitfields before a rescan.
                            if (repair >= SingleFileDownload::max_retries)
                                std::rethrow_exception(stale_);
                            stale_ = {};
                            opened = false;
                            co_await disk_->flushAndClose();
                            check();
                            existing = &options_.upload_->source_;
                            cursor_ = 0;
                        }
                    }
                    catch (...)
                    {
                        failure = std::current_exception();
                    }

                    // No worker or borrowed write buffer may outlive the transfer.
                    mirrors_.close();
                    co_await endRefresh(true);
                    co_await endDht();
                    detach();
                    co_await drain();
                    if (opened && ((!failure && !cancelled_) || options_.progress_))
                    {
                        try
                        {
                            co_await disk_->flushAndClose();
                            committed_ = !failure && !cancelled_;
                        }
                        catch (...)
                        {
                            failure = std::current_exception();
                        }
                    }
                    const bool complete = committed_ && verified_->bytes() == file_.length_;
                    if (complete && tracker_ && tracker_->started())
                        result_.completed_sent_ = co_await tracker_->report("completed", stats());
                    // Preserve the exact ordering and per-URL timers across the handoff.
                    // A locally verified seed may not have sent its first announce yet.
                    if (!failure && !cancelled_ && options_.handoff_ &&
                        verified_->completedBytes() == file_.targetLength() &&
                        verified_->hasUploadableData())
                        *options_.handoff_ = {std::move(tracker_), result_.received_, uploaded()};
                    else if (tracker_ && tracker_->started())
                        result_.stopped_sent_ = co_await tracker_->report("stopped", stats());
                    check();
                    if (failure)
                        std::rethrow_exception(failure);
                    co_return result_;
                }

            private:
                auto uploaded() const -> std::uint64_t
                {
                    return uploads_ ? uploads_->uploaded_ : 0;
                }

                void check() const
                {
                    if (listener_error_)
                        std::rethrow_exception(listener_error_);
                    if (cancelled_)
                        throw boost::system::system_error(asio::error::operation_aborted);
                }

                void progress()
                {
                    if (options_.progress_)
                        options_.progress_(result_.written_, result_.received_);
                }

                auto matches(std::uint32_t index, std::span<std::byte> bytes) -> co::promise<bool>
                {
                    bool valid = false;
                    co_await pool_.asyncRun(
                        [&]
                        {
                            // Normalize mixed requests and skipped blocks in recycled slots.
                            const auto offset = std::uint64_t(index) * file_.piece_size_;
                            for (const auto& pad : file_.paddingFor(index))
                            {
                                const auto begin = std::max(offset, pad.begin_);
                                const auto end = std::min(offset + bytes.size(), pad.end_);
                                std::ranges::fill(bytes.subspan(begin - offset, end - begin),
                                                  std::byte{});
                            }
                            valid = file_.verifyPiece(index, bytes);
                        });
                    check();
                    co_return valid;
                }

                auto stats() const -> AnnounceStats
                {
                    return {result_.received_, file_.length_ - verified_->bytes(), uploaded()};
                }

                auto known(const Endpoint& ep) -> Candidate*
                {
                    for (auto* batch : {&candidates_, &previous_batch_})
                    {
                        const auto it = std::ranges::find(*batch, ep, &Candidate::endpoint_);
                        if (it != batch->end())
                            return &*it;
                    }
                    return nullptr;
                }

                // A PEX contact has no swarm identity. Try the other hash only after
                // TCP succeeded, unless both hashes explicitly supplied this endpoint.
                void tryAlternate(Candidate& c)
                {
                    const bool fallback = c.pex_ && c.failure_ == Failure::handshake;
                    if (c.retried_ || c.failure_ == Failure::none || (!c.alternate_ && !fallback))
                        return;
                    const auto mode =
                        c.mode_ == V2Mode::direct ? V2Mode::offer_upgrade : V2Mode::direct;
                    const Candidate retry{
                        .endpoint_ = c.endpoint_, .mode_ = mode, .retried_ = true};
                    c.retried_ = true;
                    const auto end = candidates_.begin() + static_cast<std::ptrdiff_t>(cursor_);
                    auto it = std::find(candidates_.begin(), end, retry.endpoint_);
                    if (it != end)
                    {
                        *it = candidates_[--cursor_];
                        candidates_[cursor_] = retry;
                    }
                    else if (candidates_.size() < PeerExchange::capacity)
                        candidates_.push_back(retry);
                    event_.cancel();
                }

                // Filter before reclaiming space. On overflow remember one batch of
                // tried endpoints so later refreshes cannot immediately requeue them.
                void replenish(TrackerReply& reply, std::optional<std::uint8_t> source = {},
                               V2Mode mode = V2Mode::offer_upgrade)
                {
                    if (file_.pureV2())
                        mode = V2Mode::direct;
                    auto& fresh = reply.peers_;
                    if (options_.tracker_tls_.network_ &&
                        options_.tracker_tls_.network_->disable_ipv6_)
                        std::erase_if(fresh, [](const auto& ep) { return ep.address().is_v6(); });
                    if (options_.ip_filter_ && !options_.ip_filter_->empty())
                        std::erase_if(fresh, [&](const auto& ep)
                                      { return options_.ip_filter_->isBlocked(ep.address()); });
                    if (fresh.empty())
                        return;
                    if (exchange_)
                        for (const auto& ep : fresh)
                            exchange_->endorse(ep, source);
                    std::erase_if(
                        fresh,
                        [&](const auto& ep)
                        {
                            if (auto* entry = known(ep))
                            {
                                if (source)
                                    entry->pex_ = true;
                                else if (entry->mode_ != mode)
                                    entry->alternate_ = true;
                                tryAlternate(*entry);
                                return true;
                            }
                            return std::ranges::any_of(
                                peers_, [&](const auto& peer)
                                { return peer && peer->alive_ && peer->endpoint_ == ep; });
                        });
                    constexpr auto limit = PeerExchange::capacity;
                    if (cursor_ && candidates_.size() + fresh.size() > limit)
                    {
                        previous_batch_.swap(candidates_);
                        candidates_.assign(previous_batch_.begin() +
                                               static_cast<std::ptrdiff_t>(cursor_),
                                           previous_batch_.end());
                        previous_batch_.resize(cursor_);
                        cursor_ = 0;
                    }
                    const auto count = std::min(fresh.size(), limit - candidates_.size());
                    for (const auto& ep : std::span(fresh).first(count))
                        candidates_.push_back(
                            {.endpoint_ = ep, .mode_ = mode, .pex_ = source.has_value()});
                    if (options_.enable_peer_priority_ && count && cursor_ < candidates_.size())
                    {
                        // BEP 40: sort undialed tail candidates by canonical priority within
                        // each address family so dual-stack order is preserved without starving
                        // IPv6 behind IPv4 when external_ip is unspecified.
                        const auto local_v4 = priorityLocalIp(false);
                        const auto local_v6 = priorityLocalIp(true);
                        auto sortFamily = [&](bool want_v6)
                        {
                            const auto& local_ip = want_v6 ? local_v6 : local_v4;
                            std::vector<std::size_t> slots;
                            std::vector<Candidate> subset;
                            for (std::size_t i = cursor_; i < candidates_.size(); ++i)
                            {
                                if (candidates_[i].i2p_host_.empty() &&
                                    candidates_[i].endpoint_.address().is_v6() == want_v6)
                                {
                                    slots.push_back(i);
                                    subset.push_back(candidates_[i]);
                                }
                            }
                            if (subset.size() < 2)
                                return;
                            std::stable_sort(
                                subset.begin(), subset.end(),
                                [&](const Candidate& a, const Candidate& b)
                                {
                                    return canonicalPeerPriority(local_ip, a.endpoint_.address()) <
                                           canonicalPeerPriority(local_ip, b.endpoint_.address());
                                });
                            for (std::size_t i = 0; i < slots.size(); ++i)
                                candidates_[slots[i]] = std::move(subset[i]);
                        };
                        sortFamily(false);
                        sortFamily(true);
                    }
                    if (source)
                        exchange_->remember(std::span(fresh).first(count), *source);
                    if (count && (canStartPeer() || probe_after_ != Clock::time_point::max()))
                        event_.cancel();
                }

                // An idle writer has no frame in flight. Keep incoming connections and
                // peers we have unchoked, even between two requests from the same peer.
                auto idleOutbound() const -> Peer*
                {
                    Peer* best = nullptr;
                    for (const auto& p : peers_)
                    {
                        if (!p || !p->alive_ || p->state_.incoming_ || !p->waiting_ || p->pacing_ ||
                            p->pending_ || p->preparing_ || !p->state_.am_choking_ ||
                            (p->upload_ && (p->upload_->pending() || p->upload_->controlPending())))
                            continue;
                        if (!best || p->state_.received_ < best->state_.received_)
                            best = p.get();
                    }
                    return best;
                }

                auto needsSource() -> bool
                {
                    if (!live_ || cancelled_ || stale_ || settling_ || finishing_ ||
                        !incoming_.empty() || canStartPeer() || slot_.pending() ||
                        !pieces_.front().empty() || result_.written_ == file_.targetLength())
                        return false;
                    for (const auto& p : peers_)
                        if (p && p->alive_ &&
                            (!p->announced_ || p->choked_ || pieces_.canSupply(p->bits_)))
                            return false;
                    return true;
                }

                void interruptProbe()
                {
                    if (tracker_)
                        tracker_->interruptProbe();
                }

                // Keep the grace deadline independent of URL eligibility. An interrupted
                // tracker may become eligible again only after its request has unwound.
                auto probeAt() const -> Clock::time_point
                {
                    if (!tracker_ || probe_after_ == Clock::time_point::max() ||
                        cursor_ < candidates_.size() || (live_ == capacity() && !idleOutbound()))
                        return Clock::time_point::max();
                    return std::max(probe_after_, tracker_->nextUntried());
                }

                // A queued address needs only the collector. Otherwise let the regular
                // announce loop probe a due tracker without giving up a live peer.
                void scheduleProbe()
                {
                    if (cursor_ < candidates_.size())
                    {
                        if (waiting_ && probe_after_ < event_.expiry() && idleOutbound())
                            event_.cancel();
                    }
                    else if (probeAt() < refresh_timer_.expiry())
                        refresh_timer_.cancel();
                }

                void updateProbe()
                {
                    if (!refreshing_)
                        return;
                    if (!needsSource())
                    {
                        if (probe_after_ != Clock::time_point::max())
                        {
                            probe_after_ = Clock::time_point::max();
                            interruptProbe();
                        }
                        return;
                    }
                    // Unrelated HAVE messages must not keep moving the deadline.
                    if (probe_after_ == Clock::time_point::max())
                    {
                        const auto grace =
                            std::min(std::chrono::milliseconds(2000), options_.peer_timeout_ / 3);
                        probe_after_ = Clock::now() + grace;
                    }
                    scheduleProbe();
                }

                void discovered(TrackerReply reply, V2Mode mode = V2Mode::offer_upgrade)
                {
                    if (cancelled_ || stale_)
                        return;
                    replenish(reply, {}, mode);
                    if (tracker_ && canStartPeer())
                        tracker_->interruptProbe();
                    event_.cancel();
                }

                void startLpd()
                {
                    const auto* upload = options_.upload_;
                    if (!upload || !upload->options_.lpd_)
                        return;
                    auto* session = upload->options_.lpd_;
                    if (attached_)
                        session->setPort(upload->listener_.port());
                    session->attach(
                        file_.info_hash_, uploads_->alias_,
                        [this](const InfoHash& hash, Endpoint ep)
                        {
                            TrackerReply reply;
                            reply.peers_.push_back(ep);
                            const auto mode = uploads_->alias_ && hash == *uploads_->alias_
                                                  ? V2Mode::direct
                                                  : V2Mode::offer_upgrade;
                            discovered(std::move(reply), mode);
                        },
                        attached_);
                    lpd_ = session;
                }

                void endLpd()
                {
                    if (auto* session = std::exchange(lpd_, nullptr))
                        session->detach(file_.info_hash_);
                }

                auto runDht(const SwarmUpload& upload) -> co::promise<void>
                {
                    // A failed startup or a closed shared session can leave no source.
                    const boost::scope::scope_exit wake([&] { event_.cancel(); });
                    co_await upload.options_.dht_->runContent(
                        attached_ ? &upload.listener_ : nullptr,
                        [this](TrackerReply reply, V2Mode mode, bool initialPending)
                        {
                            first_lookup_ = initialPending;
                            discovered(std::move(reply), mode);
                        });
                }

                void startDht()
                {
                    auto* upload = options_.upload_;
                    if (dht_ || !upload || !upload->options_.dht_)
                        return;
                    first_lookup_ = true;
                    dht_.emplace(runDht(*upload));
                }

                auto endDht() -> co::promise<void>
                {
                    if (!dht_)
                        co_return;
                    if (!dht_->ready())
                        dht_->cancel();
                    static_cast<void>(co_await co::as_tuple(*dht_));
                    dht_.reset();
                    first_lookup_ = false;
                }

                using Route = ContentTrackers::Route;
                using Mode = TrackerSession::Mode;

                // Each identity owns its in-flight request across the transition from
                // discovery to periodic updates. Only the collector starts connections.
                auto query(Route& route, Mode mode) -> co::promise<void>
                {
                    const boost::scope::scope_exit wake(
                        [&]
                        {
                            if (refreshing_)
                                refresh_timer_.cancel();
                            else
                                event_.cancel();
                        });
                    try
                    {
                        auto reply = co_await route.session_.announce(stats(), mode);
                        route.failure_ = {};
                        if (!cancelled_ && !stale_)
                        {
                            replenish(reply, {}, route.mode_);
                            if (canStartPeer())
                                probe_after_ = Clock::time_point::max();
                        }
                    }
                    catch (...)
                    {
                        route.failure_ = std::current_exception();
                    }
                    route.retry_ =
                        std::max(route.session_.discovery(), Clock::now() + options_.retry_delay_);
                }

                auto scrapeRoute(Route& route) -> co::promise<void>
                {
                    const boost::scope::scope_exit wake(
                        [&]
                        {
                            if (refreshing_)
                                refresh_timer_.cancel();
                            else
                                event_.cancel();
                        });
                    try
                    {
                        const auto res = co_await route.session_.scrape();
                        if (!cancelled_ && !stale_ && res.valid_ && options_.scrape_updated_)
                            options_.scrape_updated_(res);
                    }
                    catch (...)
                    {
                    }
                }

                auto refresh() -> co::promise<void>
                {
                    std::uint64_t prev_received = result_.received_;
                    auto prev_sample = Clock::now();
                    while (refreshing_ && !cancelled_ && !stale_ &&
                           result_.written_ != file_.targetLength())
                    {
                        const auto sample_now = Clock::now();
                        bool below_speed_limit = false;
                        if (options_.request_peer_speed_limit_ > 0U && live_ < capacity())
                        {
                            const double elapsed =
                                std::chrono::duration<double>(sample_now - prev_sample).count();
                            if (elapsed >= 1.0)
                            {
                                const auto speed = static_cast<std::uint64_t>(
                                    static_cast<double>(result_.received_ - prev_received) /
                                    elapsed);
                                below_speed_limit = speed < options_.request_peer_speed_limit_;
                                prev_received = result_.received_;
                                prev_sample = sample_now;
                            }
                        }
                        auto next = Clock::time_point::max();
                        for (auto& route : tracker_->routes())
                        {
                            if (route.busy())
                                continue;
                            const auto now = Clock::now();
                            auto& session = route.session_;
                            if (session.next() <= now)
                                route.pending_.emplace(query(route, Mode::refresh));
                            else if ((probeAt() <= now || below_speed_limit) &&
                                     session.nextUntried() <= now)
                            {
                                if (below_speed_limit || needsSource())
                                    route.pending_.emplace(query(route, Mode::resume));
                                else
                                    probe_after_ = Clock::time_point::max();
                            }
                            else if (options_.scrape_updated_ && session.nextScrape() <= now)
                                route.pending_.emplace(scrapeRoute(route));
                            if (!route.busy())
                            {
                                next = std::min({next, session.next(),
                                                 std::max(probeAt(), session.nextUntried())});
                                if (options_.scrape_updated_)
                                    next = std::min(next, session.nextScrape());
                            }
                        }
                        if (options_.request_peer_speed_limit_ > 0U && live_ < capacity())
                        {
                            next = std::min(next, prev_sample + std::chrono::seconds(1));
                        }
                        refresh_timer_.expires_at(next);
                        const auto [ec] =
                            co_await co::as_tuple(refresh_timer_.async_wait(co::use_op));
                        if (ec && ec != asio::error::operation_aborted)
                            break;
                    }
                }

                void startRefresh()
                {
                    // Keep the idle-peer rotation policy for DHT and PEX candidates.
                    refreshing_ = true;
                    if (tracker_)
                        refresh_.emplace(refresh());
                }

                auto endRefresh(bool abort) -> co::promise<void>
                {
                    refreshing_ = false;
                    probe_after_ = Clock::time_point::max();
                    if (refresh_)
                    {
                        refresh_timer_.cancel();
                        co_await *refresh_;
                        refresh_.reset();
                    }
                    if (abort && tracker_)
                        co_await tracker_->drain();
                }

                auto waitUntil(Clock::time_point deadline) -> co::promise<void>
                {
                    event_.expires_at(deadline);
                    waiting_ = true;
                    static_cast<void>(co_await co::as_tuple(event_.async_wait(co::use_op)));
                    waiting_ = false;
                    check();
                }

                auto discover(bool resumeRound = false) -> co::promise<void>
                {
                    candidates_.clear();
                    if (exchange_)
                        exchange_->resetBatch();
                    previous_batch_.clear();
                    cursor_ = 0;
                    if (!resumeRound && !options_.initial_peers_.empty())
                    {
                        TrackerReply initial;
                        initial.peers_ = options_.initial_peers_;
                        discovered(std::move(initial), file_.v2_ && !file_.pureV2()
                                                           ? V2Mode::offer_upgrade
                                                           : V2Mode::direct);
                    }
                    if (!resumeRound && options_.sam_ && !options_.i2p_peers_.empty())
                    {
                        const auto mode =
                            file_.v2_ && !file_.pureV2() ? V2Mode::offer_upgrade : V2Mode::direct;
                        for (const auto& dest : options_.i2p_peers_)
                        {
                            if (!dest.empty() && candidates_.size() < PeerExchange::capacity)
                                candidates_.push_back(
                                    {.endpoint_ = {}, .mode_ = mode, .i2p_host_ = dest});
                        }
                    }
                    startDht();
                    if (!tracker_)
                    {
                        // DHT and LPD may provide a peer while the first HTTP piece is read.
                        if (mirrors_.available() || !options_.upload_)
                            co_return;
                        const auto& upload = *options_.upload_;
                        auto* announce = upload.options_.dht_;
                        if (announce)
                            announce->search(true);
                        const boost::scope::scope_exit done(
                            [&]
                            {
                                if (announce)
                                    announce->search(false);
                            });
                        while (!canStartPeer())
                        {
                            check();
                            if (!lpd_ && dht_ && dht_->ready() &&
                                (!attached_ || !upload.listener_.port()))
                                throw ProtocolError("DHT unavailable and no incoming listener");
                            co_await waitUntil(Clock::time_point::max());
                        }
                        co_return;
                    }
                    for (auto& route : tracker_->routes())
                    {
                        route.resume_ = resumeRound;
                        route.retry_ = route.session_.discovery();
                    }
                    for (;;)
                    {
                        check();
                        if (canStartPeer() && (tracker_->started() || dht_ || lpd_ ||
                                               !options_.initial_peers_.empty() ||
                                               (options_.sam_ && !options_.i2p_peers_.empty())))
                            co_return;
                        auto next = Clock::time_point::max();
                        bool pending = false;
                        std::exception_ptr failure;
                        for (auto& route : tracker_->routes())
                        {
                            if (route.busy())
                            {
                                pending = true;
                                continue;
                            }
                            if (route.pending_)
                            {
                                route.pending_.reset();
                                if (mirrors_.available() && !route.resume_)
                                    co_return;
                            }
                            auto mode = Mode::resume;
                            if (!std::exchange(route.resume_, false))
                            {
                                if (route.rounds_ >= options_.max_discoveries_)
                                {
                                    if (route.failure_)
                                        failure = route.failure_;
                                    continue;
                                }
                                if (Clock::now() < route.retry_)
                                {
                                    next = std::min(next, route.retry_);
                                    continue;
                                }
                                result_.discoveries_ =
                                    std::max(result_.discoveries_, ++route.rounds_);
                                mode = incoming_.empty() ? Mode::discover : Mode::refresh;
                            }
                            route.pending_.emplace(query(route, mode));
                            pending = true;
                            if (!route.busy())
                                next = Clock::now();
                        }
                        if (canStartPeer() && (tracker_->started() || dht_ || lpd_ ||
                                               !options_.initial_peers_.empty() ||
                                               (options_.sam_ && !options_.i2p_peers_.empty())))
                            co_return;
                        if (!pending && next == Clock::time_point::max() && !first_lookup_ && !lpd_)
                        {
                            if (canStartPeer() || mirrors_.available())
                                co_return;
                            if (failure)
                                std::rethrow_exception(failure);
                            throw ProtocolError("Tracker discovery exhausted");
                        }
                        co_await waitUntil(next);
                    }
                }

                auto capacity() const -> std::size_t
                {
                    return std::min(slot_.limits().peers_, options_.max_peers_);
                }

                auto canStartPeer() const -> bool
                {
                    return live_ < capacity() &&
                           (!incoming_.empty() || cursor_ < candidates_.size());
                }

                // drop() wakes collect before the old slot is necessarily reusable.
                // Check again as each outstanding operation leaves the slot.
                void wakeRefill(const Peer& peer)
                {
                    if (!peer.alive_ && waiting_ && canStartPeer())
                        event_.cancel();
                }

                auto available() const -> bool
                {
                    return !cancelled_ && !stale_ && !settling_ && !finishing_ &&
                           live_ + incoming_.size() + web_reading_ < capacity();
                }

                void attach()
                {
                    const auto* config = options_.upload_;
                    if (!config)
                        return;
                    if (!uploads_)
                    {
                        uploads_.reset(new SeedSwarm{.source_ = config->source_,
                                                     .options_ = config->options_,
                                                     .fail_ = {},
                                                     .changed_ = {},
                                                     .budget_ = &config->listener_.uploads_,
                                                     .waiters_ = {}});
                    }
                    uploads_->verified_ = verified_.get();
                    uploads_->growing_ = true;
                    if (config->source_.hashes() && !file_.pureV2())
                        uploads_->alias_ = file_.identity().prefix();
                    if (!config->listening_ || !config->listener_.port())
                        return;
                    config->listener_.attachSeed(
                        file_.info_hash_, uploads_->alias_,
                        [this](std::unique_ptr<PeerWire> wire, const Handshake& hello,
                               const Endpoint& endpoint)
                        {
                            if (!available() || (options_.enable_smart_ban_ &&
                                                 smart_ban_.isBanned(endpoint.address())))
                                return;
                            const auto& expected =
                                uploads_->alias_ && hello.info_hash_ == *uploads_->alias_
                                    ? *uploads_->alias_
                                    : file_.info_hash_;
                            validateHandshake(hello, expected, options_.peer_id_);
                            incoming_.push_back({std::move(wire), hello, endpoint});
                            probe_after_ = Clock::time_point::max();
                            interruptProbe();
                            event_.cancel();
                        },
                        [this] { return available(); },
                        [this](std::exception_ptr error)
                        {
                            listener_error_ = error;
                            cancel();
                        },
                        [this]
                        {
                            if (lpd_)
                                lpd_->setPort(0);
                            if (auto* dht = options_.upload_->options_.dht_)
                                dht->releasePort();
                            event_.cancel();
                        },
                        options_.crypto_);
                    attached_ = true;
                }

                void detach()
                {
                    endLpd();
                    if (std::exchange(attached_, false))
                        options_.upload_->listener_.detachSeed(file_.info_hash_, uploads_->alias_);
                    incoming_.clear();
                }

                void wakeSenders()
                {
                    for (auto& p : peers_)
                        if (p && p->alive_)
                            p->notify();
                }

                void abandon(Peer& peer)
                {
                    if (!peer.pending_ && !peer.endgame_pending_)
                        return;
                    peer.request_.reset();
                    if (std::exchange(peer.pacing_, false))
                        peer.wake_.cancel();
                    const auto count = pieces_.reclaim(peer.slot_);
                    assert(count == peer.pending_);
                    const auto total = count + peer.endgame_pending_;
                    result_.reclaimed_ += count;
                    slot_.release(total);
                    if (peer.endgame_pending_ > 0U && endgame_active_ > 0U)
                        --endgame_active_;
                    peer.pending_ = 0;
                    peer.endgame_pending_ = 0;
                    peer.endgame_sent_.clear();
                }

                void decrementAvailability(const std::vector<std::byte>& bits)
                {
                    if (piece_availability_.empty())
                        return;
                    const auto total = piece_availability_.size();
                    for (std::size_t i = 0; i < total; ++i)
                    {
                        if ((bits[i / 8] & std::byte(0x80U >> (i % 8))) != std::byte{} &&
                            piece_availability_[i] > 0)
                            --piece_availability_[i];
                    }
                    pieces_.updateAvailability(piece_availability_);
                }

                void incrementAvailability(std::size_t piece)
                {
                    if (piece < piece_availability_.size() &&
                        piece_availability_[piece] < std::numeric_limits<std::uint16_t>::max())
                        ++piece_availability_[piece];
                }

                void flushAvailability()
                {
                    if (!piece_availability_.empty())
                        pieces_.updateAvailability(piece_availability_);
                }

                void drop(Peer& peer, bool failed)
                {
                    if (!std::exchange(peer.alive_, false))
                        return;
                    decrementAvailability(peer.bits_);
                    if (failed)
                        ++result_.dropped_;
                    if (failed && !peer.handshaken_ && !peer.state_.incoming_ && file_.v2_ &&
                        !file_.pureV2())
                        if (auto* entry = known(peer.endpoint_))
                        {
                            entry->failure_ = peer.wire_ ? Failure::handshake : Failure::connect;
                            tryAlternate(*entry);
                        }
                    --live_;
                    if (exchange_)
                        exchange_->disconnected(peer.slot_);
                    if (options_.peer_changed_ && !peer.state_.address_.empty())
                        options_.peer_changed_(peer.slot_, nullptr);
                    if (peer.upload_)
                    {
                        // A peer may disconnect before the proof rejection is sent.
                        if (auto failure = peer.upload_->proofFailure(); failure && !stale_)
                        {
                            stale_ = failure;
                            closeAll();
                        }
                        peer.upload_->discard();
                    }
                    if (peer.wire_)
                        peer.wire_->cancel();
                    else
                    {
                        peer.utp_cancel_.cancel();
                        boost::system::error_code ignored;
                        peer.socket_.close(ignored);
                    }
                    peer.notify();
                    scheduler_.reset(peer.slot_);
                    abandon(peer);
                    slot_.closePeer();
                    wakeSenders();
                    event_.cancel();
                }

                void closeAll()
                {
                    for (auto& peer : peers_)
                        if (peer)
                            drop(*peer, false);
                }
                auto drain() -> co::promise<void>
                {
                    closeAll();
                    for (auto& peer : peers_)
                    {
                        if (!peer)
                            continue;
                        if (peer->reader_)
                            co_await *peer->reader_;
                        if (peer->writer_)
                            co_await *peer->writer_;
                        if (peer->preparing_)
                            co_await *peer->preparing_;
                        peer.reset();
                    }
                }

                auto prepare(Peer& peer) -> co::promise<void>
                {
                    try
                    {
                        co_await peer.upload_->prepare();
                        if (!peer.alive_ && peer.upload_->proofFailure())
                            std::rethrow_exception(peer.upload_->proofFailure());
                    }
                    catch (...)
                    {
                        // A failed verification invalidates what every peer was told.
                        stale_ = std::current_exception();
                        closeAll();
                        event_.cancel();
                    }
                    peer.notify();
                    wakeRefill(peer);
                }

                void queueHave(std::uint32_t index)
                {
                    for (auto& p : peers_)
                    {
                        if (!p || !p->alive_ || !p->advertising_)
                            continue;
                        if (p->next_have_ == p->end_have_)
                            p->next_have_ = index;
                        p->end_have_ = index + 1;
                    }
                }

                auto takeHave(Peer& peer) const -> std::optional<std::uint32_t>
                {
                    while (peer.next_have_ < peer.end_have_)
                    {
                        const auto i = peer.next_have_++;
                        // Pending HAVEs can span unselected gaps.
                        if (!verified_->has(i))
                            continue;
                        if (peer.initial_.empty() ||
                            (peer.initial_[i / 8] & std::byte(0x80U >> (i % 8))) == std::byte{})
                            return i;
                    }
                    return std::nullopt;
                }

                auto quota(const Peer& peer) const -> std::uint32_t
                {
                    auto target = scheduler_.quota(peer.slot_);
                    if (peer.wire_ && peer.wire_->remoteReqq() > 0U)
                        target = std::min(target, peer.wire_->remoteReqq());
                    return target;
                }

                auto limited() const -> bool
                {
                    return !task_rate_.unlimited() ||
                           (options_.shared_rate_ && !options_.shared_rate_->unlimited());
                }

                // Debit both buckets together. Recheck shared limits at least every 250 ms.
                auto reserveDownload(std::size_t n) -> std::chrono::nanoseconds
                {
                    if (!limited())
                        return {};
                    auto wait = task_rate_.availableIn(n);
                    if (options_.shared_rate_)
                        wait = std::max(wait, options_.shared_rate_->availableIn(n));
                    if (wait.count() > 0)
                        return std::min(wait, std::chrono::nanoseconds(250000000));
                    (void)task_rate_.reserve(n);
                    if (options_.shared_rate_)
                        (void)options_.shared_rate_->reserve(n);
                    return {};
                }

                void reserve(Peer& peer, BlockRequest block)
                {
                    peer.request_ = block;
                    slot_.request();
                    if (peer.pending_++ == 0)
                    {
                        peer.progress_ = Clock::now();
                        scheduler_.begin(peer.slot_, peer.progress_);
                    }
                    result_.peak_requests_ = std::max(result_.peak_requests_, slot_.pending());
                }

                void releaseBlock(Peer& peer, BlockRequest block, Peer* next = nullptr)
                {
                    if (!pieces_.release(peer.slot_, block,
                                         next ? std::optional(next->slot_) : std::nullopt))
                        throw ProtocolError("Unexpected block owner or range");
                    slot_.release(1);
                    --peer.pending_;
                    ++result_.reclaimed_;
                    event_.cancel();
                }

                void reject(Peer& peer, BlockRequest block)
                {
                    // Hand off directly, before waking competing writers. A replacement
                    // still goes through its normal pacing and choke checks.
                    Peer* next = nullptr;
                    const auto i = block.piece_;
                    if (i < file_.pieceCount())
                        for (const auto& other : peers_)
                        {
                            if (!other || other.get() == &peer || !other->alive_ ||
                                other->choked_ || other->request_ ||
                                other->pending_ >= quota(*other) ||
                                (other->bits_[i / 8] & std::byte(0x80U >> (i % 8))) == std::byte{})
                                continue;
                            next = other.get();
                            break;
                        }
                    if (peer.request_ == block)
                        throw ProtocolError("Rejection for unsent request");
                    releaseBlock(peer, block, next);
                    if (next)
                        reserve(*next, block);
                    wakeSenders();
                    // Draining a choked pipeline must not use up the retries after
                    // unchoke. Bound both kinds of refusal until data actually arrives.
                    if (peer.choked_ ? ++peer.choked_rejections_ > UploadQueue::capacity
                                     : ++peer.rejected_ > SingleFileDownload::max_retries)
                        throw ProtocolError("Repeated block rejection");
                }

                // Reserve at most one unsent block. A wait for download credit must
                // not prevent this peer from sending an upload or a HAVE.
                auto nextRequest(Peer& peer) -> std::optional<BlockRequest>
                {
                    if (!peer.request_)
                    {
                        const auto inflight = peer.pending_ + peer.endgame_pending_;
                        if (inflight >= quota(peer) || slot_.pending() >= slot_.limits().requests_)
                            return {};
                        std::optional<BlockRequest> block;
                        bool is_endgame = false;
                        if (peer.choked_)
                        {
                            // BEP 6: allow requesting pieces from remote's allowed_fast set while
                            // choked.
                            if (peer.wire_ && peer.wire_->fastNegotiated() &&
                                !peer.allowed_fast_.empty())
                                block = pieces_.pick(peer.slot_, peer.bits_, peer.allowed_fast_);
                            if (!block)
                                return {};
                        }
                        else
                        {
                            const std::span<const std::uint32_t> hints =
                                options_.sequential_
                                    ? std::span<const std::uint32_t>{}
                                    : std::span<const std::uint32_t>(peer.suggested_pieces_);
                            block = pieces_.pick(peer.slot_, peer.bits_, {}, hints);
                            if (!block && options_.enable_endgame_ && pieces_.isEndgame())
                            {
                                block =
                                    pieces_.pickEndgame(peer.slot_, peer.bits_, peer.endgame_sent_);
                                is_endgame = block.has_value();
                            }
                            if (!block)
                                return {};
                        }
                        if (is_endgame)
                        {
                            peer.request_ = *block;
                            if (peer.endgame_sent_.empty())
                                ++endgame_active_;
                            peer.endgame_sent_.push_back(*block);
                            ++peer.endgame_pending_;
                            slot_.request();
                            result_.peak_requests_ =
                                std::max(result_.peak_requests_, slot_.pending());
                        }
                        else
                        {
                            reserve(peer, *block);
                        }
                    }
                    if (auto wait = reserveDownload(peer.request_->length_); wait.count() > 0)
                    {
                        peer.pacing_ = true;
                        peer.wake_.expires_after(wait);
                        return {};
                    }
                    if (std::exchange(peer.pacing_, false))
                    {
                        if (peer.pending_ + peer.endgame_pending_ == 1)
                            peer.progress_ = Clock::now();
                        event_.cancel();
                    }
                    return std::exchange(peer.request_, {});
                }

                auto send(Peer& peer) -> co::promise<void>
                {
                    const boost::scope::scope_exit leave([&] { wakeRefill(peer); });
                    try
                    {
                        auto& wire = *peer.wire_;
                        if (uploads_)
                        {
                            peer.advertising_ = true;
                            if (verified_->bytes())
                            {
                                const auto bits = verified_->bitmap();
                                peer.initial_.assign(bits.begin(), bits.end());
                                co_await wire.writeBitfield(peer.initial_);
                            }
                        }
                        co_await wire.writeControl(MessageId::interested);
                        peer.last_sent_ = Clock::now();
                        while (peer.alive_)
                        {
                            if (peer.upload_)
                            {
                                auto& upload = *peer.upload_;
                                if (auto id = upload.control())
                                {
                                    peer.state_.am_choking_ = *id == MessageId::choke;
                                    if (options_.peer_changed_)
                                        options_.peer_changed_(peer.slot_, &peer.state_);
                                    co_await wire.writeControl(*id);
                                    peer.last_sent_ = Clock::now();
                                    continue;
                                }
                                if (peer.preparing_ && peer.preparing_->ready())
                                {
                                    co_await *peer.preparing_;
                                    peer.preparing_.reset();
                                    if (upload.ready())
                                    {
                                        peer.state_.uploaded_ += co_await upload.write(wire);
                                        peer.last_sent_ = Clock::now();
                                        if (finishing_ || settling_)
                                            event_.cancel();
                                    }
                                }
                                if (peer.alive_ && !peer.preparing_ && upload.pending())
                                    peer.preparing_.emplace(prepare(peer));
                            }
                            if (!peer.alive_)
                                break;
                            constexpr std::size_t max_batch_frames = 64U;
                            if (!peer.pending_cancels_.empty())
                            {
                                peer.out_batch_.clear();
                                for (std::size_t n = 0U;
                                     n < max_batch_frames && !peer.pending_cancels_.empty(); ++n)
                                {
                                    const auto req = peer.pending_cancels_.front();
                                    peer.pending_cancels_.pop_front();
                                    const auto frame = encodeRequest(MessageId::cancel, req);
                                    peer.out_batch_.insert(peer.out_batch_.end(), frame.begin(),
                                                           frame.end());
                                }
                                co_await wire.writeRaw(peer.out_batch_);
                                peer.last_sent_ = Clock::now();
                                continue;
                            }
                            if (!peer.holepunch_out_.empty() && peer.wire_ &&
                                peer.wire_->remoteHolePunchId())
                            {
                                auto packet = std::move(peer.holepunch_out_.front());
                                peer.holepunch_out_.pop_front();
                                co_await wire.writeHolePunch(packet);
                                peer.last_sent_ = Clock::now();
                                continue;
                            }
                            if (exchange_ && !settling_ && !finishing_ &&
                                exchange_->next(peer.slot_) != Clock::time_point::max())
                            {
                                const auto packet = exchange_->take(peer.slot_, Clock::now());
                                if (!packet.empty())
                                {
                                    co_await wire.writePex(packet);
                                    peer.last_sent_ = Clock::now();
                                    continue;
                                }
                            }
                            if (auto index = takeHave(peer))
                            {
                                peer.out_batch_.clear();
                                const auto first = encodeHave(*index);
                                peer.out_batch_.insert(peer.out_batch_.end(), first.begin(),
                                                       first.end());
                                for (std::size_t n = 1U; n < max_batch_frames; ++n)
                                {
                                    const auto more = takeHave(peer);
                                    if (!more)
                                        break;
                                    const auto frame = encodeHave(*more);
                                    peer.out_batch_.insert(peer.out_batch_.end(), frame.begin(),
                                                           frame.end());
                                }
                                peer.sending_have_ = true;
                                co_await wire.writeRaw(peer.out_batch_);
                                peer.last_sent_ = Clock::now();
                                peer.sending_have_ = false;
                                if (finishing_ || settling_)
                                    event_.cancel();
                                continue;
                            }
                            if (!finishing_)
                            {
                                if (auto block = nextRequest(peer))
                                {
                                    peer.out_batch_.clear();
                                    const auto first = encodeRequest(MessageId::request, *block);
                                    peer.out_batch_.insert(peer.out_batch_.end(), first.begin(),
                                                           first.end());
                                    for (std::size_t n = 1U; n < max_batch_frames; ++n)
                                    {
                                        const auto more = nextRequest(peer);
                                        if (!more)
                                            break;
                                        const auto frame = encodeRequest(MessageId::request, *more);
                                        peer.out_batch_.insert(peer.out_batch_.end(), frame.begin(),
                                                               frame.end());
                                    }
                                    co_await wire.writeRaw(peer.out_batch_);
                                    peer.last_sent_ = Clock::now();
                                    continue;
                                }
                            }
                            if ((peer.preparing_ && peer.preparing_->ready()) ||
                                (peer.upload_ && peer.upload_->controlPending()))
                                continue;
                            const auto ka_interval = options_.keep_alive_interval_;
                            const auto ka_due = ka_interval.count() > 0
                                                    ? peer.last_sent_ + ka_interval
                                                    : Clock::time_point::max();
                            if (Clock::now() >= ka_due)
                            {
                                co_await wire.writeKeepAlive();
                                peer.last_sent_ = Clock::now();
                                continue;
                            }
                            if (!peer.pacing_)
                            {
                                const auto pex_due = exchange_ && !settling_ && !finishing_
                                                         ? exchange_->next(peer.slot_)
                                                         : Clock::time_point::max();
                                peer.wake_.expires_at(std::min(pex_due, ka_due));
                            }
                            peer.waiting_ = true;
                            // The last writer may have been busy sending a HAVE when
                            // the collector first observed a gap in the window.
                            if (probe_after_ != Clock::time_point::max() && live_ == capacity())
                                scheduleProbe();
                            co_await co::as_tuple(peer.wake_.async_wait(co::use_op));
                            peer.waiting_ = false;
                        }
                    }
                    catch (...)
                    {
                        drop(peer, true);
                    }
                }

                void control(Peer& peer, const MessageView& message)
                {
                    if (message.keepAlive())
                        return;
                    const auto count = file_.pieceCount();
                    auto& state = peer.state_;
                    const bool seed = state.seed_, choked = state.choked_;
                    switch (*message.id_)
                    {
                    case MessageId::extended:
                        if (peer.wire_->isDontHave(message.extension()))
                        {
                            const auto body = message.extension().body_;
                            if (body.size() == 4)
                            {
                                const auto idx = boost::endian::load_big_u32(
                                    reinterpret_cast<const unsigned char*>(body.data()));
                                if (idx < count)
                                {
                                    const auto byte_idx = idx / 8U;
                                    const auto mask = std::byte(0x80U >> (idx % 8U));
                                    if ((peer.bits_[byte_idx] & mask) != std::byte{})
                                    {
                                        peer.bits_[byte_idx] &= ~mask;
                                        if (peer.available_ > 0)
                                            --peer.available_;
                                        if (!piece_availability_.empty() &&
                                            idx < piece_availability_.size() &&
                                            piece_availability_[idx] > 0)
                                        {
                                            --piece_availability_[idx];
                                            flushAvailability();
                                        }
                                        state.seed_ = peer.available_ == count;
                                        if (options_.peer_changed_ && seed != state.seed_)
                                            options_.peer_changed_(peer.slot_, &peer.state_);
                                    }
                                }
                            }
                            return;
                        }
                        if (holepunch_ && peer.wire_->isHolePunch(message.extension()))
                        {
                            if (!settling_ && !finishing_)
                                handleHolePunch(peer, message.extension().body_);
                            return;
                        }
                        if (exchange_ && peer.wire_->isPex(message.extension()))
                        {
                            if (!settling_ && !finishing_)
                            {
                                auto delta = exchange_->receive(
                                    peer.slot_, message.extension().body_, Clock::now());
                                exchange_->withdraw(peer.slot_, delta.dropped_, candidates_,
                                                    cursor_);
                                TrackerReply reply{std::move(delta.added_), {}};
                                replenish(reply, peer.slot_);
                                if (canStartPeer())
                                    interruptProbe();
                                updateProbe();
                            }
                            return;
                        }
                        // A metadata-only peer need never express interest in file pieces.
                        if (!message.extension().id_)
                        {
                            if (exchange_ &&
                                exchange_->negotiate(peer.slot_, peer.wire_->remotePexId(),
                                                     peer.wire_->remotePort()))
                                wakeSenders();
                            if (peer.upload_)
                                peer.upload_->receive(message, *peer.wire_);
                            return;
                        }
                        if (!peer.wire_->remoteMetadataId() || settling_ || finishing_)
                            return;
                        [[fallthrough]];
                    case MessageId::interested:
                    case MessageId::hash_request:
                    case MessageId::request:
                        // A choked v2 connection can request proofs and must receive
                        // explicit rejections even before sending interested.
                        if (finishing_ && (message.id_ == MessageId::request ||
                                           message.id_ == MessageId::hash_request))
                            return;
                        if (!peer.upload_ && message.id_ == MessageId::request &&
                            !peer.wire_->isV2())
                            return;
                        if (uploads_ && !peer.upload_ && !settling_ && !finishing_)
                        {
                            auto& budget = *uploads_->budget_;
                            // Under socket buffer pressure, keep downloading normally and
                            // only defer opening new opportunistic upload slots for piece data.
                            if (budget.seedPressure() != SeedPressure::normal &&
                                (message.id_ == MessageId::request ||
                                 message.id_ == MessageId::interested))
                                return;
                            if (!budget.acquire(file_.piece_size_))
                            {
                                if (message.id_ == MessageId::hash_request ||
                                    message.id_ == MessageId::request)
                                    throw ProtocolError("Upload connection limit reached");
                                return;
                            }
                            peer.budget_ = &budget;
                            peer.reserved_ = file_.piece_size_;
                            peer.upload_.emplace(*uploads_);
                        }
                        [[fallthrough]];
                    case MessageId::not_interested:
                    case MessageId::cancel:
                        if (peer.upload_ && peer.upload_->receive(message, *peer.wire_))
                        {
                            peer.notify();
                            if (message.id_ == MessageId::interested && live_ == capacity() &&
                                probe_after_ != Clock::time_point::max() && !idleOutbound())
                                interruptProbe();
                            if (finishing_ || settling_)
                                event_.cancel();
                        }
                        return;
                    case MessageId::reject:
                        reject(peer, message.request());
                        return;
                    case MessageId::have_all:
                    {
                        for (std::size_t i = 0; i < peer.bits_.size(); ++i)
                        {
                            const auto used = std::min<std::size_t>(8, count - 8 * i);
                            const auto full = std::byte(0xffU << (8 - used));
                            const auto added = full & ~peer.bits_[i];
                            if (added != std::byte{})
                            {
                                for (std::size_t b = 0; b < used; ++b)
                                    if ((added & std::byte(0x80U >> b)) != std::byte{})
                                        incrementAvailability(i * 8 + b);
                            }
                            peer.bits_[i] = full;
                        }
                        flushAvailability();
                        peer.available_ = count;
                        peer.announced_ = true;
                        break;
                    }
                    case MessageId::have_none:
                        peer.announced_ = true;
                        break;
                    case MessageId::suggest_piece:
                    {
                        const auto idx = message.haveIndex();
                        if (idx >= count)
                            throw ProtocolError("Invalid suggested piece");
                        if (!verified_->has(idx) && peer.suggested_pieces_.size() < 16 &&
                            std::ranges::find(peer.suggested_pieces_, idx) ==
                                peer.suggested_pieces_.end())
                            peer.suggested_pieces_.push_back(idx);
                        return;
                    }
                    case MessageId::allowed_fast:
                    {
                        const auto idx = message.haveIndex();
                        if (idx >= count)
                            throw ProtocolError("Invalid allowed_fast piece");
                        if (peer.allowed_fast_.size() < 32 &&
                            std::ranges::find(peer.allowed_fast_, idx) == peer.allowed_fast_.end())
                            peer.allowed_fast_.push_back(idx);
                        return;
                    }
                    case MessageId::bitfield:
                    {
                        if (message.payload_.size() != peer.bits_.size() ||
                            (count % 8 && (std::to_integer<unsigned>(message.payload_.back()) &
                                           (0xffU >> (count % 8)))))
                            throw ProtocolError("Invalid peer bitfield");
                        // aria2c may send a cumulative bitfield instead of individual
                        // HAVEs. Never revoke an outstanding request's source.
                        bool covered = !peer.announced_ && !peer.initial_.empty();
                        for (std::size_t i = 0; i < peer.bits_.size(); ++i)
                        {
                            const auto bits = message.payload_[i];
                            const auto old = peer.bits_[i];
                            if ((bits & old) != old)
                                throw ProtocolError("Peer withdrew an advertised piece");
                            const auto added = bits ^ old;
                            if (added != std::byte{})
                            {
                                peer.available_ += std::popcount(std::to_integer<unsigned>(added));
                                if (!piece_availability_.empty())
                                    for (std::size_t b = 0; b < 8 && i * 8 + b < count; ++b)
                                        if ((added & std::byte(0x80U >> b)) != std::byte{})
                                            incrementAvailability(i * 8 + b);
                            }
                            peer.bits_[i] = bits;
                            if (covered)
                            {
                                const auto used = std::min<std::size_t>(8, count - 8 * i);
                                const auto full = std::byte(0xffU << (8 - used));
                                covered = (bits | peer.initial_[i]) == full;
                            }
                        }
                        if (covered)
                        {
                            const auto tail = std::byte(0x80U >> ((count - 1) % 8));
                            peer.complement_ =
                                (count - peer.available_) * std::uint64_t(file_.piece_size_);
                            if ((peer.bits_.back() & tail) == std::byte{})
                                peer.complement_ -=
                                    count * std::uint64_t(file_.piece_size_) - file_.length_;
                        }
                        flushAvailability();
                        peer.announced_ = true;
                        break;
                    }
                    case MessageId::have:
                    {
                        auto index = message.haveIndex();
                        if (index >= count)
                            throw ProtocolError("Invalid peer piece");
                        const auto mask = std::byte(0x80U >> (index % 8));
                        if ((peer.bits_[index / 8] & mask) == std::byte{})
                        {
                            ++peer.available_;
                            incrementAvailability(index);
                            flushAvailability();
                        }
                        peer.bits_[index / 8] |= mask;
                        peer.announced_ = true;
                        break;
                    }
                    case MessageId::choke:
                    case MessageId::unchoke:
                        peer.choked_ = message.id_ == MessageId::choke;
                        if (peer.choked_)
                        {
                            if (!peer.wire_->isV2())
                                abandon(peer);
                            else if (peer.request_)
                            {
                                // BEP 52: a choke does not settle requests already on the wire.
                                releaseBlock(peer, *peer.request_);
                                peer.request_.reset();
                                if (std::exchange(peer.pacing_, false))
                                    peer.wake_.cancel();
                            }
                        }
                        break;
                    default:
                        return;
                    }
                    state.seed_ = peer.available_ == count;
                    if (settling_ && state.seed_)
                        event_.cancel();
                    state.choked_ = peer.choked_;
                    if (options_.peer_changed_ && (seed != state.seed_ || choked != state.choked_))
                        options_.peer_changed_(peer.slot_, &state);
                    scheduler_.enable(peer.slot_, peer.announced_ && !peer.choked_);
                    if (!slot_.pending())
                        updateProbe();
                    wakeSenders();
                }

                auto receive(Peer& peer, Endpoint endpoint, V2Mode mode, Handshake remote = {},
                             std::string i2p_host = {}) -> co::promise<void>
                {
                    const boost::scope::scope_exit leave([&] { wakeRefill(peer); });
                    const bool outbound = !peer.wire_;
                    const bool is_i2p = !i2p_host.empty();
                    try
                    {
                        peer.endpoint_ = endpoint;
                        Endpoint local;
                        if (outbound)
                        {
                            net::AnyStream stream;
                            if (is_i2p)
                            {
                                if (!options_.sam_)
                                    throw ProtocolError("Missing SAM client for I2P peer");
                                stream = co_await options_.sam_->asyncConnectStream(i2p_host);
                                if (!peer.alive_)
                                    co_return;
                            }
                            else
                            {
                                const bool want_local = exchange_ && exchange_->port();
                                auto conn = co_await connectBtPeerStream(
                                    peer.socket_, endpoint, options_.tracker_tls_.network_.get(),
                                    connect_seq_++, options_.utp_, &peer.utp_cancel_, peer.alive_,
                                    want_local);
                                if (!peer.alive_)
                                    co_return;
                                if (want_local)
                                    local = conn.local_endpoint_;
                                stream = std::move(conn.stream_);
                            }
                            if (options_.crypto_.enabled())
                            {
                                stream = co_await initiateMseHandshake(
                                    std::move(stream), file_.info_hash_, options_.crypto_);
                                if (!peer.alive_)
                                    co_return;
                            }
                            peer.wire_ = std::make_unique<PeerWire>(std::move(stream));
                        }
                        else
                            peer.state_.incoming_ = true;
                        auto& wire = *peer.wire_;
                        if (file_.pureV2() || (uploads_ && uploads_->alias_))
                        {
                            const auto id = file_.identity();

                            if (outbound)
                                remote = co_await wire.initiateV2(id, options_.peer_id_, mode);
                            else
                                co_await wire.acceptV2(id, options_.peer_id_, remote,
                                                       id.v1_.has_value());
                        }
                        else
                        {
                            wire.enableFastHandshake(options_.enable_fast_ext_);
                            co_await wire.writeHandshake(file_.info_hash_, options_.peer_id_);
                            if (outbound)
                            {
                                remote = co_await wire.readHandshake();
                                validateHandshake(remote, file_.info_hash_, options_.peer_id_);
                            }
                        }
                        peer.handshaken_ = true;
                        if (wire.extensionsNegotiated())
                        {
                            const auto size = uploads_ ? file_.info_size_ : 0U;
                            const auto pex_port = (exchange_ && !options_.anonymous_mode_)
                                                      ? exchange_->port()
                                                      : std::uint16_t{};
                            const auto agent = options_.anonymous_mode_
                                                   ? std::string_view{}
                                                   : std::string_view(options_.peer_agent_);
                            const auto hp_id =
                                holepunch_ ? HolePunchState::local_id : std::uint8_t{};
                            const auto dh_id =
                                options_.enable_donthave_ ? std::uint8_t{4} : std::uint8_t{};
                            const auto peer_addr = peer.endpoint_.address();
                            const auto* your_ip =
                                (options_.anonymous_mode_ || is_i2p || peer_addr.is_loopback())
                                    ? nullptr
                                    : &peer_addr;
                            co_await wire.startExtensions(
                                size ? 1 : 0, size, exchange_ ? PeerExchange::local_id : 0,
                                pex_port, agent, hp_id, your_ip, dh_id,
                                uploads_ ? static_cast<std::uint16_t>(UploadQueue::capacity)
                                         : std::uint16_t{0});
                            if (const auto& obs = wire.yourIp(); obs && !obs->is_unspecified())
                            {
                                if (obs->is_v6())
                                    observed_external_v6_ = *obs;
                                else
                                    observed_external_v4_ = *obs;
                            }
                        }
                        if (!peer.alive_)
                            co_return;
                        if (exchange_ && !is_i2p)
                        {
                            exchange_->connected(peer.slot_, endpoint, remote.peer_id_, !outbound,
                                                 local);
                            if (outbound)
                                wakeSenders();
                        }
                        if (options_.peer_changed_)
                        {
                            peer.state_.id_ = remote.peer_id_;
                            peer.state_.address_ =
                                is_i2p ? i2p_host : endpoint.address().to_string();
                            peer.state_.port_ = is_i2p ? std::uint16_t{} : endpoint.port();
                            options_.peer_changed_(peer.slot_, &peer.state_);
                        }
                        peer.writer_.emplace(send(peer));
                        std::optional<std::uint32_t> pinned_piece;
                        const PeerWire::DirectPieceResolver direct_resolve =
                            [&](std::uint32_t p_idx, std::uint32_t off,
                                std::uint32_t len) -> std::span<std::byte>
                        {
                            const bool allow_eg =
                                options_.enable_endgame_ && !peer.endgame_sent_.empty();
                            const auto* unsent =
                                wire.isV2() && peer.request_ ? &*peer.request_ : nullptr;
                            auto span = pieces_.reserveDirectTarget(peer.slot_, p_idx, off, len,
                                                                    unsent, allow_eg);
                            if (!span.empty())
                                pinned_piece = p_idx;
                            return span;
                        };
                        while (peer.alive_)
                        {
                            pinned_piece.reset();
                            PeerWire::DirectPieceResult res;
                            {
                                const boost::scope::scope_exit unpin(
                                    [&]
                                    {
                                        if (pinned_piece)
                                        {
                                            pieces_.releaseDirectTarget(*pinned_piece);
                                            pinned_piece.reset();
                                        }
                                    });
                                res = co_await wire.readMessageDirect(direct_resolve);
                            }
                            const auto& message = res.message_;
                            if (!peer.alive_)
                                break;
                            if (message.id_ != MessageId::piece)
                            {
                                control(peer, message);
                                continue;
                            }
                            std::uint8_t prev_owner = 255;
                            const bool allow_eg =
                                options_.enable_endgame_ && !peer.endgame_sent_.empty();
                            const auto* pp =
                                reinterpret_cast<const unsigned char*>(message.payload_.data());
                            const auto rec_piece = boost::endian::load_big_u32(pp);
                            const auto rec_offset = boost::endian::load_big_u32(pp + 4);
                            const auto bytes =
                                res.direct_
                                    ? pieces_.completeDirectTarget(peer.slot_, rec_piece,
                                                                   rec_offset, res.direct_len_,
                                                                   peer.tag_, &prev_owner)
                                    : pieces_.accept(peer.slot_, message,
                                                     wire.isV2() && peer.request_ ? &*peer.request_
                                                                                  : nullptr,
                                                     peer.tag_, allow_eg, &prev_owner);
                            if (!bytes)
                            {
                                if (wire.isV2())
                                    throw ProtocolError("Unexpected v2 piece");
                                continue;
                            }
                            const BlockRequest received_req{rec_piece, rec_offset,
                                                            static_cast<std::uint32_t>(bytes)};
                            if (prev_owner == peer.slot_)
                            {
                                slot_.release(1);
                                --peer.pending_;
                            }
                            else if (prev_owner < peers_.size() && peers_[prev_owner] &&
                                     peers_[prev_owner]->alive_)
                            {
                                auto& old_p = *peers_[prev_owner];
                                if (old_p.pending_)
                                {
                                    --old_p.pending_;
                                    slot_.release(1);
                                }
                                if (old_p.pending_cancels_.size() < UploadQueue::capacity)
                                    old_p.pending_cancels_.push_back(received_req);
                                old_p.notify();
                            }
                            // Clear matching endgame duplicate entries and send CANCEL to losers.
                            if (endgame_active_ > 0U)
                            {
                                for (auto& p : peers_)
                                {
                                    if (!p || p->endgame_sent_.empty())
                                        continue;
                                    auto it = std::ranges::find(p->endgame_sent_, received_req);
                                    if (it == p->endgame_sent_.end())
                                        continue;
                                    p->endgame_sent_.erase(it);
                                    if (p->endgame_sent_.empty() && endgame_active_ > 0U)
                                        --endgame_active_;
                                    if (p->endgame_pending_)
                                    {
                                        --p->endgame_pending_;
                                        slot_.release(1);
                                    }
                                    if (p.get() != &peer && p->alive_ &&
                                        p->pending_cancels_.size() < UploadQueue::capacity)
                                    {
                                        p->pending_cancels_.push_back(received_req);
                                        p->notify();
                                    }
                                }
                            }
                            peer.rejected_ = peer.choked_rejections_ = 0;
                            peer.state_.received_ += bytes;
                            peer.recent_received_ += bytes;
                            result_.received_ += bytes;
                            progress();
                            ++result_.blocks_by_slot_[peer.slot_];
                            last_data_ = peer.progress_ = peer.last_piece_at_ = Clock::now();
                            peer.snubbed_ = false;
                            scheduler_.delivered(peer.slot_, last_data_);
                            if (peer.pending_ + peer.endgame_pending_ <= quota(peer) / 2)
                                wakeSenders();
                            if (waiting_ && options_.rarest_first_)
                                pieces_.promoteReady();
                            if (waiting_ && !pieces_.front().empty())
                            {
                                waiting_ = false;
                                event_.cancel();
                            }
                            else if (!peer.pending_ && !peer.endgame_pending_ && !slot_.pending())
                                updateProbe();
                        }
                    }
                    catch (const boost::system::system_error& ex)
                    {
                        const bool should_punch = outbound && !peer.handshaken_ &&
                                                  ex.code() != asio::error::operation_aborted &&
                                                  holepunch_ && !settling_ && !finishing_;
                        drop(peer, true);
                        if (should_punch)
                            maybeRequestHolePunch(endpoint);
                    }
                    catch (...)
                    {
                        drop(peer, true);
                    }
                }

                void startPeers()
                {
                    for (std::size_t i = 0; i < capacity(); ++i)
                    {
                        if (incoming_.empty() && cursor_ == candidates_.size())
                            break;
                        auto& p = peers_[i];
                        if (p && !p->settled())
                            continue;
                        if (incoming_.empty())
                        {
                            while (
                                cursor_ < candidates_.size() &&
                                candidates_[cursor_].i2p_host_.empty() &&
                                ((options_.enable_smart_ban_ &&
                                  smart_ban_.isBanned(candidates_[cursor_].endpoint_.address())) ||
                                 (options_.ip_filter_ &&
                                  options_.ip_filter_->isBlocked(
                                      candidates_[cursor_].endpoint_.address()))))
                                ++cursor_;
                            if (cursor_ == candidates_.size())
                                break;
                        }
                        else
                        {
                            while (!incoming_.empty() &&
                                   ((options_.enable_smart_ban_ &&
                                     smart_ban_.isBanned(incoming_.front().endpoint_.address())) ||
                                    (options_.ip_filter_ &&
                                     options_.ip_filter_->isBlocked(
                                         incoming_.front().endpoint_.address()))))
                                incoming_.pop_front();
                            if (incoming_.empty() && cursor_ == candidates_.size())
                                break;
                        }
                        p = std::make_unique<Peer>(static_cast<std::uint8_t>(i),
                                                   file_.pieceCount());
                        p->tag_ = next_peer_tag_++;
                        slot_.openPeer();
                        ++live_;
                        if (incoming_.empty())
                        {
                            const auto candidate = candidates_[cursor_++];
                            if (candidate.i2p_host_.empty())
                            {
                                rememberPeerTag(p->tag_, candidate.endpoint_.address());
                                if (exchange_)
                                    exchange_->endorse(candidate.endpoint_, std::nullopt);
                            }
                            p->reader_.emplace(receive(*p, candidate.endpoint_, candidate.mode_, {},
                                                       candidate.i2p_host_));
                        }
                        else
                        {
                            auto incoming = std::move(incoming_.front());
                            incoming_.pop_front();
                            rememberPeerTag(p->tag_, incoming.endpoint_.address());
                            p->wire_ = std::move(incoming.wire_);
                            p->reader_.emplace(
                                receive(*p, incoming.endpoint_, V2Mode::direct, incoming.hello_));
                        }
                    }
                }

                auto startBatch() -> co::promise<void>
                {
                    co_await drain();
                    check();
                    if (stale_)
                        co_return;
                    if (!canStartPeer() && (!mirrors_.available() ||
                                            (tracker_ && tracker_->nextUntried() <= Clock::now())))
                    {
                        // Discovery takes over pending updates without waiting for the other
                        // identity.
                        co_await endRefresh(false);
                        check();
                        if (cursor_ == candidates_.size() && incoming_.empty())
                            co_await discover(/*resumeRound=*/true);
                        check();
                        startRefresh();
                    }
                    check();
                    if (!canStartPeer() && mirrors_.available())
                        co_return;
                    mirrors_.close();
                    last_data_ = Clock::now();
                    startPeers();
                }

                // The other downloader may still be advancing its eight-piece window.
                // Before the final write, let existing reciprocal peers request their
                // remaining ranges. The byte goal only bounds this wait, never progress.
                auto settleExchange() -> co::promise<void>
                {
                    settling_ = true;
                    const auto deadline = Clock::now() + std::min(options_.peer_timeout_,
                                                                  std::chrono::milliseconds(1000));
                    while (Clock::now() < deadline &&
                           std::ranges::any_of(peers_,
                                               [](const auto& p)
                                               {
                                                   if (!p || !p->alive_ || !p->upload_)
                                                       return false;
                                                   const auto& state = p->state_;
                                                   return !state.am_choking_ && state.received_ &&
                                                          !state.seed_ &&
                                                          state.uploaded_ < p->complement_;
                                               }))
                        co_await waitUntil(deadline);
                    settling_ = false;
                }

                // Finish only work already accepted before the last verified write.
                // An unresponsive peer cannot hold up sync or turn zero seed time into seeding.
                auto finishFrames() -> co::promise<void>
                {
                    finishing_ = true;
                    const auto deadline = Clock::now() + std::min(options_.peer_timeout_,
                                                                  std::chrono::milliseconds(1000));
                    while (Clock::now() < deadline &&
                           std::ranges::any_of(peers_,
                                               [](const auto& p)
                                               {
                                                   return p && p->alive_ &&
                                                          ((p->upload_ && p->upload_->pending()) ||
                                                           p->sending_have_ ||
                                                           p->next_have_ < p->end_have_);
                                               }))
                        co_await waitUntil(deadline);
                    finishing_ = false;
                }

                auto commitPiece(std::uint32_t index, std::span<std::byte> bytes, bool& opened)
                    -> co::promise<void>
                {
                    if (!opened)
                    {
                        co_await disk_->openOrCreate(file_.length_, true);
                        opened = true;
                        check();
                    }
                    co_await disk_->writeAt(std::uint64_t(index) * file_.piece_size_, bytes);
                    check();
                    verified_->mark(index);
                    if (verified_->has(index))
                        queueHave(index);
                    result_.written_ = verified_->completedBytes();
                    if (options_.piece_written_)
                        options_.piece_written_(index);
                    progress();
                }

                // Pure WebSeeds use a separate coalescing buffer. Fit at least
                // one whole piece, but avoid a large GET just because the budget allows it.
                auto webCapacity() const -> std::uint64_t
                {
                    return std::min({file_.length_, slot_.limits().piece_bytes_,
                                     std::max<std::uint64_t>(file_.piece_size_, 256 * 1024)});
                }

                // Read at most one member per call. The caller can commit complete
                // pieces before the next member stalls, even in a coalesced batch.
                auto readWeb(std::uint64_t offset, std::span<std::byte> out)
                    -> co::promise<std::size_t>
                {
                    check();
                    const auto global_offset = offset;
                    std::string_view name = options_.web_name_;
                    auto length = file_.targetLength();
                    if (!options_.web_paths_.empty() && !mirrors_.isBep17())
                    {
                        const auto& layout = options_.upload_->source_.layout();
                        const auto k = layout.locate(offset);
                        if (const auto pad = layout.readPadding(k, offset, out))
                            co_return pad;
                        name = options_.web_paths_[k];
                        const auto begin = layout.begin(k);
                        offset -= begin;
                        length = layout.end(k) - begin;
                    }
                    if (offset >= length)
                        throw ProtocolError("WebSeed offset outside file");
                    out = out.first(std::min<std::uint64_t>(out.size(), length - offset));
                    while (true)
                    {
                        const auto count =
                            std::min<std::size_t>(out.size(), limited() ? block_size : 256 * 1024);
                        if (const auto wait = reserveDownload(count); wait.count() > 0)
                        {
                            co_await waitUntil(Clock::now() + wait);
                            continue;
                        }
                        slot_.request();
                        const boost::scope::scope_exit release([&] { slot_.release(1); });
                        result_.peak_requests_ = std::max(result_.peak_requests_, 1U);
                        const auto error = co_await co::as_tuple(
                            mirrors_.isBep17()
                                ? mirrors_.current().readBep17(
                                      mirrors_.infoHash(), mirrors_.pieceSize(), global_offset,
                                      out.first(count), options_.peer_timeout_)
                                : mirrors_.current().read(name, length, offset, out.first(count),
                                                          options_.peer_timeout_));
                        check();
                        if (error)
                        {
                            // Only a completed HTTP operation can retire a mirror.
                            // Never credit or expose a partial response.
                            if (mirrors_.advance())
                                continue;
                            if (web_only_)
                                std::rethrow_exception(error);
                            co_return 0; // Let discovery continue with the reclaimed gap.
                        }
                        result_.received_ += count;
                        progress();
                        co_return count;
                    }
                }

                // No peer owns a block while the collector fills the front piece.
                // Discovery keeps running, but new peers start only at a piece boundary.
                auto fillMissingBlocks() -> co::promise<bool>
                {
                    slot_.openPeer();
                    web_reading_ = true;
                    const boost::scope::scope_exit release(
                        [&]
                        {
                            web_reading_ = false;
                            slot_.closePeer();
                        });
                    const auto start = std::uint64_t(pieces_.index()) * file_.piece_size_;
                    while (pieces_.front().empty())
                    {
                        auto gap = pieces_.nextGap();
                        for (std::size_t done = 0; done < gap.bytes_.size();)
                        {
                            const auto count = co_await readWeb(start + gap.offset_ + done,
                                                                gap.bytes_.subspan(done));
                            if (!count)
                                co_return false;
                            done += count;
                        }
                        pieces_.completeGap(gap);
                    }
                    co_return true;
                }

                auto collectWeb(std::size_t capacity, bool& opened) -> co::promise<void>
                {
                    auto storage = std::make_unique_for_overwrite<std::byte[]>(capacity);
                    const std::span buffer(storage.get(), capacity);
                    slot_.openPeer();
                    const boost::scope::scope_exit release([&] { slot_.closePeer(); });
                    const auto size = file_.piece_size_;
                    const auto count = verified_->count();
                    const auto needed = [&](std::uint32_t i)
                    {
                        return !verified_->completed(i) &&
                               (!file_.selection_ || file_.selection_->wanted_[i]);
                    };
                    for (std::uint32_t i = 0; i < count;)
                    {
                        if (!needed(i))
                        {
                            ++i;
                            continue;
                        }
                        const auto start = std::uint64_t(i) * size;
                        // A paced request may exhaust all available credit. Commit a
                        // complete piece before waiting for another block's tokens.
                        const auto batch =
                            limited() ? std::min<std::size_t>(block_size, capacity) : capacity;
                        auto end = i + 1;
                        while (end < count && needed(end) &&
                               std::min(file_.length_, std::uint64_t(end + 1) * size) - start <=
                                   batch)
                            ++end;
                        const auto limit = std::min(file_.length_, std::uint64_t(end) * size);
                        auto next = start;

                        // Preserve good neighbours in the same GET while repairing only
                        // the corrupt piece. No bytes become visible before verification.
                        for (; i < end; ++i)
                        {
                            const auto offset = std::uint64_t(i) * size;
                            auto piece = buffer.subspan(
                                offset - start, std::min<std::uint64_t>(size, limit - offset));
                            if (file_.pureV2())
                            {
                                // A GET stops at the real file end. Skip the gap before
                                // the next member without losing buffered neighbours.
                                next = std::max(next, offset);
                                piece = piece.first(file_.v2_->piece(i).size_);
                            }
                            while (next < offset + piece.size())
                                next += co_await readWeb(
                                    next, buffer.subspan(next - start, limit - next));
                            for (unsigned attempt = 0; !(co_await matches(i, piece)); ++attempt)
                            {
                                if (attempt >= SingleFileDownload::max_retries)
                                    throw ProtocolError("Piece verification retry limit reached");
                                ++result_.retries_;
                                mirrors_.retryPiece();
                                for (std::size_t done = 0; done < piece.size();)
                                    done += co_await readWeb(offset + done, piece.subspan(done));
                            }
                            co_await commitPiece(i, piece, opened);
                        }
                    }
                }

                auto collect(bool& opened) -> co::promise<void>
                {
                    std::uint32_t attempt = 0;
                    bool fromWeb = false;
                    while (!stale_ && result_.written_ < file_.targetLength())
                    {
                        check();
                        if (options_.rarest_first_)
                            pieces_.promoteReady();
                        const auto bytes = pieces_.front();
                        if (!bytes.empty())
                        {
                            const auto index = pieces_.index();
                            if (!(co_await matches(index, bytes)))
                            {
                                if (!fromWeb && options_.enable_smart_ban_)
                                {
                                    const auto tags = pieces_.frontContributors();
                                    std::vector<boost::asio::ip::address> ips;
                                    ips.reserve(tags.size());
                                    for (const auto tag : tags)
                                    {
                                        if (const auto found = peer_tag_ips_.find(tag);
                                            found != peer_tag_ips_.end())
                                            ips.push_back(found->second);
                                        else
                                            ips.emplace_back();
                                    }
                                    smart_ban_.recordFailedPiece(index, bytes, block_size, ips);
                                }
                                if (attempt++ >= SingleFileDownload::max_retries)
                                    throw ProtocolError("Piece verification retry limit reached");
                                ++result_.retries_;
                                if (fromWeb)
                                    mirrors_.retryPiece();
                                if (mirrors_.available())
                                {
                                    // A failed hash cannot identify a bad contributing block.
                                    // Quiesce writers before replacing the entire piece.
                                    co_await drain();
                                    check();
                                    if (stale_)
                                        break;
                                }
                                pieces_.retry();
                                fromWeb = mirrors_.available() && co_await fillMissingBlocks();
                            }
                            else
                            {
                                if (options_.enable_smart_ban_)
                                {
                                    for (const auto& bad_ip :
                                         smart_ban_.recordGoodPiece(index, bytes, block_size))
                                    {
                                        for (auto& p : peers_)
                                            if (p && p->alive_ && p->endpoint_.address() == bad_ip)
                                                drop(*p, true);
                                    }
                                }
                                if (uploads_ && !file_.partial() &&
                                    verified_->bytes() + file_.slotLength(index) == file_.length_)
                                {
                                    co_await settleExchange();
                                    if (stale_)
                                        break;
                                }
                                co_await commitPiece(index, bytes, opened);
                                fromWeb = false;
                                pieces_.advance();
                                attempt = 0;
                            }
                            last_data_ = Clock::now();
                            wakeSenders();
                            continue;
                        }
                        if (!live_)
                        {
                            co_await startBatch();
                            if (!stale_ && !live_ && !canStartPeer() && mirrors_.available())
                                fromWeb = co_await fillMissingBlocks();
                            continue;
                        }
                        if (canStartPeer())
                            startPeers();
                        const auto now = Clock::now();
                        if (choke_scheduler_ &&
                            (last_rechoke_ == Clock::time_point{} ||
                             now - last_rechoke_ >= ChokeScheduler::kRechokeInterval))
                        {
                            last_rechoke_ = now;
                            std::vector<ChokeScheduler::PeerMetrics> metrics;
                            metrics.reserve(peers_.size());
                            for (auto& p : peers_)
                            {
                                if (!p || !p->alive_ || !p->upload_)
                                    continue;
                                p->snubbed_ =
                                    (now - p->last_piece_at_ >= ChokeScheduler::kSnubTimeout);
                                metrics.push_back({.slot_ = p->slot_,
                                                   .interested_ = p->upload_->interested(),
                                                   .snubbed_ = p->snubbed_,
                                                   .recent_bytes_ = p->recent_received_});
                                p->recent_received_ = 0;
                            }
                            const auto unchoked = choke_scheduler_->evaluate(metrics, now);
                            for (auto& p : peers_)
                            {
                                if (!p || !p->alive_ || !p->upload_)
                                    continue;
                                const bool allow =
                                    std::ranges::find(unchoked, p->slot_) != unchoked.end();
                                const bool before = p->upload_->controlPending();
                                p->upload_->setAllowUnchoke(allow);
                                if (!before && p->upload_->controlPending())
                                    p->notify();
                            }
                        }
                        // Only time out owners of outstanding work or incomplete handshakes.
                        // Other peers may simply be waiting for those blocks to be reclaimed.
                        auto deadline = Clock::time_point::max();
                        bool dropped = false, pacing = false;
                        for (auto& p : peers_)
                        {
                            if (!p || !p->alive_ || (!p->pending_ && p->announced_ && !p->choked_))
                                continue;
                            if (p->pacing_ && p->pending_ == 1)
                            {
                                pacing = true;
                                continue;
                            }
                            const auto due = p->progress_ + options_.peer_timeout_;
                            if (now >= due)
                            {
                                drop(*p, true);
                                dropped = true;
                            }
                            else
                                deadline = std::min(deadline, due);
                        }
                        if (dropped)
                        {
                            last_data_ = now;
                            continue;
                        }
                        // No pending work anywhere: the available pieces may not cover the file.
                        if (!pacing && deadline == Clock::time_point::max())
                        {
                            updateProbe();
                            deadline = last_data_ + options_.peer_timeout_;
                            if (live_ == capacity() && cursor_ < candidates_.size() &&
                                probe_after_ != Clock::time_point::max())
                            {
                                if (auto* peer = idleOutbound())
                                {
                                    if (now >= probe_after_)
                                    {
                                        // Rotate one slot only. startPeers waits for the old
                                        // reader and writer to settle before reusing it.
                                        probe_after_ = Clock::time_point::max();
                                        drop(*peer, false);
                                        continue;
                                    }
                                    deadline = std::min(deadline, probe_after_);
                                }
                            }
                            if (now >= deadline)
                            {
                                for (auto& p : peers_)
                                    if (p)
                                        drop(*p, true);
                                continue;
                            }
                        }
                        if (choke_scheduler_)
                            deadline = std::min(deadline,
                                                last_rechoke_ + ChokeScheduler::kRechokeInterval);
                        co_await waitUntil(deadline);
                    }
                    if (uploads_ && !stale_)
                        co_await finishFrames();
                }

                std::vector<std::uint16_t> piece_availability_;
                std::optional<ChokeScheduler> choke_scheduler_;
                Clock::time_point last_rechoke_{};
                std::unique_ptr<PeerExchange> exchange_;
                std::unique_ptr<HolePunchState> holepunch_;

                void queueHolePunch(Peer& target, std::string packet)
                {
                    if (!target.alive_ || !target.handshaken_ || !target.wire_ ||
                        !target.wire_->remoteHolePunchId() ||
                        target.holepunch_out_.size() >= HolePunchState::max_outbound_queue)
                        return;
                    target.holepunch_out_.push_back(std::move(packet));
                    target.notify();
                }

                void maybeRequestHolePunch(const Endpoint& target)
                {
                    if (!holepunch_)
                        return;
                    const auto now = Clock::now();
                    if (!holepunch_->canRequestRendezvous(target, now))
                        return;
                    for (auto& relay : peers_)
                    {
                        if (!relay || !relay->alive_ || !relay->handshaken_ || !relay->wire_ ||
                            !relay->wire_->remoteHolePunchId())
                            continue;
                        holepunch_->recordRendezvous(target, now);
                        queueHolePunch(*relay,
                                       encodeHolePunch({HolePunchMsgType::rendezvous, target, 0U}));
                        return;
                    }
                }

                void handleHolePunch(Peer& sender, std::span<const std::byte> body)
                {
                    const auto msg = decodeHolePunch(body);
                    const auto now = Clock::now();
                    switch (msg.type_)
                    {
                    case HolePunchMsgType::rendezvous:
                    {
                        if (!holepunch_->allowRelay(sender.slot_, now))
                            return;
                        Peer* target = nullptr;
                        for (auto& p : peers_)
                        {
                            if (p && p->alive_ && p->handshaken_ && p->endpoint_ == msg.endpoint_)
                            {
                                target = p.get();
                                break;
                            }
                        }
                        const bool supports =
                            target && target->wire_ && target->wire_->remoteHolePunchId() != 0U;
                        const auto decision = HolePunchState::decideRelay(
                            sender.endpoint_, msg.endpoint_, target != nullptr, supports);
                        if (decision.relay_)
                        {
                            queueHolePunch(*target, encodeHolePunch({HolePunchMsgType::connect,
                                                                     sender.endpoint_, 0U}));
                            queueHolePunch(sender, encodeHolePunch({HolePunchMsgType::connect,
                                                                    msg.endpoint_, 0U}));
                        }
                        else
                        {
                            queueHolePunch(
                                sender,
                                encodeHolePunch({HolePunchMsgType::error, msg.endpoint_,
                                                 static_cast<std::uint32_t>(decision.error_)}));
                        }
                        return;
                    }
                    case HolePunchMsgType::connect:
                    {
                        holepunch_->clearTarget(msg.endpoint_);
                        for (auto& p : peers_)
                            if (p && p->alive_ && p->endpoint_ == msg.endpoint_)
                                return;
                        auto it =
                            std::ranges::find(candidates_, msg.endpoint_, &Candidate::endpoint_);
                        if (it != candidates_.end())
                        {
                            const auto idx = static_cast<std::size_t>(it - candidates_.begin());
                            if (idx < cursor_)
                            {
                                candidates_[idx] = candidates_[--cursor_];
                                candidates_[cursor_] = {.endpoint_ = msg.endpoint_,
                                                        .mode_ = V2Mode::direct};
                            }
                            else if (idx > cursor_)
                            {
                                std::swap(candidates_[cursor_], candidates_[idx]);
                            }
                        }
                        else if (candidates_.size() < PeerExchange::capacity)
                        {
                            candidates_.insert(
                                candidates_.begin() + static_cast<std::ptrdiff_t>(cursor_),
                                {.endpoint_ = msg.endpoint_, .mode_ = V2Mode::direct});
                        }
                        if (canStartPeer())
                            interruptProbe();
                        updateProbe();
                        event_.cancel();
                        return;
                    }
                    case HolePunchMsgType::error:
                        holepunch_->clearTarget(msg.endpoint_);
                        return;
                    }
                }
                std::optional<boost::asio::ip::address> observed_external_v4_;
                std::optional<boost::asio::ip::address> observed_external_v6_;

                auto priorityLocalIp(bool want_v6) const noexcept -> boost::asio::ip::address
                {
                    if (const auto* net = options_.tracker_tls_.network_.get())
                    {
                        if (!net->external_ip_.empty())
                        {
                            boost::system::error_code ec;
                            const auto parsed =
                                boost::asio::ip::make_address(net->external_ip_, ec);
                            if (!ec && parsed.is_v6() == want_v6)
                                return parsed;
                        }
                        if (const auto* addr = net->bindAddress(want_v6, 0))
                            return *addr;
                    }
                    if (want_v6 && observed_external_v6_)
                        return *observed_external_v6_;
                    if (!want_v6 && observed_external_v4_)
                        return *observed_external_v4_;
                    return want_v6 ? boost::asio::ip::address(boost::asio::ip::address_v6::any())
                                   : boost::asio::ip::address(boost::asio::ip::address_v4::any());
                }

                void rememberPeerTag(std::uint64_t tag, const boost::asio::ip::address& ip)
                {
                    if (peer_tag_ips_.size() >= 512U)
                        peer_tag_ips_.erase(peer_tag_ips_.begin());
                    peer_tag_ips_[tag] = ip;
                }

                SmartBan smart_ban_;
                std::uint64_t next_peer_tag_{1};
                std::map<std::uint64_t, boost::asio::ip::address> peer_tag_ips_;
                std::unique_ptr<SeedSwarm> uploads_;
                std::deque<Incoming> incoming_;
                std::exception_ptr stale_, listener_error_;
                bool attached_{}, settling_{}, finishing_{};
                core::BlockingPool& pool_;
                const V1Payload& file_;
                const SwarmOptions& options_;
                Disk& disk_;
                BudgetSlot slot_;
                core::TokenBucket task_rate_;
                std::shared_ptr<VerifiedPieces> verified_;
                PieceWindow pieces_;
                G2Scheduler scheduler_;
                std::unique_ptr<ContentTrackers> tracker_;
                WebSeedMirrors mirrors_;
                bool web_only_{}, web_reading_{};
                Clock::time_point probe_after_{Clock::time_point::max()};
                asio::steady_timer refresh_timer_{co::this_thread::get_executor()};
                std::optional<co::promise<void>> refresh_, dht_;
                LpdSession* lpd_{};
                bool first_lookup_{};
                bool refreshing_{};
                asio::steady_timer event_{co::this_thread::get_executor()};
                std::vector<std::unique_ptr<Peer>> peers_;
                std::vector<Candidate> candidates_, previous_batch_;
                std::size_t cursor_{}, live_{}, connect_seq_{}, endgame_active_{};
                Clock::time_point last_data_{};
                SwarmResult result_;
                bool cancelled_{}, committed_{}, waiting_{};
        };
    } // namespace

    struct SwarmDownload::Impl
    {
            SessionBudget& session_;
            core::BlockingPool& pool_;
            Transfer* active_{};
            bool started_{}, cancelled_{};
    };
    SwarmDownload::SwarmDownload(SessionBudget& session, core::BlockingPool& pool)
        : impl_(std::make_unique<Impl>(session, pool))
    {
    }
    SwarmDownload::~SwarmDownload() = default;

    void SwarmDownload::cancel() noexcept
    {
        impl_->cancelled_ = true;
        if (impl_->active_)
            impl_->active_->cancel();
    }
    auto SwarmDownload::addTracker(std::string_view url, int tier) -> bool
    {
        return impl_->active_ && impl_->active_->addTracker(url, tier);
    }
    auto SwarmDownload::removeTracker(std::string_view url) -> bool
    {
        return impl_->active_ && impl_->active_->removeTracker(url);
    }
    auto SwarmDownload::run(V1Payload file, SwarmOptions options, Disk disk)
        -> co::promise<SwarmResult>
    {
        return runShared(std::make_shared<const V1Payload>(std::move(file)), std::move(options),
                         std::move(disk));
    }
    auto SwarmDownload::runShared(std::shared_ptr<const V1Payload> file, SwarmOptions options,
                                  Disk disk) -> co::promise<SwarmResult>
    {
        if (!file)
            throw std::invalid_argument("Missing torrent metadata");
        if (std::exchange(impl_->started_, true))
            throw std::logic_error("Swarm already started");
        if (impl_->cancelled_)
            throw boost::system::system_error(asio::error::operation_aborted);
        Transfer transfer(impl_->session_, impl_->pool_, *file, options, disk);
        impl_->active_ = &transfer;
        struct Reset
        {
                Impl& impl_;
                ~Reset() { impl_.active_ = nullptr; }
        } reset{*impl_};
        co_return co_await transfer.run();
    }
} // namespace aria2_next::bt::native
