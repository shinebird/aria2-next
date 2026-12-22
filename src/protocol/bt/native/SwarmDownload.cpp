#include "protocol/bt/native/SwarmDownload.hpp"

#include "checksum/DigestEngine.hpp"
#include "protocol/bt/native/BudgetSlot.hpp"
#include "protocol/bt/native/G2Scheduler.hpp"
#include "protocol/bt/native/HttpTracker.hpp"
#include "protocol/bt/native/PeerWire.hpp"
#include "protocol/bt/native/PieceWindow.hpp"
#include "protocol/bt/native/SeedSession.hpp"
#include "protocol/bt/native/SeedSource.hpp"
#include "protocol/bt/native/SingleFileDownload.hpp"

#include <algorithm>
#include <bit>
#include <cassert>
#include <exception>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

#include <boost/asio/error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>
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
                const std::uint8_t slot_;
                std::vector<std::byte> bits_;
                net::CobaltTcpSocket socket_{co::this_thread::get_executor()};
                std::optional<PeerWire> wire_;
                asio::steady_timer wake_{co::this_thread::get_executor()};
                Clock::time_point progress_ = Clock::now();
                std::uint32_t pending_{};
                SwarmPeer state_;
                std::size_t available_{};
                bool pacing_{};
                bool alive_{true}, choked_{true}, announced_{}, waiting_{};
                std::optional<co::promise<void>> reader_, writer_;
        };

        class Transfer
        {
            public:
                Transfer(SessionBudget& session, core::BlockingPool& pool, const V1Payload& file,
                         const SwarmOptions& options, Disk& disk)
                    : pool_(pool), file_(file), options_(options), disk_(disk), slot_(session),
                      task_rate_(options.task_rate_), pieces_(file, slot_.limits().piece_bytes_),
                      scheduler_(slot_.limits().requests_),
                      tracker_(options.tracker_, file.info_hash_, options.peer_id_,
                               options.announce_port_)
                {
                    if (!disk || !options.max_peers_ || !options.max_discoveries_ ||
                        options.max_discoveries_ > 16 || options.peer_timeout_.count() <= 0 ||
                        options.tracker_timeout_.count() <= 0 || options.retry_delay_.count() < 0 ||
                        options.retry_delay_ > std::chrono::hours(1) ||
                        options.peer_timeout_ > std::chrono::hours(1) ||
                        options.tracker_timeout_ > std::chrono::hours(1))
                        throw std::invalid_argument("Invalid swarm options");
                }

                void cancel() noexcept
                {
                    if (cancelled_ || committed_)
                        return;
                    cancelled_ = true;
                    slot_.wake();
                    tracker_.cancel();
                    closeAll();
                    event_.cancel();
                }

                auto run() -> co::promise<SwarmResult>
                {
                    co_await slot_.acquire(pieces_.bytes(), cancelled_);
                    check();
                    bool opened = false;
                    std::exception_ptr failure;
                    try
                    {
                        if (options_.recheck_bytes_)
                        {
                            // A complete source may be read-only. Charge the verification
                            // buffer to this download slot, never open it for writing on success.
                            if (options_.existing_ && *options_.recheck_bytes_ == file_.length_)
                            {
                                try
                                {
                                    co_await options_.existing_->verify(cancelled_);
                                    check();
                                    result_.written_ = file_.length_;
                                    progress();
                                }
                                catch (const ProtocolError&)
                                {
                                    // A missing or corrupt member follows normal prefix repair.
                                    check();
                                }
                            }
                            if (result_.written_ != file_.length_)
                            {
                                co_await disk_->openOrCreate(file_.length_, false);
                                opened = true;
                                check();
                                co_await recheck(*options_.recheck_bytes_);
                            }
                            if (options_.rechecked_)
                            {
                                co_await options_.rechecked_(result_.written_);
                                check();
                            }
                        }
                        if (result_.written_ < file_.length_)
                        {
                            pieces_.allocate(
                                static_cast<std::uint32_t>(result_.written_ / file_.piece_size_));
                            co_await discover();
                            check();
                            if (!opened)
                            {
                                co_await disk_->openOrCreate(file_.length_, true);
                                opened = true;
                                check();
                            }
                            co_await collect();
                        }
                    }
                    catch (...)
                    {
                        failure = std::current_exception();
                    }

                    // No worker or borrowed write buffer may outlive the transfer.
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
                    if (committed_ && started_)
                        result_.completed_sent_ = co_await report("completed");
                    if (committed_ && started_ && options_.handoff_)
                        *options_.handoff_ = {result_.received_, next_announce_, true};
                    else if (started_)
                        result_.stopped_sent_ = co_await report("stopped");
                    check();
                    if (failure)
                        std::rethrow_exception(failure);
                    co_return result_;
                }

            private:
                void check() const
                {
                    if (cancelled_)
                        throw boost::system::system_error(asio::error::operation_aborted);
                }

                void progress()
                {
                    if (options_.progress_)
                        options_.progress_(result_.written_, result_.received_);
                }

                auto matches(std::uint32_t index, std::span<const std::byte> bytes)
                    -> co::promise<bool>
                {
                    bool valid = false;
                    co_await pool_.asyncRun(
                        [&]
                        {
                            auto hash = checksum::DigestEngine::create("sha-1");
                            if (!hash)
                                throw std::runtime_error("Missing v1 piece digest");
                            hash->update(bytes);
                            valid = std::ranges::equal(hash->finalizeBytes(),
                                                       file_.piece_hashes_[index]);
                        });
                    check();
                    co_return valid;
                }

                auto recheck(std::uint64_t limit) -> co::promise<void>
                {
                    // Charge the scratch piece to the same slot, before allocating the ring.
                    std::vector<std::byte> scratch(static_cast<std::size_t>(
                        std::min<std::uint64_t>(file_.piece_size_, file_.length_)));
                    std::uint32_t index = 0;
                    while (result_.written_ < file_.length_)
                    {
                        const auto length = static_cast<std::size_t>(std::min<std::uint64_t>(
                            scratch.size(), file_.length_ - result_.written_));
                        if (result_.written_ + length > limit)
                            break;
                        auto data = std::span(scratch).first(length);
                        std::size_t offset = 0;
                        while (offset < length)
                        {
                            auto count = co_await disk_->readAt(result_.written_ + offset,
                                                                data.subspan(offset));
                            check();
                            if (!count)
                                co_return;
                            offset += count;
                        }
                        if (!(co_await matches(index++, data)))
                            break;
                        result_.written_ += length;
                        progress();
                    }
                }

                auto report(std::string_view event) -> co::promise<bool>
                {
                    // A lost acknowledgement must not trigger a second file write.
                    try
                    {
                        const auto bound =
                            std::min(options_.tracker_timeout_, std::chrono::milliseconds(1000));
                        const auto reply = co_await tracker_.announce(
                            event, result_.received_, file_.length_ - result_.written_, bound);
                        next_announce_ = Clock::now() + (reply.interval_.count() > 0
                                                             ? reply.interval_
                                                             : std::chrono::seconds(1800));
                        co_return true;
                    }
                    catch (...)
                    {
                        co_return false;
                    }
                }

                auto waitUntil(Clock::time_point deadline) -> co::promise<void>
                {
                    event_.expires_at(deadline);
                    waiting_ = true;
                    static_cast<void>(co_await co::as_tuple(event_.async_wait(co::use_op)));
                    waiting_ = false;
                    check();
                }

                auto discover() -> co::promise<void>
                {
                    candidates_.clear();
                    cursor_ = 0;
                    while (result_.discoveries_ < options_.max_discoveries_)
                    {
                        check();
                        if (Clock::now() < next_announce_)
                            co_await waitUntil(next_announce_);
                        ++result_.discoveries_;
                        try
                        {
                            auto reply = co_await tracker_.announce(
                                started_ ? "" : "started", result_.received_,
                                file_.length_ - result_.written_, options_.tracker_timeout_);
                            started_ = true;
                            next_announce_ =
                                Clock::now() +
                                std::max(options_.retry_delay_,
                                         std::chrono::duration_cast<std::chrono::milliseconds>(
                                             reply.interval_));
                            candidates_ = std::move(reply.peers_);
                            if (!candidates_.empty())
                                co_return;
                        }
                        catch (...)
                        {
                            check();
                            if (result_.discoveries_ >= options_.max_discoveries_)
                                throw;
                            next_announce_ = Clock::now() + options_.retry_delay_;
                        }
                    }
                    throw ProtocolError("Tracker discovery exhausted");
                }

                void wakeSenders()
                {
                    for (auto& p : peers_)
                        if (p && p->alive_)
                            p->notify();
                }

                void abandon(Peer& peer)
                {
                    if (!peer.pending_)
                        return;
                    if (std::exchange(peer.pacing_, false))
                        peer.wake_.cancel();
                    const auto count = pieces_.reclaim(peer.slot_);
                    assert(count == peer.pending_);
                    result_.reclaimed_ += count;
                    slot_.release(count);
                    peer.pending_ = 0;
                }

                void drop(Peer& peer, bool failed)
                {
                    if (!std::exchange(peer.alive_, false))
                        return;
                    if (failed)
                        ++result_.dropped_;
                    --live_;
                    if (options_.peer_changed_ && !peer.state_.address_.empty())
                        options_.peer_changed_(peer.slot_, nullptr);
                    if (peer.wire_)
                        peer.wire_->cancel();
                    else
                    {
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
                        peer.reset();
                    }
                }

                auto pace(Peer& peer, std::uint32_t bytes) -> co::promise<bool>
                {
                    // Reserve only once both buckets have credit. A dropped or choked
                    // peer must not leave seconds of debt for the next download.
                    peer.pacing_ = true;
                    while (peer.pacing_)
                    {
                        auto wait = task_rate_.availableIn(bytes);
                        if (options_.shared_rate_)
                            wait = std::max(wait, options_.shared_rate_->availableIn(bytes));
                        if (wait.count() == 0)
                        {
                            static_cast<void>(task_rate_.reserve(bytes));
                            if (options_.shared_rate_)
                                static_cast<void>(options_.shared_rate_->reserve(bytes));
                            peer.pacing_ = false;
                            peer.wake_.expires_at(Clock::time_point::max());
                            if (peer.pending_ == 1)
                                peer.progress_ = Clock::now();
                            event_.cancel();
                            co_return true;
                        }
                        // Re-evaluate dynamic limits, including limits lifted during a wait.
                        peer.wake_.expires_after(
                            std::min(wait, std::chrono::nanoseconds(250000000)));
                        static_cast<void>(co_await co::as_tuple(peer.wake_.async_wait(co::use_op)));
                    }
                    peer.wake_.expires_at(Clock::time_point::max());
                    co_return false;
                }

                auto send(Peer& peer) -> co::promise<void>
                {
                    try
                    {
                        while (peer.alive_)
                        {
                            while (peer.alive_ && !peer.choked_ &&
                                   peer.pending_ < scheduler_.quota(peer.slot_) &&
                                   slot_.pending() < slot_.limits().requests_)
                            {
                                auto block = pieces_.pick(peer.slot_, peer.bits_);
                                if (!block)
                                    break;
                                slot_.request();
                                if (peer.pending_++ == 0)
                                {
                                    peer.progress_ = Clock::now();
                                    scheduler_.begin(peer.slot_, peer.progress_);
                                }
                                result_.peak_requests_ =
                                    std::max(result_.peak_requests_, slot_.pending());
                                if ((!task_rate_.unlimited() ||
                                     (options_.shared_rate_ &&
                                      !options_.shared_rate_->unlimited())) &&
                                    !(co_await pace(peer, block->length_)))
                                    continue;
                                co_await peer.wire_->writeRequest(*block);
                            }
                            if (!peer.alive_)
                                break;
                            peer.waiting_ = true;
                            static_cast<void>(
                                co_await co::as_tuple(peer.wake_.async_wait(co::use_op)));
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
                    const auto count = file_.piece_hashes_.size();
                    auto& state = peer.state_;
                    const bool seed = state.seed_, choked = state.choked_;
                    switch (*message.id_)
                    {
                    case MessageId::bitfield:
                        if (peer.announced_ || message.payload_.size() != peer.bits_.size() ||
                            (count % 8 && (std::to_integer<unsigned>(message.payload_.back()) &
                                           (0xffU >> (count % 8)))))
                            throw ProtocolError("Invalid peer bitfield");
                        std::ranges::copy(message.payload_, peer.bits_.begin());
                        if (options_.peer_changed_)
                            for (auto b : peer.bits_)
                                peer.available_ += std::popcount(std::to_integer<unsigned>(b));
                        peer.announced_ = true;
                        break;
                    case MessageId::have:
                    {
                        auto index = message.haveIndex();
                        if (index >= count)
                            throw ProtocolError("Invalid peer piece");
                        const auto mask = std::byte(0x80U >> (index % 8));
                        if ((peer.bits_[index / 8] & mask) == std::byte{})
                            ++peer.available_;
                        peer.bits_[index / 8] |= mask;
                        peer.announced_ = true;
                        break;
                    }
                    case MessageId::choke:
                    case MessageId::unchoke:
                        peer.choked_ = message.id_ == MessageId::choke;
                        if (peer.choked_)
                            abandon(peer);
                        break;
                    default:
                        return;
                    }
                    state.seed_ = peer.available_ == count;
                    state.choked_ = peer.choked_;
                    if (options_.peer_changed_ && (seed != state.seed_ || choked != state.choked_))
                        options_.peer_changed_(peer.slot_, &state);
                    scheduler_.enable(peer.slot_, peer.announced_ && !peer.choked_);
                    wakeSenders();
                }

                auto receive(Peer& peer, Endpoint endpoint) -> co::promise<void>
                {
                    try
                    {
                        co_await peer.socket_.async_connect(endpoint, co::use_op);
                        if (!peer.alive_)
                            co_return;
                        peer.socket_.set_option(asio::ip::tcp::no_delay(true));
                        peer.wire_.emplace(net::wrapTcpSocket(std::move(peer.socket_)));
                        auto& wire = *peer.wire_;
                        Handshake hello{};
                        hello.info_hash_ = file_.info_hash_;
                        hello.peer_id_ = options_.peer_id_;
                        co_await wire.writeHandshake(hello);
                        auto remote = co_await wire.readHandshake();
                        validateHandshake(remote, hello.info_hash_, hello.peer_id_);
                        if (!peer.alive_)
                            co_return;
                        if (options_.peer_changed_)
                        {
                            peer.state_.id_ = remote.peer_id_;
                            peer.state_.address_ = endpoint.address().to_string();
                            peer.state_.port_ = endpoint.port();
                            options_.peer_changed_(peer.slot_, &peer.state_);
                        }
                        co_await wire.writeControl(MessageId::interested);
                        if (!peer.alive_)
                            co_return;
                        peer.writer_.emplace(send(peer));
                        while (peer.alive_)
                        {
                            const auto message = co_await wire.readMessage();
                            if (!peer.alive_)
                                break;
                            if (message.id_ != MessageId::piece)
                            {
                                control(peer, message);
                                continue;
                            }
                            const auto bytes = pieces_.accept(peer.slot_, message);
                            if (!bytes)
                                continue;
                            slot_.release(1);
                            --peer.pending_;
                            peer.state_.received_ += bytes;
                            result_.received_ += bytes;
                            progress();
                            ++result_.blocks_by_slot_[peer.slot_];
                            last_data_ = peer.progress_ = Clock::now();
                            scheduler_.delivered(peer.slot_, last_data_);
                            if (peer.pending_ <= scheduler_.quota(peer.slot_) / 2)
                                wakeSenders();
                            if (waiting_ && !pieces_.front().empty())
                            {
                                waiting_ = false;
                                event_.cancel();
                            }
                        }
                    }
                    catch (...)
                    {
                        drop(peer, true);
                    }
                }

                auto startBatch() -> co::promise<void>
                {
                    co_await drain();
                    check();
                    if (cursor_ == candidates_.size())
                        co_await discover();
                    check();
                    last_data_ = Clock::now();
                    for (std::uint8_t i = 0;
                         i < std::min(slot_.limits().peers_, options_.max_peers_) &&
                         cursor_ < candidates_.size();
                         ++i)
                    {
                        auto& p = peers_[i];
                        p = std::make_unique<Peer>(i, file_.piece_hashes_.size());
                        slot_.openPeer();
                        ++live_;
                        p->reader_.emplace(receive(*p, candidates_[cursor_++]));
                    }
                }

                auto collect() -> co::promise<void>
                {
                    std::uint32_t attempt = 0;
                    while (result_.written_ < file_.length_)
                    {
                        check();
                        const auto bytes = pieces_.front();
                        if (!bytes.empty())
                        {
                            const auto index = pieces_.index();
                            if (!(co_await matches(index, bytes)))
                            {
                                if (attempt++ >= SingleFileDownload::max_retries)
                                    throw ProtocolError("Piece verification retry limit reached");
                                ++result_.retries_;
                                pieces_.retry();
                            }
                            else
                            {
                                co_await disk_->writeAt(result_.written_, bytes);
                                check();
                                result_.written_ += bytes.size();
                                progress();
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
                            continue;
                        }
                        const auto now = Clock::now();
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
                            deadline = last_data_ + options_.peer_timeout_;
                            if (now >= deadline)
                            {
                                for (auto& p : peers_)
                                    if (p)
                                        drop(*p, true);
                                continue;
                            }
                        }
                        co_await waitUntil(deadline);
                    }
                }

                core::BlockingPool& pool_;
                const V1Payload& file_;
                const SwarmOptions& options_;
                Disk& disk_;
                BudgetSlot slot_;
                core::TokenBucket task_rate_;
                PieceWindow pieces_;
                G2Scheduler scheduler_;
                HttpTracker tracker_;
                asio::steady_timer event_{co::this_thread::get_executor()};
                std::array<std::unique_ptr<Peer>, G2Scheduler::max_peers> peers_;
                std::vector<Endpoint> candidates_;
                std::size_t cursor_{}, live_{};
                Clock::time_point last_data_{}, next_announce_{};
                SwarmResult result_;
                bool started_{}, cancelled_{}, committed_{}, waiting_{};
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
