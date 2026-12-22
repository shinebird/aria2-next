#include "protocol/bt/native/SeedSession.hpp"

#include "protocol/bt/native/HttpTracker.hpp"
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
            std::array<Slot, 4> slots_;
            asio::steady_timer update_{co::this_thread::get_executor()};
            std::optional<HttpTracker> tracker_;
            std::exception_ptr failure_;
            Clock::time_point since_{Clock::now()};
            std::uint64_t previous_{};
            bool used_{}, stopping_{};

            Impl(const SeedSource& source, SeedOptions options)
                : options_(std::move(options)),
                  swarm_{source, options_, [this](std::exception_ptr e) { stop(e); },
                         [this] { publish(); }}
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
                update_.cancel();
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
                validateHandshake(hello, file.info_hash_, options_.peer_id_);
                auto* slot = freeSlot();
                if (!slot || !swarm_.budget_->acquire(file.piece_size_))
                    return;
                try
                {
                    slot->peer_.emplace(swarm_, std::move(wire), hello, remote);
                    publish();
                    slot->task_.emplace(serve(*slot->peer_, file.piece_size_));
                }
                catch (...)
                {
                    swarm_.budget_->release(file.piece_size_);
                    stop(std::current_exception());
                }
            }

            auto announce(TrackerHandoff handoff, std::uint64_t left) -> co::promise<void>
            {
                using namespace std::chrono_literals;
                auto next = handoff.next_;
                bool started = handoff.started_;
                while (!stopping_)
                {
                    if (started)
                    {
                        update_.expires_at(next);
                        const auto [ec] = co_await co::as_tuple(update_.async_wait(co::use_op));
                        if (ec || stopping_)
                            break;
                    }
                    const auto reply = co_await tracker_->announce(
                        started ? "" : "started", handoff.downloaded_, left,
                        options_.tracker_timeout_, swarm_.uploaded_);
                    started = true;
                    next = Clock::now() + (reply.interval_.count() > 0 ? reply.interval_ : 30min);
                }
            }

            auto runCommitted(SeedListener& listener, TrackerHandoff handoff,
                              const VerifiedPieces& verified) -> co::promise<std::uint64_t>
            {
                const auto& file = swarm_.source_.payload();
                const auto left = file.length_ - verified.bytes();
                swarm_.verified_ = &verified;
                swarm_.budget_ = &listener.uploads_;
                previous_ = swarm_.uploaded_ = handoff.uploaded_;
                tracker_.emplace(options_.tracker_, file.info_hash_, options_.peer_id_,
                                 listener.port());
                bool attached = false;
                try
                {
                    if (!stopping_)
                    {
                        listener.attach(
                            file.info_hash_,
                            [this](std::unique_ptr<PeerWire> wire, const Handshake& hello,
                                   const asio::ip::tcp::endpoint& remote)
                            { accept(std::move(wire), hello, remote); },
                            [this] { return freeSlot() != nullptr; }, swarm_.fail_);
                        attached = true;
                        since_ = Clock::now();
                        co_await announce(handoff, left);
                    }
                }
                catch (...)
                {
                    if (!stopping_)
                        stop(std::current_exception());
                }
                if (attached)
                    listener.detach(file.info_hash_);
                stop();
                for (auto& slot : slots_)
                    if (slot.task_)
                        co_await *slot.task_;
                if (attached || handoff.started_)
                {
                    try
                    {
                        co_await tracker_->announce(
                            "stopped", handoff.downloaded_, left,
                            std::min(options_.tracker_timeout_, std::chrono::milliseconds(1000)),
                            swarm_.uploaded_);
                    }
                    catch (...)
                    {
                    } // A lost final acknowledgement cannot invalidate committed data.
                }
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
        return impl_->runCommitted(listener, handoff, verified);
    }
    void SeedSession::sample(Clock::time_point now) { impl_->sample(now); }
    void SeedSession::cancel() noexcept { impl_->stop(); }
} // namespace aria2_next::bt::native
