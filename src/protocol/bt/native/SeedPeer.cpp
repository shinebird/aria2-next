#include "protocol/bt/native/SeedPeer.hpp"
#include "protocol/bt/native/MetadataProtocol.hpp"
#include "protocol/bt/native/VerifiedPieces.hpp"

#include <algorithm>
#include <limits>
#include <memory>
#include <span>
#include <utility>

#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::bt::native
{
    namespace co = boost::cobalt;
    namespace asio = boost::asio;

    SeedPeer::SeedPeer(SeedSwarm& swarm, std::unique_ptr<PeerWire> wire, const Handshake& hello,
                       const asio::ip::tcp::endpoint& endpoint, std::size_t slot)
        : swarm_(swarm), wire_(std::move(wire)), hello_(hello), endpoint_(endpoint),
          wake_(co::this_thread::get_executor()), timeout_(co::this_thread::get_executor()),
          deadline_(Clock::now() + swarm.options_.peer_timeout_), upload_(swarm), slot_(slot)
    {
        stats_.address_ = endpoint.address().to_string();
        stats_.port_ = endpoint.port();
        stats_.incoming_ = stats_.am_choking_ = stats_.peer_choking_ = true;
        constexpr char digits[] = "0123456789abcdef";
        stats_.id_.reserve(40);
        for (auto b : hello.peer_id_)
        {
            const auto n = std::to_integer<unsigned>(b);
            stats_.id_ += digits[n >> 4];
            stats_.id_ += digits[n & 15];
        }
        if (swarm_.exchange_)
            swarm_.exchange_->connected(slot_, endpoint, hello.peer_id_, true);
    }

    void SeedPeer::sample(Clock::time_point now)
    {
        if (now <= since_)
            return;
        const auto rate =
            static_cast<double>(sent_) / std::chrono::duration<double>(now - since_).count();
        stats_.up_ = static_cast<int>(std::min<double>(std::numeric_limits<int>::max(), rate));
        if (rate > 0.0)
            upload_.recordWatermarkSample(static_cast<std::uint64_t>(rate), -1);
        sent_ = 0;
        since_ = now;
    }

    void UploadQueue::recordWatermarkSample(std::uint64_t rate_bps, std::int64_t rtt_ms) noexcept
    {
        if (rate_bps > 0)
            last_rate_bps_ = rate_bps;
        if (rtt_ms >= 0)
        {
            const auto clamped = std::max<std::int64_t>(1, rtt_ms);
            write_rtt_ms_ = write_rtt_ms_ <= 0 ? clamped : (write_rtt_ms_ * 3 + clamped) / 4;
        }
        has_watermark_sample_ = (last_rate_bps_ > 0 && write_rtt_ms_ > 0);
    }

    auto UploadQueue::effectiveCapacity() const noexcept -> std::uint32_t
    {
        if (!has_watermark_sample_)
            return capacity;
        const auto watermark = UploadBudget::adaptiveSendWatermark(
            last_rate_bps_, std::chrono::milliseconds(std::max<std::int64_t>(1, write_rtt_ms_)));
        const auto blocks = static_cast<std::uint32_t>((watermark + block_size - 1U) / block_size);
        return std::clamp<std::uint32_t>(blocks, 4U, capacity);
    }

    UploadQueue::UploadQueue(SeedSwarm& swarm)
        : swarm_(swarm), wake_(co::this_thread::get_executor())
    {
    }

    void UploadQueue::discard() noexcept
    {
        queue_.clear();
        if (hashes_)
            hashes_->requests_.clear();
        cached_.reset();
        current_.reset();
        if (std::exchange(holds_global_unchoke_, false) && swarm_.budget_)
            swarm_.budget_->releaseUnchoke();
        wake_.cancel();
    }

    void UploadQueue::releaseBuffer() noexcept
    {
        shared_piece_.reset();
        if (std::exchange(reserved_, false))
        {
            bytes_.reset();
            swarm_.budget_->releasePiece(swarm_.source_.payload().piece_size_);
        }
    }

    auto UploadQueue::proofFailure() const noexcept -> std::exception_ptr
    {
        return hashes_ ? hashes_->responder_.failure() : nullptr;
    }

    auto UploadQueue::pieceBuffer() -> std::span<std::byte>
    {
        const auto size = swarm_.source_.payload().piece_size_;
        if (!reserved_)
        {
            reserved_ = swarm_.budget_->reservePiece(size);
            if (!reserved_)
                return {};
        }
        if (!bytes_)
            bytes_ = std::make_unique_for_overwrite<std::byte[]>(size);
        return {bytes_.get(), size};
    }

    void UploadQueue::cancelPieces(bool reject, const BlockRequest* range) noexcept
    {
        auto matches = [&](const Request& item)
        { return item.kind_ == Kind::piece && (!range || item.range_ == *range); };
        // BEP 52 keeps one reply per request, including cancellation. A frame
        // already on the wire must finish without a second reply.
        if (reject)
        {
            for (auto& item : queue_)
                if (matches(item))
                    item.kind_ = Kind::reject;
        }
        else
            std::erase_if(queue_, matches);
        if (current_ && !sending_ && matches(*current_))
        {
            if (reject)
                current_->kind_ = Kind::reject;
            else
                current_.reset();
            wake_.cancel();
        }
    }

    void SeedPeer::stop() noexcept
    {
        if (!std::exchange(stopped_, true))
        {
            if (swarm_.exchange_)
            {
                swarm_.exchange_->disconnected(slot_);
                swarm_.notify_pex_();
            }
            if (swarm_.super_seeder_)
                swarm_.super_seeder_->disconnect(slot_);
            upload_.discard();
            wake_.cancel();
            wire_->cancel();
            timeout_.cancel();
        }
    }

    auto SeedPeer::watch() -> co::promise<void>
    {
        while (!stopped_)
        {
            timeout_.expires_at(deadline_);
            const auto [ec] = co_await co::as_tuple(timeout_.async_wait(co::use_op));
            if (ec || stopped_)
                break;
            if (upload_.pacing())
                deadline_ = Clock::now() + swarm_.options_.peer_timeout_;
            else if (Clock::now() >= deadline_)
                stop();
        }
    }

    void SeedPeer::receive(MessageView message)
    {
        if (message.keepAlive())
            return;
        if (message.id_ == MessageId::extended)
        {
            const auto view = message.extension();
            if (swarm_.holepunch_ && wire_->isHolePunch(view))
            {
                if (swarm_.relay_holepunch_)
                    swarm_.relay_holepunch_(slot_, view.body_);
                return;
            }
            if (swarm_.exchange_)
            {
                auto& exchange = *swarm_.exchange_;
                if (wire_->isPex(view))
                {
                    // A seed never dials a referral or forwards an unverified address.
                    (void)exchange.receive(slot_, view.body_, Clock::now());
                    return;
                }
                if (!view.id_ &&
                    exchange.negotiate(slot_, wire_->remotePexId(), wire_->remotePort()))
                    swarm_.notify_pex_();
            }
        }
        switch (*message.id_)
        {
        case MessageId::choke:
        case MessageId::unchoke:
            stats_.peer_choking_ = *message.id_ == MessageId::choke;
            swarm_.changed_();
            break;
        case MessageId::have:
            if (swarm_.super_seeder_ && message.payload_.size() == 4)
            {
                const auto* p = reinterpret_cast<const unsigned char*>(message.payload_.data());
                const std::uint32_t piece = (std::uint32_t(p[0]) << 24) |
                                            (std::uint32_t(p[1]) << 16) |
                                            (std::uint32_t(p[2]) << 8) | std::uint32_t(p[3]);
                for (const auto wake_slot : swarm_.super_seeder_->onPeerHave(slot_, piece))
                    if (swarm_.notify_super_)
                        swarm_.notify_super_(wake_slot);
            }
            break;
        case MessageId::request:
            if (swarm_.super_seeder_)
            {
                const auto r = message.request();
                if (!swarm_.super_seeder_->isAllowed(slot_, r.piece_))
                    break;
            }
            if (upload_.receive(message, *wire_))
                wake_.cancel();
            break;
        case MessageId::piece:
            throw ProtocolError("Unexpected piece at seed");
        default:
            if (upload_.receive(message, *wire_))
                wake_.cancel();
            break;
        }
    }

    auto UploadQueue::enqueue(Request request) -> bool
    {
        if (queue_.size() + current_.has_value() >= hard_capacity)
            throw ProtocolError("Too many seed requests");
        const bool idle = !pending();
        if (idle)
            cached_.reset();
        queue_.push_back(request);
        return idle;
    }

    auto UploadQueue::receive(MessageView message, const PeerWire& wire) -> bool
    {
        if (message.keepAlive())
            return false;
        switch (*message.id_)
        {
        case MessageId::extended:
        {
            const auto extension = message.extension();
            if (!extension.id_)
            {
                // ID changes apply at write time. Withdrawal cancels unsent replies.
                if (!wire.remoteMetadataId())
                {
                    std::erase_if(queue_,
                                  [](const Request& item) { return item.kind_ == Kind::metadata; });
                    if (current_ && current_->kind_ == Kind::metadata)
                    {
                        current_.reset();
                        wake_.cancel();
                    }
                }
                return false;
            }
            if (!wire.remoteMetadataId())
                return false;
            const auto view = decodeMetadata(extension.body_);
            if (!view || view->type_ != MetadataType::request)
                return false;
            const auto size = swarm_.source_.payload().info_size_;
            const auto offset = std::uint64_t(view->piece_) * block_size;
            const auto length =
                offset < size
                    ? std::min<std::uint32_t>(block_size, size - static_cast<std::uint32_t>(offset))
                    : 0U;
            return enqueue({
                {view->piece_, 0, length},
                Kind::metadata
            });
        }
        case MessageId::hash_request:
        {
            const auto& source = swarm_.source_;
            if (!wire.isV2() || !source.hashes())
                throw ProtocolError("Unexpected seed hash request");
            if (!hashes_)
                hashes_.reset(new Hashes{
                    V2HashResponder(
                        *source.hashes(), source.pool(), [this](std::uint32_t i)
                        { return swarm_.verified_->has(i); }, [this] { return pieceBuffer(); }),
                    {}});
            const auto request = decodeHashRequest(message);
            const bool idle = enqueue({{}, Kind::hashes});
            hashes_->requests_.push_back(request);
            return idle;
        }
        case MessageId::interested:
            if (!reserved_)
            {
                reserved_ = swarm_.budget_->reservePiece(swarm_.source_.payload().piece_size_);
                if (!reserved_)
                    return false;
            }
            return !std::exchange(interested_, true);
        case MessageId::not_interested:
            interested_ = false;
            cached_.reset();
            cancelPieces(wire.isV2());
            return true;
        case MessageId::cancel:
        {
            const auto r = message.request();
            cancelPieces(wire.isV2(), &r);
            return true;
        }
        case MessageId::request:
        {
            const auto r = message.request();
            if (r.piece_ >= swarm_.verified_->count() ||
                !validRequest(r, swarm_.source_.pieceLength(r.piece_)))
            {
                if (wire.isV2() || wire.fastNegotiated())
                    return enqueue({r, Kind::reject});
                throw ProtocolError("Invalid seed request");
            }
            const bool is_fast = wire.fastNegotiated() &&
                                 std::ranges::find(allowed_fast_, r.piece_) != allowed_fast_.end();
            if ((!interested_ || !unchoked_) && !is_fast)
                return (wire.isV2() || wire.fastNegotiated()) && enqueue({r, Kind::reject});
            if (!swarm_.verified_->has(r.piece_))
                return (wire.isV2() || wire.fastNegotiated()) && enqueue({r, Kind::reject});
            return enqueue({r, Kind::piece});
        }
        default:
            return false;
        }
    }

    auto UploadQueue::control() -> std::optional<MessageId>
    {
        if (!controlPending())
            return std::nullopt;
        const bool want = interested_ && allow_unchoke_;
        if (want && !unchoked_)
        {
            if (swarm_.budget_ && !swarm_.budget_->tryAcquireUnchoke())
                return std::nullopt;
            holds_global_unchoke_ = true;
            unchoked_ = true;
            return MessageId::unchoke;
        }
        if (!want && unchoked_)
        {
            if (std::exchange(holds_global_unchoke_, false) && swarm_.budget_)
                swarm_.budget_->releaseUnchoke();
            unchoked_ = false;
            return MessageId::choke;
        }
        return std::nullopt;
    }

    auto SeedPeer::read() -> co::promise<void>
    {
        try
        {
            while (!stopped_)
            {
                const auto message = co_await wire_->readMessage();
                if (!stopped_)
                    receive(message);
            }
        }
        catch (const ProtocolError&)
        {
        }
        catch (const boost::system::system_error&)
        {
        }
        catch (...)
        {
            swarm_.fail_(std::current_exception());
        }
        stop();
    }

    auto UploadQueue::pace(std::uint32_t n) -> co::promise<void>
    {
        // Only the task head competes for shared tokens. A slow task waits
        // outside the shared FIFO, without borrowing credit for a cancelled frame.
        auto& rate = swarm_.rate_;
        auto& local = swarm_.waiters_;
        auto& budget = *swarm_.budget_;
        auto& global = budget.waiters_;
        local.push_back(&wake_);
        pacing_ = true;
        bool queued = false;
        while (current_ && current_->kind_ != Kind::reject)
        {
            wake_.expires_at(asio::steady_timer::time_point::max());
            if (local.front() == &wake_)
            {
                const auto delay = rate.availableIn(n);
                if (delay.count() > 0)
                    wake_.expires_after(delay);
                else
                {
                    if (!queued)
                    {
                        global.push_back(&wake_);
                        queued = true;
                    }
                    if (global.front() == &wake_ && !budget.blocked_)
                    {
                        auto wait = budget.rate_.availableIn(n);
                        if (wait.count() <= 0)
                        {
                            (void)rate.reserve(n);
                            (void)budget.rate_.reserve(n);
                            break;
                        }
                        wake_.expires_after(wait);
                    }
                }
            }
            co_await co::as_tuple(wake_.async_wait(co::use_op));
        }
        auto leave = [&](std::deque<asio::steady_timer*>& list)
        {
            const bool first = list.front() == &wake_;
            std::erase(list, &wake_);
            if (first && !list.empty())
                list.front()->cancel();
        };
        if (queued)
            leave(global);
        leave(local);
        pacing_ = false;
    }

    auto UploadQueue::prepare() -> co::promise<void>
    {
        current_ = queue_.front();
        queue_.pop_front();
        if (current_->kind_ == Kind::reject)
            co_return;
        if (current_->kind_ == Kind::hashes)
        {
            const auto request = hashes_->requests_.front();
            hashes_->requests_.pop_front();
            cached_.reset();
            co_await hashes_->responder_.prepare(request, swarm_.growing_);
            // A choked hash-only peer needs the reservation only during readback.
            if (!interested_)
                releaseBuffer();
            if (!current_)
                co_return;
            current_->range_.length_ = static_cast<std::uint32_t>(hashes_->responder_.size());
        }
        if (current_->kind_ == Kind::metadata)
        {
            cached_.reset();
            const auto size = swarm_.source_.payload().info_size_;
            const auto count = (size + block_size - 1) / block_size;
            if (served_ >= 2 * count)
                current_->range_.length_ = 0;
            if (!current_->range_.length_)
                co_return;
        }
        const auto r = current_->range_;
        if (!swarm_.rate_.unlimited() || !swarm_.budget_->rate_.unlimited() ||
            swarm_.budget_->blocked_)
        {
            // Proofs can exceed the minimum burst. Compete for one block at a time.
            for (auto left = r.length_; left && current_ && current_->kind_ != Kind::reject;)
            {
                const auto n = std::min(left, block_size);
                co_await pace(n);
                left -= n;
            }
        }
        if (!current_ || current_->kind_ != Kind::piece || cached_ == r.piece_)
            co_return;
        const auto& source = swarm_.source_;
        if (source.cacheBudget() > 0U && !bytes_)
        {
            if (!reserved_)
            {
                reserved_ = swarm_.budget_->reservePiece(source.payload().piece_size_);
                if (!reserved_)
                    throw ProtocolError("Upload buffer exhausted");
            }
            shared_piece_ = swarm_.growing_ ? co_await source.readVerifiedRangeShared(r.piece_)
                                            : co_await source.readVerifiedShared(r.piece_);
            if (current_)
                cached_ = r.piece_;
            co_return;
        }
        shared_piece_.reset();
        const auto piece = pieceBuffer().first(source.pieceLength(r.piece_));
        if (swarm_.growing_)
            co_await source.readVerifiedRange(r.piece_, piece);
        else
            co_await source.readVerified(r.piece_, piece);
        if (current_)
            cached_ = r.piece_;
    }

    auto UploadQueue::write(PeerWire& wire) -> co::promise<std::uint32_t>
    {
        const auto r = current_->range_;
        if (current_->kind_ == Kind::hashes)
        {
            co_await hashes_->responder_.write(wire);
            current_.reset();
            co_return 0;
        }
        if (current_->kind_ == Kind::reject)
        {
            if (wire.isV2())
                co_await wire.writeReject(r);
            else
                co_await wire.writeFastReject(r);
            current_.reset();
            co_return 0;
        }
        if (current_->kind_ == Kind::metadata)
        {
            const auto& file = swarm_.source_.payload();
            const auto kind = r.length_ ? MetadataType::data : MetadataType::reject;
            const auto header = encodeMetadataHeader(kind, r.piece_, file.info_size_);
            std::span<const std::byte> block;
            if (r.length_)
                block = {file.info_.get() + std::size_t(r.piece_) * block_size, r.length_};
            co_await wire.writeMetadataMessage(header.bytes(), block);
            if (r.length_)
                ++served_;
            current_.reset();
            // Metadata consumes rate tokens, but never file or ratio credit.
            co_return 0;
        }
        if (!swarm_.verified_->has(r.piece_))
        {
            if (wire.isV2())
                co_await wire.writeReject(r);
            current_.reset();
            co_return 0;
        }
        // Cancellation after the frame header can only close the connection or
        // finish this frame. Neither path reuses the buffer until the write returns.
        const std::byte* piece_ptr = shared_piece_ ? shared_piece_->data() : bytes_.get();
        const bool unlimited = swarm_.rate_.unlimited() && swarm_.budget_->rate_.unlimited() &&
                               !swarm_.budget_->blocked_;
        std::uint32_t total_bytes = r.length_;
        sending_ = true;
        if (unlimited && cached_ == r.piece_ && !queue_.empty() &&
            queue_.front().kind_ == Kind::piece && queue_.front().range_.piece_ == r.piece_)
        {
            constexpr std::size_t max_batch_blocks = 8U;
            std::array<std::array<std::byte, 13>, max_batch_blocks> hdrs{};
            std::array<std::span<const std::byte>, max_batch_blocks * 2U> iov{};
            std::size_t count = 0U;
            auto append = [&](const BlockRequest& req)
            {
                hdrs[count] = encodePieceHeader(req, req.length_);
                iov[count * 2U] = hdrs[count];
                iov[count * 2U + 1U] = {piece_ptr + req.offset_, req.length_};
                ++count;
            };
            append(r);
            while (count < max_batch_blocks && !queue_.empty() &&
                   queue_.front().kind_ == Kind::piece && queue_.front().range_.piece_ == r.piece_)
            {
                const auto next = queue_.front().range_;
                queue_.pop_front();
                append(next);
                total_bytes += next.length_;
            }
            co_await wire.writeVec(std::span(iov).first(count * 2U));
        }
        else
        {
            co_await wire.writePiece(r, {piece_ptr + r.offset_, r.length_});
        }
        sending_ = false;
        current_.reset();
        swarm_.uploaded_ += total_bytes;
        if (auto* status = swarm_.options_.status_)
            status->uploaded_ += total_bytes;
        co_return total_bytes;
    }

    auto SeedPeer::write() -> co::promise<void>
    {
        while (!stopped_)
        {
            if (auto id = upload_.control())
            {
                stats_.am_choking_ = *id == MessageId::choke;
                swarm_.changed_();
                co_await wire_->writeControl(*id);
                last_sent_ = Clock::now();
                continue;
            }
            if (!holepunch_out_.empty() && wire_->remoteHolePunchId())
            {
                auto packet = std::move(holepunch_out_.front());
                holepunch_out_.pop_front();
                co_await wire_->writeHolePunch(packet);
                last_sent_ = Clock::now();
                continue;
            }
            auto* exchange = swarm_.exchange_;
            if (exchange && exchange->next(slot_) != Clock::time_point::max())
            {
                const auto packet = exchange->take(slot_, Clock::now());
                if (!packet.empty())
                {
                    co_await wire_->writePex(packet);
                    last_sent_ = Clock::now();
                    continue;
                }
            }
            if (!pending_allowed_fast_.empty())
            {
                const auto piece = pending_allowed_fast_.front();
                pending_allowed_fast_.pop_front();
                co_await wire_->writePieceIndex(MessageId::allowed_fast, piece);
                last_sent_ = Clock::now();
                continue;
            }
            if (!pending_haves_.empty())
            {
                const auto piece = pending_haves_.front();
                pending_haves_.pop_front();
                co_await wire_->writeHave(piece);
                last_sent_ = Clock::now();
                continue;
            }
            if (!upload_.pending())
            {
                const auto now = Clock::now();
                const auto ka_interval = swarm_.options_.keep_alive_interval_;
                const auto ka_due =
                    ka_interval.count() > 0 ? last_sent_ + ka_interval : Clock::time_point::max();
                if (now >= ka_due)
                {
                    co_await wire_->writeKeepAlive();
                    last_sent_ = Clock::now();
                    continue;
                }
                const auto pex_due = exchange ? exchange->next(slot_) : Clock::time_point::max();
                wake_.expires_at(std::min(pex_due, ka_due));
                co_await co::as_tuple(wake_.async_wait(co::use_op));
                continue;
            }
            try
            {
                if (!upload_.ready())
                    co_await upload_.prepare();
            }
            catch (...)
            {
                swarm_.fail_(std::current_exception());
                co_return;
            }
            // A choke arriving during disk or token waits must precede rejects.
            if (!upload_.ready() || (wire_->isV2() && upload_.chokePending()))
                continue;
            const bool payload = upload_.hasPayload();
            const auto sent = co_await upload_.write(*wire_);
            last_sent_ = Clock::now();
            sent_ += sent;
            if (sent && swarm_.options_.goal_reached_ && swarm_.options_.goal_reached_())
                swarm_.fail_(nullptr);
            if (payload)
                deadline_ = Clock::now() + swarm_.options_.peer_timeout_;
        }
    }

    auto SeedPeer::run() -> co::promise<void>
    {
        auto watchdog = watch();
        std::optional<co::promise<void>> reader;
        try
        {
            const auto& file = swarm_.source_.payload();
            const auto& id = swarm_.options_.peer_id_;
            if (file.pureV2() || swarm_.alias_)
                co_await wire_->acceptV2(file.identity(), id, hello_, !file.pureV2());
            else
            {
                wire_->enableFastHandshake(swarm_.options_.fast_ext_);
                co_await wire_->writeHandshake(file.info_hash_, id);
            }
            if (wire_->extensionsNegotiated())
            {
                const auto size = swarm_.source_.payload().info_size_;
                const auto* exchange = swarm_.exchange_;
                const auto hp_id = swarm_.holepunch_ ? HolePunchState::local_id : std::uint8_t{};
                const auto peer_addr = endpoint_.address();
                const auto* your_ip = (swarm_.options_.anonymous_mode_ || peer_addr.is_loopback())
                                          ? nullptr
                                          : &peer_addr;
                co_await wire_->startExtensions(
                    size ? 1 : 0, size, exchange ? PeerExchange::local_id : 0,
                    exchange ? exchange->port() : 0, swarm_.options_.peer_agent_, hp_id, your_ip, 0,
                    static_cast<std::uint16_t>(UploadQueue::capacity));
            }
            if (swarm_.super_seeder_)
            {
                // BEP 16: withhold full bitfield and advertise one rare piece at a time.
                if (wire_->fastNegotiated())
                    co_await wire_->writeControl(MessageId::have_none);
                else
                {
                    std::vector<std::byte> empty_bits(swarm_.verified_->bitmap().size());
                    co_await wire_->writeBitfield(empty_bits);
                }
                if (const auto first = swarm_.super_seeder_->assignNext(slot_))
                    pending_haves_.push_back(*first);
            }
            else if (wire_->fastNegotiated() &&
                     swarm_.verified_->bytes() >= swarm_.source_.payload().length_)
            {
                co_await wire_->writeControl(MessageId::have_all);
            }
            else if (wire_->fastNegotiated() && swarm_.verified_->bytes() == 0U)
            {
                co_await wire_->writeControl(MessageId::have_none);
            }
            else
            {
                co_await wire_->writeBitfield(swarm_.verified_->bitmap());
            }
            if (wire_->fastNegotiated() && !swarm_.super_seeder_ && !file.pureV2())
            {
                auto fast = allowedFastSet(endpoint_.address(), file.info_hash_,
                                           static_cast<std::uint32_t>(swarm_.verified_->count()));
                for (const auto p : fast)
                    pending_allowed_fast_.push_back(p);
                upload_.setAllowedFast(std::move(fast));
            }
            reader.emplace(read());
            co_await write();
        }
        catch (const ProtocolError&)
        {
        }
        catch (const boost::system::system_error&)
        {
        }
        catch (...)
        {
            swarm_.fail_(std::current_exception());
        }
        stop();
        if (reader)
            co_await *reader;
        co_await watchdog;
        upload_.releaseBuffer();
        // Preserve a disk error even when the peer disconnects during the reject.
        if (auto failure = upload_.proofFailure())
            swarm_.fail_(failure);
    }
} // namespace aria2_next::bt::native
