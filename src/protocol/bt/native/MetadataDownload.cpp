#include "protocol/bt/native/MetadataDownload.hpp"
#include "net/UtpContext.hpp"

#include "checksum/DigestEngine.hpp"
#include "core/BlockingPool.hpp"
#include "protocol/bt/native/BtHttpConnection.hpp"
#include "protocol/bt/native/BudgetSlot.hpp"
#include "protocol/bt/native/MetadataProtocol.hpp"
#include "protocol/bt/native/PeerWire.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <exception>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>

#include <boost/asio/error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/scope/scope_exit.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace co = boost::cobalt;
        namespace asio = boost::asio;
        using Endpoint = asio::ip::tcp::endpoint;
        using Clock = std::chrono::steady_clock;
        constexpr std::string_view prefix = "d4:info";
        constexpr auto overhead = prefix.size() + 1;
        constexpr std::size_t max_torrent = V1Payload::max_torrent_bytes;

        auto verify(std::string_view torrent, const InfoHash& hash) -> std::optional<V2Hash>
        {
            const auto info = torrent.substr(prefix.size(), torrent.size() - overhead);
            auto digest = checksum::DigestEngine::create("sha-1");
            if (!digest)
                throw std::runtime_error("SHA-1 unavailable");
            digest->update(std::as_bytes(std::span(info)));
            if (!std::ranges::equal(digest->finalizeBytes(), hash))
                throw ProtocolError("Metadata info-hash mismatch");
            return validateMetadataTorrent(torrent, hash);
        }
    } // namespace

    struct MetadataDownload::Attempt
    {
            BudgetSlot& slot_;
            std::uint32_t limit_;
            std::chrono::milliseconds timeout_;
            const MetadataFlow* flow_;
            const BtNetworkOptions* network_;
            CryptoPolicy crypto_{};
            net::UtpContext* utp_{};
            std::size_t bind_index_{};
            net::CobaltTcpSocket socket_{co::this_thread::get_executor()};
            net::UtpConnectCancel utp_cancel_{};
            std::optional<PeerWire> wire_{};
            asio::steady_timer timer_{co::this_thread::get_executor()};
            Clock::time_point deadline_{Clock::now() + timeout_};
            std::optional<asio::steady_timer> pacing_{};
            bool done_{}, expired_{}, closed_{}, alive_{true};

            void close() noexcept
            {
                closed_ = true;
                alive_ = false;
                if (pacing_)
                    pacing_->cancel();
                if (wire_)
                    wire_->cancel();
                else
                {
                    utp_cancel_.cancel();
                    boost::system::error_code ignored;
                    socket_.close(ignored);
                }
            }

            auto watch() -> co::promise<void>
            {
                while (!done_)
                {
                    timer_.expires_at(deadline_);
                    const auto [ec] = co_await co::as_tuple(timer_.async_wait(co::use_op));
                    if (done_ || ec)
                        co_return;
                    if (Clock::now() >= deadline_)
                    {
                        expired_ = true;
                        close();
                        co_return;
                    }
                }
            }

            auto limited() const -> bool
            {
                return flow_ && (!flow_->task_.unlimited() ||
                                 (flow_->shared_ && !flow_->shared_->unlimited()));
            }

            auto reserve(std::size_t bytes) -> co::promise<bool>
            {
                while (limited())
                {
                    auto wait = flow_->task_.availableIn(bytes);
                    if (flow_->shared_)
                        wait = std::max(wait, flow_->shared_->availableIn(bytes));
                    if (wait.count() <= 0)
                    {
                        (void)flow_->task_.reserve(bytes);
                        if (flow_->shared_)
                            (void)flow_->shared_->reserve(bytes);
                        break;
                    }
                    // Drain outstanding replies before sleeping for the next quota.
                    if (slot_.pending())
                        co_return false;
                    if (!pacing_)
                        pacing_.emplace(co::this_thread::get_executor());
                    const auto delay =
                        std::min(wait, std::chrono::nanoseconds(std::chrono::milliseconds(250)));
                    deadline_ = Clock::now() + timeout_ + delay;
                    pacing_->expires_after(delay);
                    co_await pacing_->async_wait(co::use_op);
                    if (closed_)
                        throw boost::system::system_error(asio::error::operation_aborted);
                }
                co_return true;
            }

            void received(std::size_t bytes)
            {
                slot_.release(1);
                if (flow_ && flow_->received_)
                    flow_->received_(bytes);
                deadline_ = Clock::now() + timeout_;
            }

            auto readInfo(PeerWire& wire) -> co::promise<std::string>
            {
                if (!wire.extensionsNegotiated())
                    throw ProtocolError("Peer lacks extensions");
                co_await wire.startExtensions(1);

                std::string torrent;
                std::array<std::uint32_t, 4> pending{};
                const auto window = std::min(slot_.limits().requests_, 4U);
                std::uint32_t next = 0, size = 0;
                const auto setSize = [&](std::uint32_t bytes)
                {
                    if (bytes > limit_ || (size && bytes != size))
                        throw ProtocolError("Invalid metadata size");
                    size = bytes;
                };
                for (;;)
                {
                    // Without metadata_size only piece zero can establish the size.
                    const auto count = size ? (size + block_size - 1) / block_size : 1U;
                    while (wire.remoteMetadataId() && next < count && slot_.pending() < window)
                    {
                        // Without metadata_size, reserve a full first block.
                        if (limited() &&
                            !(co_await reserve(size ? std::min(block_size, size - next * block_size)
                                                    : block_size)))
                            break;
                        const auto header = encodeMetadataHeader(MetadataType::request, next);
                        pending[slot_.pending()] = next++;
                        slot_.request();
                        co_await wire.writeMetadataMessage(header.bytes());
                    }
                    if (next == count && !slot_.pending())
                        co_return torrent;

                    const auto message = co_await wire.readMessage();
                    if (Clock::now() >= deadline_)
                        throw ProtocolError("Metadata peer timed out");
                    if (message.id_ != MessageId::extended)
                        continue;
                    const auto extension = message.extension();
                    if (!extension.id_)
                    {
                        if (!wire.remoteMetadataId())
                            throw ProtocolError("Peer lacks metadata extension");
                        if (wire.remoteMetadataSize())
                            setSize(wire.remoteMetadataSize());
                        continue;
                    }
                    const auto view = decodeMetadata(extension.body_);
                    if (!view)
                        continue;
                    if (view->type_ == MetadataType::request)
                    {
                        const auto reject =
                            encodeMetadataHeader(MetadataType::reject, view->piece_);
                        co_await wire.writeMetadataMessage(reject.bytes());
                        continue;
                    }

                    auto outstanding = std::span(pending).first(slot_.pending());
                    const auto match = std::ranges::find(outstanding, view->piece_);
                    if (match == outstanding.end())
                        throw ProtocolError("Unrequested metadata piece");
                    if (view->type_ == MetadataType::reject)
                        throw ProtocolError("Metadata request rejected");
                    setSize(view->total_);
                    if (torrent.empty())
                    {
                        torrent.resize(size + overhead);
                        std::memcpy(torrent.data(), prefix.data(), prefix.size());
                        torrent.back() = 'e';
                    }
                    // The codec has checked both the index and the exact tail length.
                    std::memcpy(torrent.data() + prefix.size() + view->piece_ * block_size,
                                view->block_.data(), view->block_.size());
                    *match = outstanding.back();
                    received(view->block_.size());
                }
            }

            auto receive(const Endpoint& endpoint, const InfoHash& hash, const PeerId& local,
                         V2Metadata* v2, V2Mode mode, core::BlockingPool& pool)
                -> co::promise<std::string>
            {
                auto conn = co_await connectBtPeerStream(socket_, endpoint, network_, bind_index_,
                                                         utp_, &utp_cancel_, alive_);
                if (!alive_)
                    throw boost::system::system_error(asio::error::operation_aborted);
                auto stream = std::move(conn.stream_);
                if (crypto_.enabled())
                    stream = co_await initiateMseHandshake(std::move(stream), hash, crypto_);
                auto& wire = wire_.emplace(std::move(stream));
                if (!v2)
                {
                    co_await wire.writeHandshake(hash, local);
                    validateHandshake(co_await wire.readHandshake(), hash, local);
                    co_return co_await readInfo(wire);
                }

                co_await wire.initiateV2(v2->identity_, local, mode);
                if (!v2->ready())
                {
                    const auto raw = co_await readInfo(wire);
                    co_await pool.asyncRun([&] { v2->prepare(raw, limit_ + overhead, false); });
                    if (closed_)
                        throw boost::system::system_error(asio::error::operation_aborted);
                }
                // A v1-only peer may have supplied all the info we need. Retain
                // it for the next connection, but never send BEP 52 messages on v1.
                if (v2->pending() && !wire.isV2())
                    throw ProtocolError("V2 peer required for missing layers");
                // Hash requests are independent of ut_metadata and of the choke state.
                // A replacement peer need only supply the remaining verified ranges.
                while (v2->pending())
                {
                    const auto req = v2->request();
                    if (limited())
                    {
                        // A 512-hash reply plus siblings can exceed the minimum burst.
                        auto left = req.responseCount() * sizeof(V2Hash);
                        while (left)
                        {
                            const auto chunk = std::min<std::size_t>(left, block_size);
                            co_await reserve(chunk);
                            left -= chunk;
                        }
                    }
                    slot_.request();
                    const HashAnchor root{req.root_, req.base_ + req.proof_layers_ + 1, 0};
                    co_await wire.writeHashRequest(req, root, pool);
                    for (;;)
                    {
                        const auto msg = co_await wire.readMessage();
                        if (Clock::now() >= deadline_)
                            throw ProtocolError("V2 hash request timed out");
                        if (msg.id_ == MessageId::hash_reject)
                            throw ProtocolError("V2 hash request rejected");
                        if (msg.id_ != MessageId::hashes)
                            continue;
                        const auto hashes = msg.payload_.subspan(hash_fields_size);
                        v2->accept(hashes);
                        received(hashes.size());
                        break;
                    }
                }
                co_return std::string{};
            }

            auto fetch(const Endpoint& endpoint, const InfoHash& hash, const PeerId& local,
                       V2Metadata* v2, V2Mode mode, core::BlockingPool& pool)
                -> co::promise<std::string>
            {
                slot_.openPeer();
                const boost::scope::scope_exit release(
                    [&]
                    {
                        slot_.release(slot_.pending());
                        slot_.closePeer();
                    });
                auto watchdog = watch();
                std::string result;
                std::exception_ptr failure;
                try
                {
                    result = co_await receive(endpoint, hash, local, v2, mode, pool);
                }
                catch (...)
                {
                    failure = std::current_exception();
                }
                done_ = true;
                close();
                timer_.cancel();
                co_await watchdog;
                if (expired_)
                    throw ProtocolError("Metadata peer timed out");
                if (failure)
                    std::rethrow_exception(failure);
                co_return result;
            }
    };

    MetadataDownload::MetadataDownload(SessionBudget& budget, core::BlockingPool& pool,
                                       const MetadataFlow* flow,
                                       std::shared_ptr<const BtNetworkOptions> network,
                                       CryptoPolicy crypto, net::UtpContext* utp)
        : budget_(budget), pool_(pool), flow_(flow), network_(std::move(network)), crypto_(crypto),
          utp_(utp)
    {
    }

    void MetadataDownload::cancel() noexcept
    {
        cancelled_ = true;
        if (slot_)
            slot_->wake();
        if (active_)
            active_->close();
    }

    auto MetadataDownload::run(InfoHash hash, PeerId local, std::vector<Endpoint> peers,
                               std::chrono::milliseconds timeout, V2Transfer* transfer, V2Mode mode)
        -> co::promise<std::string>
    {
        if (std::exchange(started_, true) || timeout.count() <= 0)
            throw std::invalid_argument("Invalid metadata download");
        std::optional<BudgetSlot> single;
        auto* v2 = transfer && transfer->metadata_ ? &*transfer->metadata_ : nullptr;
        auto& lease = transfer ? transfer->lease_ : single;
        const bool fresh = !lease;
        if (fresh)
            lease.emplace(budget_);
        auto& slot = *lease;
        const auto bytes = std::min<std::uint64_t>(slot.limits().piece_bytes_, max_torrent);
        if (bytes <= overhead)
            throw std::length_error("Insufficient metadata budget");
        slot_ = &slot;
        const boost::scope::scope_exit reset([&] { slot_ = nullptr; });
        if (fresh)
        {
            co_await slot.acquire(bytes, cancelled_);
            if (v2 && !v2->cached_.empty())
            {
                co_await pool_.asyncRun([&] { v2->prepare(v2->cached_, bytes, true); });
                if (cancelled_)
                    throw boost::system::system_error(asio::error::operation_aborted);
            }
        }

        std::array<Endpoint, 4> tried;
        std::size_t attempts = 0;
        std::exception_ptr last;
        std::size_t connect_seq = 0;
        for (const auto& endpoint : peers)
        {
            if (cancelled_ || attempts == tried.size())
                break;
            if (network_ && network_->disable_ipv6_ && endpoint.address().is_v6())
                continue;
            if (std::ranges::contains(std::span(tried).first(attempts), endpoint))
                continue;
            tried[attempts++] = endpoint;
            try
            {
                std::string torrent;
                {
                    Attempt peer{slot,           static_cast<std::uint32_t>(bytes - overhead),
                                 timeout,        flow_,
                                 network_.get(), crypto_,
                                 utp_,           connect_seq++};
                    active_ = &peer;
                    const boost::scope::scope_exit clear([&] { active_ = nullptr; });
                    torrent = co_await peer.fetch(endpoint, hash, local, v2, mode, pool_);
                }
                if (cancelled_)
                    break;
                co_await pool_.asyncRun(
                    [&]
                    {
                        if (v2)
                            torrent = v2->finish();
                        else if (const auto full = verify(torrent, hash))
                        {
                            if (!transfer)
                                throw ProtocolError("Hybrid metadata requires a layer session");
                            V2Metadata hybrid({*full, hash}, {});
                            hybrid.prepare(torrent, bytes, false);
                            if (hybrid.pending())
                            {
                                // Hand the verified plan back to discovery. This connection
                                // negotiated plain v1 and cannot carry BEP 52 requests.
                                transfer->metadata_.emplace(std::move(hybrid));
                                transfer->provider_ = endpoint;
                                torrent.clear();
                            }
                            else
                                torrent = hybrid.finish();
                        }
                    });
                if (!cancelled_)
                    co_return torrent;
            }
            catch (const ProtocolError&)
            {
                last = std::current_exception();
            }
            catch (const boost::system::system_error&)
            {
                last = std::current_exception();
            }
        }
        if (cancelled_)
            throw boost::system::system_error(asio::error::operation_aborted);
        if (last)
            std::rethrow_exception(last);
        throw ProtocolError("No metadata peers");
    }
} // namespace aria2_next::bt::native
