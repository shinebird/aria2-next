#include "protocol/bt/native/SingleFileDownload.hpp"

#include "checksum/DigestEngine.hpp"
#include "protocol/bt/BtSession.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <boost/asio/error.hpp>
#include <boost/endian/conversion.hpp>
#include <boost/system/system_error.hpp>

#include <openssl/evp.h>

namespace aria2_next::bt::native
{
    namespace
    {
        using View = std::span<const std::byte>;

        struct Seed
        {
                explicit Seed(std::size_t count) : count_(count), bits_((count + 7) / 8) {}

                auto has(std::uint32_t index) const -> bool
                {
                    return (bits_[index / 8] & std::byte(0x80U >> (index % 8))) != std::byte{};
                }

                void update(const MessageView& m)
                {
                    if (m.keepAlive())
                        return;
                    switch (*m.id_)
                    {
                    case MessageId::bitfield:
                        if (announced_ || m.payload_.size() != bits_.size())
                            throw ProtocolError("Unexpected seed bitfield");
                        if (count_ % 8 && (std::to_integer<unsigned>(m.payload_.back()) &
                                           (0xffU >> (count_ % 8))))
                            throw ProtocolError("Nonzero seed bitfield padding");
                        std::ranges::copy(m.payload_, bits_.begin());
                        announced_ = true;
                        break;
                    case MessageId::have:
                    {
                        const auto index = m.haveIndex();
                        if (index >= count_)
                            throw ProtocolError("Invalid announced piece");
                        bits_[index / 8] |= std::byte(0x80U >> (index % 8));
                        announced_ = true;
                        break;
                    }
                    case MessageId::choke:
                        choked_ = true;
                        break;
                    case MessageId::unchoke:
                        choked_ = false;
                        break;
                    default:
                        break;
                    }
                }

                std::size_t count_;
                std::vector<std::byte> bits_;
                bool announced_{};
                bool choked_{true};
        };

        enum class BlockState : std::uint8_t
        {
            missing,
            pending,
            complete
        };

        auto receivePiece(PeerWire& peer, Seed& seed, std::uint32_t index,
                          std::span<std::byte> data, std::span<BlockState> blocks,
                          FileTransferResult& result) -> boost::cobalt::promise<void>
        {
            std::ranges::fill(blocks, BlockState::missing);
            std::uint32_t pending = 0;
            std::uint32_t next = 0;
            std::size_t complete = 0;
            const auto request =
                [index, size = static_cast<std::uint32_t>(data.size())](std::uint32_t block)
            {
                const auto offset = block * block_size;
                return BlockRequest{index, offset, std::min(block_size, size - offset)};
            };
            while (complete < blocks.size())
            {
                while (!seed.choked_ && seed.has(index) &&
                       pending < SingleFileDownload::request_window && next < blocks.size())
                {
                    const auto block = next++;
                    if (blocks[block] == BlockState::complete)
                        continue;
                    co_await peer.writeRequest(request(block));
                    blocks[block] = BlockState::pending;
                    result.peak_requests_ = std::max(result.peak_requests_, ++pending);
                }

                const auto message = co_await peer.readMessage();
                if (message.id_ != MessageId::piece)
                {
                    seed.update(message);
                    if (message.id_ == MessageId::choke)
                    {
                        // The peer may discard outstanding requests. Keep received blocks.
                        std::ranges::replace(blocks, BlockState::pending, BlockState::missing);
                        next = pending = 0;
                    }
                    continue;
                }

                // PeerWire guarantees the two-word header. Check the full tuple before copying.
                const auto* p = reinterpret_cast<const unsigned char*>(message.payload_.data());
                const auto offset = boost::endian::load_big_u32(p + 4);
                if (offset % block_size || offset >= data.size())
                    throw ProtocolError("Invalid piece block offset");
                const auto block = offset / block_size;
                const auto bytes = message.pieceData(request(block));
                if (blocks[block] == BlockState::complete || seed.choked_)
                    continue;
                if (blocks[block] != BlockState::pending)
                    throw ProtocolError("Unrequested piece block");
                std::ranges::copy(bytes, data.subspan(offset).begin());
                blocks[block] = BlockState::complete;
                --pending;
                ++complete;
            }
        }
    } // namespace

    auto V1Payload::verifyPiece(std::uint32_t index, std::span<const std::byte> data) const -> bool
    {
        if (v2_)
        {
            const auto result = v2_->checkPiece(index, data);
            if (result == V2Payload::Check::inconsistent)
                throw Error(core::ExitCode::file_io_error, "Inconsistent v1 and v2 piece hashes");
            return result == V2Payload::Check::valid;
        }
        if (index >= piece_hashes_.size())
            return false;
        thread_local std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),
                                                                                 EVP_MD_CTX_free);
        if (!ctx)
            throw std::runtime_error("Missing v1 piece digest");
        if (EVP_DigestInit_ex(ctx.get(), EVP_sha1(), nullptr) != 1 ||
            EVP_DigestUpdate(ctx.get(), data.data(), data.size()) != 1)
            throw std::runtime_error("v1 piece SHA-1 failed");
        std::array<std::byte, 20> out{};
        unsigned out_len = 0;
        if (EVP_DigestFinal_ex(ctx.get(), reinterpret_cast<unsigned char*>(out.data()), &out_len) !=
                1 ||
            out_len != out.size())
            throw std::runtime_error("v1 piece SHA-1 finalize failed");
        return out == piece_hashes_[index];
    }

    void SingleFileDownload::cancel() noexcept
    {
        cancelled_ = true;
        peer_.cancel();
    }

    auto SingleFileDownload::run(V1Payload file, PeerId local,
                                 pro::proxy<storage::DiskAdaptorFacade> disk)
        -> boost::cobalt::promise<FileTransferResult>
    {
        if (std::exchange(started_, true))
            throw std::logic_error("Already started this transfer");
        struct ClosePeer
        {
                PeerWire& wire_;
                ~ClosePeer() { wire_.close(); }
        } close{peer_};
        const auto check = [this]
        {
            if (cancelled_)
                throw boost::system::system_error(boost::asio::error::operation_aborted);
        };
        check();
        if (!file.valid() || !disk)
            throw std::invalid_argument("Invalid single-file transfer");

        co_await peer_.writeHandshake(file.info_hash_, local);
        validateHandshake(co_await peer_.readHandshake(), file.info_hash_, local);
        if (peer_.extensionsNegotiated())
            co_await peer_.startExtensions();
        co_await peer_.writeControl(MessageId::interested);
        check();
        co_await disk->openOrCreate(file.length_, true);
        check();

        Seed seed(file.pieceCount());
        FileTransferResult result{};
        const auto capacity =
            static_cast<std::size_t>(std::min<std::uint64_t>(file.length_, file.piece_size_));
        std::vector<std::byte> data(capacity);
        std::vector<BlockState> blocks((capacity + block_size - 1) / block_size);
        for (std::uint32_t i = 0; i < file.pieceCount(); ++i)
        {
            const auto n = static_cast<std::size_t>(
                std::min<std::uint64_t>(file.length_ - result.written_, file.piece_size_));
            auto current = std::span(data).first(n);
            auto states = std::span(blocks).first((n + block_size - 1) / block_size);
            for (std::uint32_t attempt = 0;; ++attempt)
            {
                co_await receivePiece(peer_, seed, i, current, states, result);
                check();
                bool valid = false;
                co_await pool_.asyncRun([&] { valid = file.verifyPiece(i, current); });
                check();
                if (valid)
                    break;
                if (attempt >= max_retries)
                    throw ProtocolError("Piece verification retry limit reached");
                ++result.retries_;
            }
            // One owned buffer and one outstanding write. No next read before completion.
            co_await disk->writeAt(result.written_, current);
            check();
            result.written_ += n;
        }
        co_await disk->flushAndClose();
        check();
        co_return result;
    }
} // namespace aria2_next::bt::native
