#pragma once

#include "net/AnyStream.hpp"
#include "protocol/bt/native/PeerExtensions.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"
#include "protocol/bt/native/V2PeerProtocol.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::core
{
    class BlockingPool;
}

namespace aria2_next::bt::native
{
    // One executor owns this connection. One read and one write may run concurrently.
    // Keep the wire and any outbound payload alive until their operations finish.
    class PeerWire
    {
        public:
            explicit PeerWire(net::AnyStream stream);
            PeerWire(const PeerWire&) = delete;
            auto operator=(const PeerWire&) -> PeerWire& = delete;

            // Incoming connections can select the torrent before validating its peer identity.
            auto readHandshake() -> boost::cobalt::promise<Handshake>;
            auto writeHandshake(Handshake handshake) -> boost::cobalt::promise<void>;

            // Offer BEP 10 on outbound connections and reply in kind on inbound ones.
            auto writeHandshake(const InfoHash& hash, const PeerId& id)
                -> boost::cobalt::promise<void>;
            void enableFastHandshake(bool enable) noexcept { offer_fast_ = enable; }
            [[nodiscard]] auto extensionsNegotiated() const noexcept -> bool
            {
                return local_extensions_.value_or(false) && remote_extensions_.value_or(false);
            }
            [[nodiscard]] auto fastNegotiated() const noexcept -> bool
            {
                return local_fast_.value_or(false) && remote_fast_.value_or(false);
            }

            // Explicit BEP 52 negotiation. The ordinary handshake never enables v2.
            auto initiateV2(V2Identity torrent, PeerId local, V2Mode mode)
                -> boost::cobalt::promise<Handshake>;
            auto acceptV2(V2Identity torrent, PeerId local, Handshake remote, bool allowUpgrade)
                -> boost::cobalt::promise<void>;
            [[nodiscard]] auto isV2() const noexcept { return v2_ != nullptr; }

            // One outstanding hash query per connection. The pool must outlive the connection.
            // readMessage exposes a hashes frame only after validation against the trusted anchor.
            auto writeHashRequest(HashRequest request, HashAnchor anchor, core::BlockingPool& pool)
                -> boost::cobalt::promise<void>;
            auto writeHashes(HashRequest request, std::span<const std::byte> hashes)
                -> boost::cobalt::promise<void>;
            auto writeHashReject(HashRequest request) -> boost::cobalt::promise<void>;
            auto writeReject(BlockRequest request) -> boost::cobalt::promise<void>;

            // Call after checking the remote identity, before starting the regular writer.
            auto startExtensions(std::uint8_t metadata_id = 0, std::uint32_t metadata_size = 0,
                                 std::uint8_t pex_id = 0, std::uint16_t listen_port = 0,
                                 std::string_view peer_agent = {}, std::uint8_t holepunch_id = 0,
                                 const boost::asio::ip::address* your_ip = nullptr,
                                 std::uint8_t donthave_id = 0, std::uint16_t reqq = 0)
                -> boost::cobalt::promise<void>;
            [[nodiscard]] auto remoteReqq() const noexcept -> std::uint32_t
            {
                return extensions_.remote_reqq_;
            }
            [[nodiscard]] auto yourIp() const noexcept
                -> const std::optional<boost::asio::ip::address>&
            {
                return extensions_.your_ip_;
            }
            [[nodiscard]] auto remoteMetadataId() const noexcept -> std::uint8_t
            {
                return extensions_.remote_metadata_;
            }
            [[nodiscard]] auto remoteMetadataSize() const noexcept -> std::uint32_t
            {
                return extensions_.remote_metadata_size_;
            }
            // Both spans must remain alive until the frame has been written.
            auto writeMetadataMessage(std::span<const std::byte> header,
                                      std::span<const std::byte> block = {})
                -> boost::cobalt::promise<void>;

            [[nodiscard]] auto isPex(ExtensionView view) const noexcept -> bool
            {
                return view.id_ && view.id_ == extensions_.local_pex_;
            }
            [[nodiscard]] auto remotePexId() const noexcept -> std::uint8_t
            {
                return extensions_.remote_pex_;
            }
            [[nodiscard]] auto remotePort() const noexcept -> std::uint16_t
            {
                return extensions_.listen_port_;
            }
            auto writePex(std::string_view body) -> boost::cobalt::promise<void>;

            [[nodiscard]] auto isHolePunch(ExtensionView view) const noexcept -> bool
            {
                return view.id_ && view.id_ == extensions_.local_holepunch_;
            }
            [[nodiscard]] auto remoteHolePunchId() const noexcept -> std::uint8_t
            {
                return extensions_.remote_holepunch_;
            }
            auto writeHolePunch(std::string_view body) -> boost::cobalt::promise<void>;

            [[nodiscard]] auto isDontHave(ExtensionView view) const noexcept -> bool
            {
                return view.id_ && view.id_ == extensions_.local_donthave_;
            }
            [[nodiscard]] auto remoteDontHaveId() const noexcept -> std::uint8_t
            {
                return extensions_.remote_donthave_;
            }
            auto writeDontHave(std::uint32_t piece) -> boost::cobalt::promise<void>;

            // Extended messages expose handshake updates (ID zero) or locally enabled extensions.
            // The returned view borrows the receive buffer until the next read.
            struct DirectPieceResult
            {
                    MessageView message_{};
                    std::uint32_t direct_len_{};
                    bool direct_{false};
            };
            using DirectPieceResolver = std::function<std::span<std::byte>(
                std::uint32_t piece, std::uint32_t offset, std::uint32_t length)>;
            auto readMessage() -> boost::cobalt::promise<MessageView>;
            auto readMessageDirect(const DirectPieceResolver& resolve)
                -> boost::cobalt::promise<DirectPieceResult>;
            auto writeKeepAlive() -> boost::cobalt::promise<void>;
            auto writeControl(MessageId id) -> boost::cobalt::promise<void>;
            auto writeHave(std::uint32_t piece) -> boost::cobalt::promise<void>;
            auto writePieceIndex(MessageId id, std::uint32_t piece) -> boost::cobalt::promise<void>;
            auto writeFastReject(BlockRequest request) -> boost::cobalt::promise<void>;
            auto writeBitfield(std::span<const std::byte> bits) -> boost::cobalt::promise<void>;
            auto writeRequest(BlockRequest request) -> boost::cobalt::promise<void>;
            auto writeCancel(BlockRequest request) -> boost::cobalt::promise<void>;
            auto writePiece(BlockRequest request, std::span<const std::byte> data)
                -> boost::cobalt::promise<void>;
            auto writeRaw(std::span<const std::byte> frames) -> boost::cobalt::promise<void>;
            auto writeVec(std::span<const std::span<const std::byte>> buffers)
                -> boost::cobalt::promise<void>;

            // A cancelled frame may have been partially transferred. Do not reuse the connection.
            void cancel() noexcept;
            void close() noexcept;

        private:
            auto fillInput(std::size_t required) -> boost::cobalt::promise<void>;
            auto writeFrame(std::span<const std::byte> header, std::span<const std::byte> body = {})
                -> boost::cobalt::promise<void>;

            struct PendingHashes
            {
                    HashRequest request_;
                    HashAnchor anchor_;
                    core::BlockingPool* pool_;
            };
            struct V2State
            {
                    std::optional<PendingHashes> pending_;
            };
            auto v2() -> V2State&;
            auto checkResponse(MessageView response) -> boost::cobalt::promise<void>;

            std::unique_ptr<V2State> v2_;
            net::AnyStream stream_;
            std::vector<std::byte> input_;
            std::array<std::byte, 13> direct_hdr_{};
            std::size_t begin_{};
            std::size_t end_{};
            PeerExtensions extensions_;
            std::optional<bool> remote_extensions_;
            std::optional<bool> local_extensions_;
            std::optional<bool> remote_fast_;
            std::optional<bool> local_fast_;
            bool offer_fast_{false};
            bool reading_{};
            bool writing_{};
            bool closed_{};
    };
} // namespace aria2_next::bt::native
