#pragma once

#include "net/AnyStream.hpp"
#include "protocol/bt/native/PeerExtensions.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include <boost/cobalt/promise.hpp>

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
            [[nodiscard]] auto extensionsNegotiated() const noexcept -> bool
            {
                return local_extensions_ && remote_extensions_.value_or(false);
            }

            // Call after checking the remote identity, before starting the regular writer.
            auto startExtensions(std::uint8_t metadata_id = 0, std::uint32_t metadata_size = 0,
                                 std::uint8_t pex_id = 0, std::uint16_t listen_port = 0)
                -> boost::cobalt::promise<void>;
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

            // Extended messages expose handshake updates (ID zero) or locally enabled extensions.
            // The returned view borrows the receive buffer until the next read.
            auto readMessage() -> boost::cobalt::promise<MessageView>;
            auto writeKeepAlive() -> boost::cobalt::promise<void>;
            auto writeControl(MessageId id) -> boost::cobalt::promise<void>;
            auto writeHave(std::uint32_t piece) -> boost::cobalt::promise<void>;
            auto writeBitfield(std::span<const std::byte> bits) -> boost::cobalt::promise<void>;
            auto writeRequest(BlockRequest request) -> boost::cobalt::promise<void>;
            auto writeCancel(BlockRequest request) -> boost::cobalt::promise<void>;
            auto writePiece(BlockRequest request, std::span<const std::byte> data)
                -> boost::cobalt::promise<void>;

            // A cancelled frame may have been partially transferred. Do not reuse the connection.
            void cancel() noexcept;
            void close() noexcept;

        private:
            auto fillInput(std::size_t required) -> boost::cobalt::promise<void>;
            auto writeFrame(std::span<const std::byte> header, std::span<const std::byte> body = {})
                -> boost::cobalt::promise<void>;

            net::AnyStream stream_;
            std::vector<std::byte> input_;
            std::size_t begin_{};
            std::size_t end_{};
            PeerExtensions extensions_;
            std::optional<bool> remote_extensions_;
            bool local_extensions_{};
            bool reading_{};
            bool writing_{};
            bool closed_{};
    };
} // namespace aria2_next::bt::native
