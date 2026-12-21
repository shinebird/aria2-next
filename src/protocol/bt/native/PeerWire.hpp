#pragma once

#include "net/AnyStream.hpp"
#include "protocol/bt/native/PeerProtocol.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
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
            bool reading_{};
            bool writing_{};
            bool closed_{};
    };
} // namespace aria2_next::bt::native
