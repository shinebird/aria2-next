#pragma once

#include "protocol/bt/native/DhtProtocol.hpp"

#include <chrono>
#include <initializer_list>
#include <memory>
#include <optional>
#include <span>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    class DhtResponder;

    // Use on one serialized Cobalt executor. Bind at most one socket per family.
    class DhtRpc
    {
        public:
            explicit DhtRpc(std::initializer_list<DhtNode> local);
            explicit DhtRpc(std::span<const DhtNode> local);
            ~DhtRpc();
            // The session owns the responder until shutdown has drained the sockets.
            void serve(DhtResponder& responder);
            DhtRpc(const DhtRpc&) = delete;
            auto operator=(const DhtRpc&) -> DhtRpc& = delete;

            [[nodiscard]] auto localEndpoint(boost::asio::ip::udp family) const
                -> boost::asio::ip::udp::endpoint;

            [[nodiscard]] auto localNode(boost::asio::ip::udp family) const
                -> std::optional<DhtNode>;

            // Cancel a single operation via its promise. A KRPC error is a valid reply.
            auto query(boost::asio::ip::udp::endpoint remote, DhtQuery request,
                       std::chrono::milliseconds timeout, std::optional<NodeId> expected = {})
                -> boost::cobalt::promise<DhtReply>;
            void stop() noexcept;
            // Abort and drain both families before releasing their ports.
            auto shutdown() -> boost::cobalt::promise<void>;

        private:
            struct Impl;
            std::shared_ptr<Impl> impl_;
    };
} // namespace aria2_next::bt::native
