#pragma once

#include "core/RateLimiter.hpp"
#include "protocol/bt/native/PeerWire.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <functional>
#include <memory>

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    struct SeedOptions;
    struct UploadBudget
    {
            core::TokenBucket rate_;
            std::deque<boost::asio::steady_timer*> waiters_;
            std::size_t connections_{}, bytes_{};
            bool blocked_{};

            void setRate(std::uint64_t rate, bool blocked = false);
            auto acquire(std::size_t size) -> bool;
            void release(std::size_t size) noexcept;
    };

    // All sockets, routes and upload reservations belong to the engine executor.
    class SeedListener
    {
        public:
            using Accept = std::function<void(std::unique_ptr<PeerWire>, const Handshake&,
                                              const boost::asio::ip::tcp::endpoint&)>;
            SeedListener();
            ~SeedListener();
            auto port() const noexcept -> std::uint16_t;
            // Each successful open must be paired with close, including failed downloads.
            auto open(const SeedOptions& options, bool required = true) -> std::uint16_t;
            auto close(bool required = true) -> boost::cobalt::promise<void>;
            // Release an optional listen port to libtorrent without dropping live peers.
            auto yieldPort() -> bool;
            void attach(const InfoHash& hash, Accept accept, std::function<bool()> available,
                        std::function<void(std::exception_ptr)> fail);
            void detach(const InfoHash& hash) noexcept;
            UploadBudget uploads_;

        private:
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::bt::native
