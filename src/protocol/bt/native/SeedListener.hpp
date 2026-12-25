#pragma once

#include "core/RateLimiter.hpp"
#include "protocol/bt/native/PeerCrypto.hpp"
#include "protocol/bt/native/PeerWire.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <functional>
#include <memory>
#include <optional>

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::net
{
    class UtpContext;
}

namespace aria2_next::bt::native
{
    struct SeedOptions;
    struct UploadBudget
    {
            core::TokenBucket rate_;
            std::deque<boost::asio::steady_timer*> waiters_;
            // One connection may never request file data. Track the sum of peer
            // piece sizes separately from the buffers actually reserved for uploads.
            std::size_t connections_{}, capacity_{}, bytes_{};
            bool blocked_{};

            void setRate(std::uint64_t rate, bool blocked = false);
            auto acquire(std::size_t size) -> bool;
            void release(std::size_t size) noexcept;
            auto reservePiece(std::size_t size) -> bool;
            void releasePiece(std::size_t size) noexcept;
    };

    // All sockets, routes and upload reservations belong to the engine executor.
    class SeedListener
    {
        public:
            using Accept = std::function<void(std::unique_ptr<PeerWire>, const Handshake&,
                                              const boost::asio::ip::tcp::endpoint&)>;
            void observePort(std::function<void(std::uint16_t)> callback);
            SeedListener();
            ~SeedListener();
            auto port() const noexcept -> std::uint16_t;
            [[nodiscard]] auto utpContext() const noexcept -> net::UtpContext*;
            // Each successful open must be paired with close, including failed downloads.
            auto open(const SeedOptions& options, bool required = true) -> std::uint16_t;
            auto close(bool required = true) -> boost::cobalt::promise<void>;
            // Release an optional listen port to libtorrent without dropping live peers.
            auto yieldPort() -> bool;
            void attach(const InfoHash& hash, Accept accept, std::function<bool()> available,
                        std::function<void(std::exception_ptr)> fail,
                        std::function<void()> released = {}, CryptoPolicy crypto = {});
            void detach(const InfoHash& hash) noexcept;
            // A hybrid transfer publishes both identities in one executor turn.
            void attachSeed(const InfoHash& hash, const std::optional<InfoHash>& alias,
                            Accept accept, std::function<bool()> available,
                            std::function<void(std::exception_ptr)> fail,
                            std::function<void()> released = {}, CryptoPolicy crypto = {});
            void detachSeed(const InfoHash& hash, const std::optional<InfoHash>& alias) noexcept;
            UploadBudget uploads_;

        private:
            struct Impl;
            std::function<void(std::uint16_t)> observer_;
            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::bt::native
