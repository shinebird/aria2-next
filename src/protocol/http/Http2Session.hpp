#pragma once

#include "net/AnyStream.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::protocol::http
{
    struct Http2ResponseHeaders
    {
            std::uint32_t status_code_ = 0U;
            std::vector<std::pair<std::string, std::string>> headers_;
    };

    class Http2Session;

    class Http2StreamHandle
    {
        public:
            struct State;

            Http2StreamHandle(std::shared_ptr<Http2Session> session,
                              std::shared_ptr<State> state) noexcept;
            ~Http2StreamHandle();

            Http2StreamHandle(Http2StreamHandle&&) noexcept = default;
            auto operator=(Http2StreamHandle&& other) noexcept -> Http2StreamHandle&;

            Http2StreamHandle(const Http2StreamHandle&) = delete;
            auto operator=(const Http2StreamHandle&) -> Http2StreamHandle& = delete;

            [[nodiscard]] auto asyncReadHeaders() -> boost::cobalt::promise<Http2ResponseHeaders>;
            [[nodiscard]] auto asyncReadData(std::span<std::byte> out)
                -> boost::cobalt::promise<std::size_t>;
            [[nodiscard]] auto eof() const noexcept -> bool;
            auto close() noexcept -> void;

        private:
            std::shared_ptr<Http2Session> session_;
            std::shared_ptr<State> state_;
    };

    class Http2Session : public std::enable_shared_from_this<Http2Session>
    {
        public:
            struct Impl;

            static auto create(net::AnyStream stream) -> std::shared_ptr<Http2Session>;
            ~Http2Session();

            Http2Session(const Http2Session&) = delete;
            auto operator=(const Http2Session&) -> Http2Session& = delete;

            [[nodiscard]] auto isAlive() const noexcept -> bool;
            [[nodiscard]] auto activeStreams() const noexcept -> std::size_t;
            [[nodiscard]] auto inUse() const noexcept -> bool;
            [[nodiscard]] auto draining() const noexcept -> bool;
            [[nodiscard]] auto paused() const noexcept -> bool;
            void observe(std::function<void()> changed);
            [[nodiscard]] auto canAcceptNewStream() const noexcept -> bool;
            [[nodiscard]] auto
            openStream(std::string_view method, std::string_view scheme, std::string_view authority,
                       std::string_view path,
                       std::span<const std::pair<std::string, std::string>> headers)
                -> std::shared_ptr<Http2StreamHandle>;
            void retire() noexcept;
            auto close() noexcept -> void;

        private:
            friend class Http2StreamHandle;
            explicit Http2Session(net::AnyStream stream);
            auto startLoops() -> void;
            auto consumeWindow(std::int32_t stream_id, std::size_t bytes) noexcept -> void;
            auto consumeConnectionWindow(std::size_t bytes) noexcept -> void;
            auto cancelStream(std::int32_t stream_id) noexcept -> void;

            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::protocol::http
