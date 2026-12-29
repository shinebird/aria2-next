#pragma once

#include "net/TlsContextFactory.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::protocol::http
{
    struct AltSvcH3Hint
    {
            bool clear_ = false;
            std::uint16_t port_ = 443U;
            std::uint32_t max_age_sec_ = 86400U;
    };

    // Parses an RFC 7838 Alt-Svc header for a same-origin "h3" endpoint.
    // Returns std::nullopt when no applicable h3 entry or "clear" is present.
    [[nodiscard]] auto parseAltSvcH3(std::string_view header_value, std::uint16_t origin_port)
        -> std::optional<AltSvcH3Hint>;

    struct Http3ResponseHeaders
    {
            std::uint32_t status_code_ = 0U;
            std::vector<std::pair<std::string, std::string>> headers_;
    };

    class Http3Session;

    class Http3StreamHandle
    {
        public:
            struct State;

            Http3StreamHandle(std::shared_ptr<Http3Session> session,
                              std::shared_ptr<State> state) noexcept;
            ~Http3StreamHandle();

            Http3StreamHandle(Http3StreamHandle&&) noexcept = default;
            auto operator=(Http3StreamHandle&& other) noexcept -> Http3StreamHandle&;

            Http3StreamHandle(const Http3StreamHandle&) = delete;
            auto operator=(const Http3StreamHandle&) -> Http3StreamHandle& = delete;

            [[nodiscard]] auto asyncReadHeaders() -> boost::cobalt::promise<Http3ResponseHeaders>;
            [[nodiscard]] auto asyncReadData(std::span<std::byte> out)
                -> boost::cobalt::promise<std::size_t>;
            [[nodiscard]] auto eof() const noexcept -> bool;
            auto close() noexcept -> void;

        private:
            std::shared_ptr<Http3Session> session_;
            std::shared_ptr<State> state_;
    };

    class Http3Session : public std::enable_shared_from_this<Http3Session>
    {
        public:
            struct Impl;

            [[nodiscard]] static auto
            connect(const boost::asio::any_io_executor& ex,
                    const boost::asio::ip::udp::endpoint& peer, std::string_view sni_host,
                    std::shared_ptr<net::Http3TlsContext> tls, std::uint32_t connect_timeout_sec)
                -> boost::cobalt::promise<std::shared_ptr<Http3Session>>;
            ~Http3Session();

            Http3Session(const Http3Session&) = delete;
            auto operator=(const Http3Session&) -> Http3Session& = delete;

            [[nodiscard]] auto isAlive() const noexcept -> bool;
            [[nodiscard]] auto canAcceptNewStream() const noexcept -> bool;
            [[nodiscard]] auto sessionReused() const noexcept -> bool;
            [[nodiscard]] auto
            openStream(std::string_view method, std::string_view authority, std::string_view path,
                       std::span<const std::pair<std::string, std::string>> headers)
                -> std::shared_ptr<Http3StreamHandle>;
            auto close() noexcept -> void;
            void retire() noexcept;

        private:
            friend class Http3StreamHandle;
            void releaseHandle() noexcept;
            explicit Http3Session(std::unique_ptr<Impl> impl);
            auto onStreamDrained(std::int64_t stream_id) noexcept -> void;
            auto releaseClosedStreamCredit(std::uint64_t credit) noexcept -> void;
            auto cancelStream(std::int64_t stream_id) noexcept -> void;

            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::protocol::http
