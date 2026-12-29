#pragma once

#include "protocol/http/Http2Session.hpp"
#include "protocol/http/HttpClient.hpp"
#include "protocol/http/PoolKey.hpp"

#include <chrono>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::protocol::http
{
    [[nodiscard]] auto makeHttp2Budget(Http2Limits limits) -> std::shared_ptr<Http2IdleBudget>;

    // One pool per I/O executor. Only its idle budget crosses executor boundaries.
    class Http2Pool
    {
        public:
            using Clock = std::chrono::steady_clock;
            explicit Http2Pool(std::shared_ptr<Http2IdleBudget> budget);
            void put(const PoolKey& key, const std::shared_ptr<Http2Session>& session);
            [[nodiscard]] auto
            asyncOpen(const PoolKey& key, std::string_view method, std::string_view authority,
                      std::string_view path,
                      std::span<const std::pair<std::string, std::string>> headers,
                      std::uint32_t timeout, Clock::time_point& deadline)
                -> boost::cobalt::promise<std::shared_ptr<Http2StreamHandle>>;
            void clear() noexcept;
            void received(bool reused) noexcept;
            void retry() noexcept;
            [[nodiscard]] auto stats() const -> Http2PoolStats;

        private:
            struct Impl;
            std::shared_ptr<Impl> impl_;
    };
} // namespace aria2_next::protocol::http
