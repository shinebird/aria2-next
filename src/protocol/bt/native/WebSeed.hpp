#pragma once

#include "protocol/bt/native/BtHttpConnection.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::bt::native
{
    // One BEP 19 source. Paths are original UTF-8 torrent paths including
    // the top-level name, never local output names. Offsets are file-relative.
    class WebSeed
    {
        public:
            WebSeed(std::string_view url, bool multi, BtHttpTls tls = {});
            [[nodiscard]] auto target(std::string_view originalPath) const -> std::string;

            // Read consecutive blocks in one GET. Keep the destination alive
            // until completion and discard its contents if the request fails.
            auto read(std::string_view originalPath, std::uint64_t fileSize, std::uint64_t first,
                      std::span<std::byte> out, std::chrono::milliseconds timeout)
                -> boost::cobalt::promise<void>;
            void cancel() noexcept;

        private:
            auto fetch(std::string_view path, std::uint64_t size, std::uint64_t first,
                       std::span<std::byte> out) -> boost::cobalt::promise<bool>;
            BtHttpConnection connection_;
            bool multi_;
            std::string last_path_, target_;
    };
} // namespace aria2_next::bt::native
