#pragma once

#include "protocol/bt/native/V2PeerProtocol.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace aria2_next::bt::native
{
    // One parent owns the same verified ranges across candidate batches.
    class V2Metadata
    {
        public:
            V2Metadata(V2Identity identity, std::string_view cached, bool preserveOuter = false)
                : cached_(cached), identity_(identity), preserve_outer_(preserveOuter)
            {
            }
            const std::string_view cached_;
            V2Identity identity_;
            bool private_{};

            // Only publish the plan after validating the exact, original info bytes.
            void prepare(std::string_view torrent, std::size_t limit, bool cached);
            [[nodiscard]] auto ready() const noexcept -> bool { return !torrent_.empty(); }
            [[nodiscard]] auto pending() const noexcept -> bool
            {
                return cursor_ < missing_.size();
            }
            [[nodiscard]] auto request() const -> HashRequest;
            void accept(std::span<const std::byte> hashes);
            auto finish() -> std::string;

        private:
            struct Layer
            {
                    V2Hash root_;
                    std::uint32_t count_, height_;
                    std::size_t offset_;
            };
            bool preserve_outer_;
            std::string torrent_;
            std::vector<Layer> missing_;
            std::size_t cursor_{};
            std::uint32_t base_{}, first_{};
    };
} // namespace aria2_next::bt::native
