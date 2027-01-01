#pragma once

#include <cstdint>
#include <string>

namespace aria2_next::protocol::http
{
    struct PoolKey
    {
            bool is_https_ = false;
            std::string host_;
            std::uint16_t port_ = 80U;
            std::string proxy_key_;
            std::string tls_key_;
            std::uint64_t tls_generation_ = 0;

            auto operator==(const PoolKey&) const -> bool = default;
    };

} // namespace aria2_next::protocol::http
