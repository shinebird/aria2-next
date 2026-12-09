#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace aria2_next::net
{
    enum class TlsSplitMode : std::uint8_t
    {
        tcp = 0,
        record = 1,
    };

    [[nodiscard]] auto reframeTlsClientHelloRecords(std::span<const std::byte> tls_flight,
                                                    std::size_t split_size)
        -> std::vector<std::vector<std::byte>>;
} // namespace aria2_next::net
