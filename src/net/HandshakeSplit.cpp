#include "net/HandshakeSplit.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace aria2_next::net
{
    namespace
    {
        constexpr std::size_t tls_record_header_size = 5U;
        constexpr std::byte tls_content_type_handshake{0x16U};
        constexpr std::byte tls_handshake_client_hello{0x01U};
        constexpr std::size_t max_tls_record_payload = 16384U;
    } // namespace

    auto reframeTlsClientHelloRecords(std::span<const std::byte> tls_flight, std::size_t split_size)
        -> std::vector<std::vector<std::byte>>
    {
        std::vector<std::vector<std::byte>> frames;
        if (tls_flight.empty())
        {
            return frames;
        }

        if (split_size == 0U || tls_flight.size() <= tls_record_header_size)
        {
            frames.emplace_back(tls_flight.begin(), tls_flight.end());
            return frames;
        }

        if (tls_flight[0] != tls_content_type_handshake)
        {
            frames.emplace_back(tls_flight.begin(), tls_flight.end());
            return frames;
        }

        const std::size_t record_len =
            (static_cast<std::size_t>(std::to_integer<std::uint8_t>(tls_flight[3])) << 8U) |
            static_cast<std::size_t>(std::to_integer<std::uint8_t>(tls_flight[4]));

        if (record_len == 0U || tls_record_header_size + record_len > tls_flight.size())
        {
            frames.emplace_back(tls_flight.begin(), tls_flight.end());
            return frames;
        }

        const auto payload = tls_flight.subspan(tls_record_header_size, record_len);
        if (payload[0] != tls_handshake_client_hello || record_len <= split_size)
        {
            frames.emplace_back(tls_flight.begin(), tls_flight.end());
            return frames;
        }

        const std::size_t chunk_cap = std::min(split_size, max_tls_record_payload);
        const std::byte ver_major = tls_flight[1];
        const std::byte ver_minor = tls_flight[2];

        std::size_t offset = 0U;
        while (offset < payload.size())
        {
            const std::size_t take = std::min(chunk_cap, payload.size() - offset);
            std::vector<std::byte> rec(tls_record_header_size + take);
            rec[0] = tls_content_type_handshake;
            rec[1] = ver_major;
            rec[2] = ver_minor;
            rec[3] = static_cast<std::byte>((take >> 8U) & 0xFFU);
            rec[4] = static_cast<std::byte>(take & 0xFFU);
            const auto slice = payload.subspan(offset, take);
            std::ranges::copy(slice,
                              rec.begin() + static_cast<std::ptrdiff_t>(tls_record_header_size));
            frames.push_back(std::move(rec));
            offset += take;
        }

        const std::size_t consumed = tls_record_header_size + record_len;
        if (consumed < tls_flight.size())
        {
            const auto tail = tls_flight.subspan(consumed);
            frames.emplace_back(tail.begin(), tail.end());
        }

        return frames;
    }
} // namespace aria2_next::net
