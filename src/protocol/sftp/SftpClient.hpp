#pragma once

#include "net/DnsResolver.hpp"
#include "net/ProxyTunnel.hpp"
#include "util/Netrc.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::protocol::sftp
{
    struct SftpClientConfig
    {
            std::string user_;
            std::string password_;
            std::shared_ptr<const util::NetrcStore> netrc_;
            std::string public_key_path_;
            std::string private_key_path_;
            std::string expected_host_key_md_;
            net::ProxyConfig proxy_;
            std::string no_proxy_;
            std::size_t socket_recv_buffer_size_ = 0U;
    };

    struct SftpProbeResult
    {
            std::uint64_t total_length_ = 0U;
            bool accept_ranges_ = true;
            std::optional<std::chrono::system_clock::time_point> remote_mtime_;
            std::string suggested_filename_;
    };

    class SftpRangeStream
    {
        public:
            SftpRangeStream() noexcept;
            ~SftpRangeStream();

            SftpRangeStream(SftpRangeStream&&) noexcept;
            auto operator=(SftpRangeStream&&) noexcept -> SftpRangeStream&;

            SftpRangeStream(const SftpRangeStream&) = delete;
            auto operator=(const SftpRangeStream&) -> SftpRangeStream& = delete;

            [[nodiscard]] auto asyncReadChunk(std::span<std::byte> out)
                -> boost::cobalt::promise<std::size_t>;
            auto asyncFinish() -> boost::cobalt::promise<void>;
            auto close() noexcept -> void;

        private:
            friend class SftpClient;
            struct Impl;
            std::unique_ptr<Impl> impl_;
            explicit SftpRangeStream(std::unique_ptr<Impl> impl) noexcept;
    };

    class SftpClient
    {
        public:
            SftpClient(net::DnsResolver& resolver, SftpClientConfig config);
            ~SftpClient();

            SftpClient(const SftpClient&) = delete;
            auto operator=(const SftpClient&) -> SftpClient& = delete;

            [[nodiscard]] auto asyncProbe(std::string uri)
                -> boost::cobalt::promise<SftpProbeResult>;

            [[nodiscard]] auto asyncOpenRange(std::string uri, std::uint64_t range_start,
                                              std::optional<std::uint64_t> range_end_inclusive)
                -> boost::cobalt::promise<SftpRangeStream>;

        private:
            friend class SftpRangeStream;
            struct Impl;
            std::shared_ptr<Impl> impl_;
    };
} // namespace aria2_next::protocol::sftp
