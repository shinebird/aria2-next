#pragma once

#include "net/DnsResolver.hpp"
#include "net/HandshakeSplit.hpp"
#include "net/ProxyTunnel.hpp"
#include "net/TlsContextFactory.hpp"
#include "protocol/ftp/FtpReply.hpp"
#include "util/Netrc.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::protocol::ftp
{
    struct FtpClientConfig
    {
            std::string ftp_user_;
            std::string ftp_passwd_;
            std::shared_ptr<const util::NetrcStore> netrc_;
            bool pasv_ = true;
            bool reuse_connection_ = true;
            FtpTransferType transfer_type_ = FtpTransferType::binary;
            FtpSecurityMode default_security_ = FtpSecurityMode::none;
            bool check_certificate_ = true;
            std::size_t tls_split_size_ = 0U;
            net::TlsSplitMode tls_split_mode_ = net::TlsSplitMode::record;
            net::ProxyConfig proxy_;
            std::string no_proxy_;
            std::size_t socket_recv_buffer_size_ = 0U;
    };

    struct FtpProbeResult
    {
            std::optional<std::uint64_t> total_length_;
            bool accept_ranges_ = false;
            std::optional<std::chrono::system_clock::time_point> remote_mtime_;
            std::string suggested_filename_;
            bool is_ftps_ = false;
    };

    struct FtpProbeOptions
    {
            bool need_mtime_ = true;
            bool need_rest_probe_ = true;
    };

    class FtpRangeStream
    {
        public:
            FtpRangeStream() noexcept;
            ~FtpRangeStream();

            FtpRangeStream(FtpRangeStream&&) noexcept;
            auto operator=(FtpRangeStream&&) noexcept -> FtpRangeStream&;

            FtpRangeStream(const FtpRangeStream&) = delete;
            auto operator=(const FtpRangeStream&) -> FtpRangeStream& = delete;

            [[nodiscard]] auto isPartialContent() const noexcept -> bool;
            [[nodiscard]] auto asyncReadChunk(std::span<std::byte> out)
                -> boost::cobalt::promise<std::size_t>;
            auto asyncFinishOrAbort() -> boost::cobalt::promise<void>;
            auto close() noexcept -> void;

        private:
            friend class FtpClient;
            struct Impl;
            std::unique_ptr<Impl> impl_;
            explicit FtpRangeStream(std::unique_ptr<Impl> impl) noexcept;
    };

    class FtpClient
    {
        public:
            FtpClient(net::DnsResolver& resolver, net::ClientTlsContext& tls_context,
                      FtpClientConfig config);
            ~FtpClient();

            FtpClient(const FtpClient&) = delete;
            auto operator=(const FtpClient&) -> FtpClient& = delete;

            [[nodiscard]] auto asyncProbe(std::string uri, FtpProbeOptions options = {})
                -> boost::cobalt::promise<FtpProbeResult>;

            [[nodiscard]] auto asyncOpenRange(std::string uri, std::uint64_t range_start,
                                              std::optional<std::uint64_t> range_end_inclusive)
                -> boost::cobalt::promise<FtpRangeStream>;

        private:
            friend class FtpRangeStream;
            struct Impl;
            std::shared_ptr<Impl> impl_;
    };
} // namespace aria2_next::protocol::ftp
