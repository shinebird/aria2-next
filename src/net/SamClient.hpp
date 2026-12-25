#pragma once

#include "net/AnyStream.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::net
{
    struct SamEndpoint
    {
            std::string host_{"127.0.0.1"};
            std::uint16_t port_{7656U};
    };

    // Accepts "host:port", "host", "[::1]:port", or "sam://host[:port]".
    [[nodiscard]] auto parseSamEndpoint(std::string_view spec) -> SamEndpoint;

    [[nodiscard]] auto isI2pHost(std::string_view host) noexcept -> bool;

    // Parses one SAMv3 KEY=VALUE reply line (handles double-quoted values).
    [[nodiscard]] auto parseSamReplyLine(std::string_view line)
        -> std::pair<std::string, std::map<std::string, std::string>>;

    struct SamAccepted
    {
            AnyStream stream_;
            std::string remote_destination_;
    };

    // Single-executor SAMv3 (3.0-3.1) streaming client for I2P connections.
    class SamClient
    {
        public:
            explicit SamClient(SamEndpoint bridge, std::string session_id = {});
            ~SamClient();

            SamClient(const SamClient&) = delete;
            auto operator=(const SamClient&) -> SamClient& = delete;

            [[nodiscard]] auto asyncEnsureSession() -> boost::cobalt::promise<std::string>;
            [[nodiscard]] auto asyncNamingLookup(std::string_view name)
                -> boost::cobalt::promise<std::string>;
            [[nodiscard]] auto asyncConnectStream(std::string_view destination_or_host)
                -> boost::cobalt::promise<AnyStream>;
            [[nodiscard]] auto asyncAcceptStream() -> boost::cobalt::promise<SamAccepted>;
            void close() noexcept;

        private:
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::net
