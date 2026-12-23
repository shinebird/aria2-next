#pragma once

#include "protocol/bt/native/V2PeerProtocol.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <span>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::core
{
    class BlockingPool;
}

namespace aria2_next::bt
{
    struct File;
}

namespace aria2_next::bt::native
{
    class PeerWire;
    class V2Payload;

    // Build once on a worker from the task's reserved paths, never from untrusted wire paths.
    // The immutable payload outlives the source, which is shared by the task's connections.
    class V2HashSource
    {
        public:
            V2HashSource(const V2Payload& payload, const std::filesystem::path& root,
                         std::span<const File> files, bool strictSize);
            ~V2HashSource();

        private:
            friend class V2HashResponder;
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };

    // Owned by the connection's single writer. Query availability on the executor only.
    class V2HashResponder
    {
        public:
            using Available = std::function<bool(std::uint32_t)>;
            V2HashResponder(const V2HashSource& source, core::BlockingPool& pool,
                            Available available);
            V2HashResponder(const V2HashResponder&) = delete;
            auto operator=(const V2HashResponder&) -> V2HashResponder& = delete;

            // On shutdown set stopping and cancel the wire, then await the outstanding answer.
            // Disk failures are reported to the caller after rejecting the request.
            auto answer(PeerWire& wire, HashRequest request, const bool& stopping)
                -> boost::cobalt::promise<void>;

        private:
            const V2HashSource& source_;
            core::BlockingPool& pool_;
            Available available_;
            bool busy_{};
    };
} // namespace aria2_next::bt::native
