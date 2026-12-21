#pragma once

#include "core/BlockingPool.hpp"
#include "protocol/bt/native/PeerWire.hpp"
#include "protocol/bt/native/SingleFileV1.hpp"
#include "storage/DiskAdaptor.hpp"

#include <cstdint>

#include <boost/cobalt/promise.hpp>

#include <proxy/proxy.h>

namespace aria2_next::bt::native
{
    struct FileTransferResult
    {
            std::uint64_t written_{};
            std::uint32_t retries_{};
            std::uint32_t peak_requests_{};
    };

    // One fresh connection and one caller-reserved, disposable output. All methods
    // run on the peer executor. Keep this object, the peer and pool alive until run settles.
    class SingleFileDownload
    {
        public:
            static constexpr std::uint32_t request_window = 16;
            static constexpr std::uint32_t max_retries = 2;

            SingleFileDownload(PeerWire& peer, core::BlockingPool& pool) : peer_(peer), pool_(pool)
            {
            }
            SingleFileDownload(const SingleFileDownload&) = delete;
            auto operator=(const SingleFileDownload&) -> SingleFileDownload& = delete;

            // Takes ownership of the disk. Only a successful final flush and close yields a result.
            auto run(SingleFileV1 file, PeerId local, pro::proxy<storage::DiskAdaptorFacade> disk)
                -> boost::cobalt::promise<FileTransferResult>;
            void cancel() noexcept;

        private:
            PeerWire& peer_;
            core::BlockingPool& pool_;
            bool started_{};
            bool cancelled_{};
    };
} // namespace aria2_next::bt::native
