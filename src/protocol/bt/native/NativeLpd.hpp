#pragma once

#include "protocol/bt/native/LpdSession.hpp"

#include <memory>
#include <string_view>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::core
{
    class BlockingPool;
}

namespace aria2_next::bt::native
{
    // Resolve on the pool, create and share the multicast sockets on the engine executor.
    class NativeLpd
    {
        public:
            auto start(core::BlockingPool& pool, std::string_view device)
                -> boost::cobalt::promise<LpdSession*>;
            auto shutdown() -> boost::cobalt::promise<void>;

        private:
            std::unique_ptr<LpdSession> session_;
    };
} // namespace aria2_next::bt::native
