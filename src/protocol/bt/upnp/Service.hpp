#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::core
{
    class BlockingPool;
}
namespace aria2_next::bt::upnp
{
    enum class Source
    {
        nativeTcp,
        nativeUdp,
        legacyTcp,
        legacyUdp
    };
    struct Mapping
    {
            bool udp_{};
            std::uint16_t port_{};
            unsigned remaining_{};
            std::string state_, error_;
            std::uint16_t external_port_{};
            std::string method_;
    };
    // Executor-confined. Binding lifetime and active content lifetime are independent.
    class Service
    {
        public:
            Service(core::BlockingPool& pool, std::string local);
            ~Service();
            void bound(Source source, std::uint16_t port, std::string address = {});
            void interest(bool native, bool tcp, bool udp, bool acquire);
            auto status() const -> std::vector<Mapping>;
            auto shutdown() -> boost::cobalt::promise<void>;

        private:
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::bt::upnp
