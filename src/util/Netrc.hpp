#pragma once

#include "util/AsyncFile.hpp"

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace aria2_next::util
{
    struct NetrcCredentials
    {
            std::string username_;
            std::string password_;
    };

    class NetrcStore
    {
        public:
            static auto parse(std::string_view text) -> NetrcStore;
            auto lookup(std::string_view host) const -> std::optional<NetrcCredentials>;

        private:
            struct Entry
            {
                    std::string host_;
                    NetrcCredentials credentials_;
            };
            std::vector<Entry> entries_;
    };
    auto asyncLoadNetrc(core::BlockingPool& pool, std::filesystem::path path)
        -> boost::cobalt::promise<std::shared_ptr<const NetrcStore>>;
} // namespace aria2_next::util
