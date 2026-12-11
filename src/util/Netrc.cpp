#include "util/Netrc.hpp"
#include "util/StringUtil.hpp"

#include <cstddef>
#include <filesystem>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aria2_next::util
{
    auto NetrcStore::parse(std::string_view text) -> NetrcStore
    {
        NetrcStore store;
        std::istringstream in{std::string(text)};
        std::vector<std::string> tokens;
        std::string line;
        while (std::getline(in, line))
        {
            if (const auto hash = line.find('#'); hash != std::string::npos)
            {
                line.resize(hash);
            }
            std::istringstream iss(line);
            std::string tok;
            while (iss >> tok)
            {
                tokens.push_back(std::move(tok));
            }
        }

        Entry* entry = nullptr;
        for (std::size_t i = 0; i < tokens.size(); ++i)
        {
            const auto& tok = tokens[i];
            if (tok == "machine" && i + 1 < tokens.size())
                entry = &store.entries_.emplace_back(Entry{tokens[++i], {}});
            else if (tok == "default")
                entry = &store.entries_.emplace_back();
            else if ((tok == "login" || tok == "password") && i + 1 < tokens.size())
            {
                const auto& value = tokens[++i];
                if (entry)
                    (tok == "login" ? entry->credentials_.username_
                                    : entry->credentials_.password_) = value;
            }
        }
        return store;
    }
    auto NetrcStore::lookup(std::string_view host) const -> std::optional<NetrcCredentials>
    {
        if (host.empty())
            return std::nullopt;
        std::optional<NetrcCredentials> fallback;
        for (const auto& entry : entries_)
        {
            if (entry.credentials_.username_.empty())
                continue;
            if (iequalsAscii(entry.host_, host))
                return entry.credentials_;
            if (entry.host_.empty() && !fallback)
                fallback = entry.credentials_;
        }
        return fallback;
    }
    auto asyncLoadNetrc(core::BlockingPool& pool, std::filesystem::path path)
        -> boost::cobalt::promise<std::shared_ptr<const NetrcStore>>
    {
        auto bytes = co_await asyncReadFile(pool, std::move(path));
        if (!bytes || bytes->empty())
            co_return std::make_shared<NetrcStore>();
        co_return std::make_shared<NetrcStore>(
            NetrcStore::parse({reinterpret_cast<const char*>(bytes->data()), bytes->size()}));
    }
} // namespace aria2_next::util
