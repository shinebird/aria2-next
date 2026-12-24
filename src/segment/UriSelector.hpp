#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace aria2_next::segment
{
    class NoAvailableUriError final : public std::runtime_error
    {
        public:
            using std::runtime_error::runtime_error;
    };

    struct ServerSample
    {
            std::uint64_t speed_ = 0, single_ = 0, multi_ = 0, count_ = 0;
            std::int64_t updated_ = 0;
            bool failed_ = false;
    };
    class ServerStat
    {
        public:
            void load(std::string_view text, std::int64_t timeout);
            auto serialize() const -> std::string;
            auto activeHostCount(const std::string& host) const -> std::size_t;

        private:
            friend class UriSelector;
            mutable std::mutex mutex_;
            auto sample(const std::string& key) -> ServerSample&;

            std::map<std::string, ServerSample> samples_;
            std::map<std::string, std::size_t> active_hosts_;
    };
    class UriSelector
    {
        public:
            UriSelector(const std::vector<std::string>& uris, ServerStat& stats, std::string mode,
                        std::size_t cap, bool reuse_uri = true, bool select_least_used_host = true);
            ~UriSelector();

            UriSelector(const UriSelector&) = delete;
            auto operator=(const UriSelector&) -> UriSelector& = delete;
            UriSelector(UriSelector&&) = delete;
            auto operator=(UriSelector&&) -> UriSelector& = delete;

            auto pick(std::size_t start, bool probe = false) -> std::size_t;
            void release(std::size_t index, std::uint64_t bytes,
                         std::chrono::steady_clock::duration elapsed, bool failed);
            void probeFailed(std::size_t index);
            auto capacity() const -> std::size_t;

        private:
            ServerStat* stats_;
            std::vector<std::string> keys_, hosts_;
            std::vector<bool> used_;
            std::map<std::string, std::size_t> active_;
            std::string mode_;
            std::size_t cap_;
            bool reuse_uri_ = true;
            bool select_least_used_host_ = true;
    };
} // namespace aria2_next::segment
