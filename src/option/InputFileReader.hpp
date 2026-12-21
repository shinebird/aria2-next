#pragma once

#include "core/BlockingPool.hpp"
#include "option/OptionStore.hpp"

#include <atomic>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace aria2_next::bt
{
    struct Task;
}
namespace aria2_next::option
{
    struct DownloadRequest
    {
            std::vector<std::string> uris_;
            OptionStore options_;
            std::shared_ptr<bt::Task> torrent_;
    };
    class InputFileReader
    {
        public:
            InputFileReader(std::string path, std::shared_ptr<const OptionStore> defaults,
                            std::atomic<bool>& stop);
            ~InputFileReader();
            auto asyncNext(core::BlockingPool& pool)
                -> boost::cobalt::promise<std::optional<DownloadRequest>>;

        private:
            struct Impl;
            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::option
