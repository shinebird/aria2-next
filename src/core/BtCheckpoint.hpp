#pragma once

#include "protocol/bt/BtSession.hpp"
#include "storage/ResumeDatabase.hpp"

namespace aria2_next::core
{
    auto btKey(const bt::Status&, const option::OptionStore&) -> std::string;
    auto restoreBt(storage::ResumeRecord&, option::OptionStore&, std::shared_ptr<bt::Task> = {})
        -> std::shared_ptr<bt::Task>;
    auto saveBt(bt::Task&, const option::OptionStore&, storage::PersistedTaskState, BlockingPool&,
                storage::ResumeDatabase&) -> boost::cobalt::promise<void>;
} // namespace aria2_next::core
