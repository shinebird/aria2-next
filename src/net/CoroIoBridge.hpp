#pragma once

#include <cstddef>

#include <boost/asio/any_completion_handler.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/cobalt/task.hpp>
#include <boost/system/error_code.hpp>

namespace aria2_next::net
{
    using IoCompletionHandler =
        boost::asio::any_completion_handler<void(boost::system::error_code, std::size_t)>;

    struct IoOutcome
    {
            boost::system::error_code ec_;
            std::size_t bytes_transferred_ = 0U;
    };

    auto spawnIoTask(const boost::asio::any_io_executor& exec, boost::cobalt::task<IoOutcome> task,
                     IoCompletionHandler handler) -> void;
} // namespace aria2_next::net
