#include "net/CoroIoBridge.hpp"

#include <exception>
#include <utility>

#include <boost/asio/error.hpp>
#include <boost/cobalt/spawn.hpp>
#include <boost/system/system_error.hpp>

namespace aria2_next::net
{
    auto spawnIoTask(const boost::asio::any_io_executor& exec, boost::cobalt::task<IoOutcome> task,
                     IoCompletionHandler handler) -> void
    {
        boost::cobalt::spawn(
            exec, std::move(task),
            [handler = std::move(handler)](std::exception_ptr ep, IoOutcome outcome) mutable -> void
            {
                if (ep)
                {
                    try
                    {
                        std::rethrow_exception(ep);
                    }
                    catch (const boost::system::system_error& se)
                    {
                        outcome.ec_ = se.code();
                        outcome.bytes_transferred_ = 0U;
                    }
                    catch (...)
                    {
                        outcome.ec_ = boost::asio::error::operation_aborted;
                        outcome.bytes_transferred_ = 0U;
                    }
                }
                std::move(handler)(outcome.ec_, outcome.bytes_transferred_);
            });
    }
} // namespace aria2_next::net
