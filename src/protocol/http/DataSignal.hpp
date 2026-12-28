#pragma once

#include <optional>
#include <utility>
#include <vector>

#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/error.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/system/error_code.hpp>

namespace aria2_next::protocol::http
{
    using DataCompletion = boost::cobalt::completion_handler<boost::system::error_code>;

    struct DataSignal
    {
            std::optional<DataCompletion> waiter_;
            boost::asio::cancellation_slot slot_;

            auto notifyDeferred(std::vector<DataCompletion>& out) noexcept -> void
            {
                if (waiter_)
                {
                    slot_.clear();
                    out.push_back(std::move(*waiter_));
                    waiter_.reset();
                }
            }

            auto notifyNow() noexcept -> void
            {
                if (waiter_)
                {
                    slot_.clear();
                    auto h = std::move(*waiter_);
                    waiter_.reset();
                    h(boost::system::error_code{});
                }
            }

            auto reset() noexcept -> void
            {
                slot_.clear();
                waiter_.reset();
            }
    };

    struct DataWaitOp final : boost::cobalt::op<boost::system::error_code>
    {
            DataSignal* sig_ = nullptr;

            explicit DataWaitOp(DataSignal& sig) noexcept : sig_(&sig) {}

            auto initiate(DataCompletion complete) -> void override
            {
                sig_->slot_ = complete.get_cancellation_slot();
                sig_->waiter_.emplace(std::move(complete));
                if (sig_->slot_.is_connected())
                {
                    sig_->slot_.assign(
                        [sig = sig_](boost::asio::cancellation_type) noexcept -> void
                        {
                            if (sig->waiter_)
                            {
                                auto h = std::move(*sig->waiter_);
                                sig->waiter_.reset();
                                h(boost::asio::error::operation_aborted);
                            }
                        });
                }
            }
    };
} // namespace aria2_next::protocol::http
