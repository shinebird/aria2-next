#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <vector>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/promise.hpp>

namespace aria2_next::segment
{
    // Count prospective HTTP transfers during probing so simultaneous starts see each other.
    class HttpTransferTicket
    {
        public:
            explicit HttpTransferTicket(bool eligible) noexcept;
            HttpTransferTicket(const HttpTransferTicket&) = delete;
            auto operator=(const HttpTransferTicket&) -> HttpTransferTicket& = delete;
            ~HttpTransferTicket();
            [[nodiscard]] auto concurrent() const noexcept -> bool;
            auto release() noexcept -> void;

        private:
            bool registered_;
            bool joined_existing_;
    };

    // Only the global counters cross executors. Workers of one transfer stay on its I/O thread.
    class HttpSegmentGate
    {
        public:
            using Clock = std::chrono::steady_clock;
            static constexpr std::size_t max_workers = 8;
            HttpSegmentGate(std::size_t workers, std::uint64_t total, std::uint64_t minimum,
                            const boost::asio::steady_timer::executor_type& executor);
            HttpSegmentGate(const HttpSegmentGate&) = delete;
            auto operator=(const HttpSegmentGate&) -> HttpSegmentGate& = delete;
            ~HttpSegmentGate();
            [[nodiscard]] auto enter(std::size_t slot) -> boost::cobalt::promise<bool>;
            auto leave(std::size_t slot) noexcept -> void;
            auto bypass() noexcept -> void;
            auto close() noexcept -> void;
            auto begin() noexcept -> void;
            [[nodiscard]] auto measuring() const noexcept -> bool
            {
                return granted_ < limit_ && !closed_;
            }
            [[nodiscard]] auto granted() const noexcept -> std::size_t { return granted_; }
            auto recordRead(std::size_t slot, Clock::duration elapsed, std::size_t bytes) noexcept
                -> void;
            auto progress(std::uint64_t done) noexcept -> void;

        private:
            struct Sample
            {
                    std::uint64_t bytes_ = 0;
                    Clock::duration elapsed_{};
            };
            auto expand(std::size_t target) noexcept -> void;
            auto wake(std::size_t slot) noexcept -> void;
            std::vector<boost::asio::steady_timer> slots_;
            std::array<Sample, max_workers> samples_{};
            std::size_t limit_;
            std::uint64_t total_;
            std::uint64_t minimum_;
            std::size_t granted_ = 1;
            std::size_t live_ = 0;
            std::size_t reserved_ = 0;
            std::uint64_t next_;
            std::uint64_t last_ = 0;
            Clock::time_point tick_{};
            unsigned low_windows_ = 0;
            unsigned medium_windows_ = 0;
            unsigned fast_windows_ = 0;
            bool measured_ = false;
            bool seen_fast_ = false;
            bool closed_ = false;
    };
} // namespace aria2_next::segment
