#include "storage/SingleFileDiskAdaptor.hpp"
#include "core/BlockingPool.hpp"
#include "storage/DiskAdaptor.hpp"
#include "util/Compiler.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <format>
#include <fstream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/post.hpp>
#include <boost/cobalt/io/file.hpp>
#include <boost/cobalt/io/random_access_file.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/result.hpp>
#include <boost/cobalt/this_coro.hpp>
#include <boost/cobalt/this_thread.hpp>
#include <boost/system/system_error.hpp>

#include <proxy/proxy.h>

#ifdef _WIN32
    #include <io.h>
    #include <windows.h>
#else
    #include <unistd.h>
#endif

namespace aria2_next::storage
{
    namespace
    {
#if !defined(BOOST_ASIO_HAS_FILE)
        void syncStream(std::fstream& stream, const std::filesystem::path& path)
        {
            stream.flush();
            if (!stream)
                throw std::runtime_error("Cannot flush output file");
    #ifdef _WIN32
            auto* raw = _wfopen(path.c_str(), L"r+b");
    #else
            auto* raw = std::fopen(path.c_str(), "r+b");
    #endif
            if (!raw)
                throw std::system_error(errno, std::generic_category(), "Open file for sync");
            std::unique_ptr<std::FILE, decltype(&std::fclose)> guard(raw, &std::fclose);
    #ifdef _WIN32
            int rc = _commit(_fileno(raw));
    #else
            int rc = ::fsync(fileno(raw));
    #endif
            if (rc != 0)
                throw std::system_error(errno, std::generic_category(), "Sync output file");
        }
#endif
        constexpr std::size_t prealloc_zero_chunk = 1024UZ * 1024UZ;

#if defined(_WIN32) && defined(BOOST_ASIO_HAS_FILE)
        auto reserveFileSpace(HANDLE handle, std::uint64_t size) -> bool
        {
            if (!std::in_range<LONGLONG>(size))
            {
                throw std::length_error("File size exceeds the Windows file offset limit");
            }

            FILE_ALLOCATION_INFO info{};
            info.AllocationSize.QuadPart = static_cast<LONGLONG>(size);
            if (::SetFileInformationByHandle(handle, FileAllocationInfo, &info, sizeof(info)) != 0)
            {
                return true;
            }

            const auto error = ::GetLastError();
            if (error == ERROR_NOT_SUPPORTED || error == ERROR_INVALID_FUNCTION ||
                error == ERROR_INVALID_PARAMETER || error == ERROR_CALL_NOT_IMPLEMENTED)
            {
                return false;
            }

            throw std::system_error(static_cast<int>(error), std::system_category(),
                                    "Reserve output file space");
        }
#endif

        auto pathToUtf8String(const std::filesystem::path& path) -> std::string
        {
            const auto u8_str = path.u8string();
            return {reinterpret_cast<const char*>(u8_str.data()),
                    u8_str.size()}; // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
        }
    } // namespace

    struct SingleFileDiskAdaptor::Impl
    {
            std::filesystem::path file_path_;
            core::BlockingPool* pool_ = nullptr;
            FileSyncPolicy sync_policy_ = FileSyncPolicy::shared;
            std::uint64_t total_length_ = 0ULL;
            bool opened_ = false;
#if defined(BOOST_ASIO_HAS_FILE)
            std::unique_ptr<boost::cobalt::io::random_access_file> async_file_;
#else
            std::fstream stream_;
            core::SerialQueuePtr queue_;
#endif
    };

    SingleFileDiskAdaptor::SingleFileDiskAdaptor(std::filesystem::path file_path,
                                                 core::BlockingPool& pool,
                                                 FileSyncPolicy sync_policy)
        : impl_(std::make_unique<Impl>())
    {
        impl_->file_path_ = std::move(file_path);
        impl_->pool_ = &pool;
        impl_->sync_policy_ = sync_policy;
#ifndef BOOST_ASIO_HAS_FILE
        impl_->queue_ = pool.createSerialQueue();
#endif
    }

    SingleFileDiskAdaptor::~SingleFileDiskAdaptor() = default;
    SingleFileDiskAdaptor::SingleFileDiskAdaptor(SingleFileDiskAdaptor&&) noexcept = default;
    auto SingleFileDiskAdaptor::operator=(SingleFileDiskAdaptor&&) noexcept
        -> SingleFileDiskAdaptor& = default;

    auto SingleFileDiskAdaptor::openOrCreate(std::uint64_t total_length, bool truncate_existing)
        -> boost::cobalt::promise<void>
    {
        impl_->total_length_ = total_length;

        // Defer enqueueing by one local executor turn so cancelling an eager promise
        // before co_await cannot race a truncating open onto the blocking pool.
        co_await boost::asio::post(boost::cobalt::this_thread::get_executor(),
                                   boost::cobalt::use_op);
        if (!!(co_await boost::cobalt::this_coro::cancelled))
            throw boost::system::system_error(boost::asio::error::operation_aborted);

        const auto parent = impl_->file_path_.parent_path();
#if defined(BOOST_ASIO_HAS_FILE)
        using OpenFlags = boost::cobalt::io::file::flags;
        auto flags = OpenFlags::read_write | OpenFlags::create;
        if (truncate_existing)
        {
            flags = static_cast<OpenFlags>(static_cast<unsigned int>(flags) |
                                           static_cast<unsigned int>(OpenFlags::truncate));
        }

        const auto utf8_path = pathToUtf8String(impl_->file_path_);
        impl_->async_file_ = std::make_unique<boost::cobalt::io::random_access_file>();
        co_await impl_->pool_->asyncRun(
            [&]
            {
                if (!parent.empty())
                    std::filesystem::create_directories(parent);
                impl_->async_file_->open(utf8_path, flags).value();
                if (truncate_existing)
                    impl_->async_file_->resize(0).value();
            });
        impl_->opened_ = true;
        co_return;
#else
        co_await impl_->pool_->asyncRunSerial(
            *impl_->queue_, [&]
            {
                if (!parent.empty())
                    std::filesystem::create_directories(parent);
                auto mode = std::ios::binary | std::ios::in | std::ios::out;
                if (truncate_existing || !std::filesystem::exists(impl_->file_path_))
                    mode |= std::ios::trunc;
                impl_->stream_.open(impl_->file_path_, mode);
                if (!impl_->stream_)
                    throw std::runtime_error("Failed to open output file");
            });
        impl_->opened_ = true;
#endif
    }

    auto SingleFileDiskAdaptor::allocateSpace(FileAllocMode mode, std::uint64_t no_alloc_limit)
        -> boost::cobalt::promise<void>
    {
        if (!impl_->opened_ || mode == FileAllocMode::none || impl_->total_length_ == 0ULL ||
            impl_->total_length_ < no_alloc_limit)
        {
            co_return;
        }

        const std::uint64_t target_size = impl_->total_length_;
#if defined(BOOST_ASIO_HAS_FILE)
        if (mode == FileAllocMode::trunc || mode == FileAllocMode::falloc)
        {
            co_await impl_->pool_->asyncRun([&]
                                            { impl_->async_file_->resize(target_size).value(); });
            co_return;
        }
        std::uint64_t offset = 0;
        co_await impl_->pool_->asyncRun(
            [&]() -> void
            {
                auto& file = *impl_->async_file_;
                offset = file.size().value();
    #ifdef _WIN32
                // Reservation changes allocation size only. Extend EOF without touching
                // the existing prefix or marking unwritten bytes as valid data.
                if (offset < target_size && reserveFileSpace(file.native_handle(), target_size))
                {
                    file.resize(target_size).value();
                    offset = target_size;
                }
    #endif
            });
        if (offset >= target_size)
        {
            co_return;
        }
        std::vector<std::byte> zeros(prealloc_zero_chunk);
        while (offset < target_size)
        {
            const auto count = static_cast<std::size_t>(
                std::min<std::uint64_t>(zeros.size(), target_size - offset));
            if (!!(co_await boost::cobalt::this_coro::cancelled))
                throw boost::system::system_error(boost::asio::error::operation_aborted);
            co_await writeAt(offset, std::span(zeros).first(count));
            offset += count;
        }
#else
        std::uint64_t current = 0;
        co_await impl_->pool_->asyncRunSerial(
            *impl_->queue_, [&]
            {
                current = std::filesystem::file_size(impl_->file_path_);
                if (mode != FileAllocMode::prealloc && current < target_size)
                    std::filesystem::resize_file(impl_->file_path_, target_size);
            });
        if (mode == FileAllocMode::prealloc)
        {
            std::vector<std::byte> zeros(prealloc_zero_chunk);
            while (current < target_size)
            {
                auto count = static_cast<std::size_t>(
                    std::min<std::uint64_t>(target_size - current, zeros.size()));
                if (!!(co_await boost::cobalt::this_coro::cancelled))
                    throw boost::system::system_error(boost::asio::error::operation_aborted);
                co_await writeAt(current, std::span(zeros).first(count));
                current += count;
            }
        }
#endif
    }

    auto SingleFileDiskAdaptor::writeAt(std::uint64_t offset, std::span<const std::byte> data)
        -> boost::cobalt::promise<void>
    {
        if (data.empty())
        {
            co_return;
        }
#if defined(BOOST_ASIO_HAS_FILE)
        std::size_t written_total = 0U;
        while (written_total < data.size())
        {
            const auto slice = data.subspan(written_total);
            const auto [ec, bytes_written] =
                co_await boost::cobalt::as_tuple(impl_->async_file_->write_some_at(
                    offset + written_total, boost::asio::buffer(slice.data(), slice.size())));
            if (ec)
            {
                const auto msg = [&]() NO_INLINE
                {
                    return std::format("Async file write error at offset {}: {}", offset,
                                       ec.message());
                }();
                throw std::runtime_error(msg);
            }
            if (bytes_written == 0U)
            {
                throw std::runtime_error("Zero-byte write returned by async random_access_file");
            }
            written_total += bytes_written;
        }
#else
        co_await impl_->pool_->asyncRunSerial(
            *impl_->queue_, [&]
            {
                auto& out = impl_->stream_;
                out.clear();
                out.seekp(static_cast<std::streamoff>(offset));
                out.write(reinterpret_cast<const char*>(data.data()),
                          static_cast<std::streamsize>(data.size()));
                if (!out)
                    throw std::runtime_error("Failed to write bytes to disk");
            });
#endif
    }

    auto SingleFileDiskAdaptor::readAt(std::uint64_t offset, std::span<std::byte> buffer)
        -> boost::cobalt::promise<std::size_t>
    {
        if (buffer.empty())
        {
            co_return 0U;
        }
#if defined(BOOST_ASIO_HAS_FILE)
        const auto [ec, bytes_read] =
            co_await boost::cobalt::as_tuple(impl_->async_file_->read_some_at(
                offset, boost::asio::buffer(buffer.data(), buffer.size())));
        if (ec && ec != boost::asio::error::eof)
        {
            const auto msg = [&]() NO_INLINE
            {
                return std::format("Async file read error at offset {}: {}", offset, ec.message());
            }();
            throw std::runtime_error(msg);
        }
        co_return bytes_read;
#else
        std::size_t count = 0;
        co_await impl_->pool_->asyncRunSerial(
            *impl_->queue_, [&]
            {
                auto& in = impl_->stream_;
                in.clear();
                in.seekg(static_cast<std::streamoff>(offset));
                in.read(reinterpret_cast<char*>(buffer.data()),
                        static_cast<std::streamsize>(buffer.size()));
                if (in.bad() || (!in && !in.eof()))
                    throw std::runtime_error("Failed to read from disk");
                count = static_cast<std::size_t>(in.gcount());
            });
        co_return count;
#endif
    }

    auto SingleFileDiskAdaptor::syncData() -> boost::cobalt::promise<void>
    {
#if defined(BOOST_ASIO_HAS_FILE)
        auto handle = impl_->async_file_->native_handle();
        auto sync = [handle]
        {
    #ifdef _WIN32
            if (!FlushFileBuffers(handle))
                throw std::system_error(static_cast<int>(GetLastError()), std::system_category());
    #else
            if (::fsync(handle) != 0)
                throw std::system_error(errno, std::generic_category());
    #endif
        };
        if (impl_->sync_policy_ == FileSyncPolicy::isolated)
        {
            co_await impl_->pool_->asyncRunFileSync(sync);
        }
        else
        {
            co_await impl_->pool_->asyncRun(sync);
        }
#else
        co_await impl_->pool_->asyncRunSerial(*impl_->queue_, [&]
                                              { syncStream(impl_->stream_, impl_->file_path_); });
#endif
    }
    auto SingleFileDiskAdaptor::flushAndClose() -> boost::cobalt::promise<void>
    {
#if defined(BOOST_ASIO_HAS_FILE)
        if (impl_->async_file_)
        {
            auto finish = [file = impl_->async_file_.get()]
            {
                file->sync_all().value();
                file->close().value();
            };
            if (impl_->sync_policy_ == FileSyncPolicy::isolated)
            {
                co_await impl_->pool_->asyncRunFileSync(finish);
            }
            else
            {
                co_await impl_->pool_->asyncRun(finish);
            }
            impl_->async_file_.reset();
        }
#else
        if (impl_->opened_)
            co_await impl_->pool_->asyncRunSerial(*impl_->queue_, [&]
                                                  {
                                                      impl_->stream_.clear();
                                                      syncStream(impl_->stream_, impl_->file_path_);
                                                      impl_->stream_.close();
                                                      if (!impl_->stream_)
                                                          throw std::runtime_error(
                                                              "Failed to close output file");
                                                  });
#endif
        impl_->opened_ = false;
        co_return;
    }

    auto SingleFileDiskAdaptor::applyRemoteTime(std::chrono::system_clock::time_point mtime) -> void
    {
        std::error_code ec;
        const auto sys_now = std::chrono::system_clock::now();
        const auto file_now = std::filesystem::file_time_type::clock::now();
        const auto target_ftime =
            file_now +
            std::chrono::duration_cast<std::filesystem::file_time_type::duration>(mtime - sys_now);
        std::filesystem::last_write_time(impl_->file_path_, target_ftime, ec);
    }

    auto SingleFileDiskAdaptor::makeProxy(std::filesystem::path file_path, core::BlockingPool& pool,
                                          FileSyncPolicy sync_policy)
        -> pro::proxy<DiskAdaptorFacade>
    {
        return pro::make_proxy<DiskAdaptorFacade, SingleFileDiskAdaptor>(std::move(file_path), pool,
                                                                         sync_policy);
    }
} // namespace aria2_next::storage
