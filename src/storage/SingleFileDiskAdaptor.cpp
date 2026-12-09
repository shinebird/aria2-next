#include "storage/SingleFileDiskAdaptor.hpp"
#include "core/BlockingPool.hpp"
#include "storage/DiskAdaptor.hpp"
#include "util/Compiler.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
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
#include <boost/cobalt/io/file.hpp>
#include <boost/cobalt/io/random_access_file.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/result.hpp>

#include <proxy/proxy.h>

#ifdef _WIN32
    #include <windows.h>
#endif

namespace aria2_next::storage
{
    namespace
    {
        constexpr std::size_t prealloc_zero_chunk = 1024U * 1024U;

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
            std::uint64_t total_length_ = 0ULL;
            bool opened_ = false;
#if defined(BOOST_ASIO_HAS_FILE)
            std::unique_ptr<boost::cobalt::io::random_access_file> async_file_;
#endif
    };

    SingleFileDiskAdaptor::SingleFileDiskAdaptor(std::filesystem::path file_path,
                                                 core::BlockingPool& pool)
        : impl_(std::make_unique<Impl>())
    {
        impl_->file_path_ = std::move(file_path);
        impl_->pool_ = &pool;
    }

    SingleFileDiskAdaptor::~SingleFileDiskAdaptor() = default;
    SingleFileDiskAdaptor::SingleFileDiskAdaptor(SingleFileDiskAdaptor&&) noexcept = default;
    auto SingleFileDiskAdaptor::operator=(SingleFileDiskAdaptor&&) noexcept
        -> SingleFileDiskAdaptor& = default;

    auto SingleFileDiskAdaptor::openOrCreate(std::uint64_t total_length, bool truncate_existing)
        -> boost::cobalt::promise<void>
    {
        impl_->total_length_ = total_length;

        const auto parent_dir = impl_->file_path_.parent_path();
        if (!parent_dir.empty())
        {
            std::error_code dir_ec;
            std::filesystem::create_directories(parent_dir, dir_ec);
            if (dir_ec)
            {
                const auto msg = [&]() NO_INLINE
                {
                    return std::format("Failed to create parent directory: {}", dir_ec.message());
                }();
                throw std::runtime_error(msg);
            }
        }

#if defined(BOOST_ASIO_HAS_FILE)
        using OpenFlags = boost::cobalt::io::file::flags;
        auto flags = OpenFlags::read_write | OpenFlags::create;
        if (truncate_existing)
        {
            flags = static_cast<OpenFlags>(static_cast<unsigned int>(flags) |
                                           static_cast<unsigned int>(OpenFlags::truncate));
        }

        const auto utf8_path = pathToUtf8String(impl_->file_path_);
        impl_->async_file_ =
            std::make_unique<boost::cobalt::io::random_access_file>(utf8_path, flags);
        impl_->opened_ = true;
        co_return;
#else
        const auto target_path = impl_->file_path_;
        co_await impl_->pool_->asyncRun(
            [target_path, truncate_existing]() -> void
            {
                auto mode = std::ios::binary | std::ios::out;
                if (truncate_existing || !std::filesystem::exists(target_path))
                {
                    mode |= std::ios::trunc;
                }
                else
                {
                    mode |= std::ios::in;
                }
                std::fstream stream(target_path, mode);
                if (!stream)
                {
                    throw std::runtime_error("Failed to open output file");
                }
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
            const auto res = impl_->async_file_->resize(target_size);
            if (res.has_error())
            {
                const auto err_msg = [&]() NO_INLINE
                {
                    return std::format("Failed to resize file to {} bytes: {}", target_size,
                                       res.error().message());
                }();
                throw std::runtime_error(err_msg);
            }
            co_return;
        }
#endif
        const auto file_path = impl_->file_path_;
        co_await impl_->pool_->asyncRun(
            [file_path, target_size, mode]() -> void
            {
                std::error_code ec;
                const auto cur_size = std::filesystem::exists(file_path, ec)
                                          ? std::filesystem::file_size(file_path, ec)
                                          : 0ULL;
                if (cur_size >= target_size)
                {
                    return;
                }
                if (mode == FileAllocMode::trunc || mode == FileAllocMode::falloc)
                {
                    std::filesystem::resize_file(file_path, target_size, ec);
                    if (ec)
                    {
                        throw std::runtime_error(
                            std::format("Failed to allocate file space: {}", ec.message()));
                    }
                    return;
                }

                // FileAllocMode::prealloc: sequentially zero-fill remaining tail
                std::fstream out(file_path, std::ios::binary | std::ios::in | std::ios::out);
                if (!out)
                {
                    throw std::runtime_error("Failed to open file for preallocation");
                }
                out.seekp(static_cast<std::streamoff>(cur_size));
                std::vector<char> zeros(prealloc_zero_chunk, '\0');
                std::uint64_t remaining = target_size - cur_size;
                while (remaining > 0ULL)
                {
                    const auto chunk =
                        static_cast<std::size_t>(std::min<std::uint64_t>(remaining, zeros.size()));
                    out.write(zeros.data(), static_cast<std::streamsize>(chunk));
                    if (!out)
                    {
                        throw std::runtime_error("Write failure during file preallocation");
                    }
                    remaining -= chunk;
                }
            });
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
        std::vector<std::byte> copy(data.begin(), data.end());
        const auto file_path = impl_->file_path_;
        co_await impl_->pool_->asyncRun(
            [file_path, offset, copy = std::move(copy)]() -> void
            {
                std::fstream out(file_path, std::ios::binary | std::ios::in | std::ios::out);
                if (!out)
                {
                    throw std::runtime_error("Failed to open file for writeAt");
                }
                out.seekp(static_cast<std::streamoff>(offset));
                out.write(reinterpret_cast<const char*>(
                              copy.data()), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                          static_cast<std::streamsize>(copy.size()));
                if (!out)
                {
                    throw std::runtime_error("Failed to write bytes to disk");
                }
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
        std::size_t bytes_read = 0U;
        const auto file_path = impl_->file_path_;
        co_await impl_->pool_->asyncRun(
            [file_path, offset, buffer, &bytes_read]() -> void
            {
                std::ifstream in(file_path, std::ios::binary);
                if (!in)
                {
                    throw std::runtime_error("Failed to open file for readAt");
                }
                in.seekg(static_cast<std::streamoff>(offset));
                in.read(reinterpret_cast<char*>(
                            buffer.data()), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                        static_cast<std::streamsize>(buffer.size()));
                bytes_read = static_cast<std::size_t>(in.gcount());
            });
        co_return bytes_read;
#endif
    }

    auto SingleFileDiskAdaptor::flushAndClose() -> boost::cobalt::promise<void>
    {
#if defined(BOOST_ASIO_HAS_FILE)
        if (impl_->async_file_)
        {
            (void)impl_->async_file_->sync_all();
            (void)impl_->async_file_->close();
            impl_->async_file_.reset();
        }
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

    auto SingleFileDiskAdaptor::makeProxy(std::filesystem::path file_path, core::BlockingPool& pool)
        -> pro::proxy<DiskAdaptorFacade>
    {
        return pro::make_proxy<DiskAdaptorFacade, SingleFileDiskAdaptor>(std::move(file_path),
                                                                         pool);
    }
} // namespace aria2_next::storage
