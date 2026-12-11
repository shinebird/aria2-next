#include "util/AsyncFile.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <exception>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>

#include <boost/asio/buffer.hpp>
#include <boost/cobalt/io/stream_file.hpp>
#include <boost/cobalt/result.hpp>
#include <boost/uuid/random_generator.hpp>
#include <boost/uuid/uuid_io.hpp>

#if !defined(BOOST_ASIO_HAS_FILE)
    #ifdef _WIN32
        #include <io.h>
    #else
        #include <unistd.h>
    #endif
#endif

namespace aria2_next::util
{
    namespace
    {
        constexpr std::size_t chunk_size = 65536;
#if defined(BOOST_ASIO_HAS_FILE)
        auto utf8(const std::filesystem::path& path) -> std::string
        {
            auto s = path.u8string();
            return {s.begin(), s.end()};
        }
#endif
    } // namespace
    auto asyncCreateDirectories(core::BlockingPool& pool, std::filesystem::path dir)
        -> boost::cobalt::promise<void>
    {
        if (!dir.empty())
            co_await pool.asyncRun([&dir] { std::filesystem::create_directories(dir); });
    }
    auto asyncReadFile(core::BlockingPool& pool, std::filesystem::path path,
                       std::uint64_t max_bytes)
        -> boost::cobalt::promise<std::optional<std::vector<std::byte>>>
    {
        std::vector<std::byte> bytes;
        std::vector<std::byte> block(chunk_size);
#if defined(BOOST_ASIO_HAS_FILE)
        boost::cobalt::io::stream_file file;
        bool opened = false;
        co_await pool.asyncRun(
            [&]
            { opened = file.open(utf8(path), boost::cobalt::io::file::read_only).has_value(); });
        if (!opened)
            co_return std::nullopt;
        for (;;)
        {
            auto [ec, n] =
                co_await boost::cobalt::as_tuple(file.read_some(boost::asio::buffer(block)));
            if ((ec && ec != boost::asio::error::eof) || n > max_bytes - bytes.size())
                co_return std::nullopt;
            bytes.insert(bytes.end(), block.begin(),
                         block.begin() + static_cast<std::ptrdiff_t>(n));
            if (ec || n == 0)
                break;
        }
#else
        bool ok = false;
        co_await pool.asyncRun(
            [&]
            {
                std::ifstream in(path, std::ios::binary);
                if (!in)
                    return;
                while (in)
                {
                    in.read(reinterpret_cast<char*>(block.data()), block.size());
                    auto n = in.gcount();
                    if (static_cast<std::uint64_t>(n) > max_bytes - bytes.size())
                        return;
                    bytes.insert(bytes.end(), block.begin(), block.begin() + n);
                }
                ok = in.eof() && !in.bad();
            });
        if (!ok)
            co_return std::nullopt;
#endif
        co_return bytes;
    }
    auto asyncWriteFileAtomic(core::BlockingPool& pool, std::filesystem::path path,
                              std::vector<std::byte> content) -> boost::cobalt::promise<void>
    {
        co_await asyncCreateDirectories(pool, path.parent_path());
        auto staging =
            path.parent_path() / boost::uuids::to_string(boost::uuids::random_generator()());
        co_await pool.asyncRun(
            [&]
            {
                if (!std::filesystem::create_directory(staging))
                    throw std::runtime_error("Temporary directory already exists");
            });
        std::exception_ptr failure;
        try
        {
            auto tmp = staging / "data";
#if defined(BOOST_ASIO_HAS_FILE)
            boost::cobalt::io::stream_file file;
            co_await pool.asyncRun(
                [&]
                {
                    file.open(utf8(tmp), boost::cobalt::io::file::write_only |
                                             boost::cobalt::io::file::create |
                                             boost::cobalt::io::file::exclusive)
                        .value();
    #ifndef _WIN32
                    std::filesystem::permissions(tmp, std::filesystem::perms::owner_read |
                                                          std::filesystem::perms::owner_write);
    #endif
                });
            std::size_t offset = 0;
            while (offset < content.size())
            {
                auto n = co_await file.write_some(boost::asio::buffer(
                    content.data() + offset, std::min(chunk_size, content.size() - offset)));
                if (n == 0)
                    throw std::runtime_error("Zero-byte file write");
                offset += n;
            }
            co_await pool.asyncRun(
                [&]
                {
                    file.sync_all().value();
                    file.close().value();
                });
#else
            co_await pool.asyncRun(
                [&]
                {
    #ifdef _WIN32
                    auto* raw = _wfopen(tmp.c_str(), L"wbx");
    #else
                    auto* raw = std::fopen(tmp.c_str(), "wbx");
    #endif
                    if (!raw)
                        throw std::system_error(errno, std::generic_category(),
                                                "open temporary file");
                    std::unique_ptr<std::FILE, decltype(&std::fclose)> out(raw, &std::fclose);
    #ifndef _WIN32
                    std::filesystem::permissions(tmp, std::filesystem::perms::owner_read |
                                                          std::filesystem::perms::owner_write);
    #endif
                    if ((!content.empty() &&
                         std::fwrite(content.data(), 1, content.size(), raw) != content.size()) ||
                        std::fflush(raw) != 0)
                        throw std::system_error(errno, std::generic_category(),
                                                "write temporary file");
    #ifdef _WIN32
                    const int status = _commit(_fileno(raw));
    #else
                    const int status = ::fsync(fileno(raw));
    #endif
                    if (status != 0 || std::fclose(out.release()) != 0)
                        throw std::system_error(errno, std::generic_category(),
                                                "flush temporary file");
                });
#endif
            co_await pool.asyncRun([&] { std::filesystem::rename(tmp, path); });
        }
        catch (...)
        {
            failure = std::current_exception();
        }
        co_await pool.asyncRun(
            [&]
            {
                std::error_code ec;
                std::filesystem::remove(staging / "data", ec);
                std::filesystem::remove(staging, ec);
            });
        if (failure)
            std::rethrow_exception(failure);
    }
} // namespace aria2_next::util
