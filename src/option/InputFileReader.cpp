#include "option/InputFileReader.hpp"
#include "option/OptionParser.hpp"
#include "option/OptionSpec.hpp"
#include "protocol/http/GzipDecoder.hpp"
#include "util/PathUtil.hpp"
#include "util/StringUtil.hpp"

#include <array>
#include <chrono>
#include <filesystem>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <utility>

#include <zlib.h>

#include <boost/asio/steady_timer.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/cobalt/result.hpp>
#include <boost/cobalt/this_thread.hpp>

#ifdef _WIN32
    #include <io.h>
    #include <windows.h>
#else
    #include <poll.h>
    #include <unistd.h>
#endif

namespace aria2_next::option
{
    struct InputFileReader::Impl
    {
            std::string path_;
            std::shared_ptr<const OptionStore> defaults_;
            gzFile file_ = nullptr;
            std::string buffer_;
            std::size_t pos_ = 0;
            bool eof_ = false;
            std::optional<std::string> lookahead_;
            std::atomic<bool>* stop_;
#ifdef _WIN32
            std::mutex thread_mutex_;
            HANDLE worker_ = nullptr;
#endif
            std::optional<protocol::http::GzipDecoder> decoder_;
            std::string prefix_;
            bool identified_ = false;
            bool first_line_ = true;
            ~Impl()
            {
                if (file_)
                    gzclose(file_);
            }
            void open()
            {
#ifdef _WIN32
                auto path = util::pathFromUtf8(path_);
                file_ = gzopen_w(path.c_str(), "rb");
#else
                file_ = gzopen(path_.c_str(), "rb");
#endif
                if (!file_)
                    throw std::runtime_error("Cannot open input file: " + path_);
            }
            void readStdin()
            {
                std::array<char, 32768> chunk;
#ifdef _WIN32
                DWORD n = 0;
                auto input = GetStdHandle(STD_INPUT_HANDLE);
                if (!ReadFile(input, chunk.data(), static_cast<DWORD>(chunk.size()), &n, nullptr))
                {
                    auto error = GetLastError();
                    if (error != ERROR_BROKEN_PIPE &&
                        !(stop_->load() && error == ERROR_OPERATION_ABORTED))
                        throw std::system_error(error, std::system_category(), "stdin");
                }
#else
                pollfd handle{STDIN_FILENO, POLLIN, 0};
                int ready = poll(&handle, 1, 100);
                if (ready == 0 || (ready < 0 && errno == EINTR))
                    return;
                if (ready < 0)
                    throw std::system_error(errno, std::generic_category(), "poll stdin");
                auto n = ::read(STDIN_FILENO, chunk.data(), chunk.size());
                if (n < 0)
                {
                    if (errno == EINTR)
                        return;
                    throw std::system_error(errno, std::generic_category(), "read stdin");
                }
#endif
                eof_ = n == 0;
                std::string_view bytes(chunk.data(), static_cast<std::size_t>(n));
                if (!identified_)
                {
                    prefix_.append(bytes);
                    if (!eof_ && prefix_.size() < 2)
                        return;
                    identified_ = true;
                    if (prefix_.starts_with("\x1f\x8b"))
                        decoder_.emplace();
                    bytes = prefix_;
                }
                if (decoder_)
                {
                    std::vector<std::byte> out;
                    decoder_->feed(std::as_bytes(std::span(bytes)), out);
                    if (!out.empty())
                        buffer_.append(reinterpret_cast<const char*>(out.data()), out.size());
                    if (eof_ && !stop_->load() && !decoder_->finished())
                        throw std::runtime_error("Incomplete gzip stream on stdin");
                }
                else
                    buffer_.append(bytes);
                prefix_.clear();
            }
            auto line() -> std::optional<std::string>
            {
                for (;;)
                {
                    if (stop_->load() && (path_ == "-" || defaults_->isBlank(PrefId::save_session)))
                        return {};
                    auto end = buffer_.find('\n', pos_);
                    if (end != std::string::npos)
                    {
                        auto result = buffer_.substr(pos_, end - pos_);
                        pos_ = end + 1;
                        return result;
                    }
                    buffer_.erase(0, pos_);
                    pos_ = 0;
                    if (eof_)
                    {
                        if (buffer_.empty())
                            return {};
                        return std::exchange(buffer_, {});
                    }
                    if (path_ == "-")
                    {
                        readStdin();
                        continue;
                    }
                    std::array<char, 32768> chunk;
                    int n = gzread(file_, chunk.data(), static_cast<unsigned>(chunk.size()));
                    if (n < 0)
                        throw std::runtime_error("Cannot read input file: " + path_);
                    eof_ = n == 0;
                    if (eof_)
                    {
                        int error = Z_OK;
                        gzerror(file_, &error);
                        if (error != Z_OK && error != Z_STREAM_END)
                            throw std::runtime_error("Incomplete input file: " + path_);
                    }
                    buffer_.append(chunk.data(), static_cast<std::size_t>(n));
                }
            }
            auto next() -> std::optional<DownloadRequest>
            {
                if (!file_ && path_ != "-")
                    open();
                DownloadRequest req{{}, OptionStore(defaults_), {}};
                while (auto raw = lookahead_ ? std::exchange(lookahead_, {}) : line())
                {
                    if (std::exchange(first_line_, false) && raw->starts_with("\xef\xbb\xbf"))
                        raw->erase(0, 3);
                    auto value = util::trim(*raw);
                    if (value.empty() || value.starts_with('#'))
                        continue;
                    if (raw->front() == ' ' || raw->front() == '\t')
                    {
                        if (req.uris_.empty())
                            throw std::invalid_argument("Input option precedes first URI");
                        // This private session field preserves manifest constraints across
                        // restarts.
                        if (value.starts_with("metalink-integrity="))
                        {
                            req.options_.put(PrefId::metalink_integrity,
                                             std::string(value.substr(
                                                 std::string_view("metalink-integrity=").size())));
                        }
                        else if (auto error =
                                     parseKeyValueStream(value, req.options_, perm::initial))
                            throw std::invalid_argument(*error);
                    }
                    else
                    {
                        if (!req.uris_.empty())
                        {
                            lookahead_ = std::move(raw);
                            break;
                        }
                        while (!value.empty())
                        {
                            auto sep = value.find('\t');
                            auto uri = util::trim(value.substr(0, sep));
                            if (!uri.empty())
                                req.uris_.emplace_back(uri);
                            if (sep == std::string_view::npos)
                                break;
                            value.remove_prefix(sep + 1);
                        }
                    }
                }
                if (req.uris_.empty())
                    return {};
                return req;
            }
    };
    InputFileReader::InputFileReader(std::string path, std::shared_ptr<const OptionStore> defaults,
                                     std::atomic<bool>& stop)
        : impl_(std::make_unique<Impl>())
    {
        impl_->stop_ = &stop;
        impl_->path_ = std::move(path);
        impl_->defaults_ = std::move(defaults);
    }
    InputFileReader::~InputFileReader() = default;
    auto InputFileReader::asyncNext(core::BlockingPool& pool)
        -> boost::cobalt::promise<std::optional<DownloadRequest>>
    {
        std::optional<DownloadRequest> req;
        auto read = pool.asyncRunEager(
            [&]
            {
#ifdef _WIN32
                struct Registration
                {
                        Impl& owner_;
                        ~Registration()
                        {
                            std::lock_guard lock(owner_.thread_mutex_);
                            if (owner_.worker_)
                                CloseHandle(owner_.worker_);
                            owner_.worker_ = nullptr;
                        }
                } registration{*impl_};
                if (impl_->path_ == "-")
                {
                    std::lock_guard lock(impl_->thread_mutex_);
                    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                                         GetCurrentProcess(), &impl_->worker_, 0, FALSE,
                                         DUPLICATE_SAME_ACCESS))
                        throw std::system_error(GetLastError(), std::system_category());
                }
#endif
                req = impl_->next();
            });
#ifdef _WIN32
        if (impl_->path_ == "-")
        {
            boost::asio::steady_timer timer(boost::cobalt::this_thread::get_executor());
            bool done = false;
            auto watch = [&]() -> boost::cobalt::promise<void>
            {
                while (!done)
                {
                    timer.expires_after(std::chrono::milliseconds(50));
                    auto [ec] =
                        co_await boost::cobalt::as_tuple(timer.async_wait(boost::cobalt::use_op));
                    if (ec)
                        co_return;
                    if (impl_->stop_->load())
                    {
                        std::lock_guard lock(impl_->thread_mutex_);
                        if (impl_->worker_)
                            CancelSynchronousIo(impl_->worker_);
                    }
                }
            };
            auto watcher = watch();
            std::exception_ptr error;
            try
            {
                co_await std::move(read);
            }
            catch (...)
            {
                error = std::current_exception();
            }
            done = true;
            timer.cancel();
            co_await watcher;
            if (error)
                std::rethrow_exception(error);
            co_return req;
        }
#endif
        co_await std::move(read);
        co_return req;
    }
} // namespace aria2_next::option
