#include "protocol/http/GzipDecoder.hpp"

#include <cstddef>
#include <memory>
#include <span>
#include <stdexcept>
#include <vector>

#include <zlib.h>

namespace aria2_next::protocol::http
{
    struct GzipDecoder::Impl
    {
            z_stream zs_{};
            bool initialized_ = false;
            bool finished_ = false;
            bool has_pending_output_ = false;

            Impl()
            {
                // 32 + MAX_WBITS enables automatic gzip and zlib header detection.
                if (inflateInit2(&zs_, 32 + MAX_WBITS) != Z_OK)
                {
                    throw std::runtime_error("Failed to initialize zlib inflate stream");
                }
                initialized_ = true;
            }

            ~Impl()
            {
                if (initialized_)
                {
                    inflateEnd(&zs_);
                }
            }
    };

    GzipDecoder::GzipDecoder() : impl_(std::make_unique<Impl>()) {}

    GzipDecoder::~GzipDecoder() = default;

    auto GzipDecoder::feed(std::span<const std::byte> compressed, std::vector<std::byte>& out)
        -> void
    {
        if (compressed.empty() || impl_->finished_)
        {
            return;
        }

        impl_->zs_.next_in = reinterpret_cast<Bytef*>(const_cast<std::byte*>(
            compressed.data())); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
        impl_->zs_.avail_in = static_cast<uInt>(compressed.size());

        constexpr std::size_t chunk_size = 65536U;
        while (impl_->zs_.avail_in > 0U)
        {
            const std::size_t prev_size = out.size();
            out.resize(prev_size + chunk_size);
            impl_->zs_.next_out = reinterpret_cast<Bytef*>(
                out.data() +
                static_cast<std::ptrdiff_t>(
                    prev_size)); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast,cppcoreguidelines-pro-bounds-pointer-arithmetic)
            impl_->zs_.avail_out = static_cast<uInt>(chunk_size);

            const int rc = inflate(&impl_->zs_, Z_NO_FLUSH);
            const std::size_t produced =
                chunk_size - static_cast<std::size_t>(impl_->zs_.avail_out);
            out.resize(prev_size + produced);

            if (rc == Z_STREAM_END)
            {
                impl_->finished_ = true;
                break;
            }
            if (rc != Z_OK && rc != Z_BUF_ERROR)
            {
                throw std::runtime_error("zlib inflate error while decoding HTTP body");
            }
        }
    }

    auto GzipDecoder::feedTo(std::span<const std::byte> compressed, std::span<std::byte> out)
        -> FeedResult
    {
        if (out.empty() || impl_->finished_)
        {
            return {};
        }
        if (compressed.empty() && !impl_->has_pending_output_)
        {
            return {};
        }

        impl_->zs_.next_in = reinterpret_cast<Bytef*>(const_cast<std::byte*>(
            compressed.data())); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
        impl_->zs_.avail_in = static_cast<uInt>(compressed.size());
        impl_->zs_.next_out = reinterpret_cast<Bytef*>(
            out.data()); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
        impl_->zs_.avail_out = static_cast<uInt>(out.size());

        const int rc = inflate(&impl_->zs_, Z_NO_FLUSH);
        const std::size_t consumed =
            compressed.size() - static_cast<std::size_t>(impl_->zs_.avail_in);
        const std::size_t produced = out.size() - static_cast<std::size_t>(impl_->zs_.avail_out);
        if (rc == Z_STREAM_END)
        {
            impl_->finished_ = true;
            impl_->has_pending_output_ = false;
        }
        else if (rc == Z_OK)
        {
            impl_->has_pending_output_ = (impl_->zs_.avail_out == 0U);
        }
        else if (rc == Z_BUF_ERROR)
        {
            impl_->has_pending_output_ = false;
        }
        else
        {
            throw std::runtime_error("zlib inflate error while decoding HTTP body");
        }
        return {consumed, produced};
    }

    auto GzipDecoder::hasPendingOutput() const noexcept -> bool
    {
        return impl_->has_pending_output_;
    }

    auto GzipDecoder::finished() const noexcept -> bool { return impl_->finished_; }
} // namespace aria2_next::protocol::http
