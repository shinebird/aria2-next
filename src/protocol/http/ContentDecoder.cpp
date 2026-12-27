#include "protocol/http/ContentDecoder.hpp"
#include "protocol/http/GzipDecoder.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <variant>

#ifdef ARIA2_NEXT_HAVE_BROTLI
    #include <brotli/decode.h>
#endif

#ifdef ARIA2_NEXT_HAVE_ZSTD
    #include <zstd.h>
#endif

namespace aria2_next::protocol::http
{
    namespace
    {
        constexpr std::size_t kDefaultInputBufferSize = 65536U;

#ifdef ARIA2_NEXT_HAVE_BROTLI
        struct BrotliState
        {
                BrotliDecoderState* state_ = nullptr;
                bool finished_ = false;
                bool has_pending_output_ = false;

                BrotliState() : state_(BrotliDecoderCreateInstance(nullptr, nullptr, nullptr))
                {
                    if (!state_)
                    {
                        throw std::runtime_error("Failed to initialize Brotli decoder");
                    }
                }

                ~BrotliState()
                {
                    if (state_)
                    {
                        BrotliDecoderDestroyInstance(state_);
                    }
                }

                BrotliState(const BrotliState&) = delete;
                auto operator=(const BrotliState&) -> BrotliState& = delete;

                auto feedTo(std::span<const std::byte> compressed, std::span<std::byte> out)
                    -> ContentDecoder::FeedResult
                {
                    if (out.empty() || finished_)
                    {
                        return {};
                    }
                    if (compressed.empty() && !has_pending_output_)
                    {
                        return {};
                    }

                    std::size_t available_in = compressed.size();
                    const auto* next_in = reinterpret_cast<const std::uint8_t*>(
                        compressed.data()); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                    std::size_t available_out = out.size();
                    auto* next_out = reinterpret_cast<std::uint8_t*>(
                        out.data()); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)

                    const auto rc = BrotliDecoderDecompressStream(
                        state_, &available_in, &next_in, &available_out, &next_out, nullptr);
                    const std::size_t consumed = compressed.size() - available_in;
                    const std::size_t produced = out.size() - available_out;

                    if (rc == BROTLI_DECODER_RESULT_SUCCESS)
                    {
                        finished_ = true;
                        has_pending_output_ = false;
                    }
                    else if (rc == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT)
                    {
                        has_pending_output_ = true;
                    }
                    else if (rc == BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT)
                    {
                        has_pending_output_ = false;
                    }
                    else
                    {
                        const auto err = BrotliDecoderGetErrorCode(state_);
                        throw std::runtime_error(std::string("Brotli decode error: ") +
                                                 BrotliDecoderErrorString(err));
                    }
                    return {consumed, produced};
                }
        };
#endif

#ifdef ARIA2_NEXT_HAVE_ZSTD
        struct ZstdState
        {
                ZSTD_DCtx* dctx_ = nullptr;
                bool has_pending_output_ = false;
                bool frame_complete_ = true;

                ZstdState() : dctx_(ZSTD_createDCtx())
                {
                    if (!dctx_)
                    {
                        throw std::runtime_error("Failed to initialize Zstd decoder");
                    }
                }

                ~ZstdState()
                {
                    if (dctx_)
                    {
                        ZSTD_freeDCtx(dctx_);
                    }
                }

                ZstdState(const ZstdState&) = delete;
                auto operator=(const ZstdState&) -> ZstdState& = delete;

                auto feedTo(std::span<const std::byte> compressed, std::span<std::byte> out)
                    -> ContentDecoder::FeedResult
                {
                    if (out.empty())
                    {
                        return {};
                    }
                    if (compressed.empty() && !has_pending_output_)
                    {
                        return {};
                    }

                    ZSTD_inBuffer in_buf{compressed.data(), compressed.size(), 0U};
                    ZSTD_outBuffer out_buf{out.data(), out.size(), 0U};
                    const std::size_t ret = ZSTD_decompressStream(dctx_, &out_buf, &in_buf);
                    if (ZSTD_isError(ret))
                    {
                        throw std::runtime_error(std::string("Zstd decode error: ") +
                                                 ZSTD_getErrorName(ret));
                    }
                    // ret == 0 finishes one frame; keep accepting concatenated frames (RFC 8878).
                    frame_complete_ = (ret == 0U);
                    has_pending_output_ = (out_buf.pos == out_buf.size && ret > 0U);
                    return {in_buf.pos, out_buf.pos};
                }
        };
#endif
    } // namespace

    auto parseContentEncoding(std::string_view header_value) -> ContentEncoding
    {
        const auto lower = util::toLowerAscii(util::trim(header_value));
        if (lower == "gzip")
        {
            return ContentEncoding::gzip;
        }
        if (lower == "deflate")
        {
            return ContentEncoding::deflate;
        }
        if (lower == "br")
        {
            return ContentEncoding::br;
        }
        if (lower == "zstd")
        {
            return ContentEncoding::zstd;
        }
        return ContentEncoding::none;
    }

    auto isCompressedEncoding(ContentEncoding encoding) noexcept -> bool
    {
        return encoding != ContentEncoding::none;
    }

    auto supportedAcceptEncoding() noexcept -> std::string_view
    {
#if defined(ARIA2_NEXT_HAVE_BROTLI) && defined(ARIA2_NEXT_HAVE_ZSTD)
        return "gzip, deflate, br, zstd";
#elif defined(ARIA2_NEXT_HAVE_BROTLI)
        return "gzip, deflate, br";
#elif defined(ARIA2_NEXT_HAVE_ZSTD)
        return "gzip, deflate, zstd";
#else
        return "gzip, deflate";
#endif
    }

    struct ContentDecoder::Impl
    {
            using State = std::variant<GzipDecoder
#ifdef ARIA2_NEXT_HAVE_BROTLI
                                       ,
                                       BrotliState
#endif
#ifdef ARIA2_NEXT_HAVE_ZSTD
                                       ,
                                       ZstdState
#endif
                                       >;

            State state_;
            std::size_t preferred_input_size_ = kDefaultInputBufferSize;

            explicit Impl(ContentEncoding encoding) : state_(makeState(encoding))
            {
#ifdef ARIA2_NEXT_HAVE_ZSTD
                if (encoding == ContentEncoding::zstd)
                {
                    preferred_input_size_ =
                        std::max<std::size_t>(kDefaultInputBufferSize, ZSTD_DStreamInSize());
                }
#endif
            }

            static auto makeState(ContentEncoding encoding) -> State
            {
                switch (encoding)
                {
                case ContentEncoding::gzip:
                case ContentEncoding::deflate:
                    return State(std::in_place_type<GzipDecoder>);
                case ContentEncoding::br:
#ifdef ARIA2_NEXT_HAVE_BROTLI
                    return State(std::in_place_type<BrotliState>);
#else
                    throw std::runtime_error(
                        "Server returned Content-Encoding: br, but Brotli support is disabled");
#endif
                case ContentEncoding::zstd:
#ifdef ARIA2_NEXT_HAVE_ZSTD
                    return State(std::in_place_type<ZstdState>);
#else
                    throw std::runtime_error(
                        "Server returned Content-Encoding: zstd, but Zstd support is disabled");
#endif
                case ContentEncoding::none:
                    break;
                }
                throw std::runtime_error("Unsupported HTTP Content-Encoding");
            }
    };

    ContentDecoder::ContentDecoder(ContentEncoding encoding)
        : impl_(std::make_unique<Impl>(encoding))
    {
    }

    ContentDecoder::~ContentDecoder() = default;

    auto ContentDecoder::feedTo(std::span<const std::byte> compressed, std::span<std::byte> out)
        -> FeedResult
    {
        return std::visit(
            [&](auto& decoder) -> FeedResult
            {
                using T = std::decay_t<decltype(decoder)>;
                if constexpr (std::is_same_v<T, GzipDecoder>)
                {
                    const auto res = decoder.feedTo(compressed, out);
                    return {res.consumed_, res.produced_};
                }
                else
                {
                    return decoder.feedTo(compressed, out);
                }
            },
            impl_->state_);
    }

    auto ContentDecoder::hasPendingOutput() const noexcept -> bool
    {
        return std::visit(
            [](const auto& decoder) noexcept -> bool
            {
                using T = std::decay_t<decltype(decoder)>;
                if constexpr (std::is_same_v<T, GzipDecoder>)
                {
                    return false;
                }
                else
                {
                    return decoder.has_pending_output_;
                }
            },
            impl_->state_);
    }

    auto ContentDecoder::finished() const noexcept -> bool
    {
        return std::visit(
            [](const auto& decoder) noexcept -> bool
            {
                using T = std::decay_t<decltype(decoder)>;
                if constexpr (std::is_same_v<T, GzipDecoder>)
                {
                    return decoder.finished();
                }
#ifdef ARIA2_NEXT_HAVE_BROTLI
                else if constexpr (std::is_same_v<T, BrotliState>)
                {
                    return decoder.finished_;
                }
#endif
                else
                {
                    return false;
                }
            },
            impl_->state_);
    }

    auto ContentDecoder::complete() const noexcept -> bool
    {
        return std::visit(
            [](const auto& decoder) noexcept -> bool
            {
                using T = std::decay_t<decltype(decoder)>;
                if constexpr (std::is_same_v<T, GzipDecoder>)
                {
                    return decoder.finished();
                }
#ifdef ARIA2_NEXT_HAVE_BROTLI
                else if constexpr (std::is_same_v<T, BrotliState>)
                {
                    return decoder.finished_;
                }
#endif
#ifdef ARIA2_NEXT_HAVE_ZSTD
                else if constexpr (std::is_same_v<T, ZstdState>)
                {
                    return decoder.frame_complete_ && !decoder.has_pending_output_;
                }
#endif
            },
            impl_->state_);
    }

    auto ContentDecoder::preferredInputBufferSize() const noexcept -> std::size_t
    {
        return impl_->preferred_input_size_;
    }
} // namespace aria2_next::protocol::http
