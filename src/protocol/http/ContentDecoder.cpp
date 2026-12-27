#include "protocol/http/ContentDecoder.hpp"
#include "protocol/http/GzipDecoder.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <variant>
#include <vector>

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
        constexpr std::size_t kPipelineBufferSize = 65536U;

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

        using StageVariant = std::variant<GzipDecoder
#ifdef ARIA2_NEXT_HAVE_BROTLI
                                          ,
                                          BrotliState
#endif
#ifdef ARIA2_NEXT_HAVE_ZSTD
                                          ,
                                          ZstdState
#endif
                                          >;

        struct Stage
        {
                StageVariant state_;
                std::size_t preferred_input_size_ = kDefaultInputBufferSize;

                explicit Stage(ContentEncoding encoding) : state_(makeState(encoding))
                {
#ifdef ARIA2_NEXT_HAVE_ZSTD
                    if (encoding == ContentEncoding::zstd)
                    {
                        preferred_input_size_ =
                            std::max<std::size_t>(kDefaultInputBufferSize, ZSTD_DStreamInSize());
                    }
#endif
                }

                static auto makeState(ContentEncoding encoding) -> StageVariant
                {
                    switch (encoding)
                    {
                    case ContentEncoding::gzip:
                    case ContentEncoding::deflate:
                        return StageVariant(std::in_place_type<GzipDecoder>);
                    case ContentEncoding::br:
#ifdef ARIA2_NEXT_HAVE_BROTLI
                        return StageVariant(std::in_place_type<BrotliState>);
#else
                        throw std::runtime_error("Server returned Content-Encoding: br, but "
                                                 "Brotli support is disabled");
#endif
                    case ContentEncoding::zstd:
#ifdef ARIA2_NEXT_HAVE_ZSTD
                        return StageVariant(std::in_place_type<ZstdState>);
#else
                        throw std::runtime_error("Server returned Content-Encoding: zstd, but "
                                                 "Zstd support is disabled");
#endif
                    case ContentEncoding::none:
                        break;
                    }
                    throw std::runtime_error("Unsupported HTTP Content-Encoding");
                }

                auto feedTo(std::span<const std::byte> compressed, std::span<std::byte> out)
                    -> ContentDecoder::FeedResult
                {
                    return std::visit(
                        [&](auto& decoder) -> ContentDecoder::FeedResult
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
                        state_);
                }

                [[nodiscard]] auto hasPendingOutput() const noexcept -> bool
                {
                    return std::visit(
                        [](const auto& decoder) noexcept -> bool
                        {
                            using T = std::decay_t<decltype(decoder)>;
                            if constexpr (std::is_same_v<T, GzipDecoder>)
                            {
                                return decoder.hasPendingOutput();
                            }
                            else
                            {
                                return decoder.has_pending_output_;
                            }
                        },
                        state_);
                }

                [[nodiscard]] auto finished() const noexcept -> bool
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
                        state_);
                }

                [[nodiscard]] auto complete() const noexcept -> bool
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
                        state_);
                }
        };

        struct PipelineBuffer
        {
                std::vector<std::byte> buf_;
                std::size_t offset_ = 0U;
                std::size_t len_ = 0U;

                PipelineBuffer() : buf_(kPipelineBufferSize) {}

                [[nodiscard]] auto empty() const noexcept -> bool { return offset_ >= len_; }

                [[nodiscard]] auto readable() const noexcept -> std::span<const std::byte>
                {
                    return std::span<const std::byte>(buf_).subspan(offset_, len_ - offset_);
                }

                [[nodiscard]] auto writable() noexcept -> std::span<std::byte>
                {
                    return std::span<std::byte>(buf_).subspan(len_);
                }

                auto consume(std::size_t n) noexcept -> void
                {
                    offset_ += n;
                    if (offset_ >= len_)
                    {
                        offset_ = 0U;
                        len_ = 0U;
                    }
                }

                auto commit(std::size_t n) noexcept -> void { len_ += n; }

                auto compact() noexcept -> void
                {
                    if (offset_ >= len_)
                    {
                        offset_ = 0U;
                        len_ = 0U;
                    }
                    else if (offset_ > 0U)
                    {
                        const std::size_t rem = len_ - offset_;
                        std::memmove(buf_.data(), buf_.data() + offset_, rem);
                        offset_ = 0U;
                        len_ = rem;
                    }
                }
        };
    } // namespace

    auto parseContentEncoding(std::string_view header_value) -> ContentEncoding
    {
        const auto lower = util::toLowerAscii(util::trim(header_value));
        if (lower == "gzip" || lower == "x-gzip")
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

    auto parseContentEncodingList(std::string_view header_value) -> std::vector<ContentEncoding>
    {
        std::vector<ContentEncoding> out;
        std::size_t start = 0U;
        while (start <= header_value.size())
        {
            const std::size_t comma = header_value.find(',', start);
            const std::string_view raw_token = (comma == std::string_view::npos)
                                                   ? header_value.substr(start)
                                                   : header_value.substr(start, comma - start);
            const auto token = util::toLowerAscii(util::trim(raw_token));
            if (!token.empty() && token != "identity")
            {
                const auto enc = parseContentEncoding(token);
                if (enc == ContentEncoding::none)
                {
                    throw std::runtime_error("Unsupported HTTP Content-Encoding: " + token);
                }
                if (out.size() >= kMaxContentEncodingLayers)
                {
                    throw std::runtime_error(
                        "Too many stacked HTTP Content-Encoding layers (max 8)");
                }
                out.push_back(enc);
            }
            if (comma == std::string_view::npos)
            {
                break;
            }
            start = comma + 1U;
        }
        return out;
    }

    auto hasCompressedEncoding(std::string_view header_value) noexcept -> bool
    {
        std::size_t start = 0U;
        while (start <= header_value.size())
        {
            const std::size_t comma = header_value.find(',', start);
            const std::string_view raw_token = (comma == std::string_view::npos)
                                                   ? header_value.substr(start)
                                                   : header_value.substr(start, comma - start);
            const std::string_view token = util::trim(raw_token);
            if (!token.empty() && !util::iequalsAscii(token, "identity"))
            {
                return true;
            }
            if (comma == std::string_view::npos)
            {
                break;
            }
            start = comma + 1U;
        }
        return false;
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
            std::vector<std::unique_ptr<Stage>> stages_;
            std::vector<PipelineBuffer> mid_bufs_;
            bool has_pending_output_ = false;

            explicit Impl(std::span<const ContentEncoding> encodings)
            {
                if (encodings.empty())
                {
                    throw std::runtime_error("ContentDecoder requires at least one encoding");
                }
                if (encodings.size() > kMaxContentEncodingLayers)
                {
                    throw std::runtime_error(
                        "Too many stacked HTTP Content-Encoding layers (max 8)");
                }
                stages_.reserve(encodings.size());
                // RFC 9110 §8.4: decode in reverse order of Content-Encoding header list.
                for (std::size_t i = encodings.size(); i-- > 0U;)
                {
                    stages_.push_back(std::make_unique<Stage>(encodings[i]));
                }
                if (stages_.size() > 1U)
                {
                    mid_bufs_.resize(stages_.size() - 1U);
                }
            }

            [[nodiscard]] auto hasBufferedMidData() const noexcept -> bool
            {
                return std::any_of(mid_bufs_.begin(), mid_bufs_.end(),
                                   [](const PipelineBuffer& b) noexcept -> bool
                                   { return !b.empty(); });
            }

            [[nodiscard]] auto anyStageHasPendingOutput() const noexcept -> bool
            {
                return std::any_of(stages_.begin(), stages_.end(),
                                   [](const std::unique_ptr<Stage>& s) noexcept -> bool
                                   { return s->hasPendingOutput(); });
            }
    };

    ContentDecoder::ContentDecoder(ContentEncoding encoding)
        : ContentDecoder(std::span<const ContentEncoding>(&encoding, 1U))
    {
    }

    ContentDecoder::ContentDecoder(std::span<const ContentEncoding> encodings)
        : impl_(std::make_unique<Impl>(encodings))
    {
    }

    ContentDecoder::~ContentDecoder() = default;

    auto ContentDecoder::feedTo(std::span<const std::byte> compressed, std::span<std::byte> out)
        -> FeedResult
    {
        auto& stages = impl_->stages_;
        if (stages.size() == 1U)
        {
            return stages[0]->feedTo(compressed, out);
        }

        if (out.empty() || stages.back()->finished())
        {
            impl_->has_pending_output_ = false;
            return {};
        }

        auto& mid_bufs = impl_->mid_bufs_;
        std::size_t in_offset = 0U;
        for (;;)
        {
            bool made_progress = false;
            bool any_upstream_blocked_on_full = false;

            for (std::size_t i = stages.size(); i-- > 0U;)
            {
                if (stages[i]->finished())
                {
                    continue;
                }
                const bool is_first = (i == 0U);
                const bool is_last = (i + 1U == stages.size());

                const std::span<const std::byte> stage_in =
                    is_first ? compressed.subspan(in_offset) : mid_bufs[i - 1U].readable();
                if (stage_in.empty() && !stages[i]->hasPendingOutput())
                {
                    continue;
                }

                if (!is_last)
                {
                    mid_bufs[i].compact();
                }
                const std::span<std::byte> stage_out = is_last ? out : mid_bufs[i].writable();
                if (stage_out.empty())
                {
                    if (!is_last)
                    {
                        any_upstream_blocked_on_full = true;
                    }
                    continue;
                }

                const auto res = stages[i]->feedTo(stage_in, stage_out);
                if (is_first)
                {
                    in_offset += res.consumed_;
                }
                else
                {
                    mid_bufs[i - 1U].consume(res.consumed_);
                }

                if (!is_last)
                {
                    mid_bufs[i].commit(res.produced_);
                }
                else if (res.produced_ > 0U)
                {
                    impl_->has_pending_output_ =
                        !stages.back()->finished() &&
                        (impl_->anyStageHasPendingOutput() || impl_->hasBufferedMidData());
                    return {in_offset, res.produced_};
                }

                if (res.consumed_ > 0U || res.produced_ > 0U || stages[i]->finished())
                {
                    made_progress = true;
                    break;
                }
            }

            if (!made_progress)
            {
                if (any_upstream_blocked_on_full && !stages.back()->finished())
                {
                    throw std::runtime_error("Content-Encoding decoder pipeline stalled");
                }
                impl_->has_pending_output_ = false;
                return {in_offset, 0U};
            }
        }
    }

    auto ContentDecoder::hasPendingOutput() const noexcept -> bool
    {
        if (impl_->stages_.size() == 1U)
        {
            return impl_->stages_[0]->hasPendingOutput();
        }
        return impl_->has_pending_output_;
    }

    auto ContentDecoder::finished() const noexcept -> bool
    {
        return impl_->stages_.back()->finished();
    }

    auto ContentDecoder::complete() const noexcept -> bool
    {
        if (impl_->stages_.size() == 1U)
        {
            return impl_->stages_[0]->complete();
        }
        if (impl_->hasBufferedMidData())
        {
            return false;
        }
        return std::all_of(impl_->stages_.begin(), impl_->stages_.end(),
                           [](const std::unique_ptr<Stage>& s) noexcept -> bool
                           { return s->complete(); });
    }

    auto ContentDecoder::preferredInputBufferSize() const noexcept -> std::size_t
    {
        return impl_->stages_.front()->preferred_input_size_;
    }
} // namespace aria2_next::protocol::http
