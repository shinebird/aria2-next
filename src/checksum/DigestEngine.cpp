#include "checksum/DigestEngine.hpp"
#include "core/BlockingPool.hpp"
#include "util/Compiler.hpp"
#include "util/StringUtil.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <format>
#include <fstream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/asio/buffer.hpp>
#include <boost/cobalt/io/stream_file.hpp>
#include <boost/cobalt/promise.hpp>
#include <boost/cobalt/result.hpp>

#include <openssl/evp.h>

#include <zlib.h>

namespace aria2_next::checksum
{
    namespace
    {
        constexpr std::size_t file_hash_chunk_bytes = 1024U * 1024U;
        constexpr std::size_t adler32_byte_len = 4U;

        auto resolveEvpMd(std::string_view algo_lower) noexcept -> const EVP_MD*
        {
            if (algo_lower == "md5")
            {
                return EVP_md5();
            }
            if (algo_lower == "sha-1" || algo_lower == "sha1")
            {
                return EVP_sha1();
            }
            if (algo_lower == "sha-224" || algo_lower == "sha224")
            {
                return EVP_sha224();
            }
            if (algo_lower == "sha-256" || algo_lower == "sha256")
            {
                return EVP_sha256();
            }
            if (algo_lower == "sha-384" || algo_lower == "sha384")
            {
                return EVP_sha384();
            }
            if (algo_lower == "sha-512" || algo_lower == "sha512")
            {
                return EVP_sha512();
            }
            return nullptr;
        }

        auto bytesToLowerHex(std::span<const std::byte> bytes) -> std::string
        {
            constexpr std::string_view hex_digits = "0123456789abcdef";
            std::string out;
            out.reserve(bytes.size() * 2U);
            for (const auto byte_val : bytes)
            {
                const auto u8 = std::to_integer<std::uint8_t>(byte_val);
                out.push_back(hex_digits.at(u8 >> 4U));
                out.push_back(hex_digits.at(u8 & 0x0FU));
            }
            return out;
        }
    } // namespace

    struct DigestEngine::Impl
    {
            bool is_adler32_ = false;
            uLong adler_state_ = adler32(0L, Z_NULL, 0);
            EVP_MD_CTX* evp_ctx_ = nullptr;

            ~Impl()
            {
                if (evp_ctx_ != nullptr)
                {
                    EVP_MD_CTX_free(evp_ctx_);
                }
            }
    };

    DigestEngine::DigestEngine(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}

    DigestEngine::~DigestEngine() = default;
    DigestEngine::DigestEngine(DigestEngine&&) noexcept = default;
    auto DigestEngine::operator=(DigestEngine&&) noexcept -> DigestEngine& = default;

    auto DigestEngine::isSupported(std::string_view algorithm) noexcept -> bool
    {
        const auto lower = util::toLowerAscii(algorithm);
        return lower == "adler32" || resolveEvpMd(lower) != nullptr;
    }

    auto DigestEngine::create(std::string_view algorithm) -> std::optional<DigestEngine>
    {
        const auto lower = util::toLowerAscii(algorithm);
        auto impl = std::make_unique<Impl>();
        if (lower == "adler32")
        {
            impl->is_adler32_ = true;
            impl->adler_state_ = adler32(0L, Z_NULL, 0);
            return DigestEngine(std::move(impl));
        }

        const EVP_MD* md = resolveEvpMd(lower);
        if (md == nullptr)
        {
            return std::nullopt;
        }
        impl->evp_ctx_ = EVP_MD_CTX_new();
        if (impl->evp_ctx_ == nullptr || EVP_DigestInit_ex(impl->evp_ctx_, md, nullptr) != 1)
        {
            return std::nullopt;
        }
        return DigestEngine(std::move(impl));
    }

    auto DigestEngine::update(std::span<const std::byte> data) -> void
    {
        if (data.empty() || !impl_)
        {
            return;
        }
        if (impl_->is_adler32_)
        {
            impl_->adler_state_ =
                adler32(impl_->adler_state_,
                        reinterpret_cast<const Bytef*>(
                            data.data()), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                        static_cast<uInt>(data.size()));
            return;
        }
        if (EVP_DigestUpdate(impl_->evp_ctx_, data.data(), data.size()) != 1)
        {
            throw std::runtime_error("OpenSSL EVP_DigestUpdate failed");
        }
    }

    auto DigestEngine::finalizeBytes() -> std::vector<std::byte>
    {
        if (!impl_)
        {
            return {};
        }
        if (impl_->is_adler32_)
        {
            std::vector<std::byte> out(adler32_byte_len);
            const auto val = static_cast<std::uint32_t>(impl_->adler_state_);
            out.at(0) = static_cast<std::byte>((val >> 24U) & 0xFFU);
            out.at(1) = static_cast<std::byte>((val >> 16U) & 0xFFU);
            out.at(2) = static_cast<std::byte>((val >> 8U) & 0xFFU);
            out.at(3) = static_cast<std::byte>(val & 0xFFU);
            return out;
        }

        std::array<unsigned char, EVP_MAX_MD_SIZE> raw_buf{};
        unsigned int out_len = 0U;
        if (EVP_DigestFinal_ex(impl_->evp_ctx_, raw_buf.data(), &out_len) != 1)
        {
            throw std::runtime_error("OpenSSL EVP_DigestFinal_ex failed");
        }
        std::vector<std::byte> out(out_len);
        for (unsigned int idx = 0U; idx < out_len; ++idx)
        {
            out.at(idx) = static_cast<std::byte>(raw_buf.at(idx));
        }
        return out;
    }

    auto DigestEngine::finalizeHex() -> std::string
    {
        const auto bytes = finalizeBytes();
        return bytesToLowerHex(bytes);
    }

    auto DigestEngine::asyncHashFileHex(core::BlockingPool& pool,
                                        const std::filesystem::path& file_path,
                                        std::string_view algorithm)
        -> boost::cobalt::promise<std::string>
    {
#if defined(BOOST_ASIO_HAS_FILE)
        auto engine = create(algorithm);
        if (!engine)
            throw std::invalid_argument(
                [&]() NO_INLINE
                { return std::format("Unsupported digest algorithm '{}'", algorithm); }());
        auto u8 = file_path.u8string();
        std::string path(u8.begin(), u8.end());
        boost::cobalt::io::stream_file file;
        co_await pool.asyncRun([&]
                               { file.open(path, boost::cobalt::io::file::read_only).value(); });
        std::array<std::vector<std::byte>, 2> buffers{
            std::vector<std::byte>(file_hash_chunk_bytes),
            std::vector<std::byte>(file_hash_chunk_bytes)};
        auto readChunk = [&](std::size_t index) -> boost::cobalt::promise<std::size_t>
        {
            auto [ec, n] = co_await boost::cobalt::as_tuple(
                file.read_some(boost::asio::buffer(buffers.at(index))));
            if (ec && ec != boost::asio::error::eof)
                throw boost::system::system_error(ec);
            co_return n;
        };
        std::size_t index = 0;
        auto count = co_await readChunk(index);
        while (count)
        {
            auto job = pool.asyncRunEager(
                [&, index, count] { engine->update(std::span(buffers.at(index)).first(count)); });
            index = 1 - index;
            std::exception_ptr failure;
            try
            {
                count = co_await readChunk(index);
            }
            catch (...)
            {
                failure = std::current_exception();
            }
            co_await std::move(job);
            if (failure)
                std::rethrow_exception(failure);
        }
        co_return engine->finalizeHex();
#else
        std::string algo_copy(algorithm);
        std::string hex_result;
        co_await pool.asyncRun(
            [file_path, algo_copy = std::move(algo_copy), &hex_result]() -> void
            {
                auto engine = DigestEngine::create(algo_copy);
                if (!engine.has_value())
                {
                    throw std::invalid_argument(
                        std::format("Unsupported digest algorithm '{}'", algo_copy));
                }
                std::ifstream input(file_path, std::ios::binary);
                if (!input)
                {
                    throw std::runtime_error("Failed to open file for checksum verification");
                }
                std::vector<char> chunk(file_hash_chunk_bytes);
                while (input)
                {
                    input.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
                    const auto read_count = static_cast<std::size_t>(input.gcount());
                    if (read_count > 0U)
                    {
                        engine->update(
                            std::as_bytes(std::span<const char>(chunk.data(), read_count)));
                    }
                }
                if (!input.eof() || input.bad())
                    throw std::runtime_error("File checksum read failed");
                hex_result = engine->finalizeHex();
            });
        co_return hex_result;
#endif
    }

    auto DigestEngine::asyncVerifyFile(core::BlockingPool& pool,
                                       const std::filesystem::path& file_path,
                                       std::string_view checksum_expr)
        -> boost::cobalt::promise<bool>
    {
        const auto eq_pos = checksum_expr.find('=');
        if (eq_pos == std::string_view::npos || eq_pos == 0U || eq_pos + 1U >= checksum_expr.size())
        {
            co_return false;
        }
        const auto algo = util::trim(checksum_expr.substr(0U, eq_pos));
        const auto expected = util::toLowerAscii(util::trim(checksum_expr.substr(eq_pos + 1U)));
        const auto actual = co_await asyncHashFileHex(pool, file_path, algo);
        co_return actual == expected;
    }
} // namespace aria2_next::checksum
