#include "protocol/bt/native/PeerCrypto.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

#include <boost/asio/buffer.hpp>
#include <boost/asio/post.hpp>
#include <boost/cobalt/op.hpp>
#include <boost/endian/conversion.hpp>

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <proxy/proxy.h>

namespace aria2_next::bt::native
{
    namespace
    {
        namespace asio = boost::asio;
        namespace be = boost::endian;
        namespace co = boost::cobalt;

        constexpr std::size_t dh_size = 96; // 768-bit MSE prime P
        constexpr std::size_t vc_size = 8;
        constexpr std::size_t max_pad = 512;
        constexpr std::uint32_t crypto_plain = 0x01U;
        constexpr std::uint32_t crypto_rc4 = 0x02U;

        // Standard BitTorrent MSE/PE 768-bit prime P (Vuze/BEP spec; ends in 2100000000090563).
        constexpr std::array<unsigned char, dh_size> mse_prime{
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68,
            0xC2, 0x34, 0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08,
            0x8A, 0x67, 0xCC, 0x74, 0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A,
            0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD, 0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B,
            0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37, 0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51,
            0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6, 0xF4, 0x4C, 0x42, 0xE9,
            0xA6, 0x3A, 0x36, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x05, 0x63};

        // Self-contained RC4 cipher so MSE/PE works under OpenSSL 3 without the legacy provider.
        class Rc4
        {
            public:
                void init(std::span<const unsigned char> key, std::size_t drop = 1024) noexcept
                {
                    for (std::size_t i = 0; i < 256; ++i)
                        s_[i] = static_cast<std::uint8_t>(i);
                    std::uint8_t j = 0;
                    for (std::size_t i = 0; i < 256; ++i)
                    {
                        j = static_cast<std::uint8_t>(j + s_[i] + key[i % key.size()]);
                        std::swap(s_[i], s_[j]);
                    }
                    i_ = 0;
                    j_ = 0;
                    for (std::size_t k = 0; k < drop; ++k)
                        static_cast<void>(next());
                }

                void apply(std::span<std::byte> data) noexcept
                {
                    for (auto& b : data)
                        b ^= static_cast<std::byte>(next());
                }

                void applyCopy(std::span<const std::byte> src, std::span<std::byte> dst) noexcept
                {
                    for (std::size_t k = 0; k < src.size(); ++k)
                        dst[k] = src[k] ^ static_cast<std::byte>(next());
                }

            private:
                [[nodiscard]] auto next() noexcept -> std::uint8_t
                {
                    i_ = static_cast<std::uint8_t>(i_ + 1);
                    j_ = static_cast<std::uint8_t>(j_ + s_[i_]);
                    std::swap(s_[i_], s_[j_]);
                    return s_[static_cast<std::uint8_t>(s_[i_] + s_[j_])];
                }

                std::array<std::uint8_t, 256> s_{};
                std::uint8_t i_{}, j_{};
        };

        struct BnDeleter
        {
                void operator()(BIGNUM* p) const noexcept { BN_free(p); }
        };
        struct BnCtxDeleter
        {
                void operator()(BN_CTX* p) const noexcept { BN_CTX_free(p); }
        };
        using BnPtr = std::unique_ptr<BIGNUM, BnDeleter>;
        using BnCtxPtr = std::unique_ptr<BN_CTX, BnCtxDeleter>;

        auto modExp(const BIGNUM* base, const BIGNUM* exp) -> std::array<unsigned char, dh_size>
        {
            BnPtr prime(BN_bin2bn(mse_prime.data(), static_cast<int>(mse_prime.size()), nullptr));
            BnPtr result(BN_new());
            BnCtxPtr ctx(BN_CTX_new());
            if (!prime || !result || !ctx ||
                !BN_mod_exp(result.get(), base, exp, prime.get(), ctx.get()))
                throw ProtocolError("MSE Diffie-Hellman exponentiation failed");
            std::array<unsigned char, dh_size> out{};
            if (BN_bn2binpad(result.get(), out.data(), static_cast<int>(out.size())) !=
                static_cast<int>(out.size()))
                throw ProtocolError("MSE Diffie-Hellman encoding failed");
            return out;
        }

        auto generatePrivateKey() -> BnPtr
        {
            std::array<unsigned char, 20> raw{};
            if (RAND_bytes(raw.data(), static_cast<int>(raw.size())) != 1)
                throw ProtocolError("MSE random generation failed");
            BnPtr key(BN_bin2bn(raw.data(), static_cast<int>(raw.size()), nullptr));
            if (!key)
                throw ProtocolError("MSE key allocation failed");
            return key;
        }

        auto computePublicKey(const BIGNUM* priv) -> std::array<unsigned char, dh_size>
        {
            BnPtr gen(BN_new());
            if (!gen || !BN_set_word(gen.get(), 2))
                throw ProtocolError("MSE generator allocation failed");
            return modExp(gen.get(), priv);
        }

        auto computeSharedSecret(std::span<const std::byte, dh_size> remote_pub, const BIGNUM* priv)
            -> std::array<unsigned char, dh_size>
        {
            BnPtr peer(BN_bin2bn(reinterpret_cast<const unsigned char*>(remote_pub.data()),
                                 static_cast<int>(remote_pub.size()), nullptr));
            if (!peer)
                throw ProtocolError("MSE peer public key decode failed");
            return modExp(peer.get(), priv);
        }

        auto sha1Parts(std::string_view label, std::span<const unsigned char> first,
                       std::span<const unsigned char> second = {}) -> std::array<unsigned char, 20>
        {
            struct MdCtxDeleter
            {
                    void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); }
            };
            const std::unique_ptr<EVP_MD_CTX, MdCtxDeleter> ctx(EVP_MD_CTX_new());
            std::array<unsigned char, 20> digest{};
            unsigned int len = 0;
            if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha1(), nullptr) != 1 ||
                EVP_DigestUpdate(ctx.get(), label.data(), label.size()) != 1 ||
                (!first.empty() && EVP_DigestUpdate(ctx.get(), first.data(), first.size()) != 1) ||
                (!second.empty() &&
                 EVP_DigestUpdate(ctx.get(), second.data(), second.size()) != 1) ||
                EVP_DigestFinal_ex(ctx.get(), digest.data(), &len) != 1 || len != 20)
                throw ProtocolError("MSE SHA-1 digest failed");
            return digest;
        }

        auto toBytes(std::span<const unsigned char> s) -> std::span<const std::byte>
        {
            return {reinterpret_cast<const std::byte*>(s.data()), s.size()};
        }

        auto toInfoHash(std::span<const unsigned char, 20> d) -> InfoHash
        {
            InfoHash out{};
            std::memcpy(out.data(), d.data(), 20);
            return out;
        }

        struct Reader
        {
                net::AnyStream& stream_;
                std::vector<std::byte> buf_;
                std::size_t pos_{};

                auto ensure(std::size_t n) -> co::promise<void>
                {
                    if (buf_.size() - pos_ >= n)
                        co_return;
                    if (pos_)
                    {
                        buf_.erase(buf_.begin(), buf_.begin() + static_cast<std::ptrdiff_t>(pos_));
                        pos_ = 0;
                    }
                    while (buf_.size() < n)
                    {
                        std::array<std::byte, 1024> tmp{};
                        const auto got = co_await stream_.readSome(tmp);
                        if (!got)
                            throw ProtocolError("MSE handshake EOF");
                        buf_.insert(buf_.end(), tmp.begin(),
                                    tmp.begin() + static_cast<std::ptrdiff_t>(got));
                    }
                }

                auto readExact(std::span<std::byte> out) -> co::promise<void>
                {
                    co_await ensure(out.size());
                    std::memcpy(out.data(), buf_.data() + pos_, out.size());
                    pos_ += out.size();
                }

                auto readByte() -> co::promise<std::byte>
                {
                    co_await ensure(1);
                    co_return buf_[pos_++];
                }

                auto findPattern(std::span<const std::byte> pattern, std::size_t max_skip)
                    -> co::promise<void>
                {
                    std::size_t skipped = 0;
                    std::vector<std::byte> window(pattern.size());
                    co_await readExact(window);
                    for (;;)
                    {
                        if (std::ranges::equal(window, pattern))
                            co_return;
                        if (skipped >= max_skip)
                            throw ProtocolError("MSE sync pattern not found");
                        ++skipped;
                        std::memmove(window.data(), window.data() + 1, window.size() - 1);
                        window.back() = co_await readByte();
                    }
                }

                auto takeLeftover() -> std::vector<std::byte>
                {
                    if (pos_ >= buf_.size())
                        return {};
                    return {buf_.begin() + static_cast<std::ptrdiff_t>(pos_), buf_.end()};
                }
        };

        class CryptoStreamImpl
        {
            public:
                CryptoStreamImpl(net::AnyStream inner, std::vector<std::byte> plain_prefix,
                                 std::vector<std::byte> raw_prefix, Rc4 in, Rc4 out,
                                 bool encrypt_in, bool encrypt_out)
                    : inner_(std::move(inner)), plain_prefix_(std::move(plain_prefix)),
                      raw_prefix_(std::move(raw_prefix)), in_(in), out_(out),
                      encrypt_in_(encrypt_in), encrypt_out_(encrypt_out)
                {
                }

                auto asyncReadSome(asio::mutable_buffer buffer, net::IoCompletionHandler handler)
                    -> void
                {
                    if (plain_pos_ < plain_prefix_.size())
                    {
                        const auto count =
                            std::min(plain_prefix_.size() - plain_pos_, buffer.size());
                        std::memcpy(buffer.data(), plain_prefix_.data() + plain_pos_, count);
                        plain_pos_ += count;
                        if (plain_pos_ == plain_prefix_.size())
                        {
                            plain_prefix_.clear();
                            plain_pos_ = 0;
                        }
                        asio::post(inner_.getExecutor(), [h = std::move(handler), count]() mutable
                                   { h(boost::system::error_code{}, count); });
                        return;
                    }
                    if (raw_pos_ < raw_prefix_.size())
                    {
                        const auto count = std::min(raw_prefix_.size() - raw_pos_, buffer.size());
                        std::memcpy(buffer.data(), raw_prefix_.data() + raw_pos_, count);
                        raw_pos_ += count;
                        if (raw_pos_ == raw_prefix_.size())
                        {
                            raw_prefix_.clear();
                            raw_pos_ = 0;
                        }
                        if (encrypt_in_)
                            in_.apply({static_cast<std::byte*>(buffer.data()), count});
                        asio::post(inner_.getExecutor(), [h = std::move(handler), count]() mutable
                                   { h(boost::system::error_code{}, count); });
                        return;
                    }
                    auto* ptr = static_cast<std::byte*>(buffer.data());
                    const bool enc = encrypt_in_;
                    Rc4* cipher = &in_;
                    net::IoCompletionHandler wrapped(
                        [h = std::move(handler), ptr, enc, cipher](boost::system::error_code ec,
                                                                   std::size_t n) mutable
                        {
                            if (!ec && enc && n > 0)
                                cipher->apply({ptr, n});
                            h(ec, n);
                        });
                    struct SingleMutable
                    {
                            asio::mutable_buffer b_;
                            auto firstMutable() const noexcept -> asio::mutable_buffer
                            {
                                return b_;
                            }
                    };
                    SingleMutable single{buffer};
                    inner_.asyncReadErased(
                        pro::make_proxy_view<const net::MutableBufferSeqFacade>(single),
                        std::move(wrapped));
                }

                auto asyncWritePair(asio::const_buffer first, asio::const_buffer second,
                                    net::IoCompletionHandler handler) -> void
                {
                    if (first.size() == 0U)
                    {
                        asyncWriteSome(second, std::move(handler));
                        return;
                    }
                    if (second.size() == 0U)
                    {
                        asyncWriteSome(first, std::move(handler));
                        return;
                    }
                    if (!encrypt_out_)
                    {
                        inner_.asyncWritePairDirect(
                            {static_cast<const std::byte*>(first.data()), first.size()},
                            {static_cast<const std::byte*>(second.data()), second.size()},
                            std::move(handler));
                        return;
                    }
                    const std::array<asio::const_buffer, 2> pair{first, second};
                    asyncWriteVec(pair, std::move(handler));
                }

                auto asyncWriteVec(std::span<const asio::const_buffer> buffers,
                                   net::IoCompletionHandler handler) -> void
                {
                    if (!encrypt_out_)
                    {
                        std::array<std::span<const std::byte>, 16> stack_spans{};
                        std::vector<std::span<const std::byte>> heap_spans;
                        std::span<const std::byte>* ptr = stack_spans.data();
                        std::size_t count = 0U;
                        if (buffers.size() > stack_spans.size())
                        {
                            heap_spans.reserve(buffers.size());
                            for (const auto& b : buffers)
                            {
                                if (b.size() > 0U)
                                    heap_spans.emplace_back(static_cast<const std::byte*>(b.data()),
                                                            b.size());
                            }
                            ptr = heap_spans.data();
                            count = heap_spans.size();
                        }
                        else
                        {
                            for (const auto& b : buffers)
                            {
                                if (b.size() > 0U)
                                    stack_spans[count++] = {static_cast<const std::byte*>(b.data()),
                                                            b.size()};
                            }
                        }
                        if (count == 0U)
                        {
                            asio::post(inner_.getExecutor(),
                                       [h = std::move(handler)]() mutable -> void
                                       { std::move(h)(boost::system::error_code{}, 0U); });
                            return;
                        }
                        inner_.asyncWriteVecDirect(
                            std::span<const std::span<const std::byte>>(ptr, count),
                            std::move(handler));
                        return;
                    }

                    std::size_t total_bytes = 0U;
                    for (const auto& b : buffers)
                        total_bytes += b.size();
                    if (total_bytes == 0U)
                    {
                        asio::post(inner_.getExecutor(), [h = std::move(handler)]() mutable -> void
                                   { std::move(h)(boost::system::error_code{}, 0U); });
                        return;
                    }
                    // Retain encrypted bytes across short writes so RC4 never shifts on retry.
                    if (out_offset_ == out_len_)
                    {
                        if (out_buf_.size() < total_bytes)
                            out_buf_.resize(total_bytes);
                        std::size_t pos = 0U;
                        for (const auto& b : buffers)
                        {
                            if (b.size() == 0U)
                                continue;
                            out_.applyCopy({static_cast<const std::byte*>(b.data()), b.size()},
                                           {out_buf_.data() + pos, b.size()});
                            pos += b.size();
                        }
                        out_offset_ = 0U;
                        out_len_ = total_bytes;
                    }
                    const auto remaining = out_len_ - out_offset_;
                    const auto send_len = std::min(total_bytes, remaining);
                    std::size_t* offset = &out_offset_;
                    std::size_t* total = &out_len_;
                    net::IoCompletionHandler wrapped(
                        [h = std::move(handler), offset, total](boost::system::error_code ec,
                                                                std::size_t n) mutable
                        {
                            if (!ec)
                            {
                                *offset += n;
                                if (*offset >= *total)
                                    *offset = *total = 0U;
                            }
                            h(ec, n);
                        });
                    struct SingleConst
                    {
                            asio::const_buffer b_;
                            auto firstConst() const noexcept -> asio::const_buffer { return b_; }
                    };
                    SingleConst single{asio::buffer(out_buf_.data() + out_offset_, send_len)};
                    inner_.asyncWriteErased(
                        pro::make_proxy_view<const net::ConstBufferSeqFacade>(single),
                        std::move(wrapped));
                }

                auto asyncWriteSome(asio::const_buffer buffer, net::IoCompletionHandler handler)
                    -> void
                {
                    if (!encrypt_out_)
                    {
                        struct SingleConst
                        {
                                asio::const_buffer b_;
                                auto firstConst() const noexcept -> asio::const_buffer
                                {
                                    return b_;
                                }
                        };
                        SingleConst single{buffer};
                        inner_.asyncWriteErased(
                            pro::make_proxy_view<const net::ConstBufferSeqFacade>(single),
                            std::move(handler));
                        return;
                    }
                    // Retain encrypted bytes across short writes so RC4 never shifts on retry.
                    if (out_offset_ == out_len_)
                    {
                        if (out_buf_.size() < buffer.size())
                            out_buf_.resize(buffer.size());
                        out_.applyCopy(
                            {static_cast<const std::byte*>(buffer.data()), buffer.size()},
                            {out_buf_.data(), buffer.size()});
                        out_offset_ = 0;
                        out_len_ = buffer.size();
                    }
                    const auto remaining = out_len_ - out_offset_;
                    const auto send_len = std::min(buffer.size(), remaining);
                    std::size_t* offset = &out_offset_;
                    std::size_t* total = &out_len_;
                    net::IoCompletionHandler wrapped(
                        [h = std::move(handler), offset, total](boost::system::error_code ec,
                                                                std::size_t n) mutable
                        {
                            if (!ec)
                            {
                                *offset += n;
                                if (*offset >= *total)
                                    *offset = *total = 0;
                            }
                            h(ec, n);
                        });
                    struct SingleConst
                    {
                            asio::const_buffer b_;
                            auto firstConst() const noexcept -> asio::const_buffer { return b_; }
                    };
                    SingleConst single{asio::buffer(out_buf_.data() + out_offset_, send_len)};
                    inner_.asyncWriteErased(
                        pro::make_proxy_view<const net::ConstBufferSeqFacade>(single),
                        std::move(wrapped));
                }

                [[nodiscard]] auto getExecutor() const -> asio::any_io_executor
                {
                    return inner_.getExecutor();
                }

                auto cancel() noexcept -> void { inner_.cancel(); }
                auto close() noexcept -> void { inner_.close(); }

            private:
                net::AnyStream inner_;
                std::vector<std::byte> plain_prefix_, raw_prefix_;
                std::size_t plain_pos_{}, raw_pos_{};
                Rc4 in_, out_;
                bool encrypt_in_{}, encrypt_out_{};
                std::vector<std::byte> out_buf_;
                std::size_t out_offset_{}, out_len_{};
        };
    } // namespace

    auto computeMseReq2(const InfoHash& skey) -> InfoHash
    {
        const std::span<const unsigned char> key(
            reinterpret_cast<const unsigned char*>(skey.data()), skey.size());
        return toInfoHash(sha1Parts("req2", key));
    }

    auto wrapPrefixedStream(net::AnyStream stream, std::vector<std::byte> prefix) -> net::AnyStream
    {
        return net::AnyStream(pro::make_proxy<net::StreamFacade, CryptoStreamImpl>(
            std::move(stream), std::move(prefix), std::vector<std::byte>{}, Rc4{}, Rc4{}, false,
            false));
    }

    auto initiateMseHandshake(net::AnyStream stream, const InfoHash& skey, CryptoPolicy policy)
        -> co::promise<net::AnyStream>
    {
        if (!policy.enabled())
            co_return stream;
        const auto priv = generatePrivateKey();
        const auto ya = computePublicKey(priv.get());
        co_await stream.writeAll(toBytes(ya));

        Reader reader{stream, {}};
        std::array<std::byte, dh_size> yb{};
        co_await reader.readExact(yb);

        const auto secret = computeSharedSecret(yb, priv.get());
        const std::span<const unsigned char> key_span(
            reinterpret_cast<const unsigned char*>(skey.data()), skey.size());
        const auto key_a = sha1Parts("keyA", secret, key_span);
        const auto key_b = sha1Parts("keyB", secret, key_span);
        Rc4 rc4_out, rc4_in;
        rc4_out.init(key_a);
        rc4_in.init(key_b);

        const auto req1 = sha1Parts("req1", secret);
        const auto req2 = sha1Parts("req2", key_span);
        const auto req3 = sha1Parts("req3", secret);
        std::array<unsigned char, 20> req23{};
        for (std::size_t i = 0; i < 20; ++i)
            req23[i] = static_cast<unsigned char>(req2[i] ^ req3[i]);

        const std::uint32_t provide =
            policy.requireRc4() ? crypto_rc4 : (crypto_plain | crypto_rc4);
        std::array<std::byte, vc_size + 4 + 2 + 2> enc_block{};
        be::store_big_u32(reinterpret_cast<unsigned char*>(enc_block.data() + vc_size), provide);
        // PadC = 0, IA = 0.
        rc4_out.apply(enc_block);

        std::vector<std::byte> flight;
        flight.reserve(20 + 20 + enc_block.size());
        flight.insert(flight.end(), toBytes(req1).begin(), toBytes(req1).end());
        flight.insert(flight.end(), toBytes(req23).begin(), toBytes(req23).end());
        flight.insert(flight.end(), enc_block.begin(), enc_block.end());
        co_await stream.writeAll(flight);

        // Compute ENCRYPT_B(VC) using a disposable copy of rc4_in so we can scan past PadB.
        std::array<std::byte, vc_size> expected_vc{};
        Rc4 vc_cipher = rc4_in;
        vc_cipher.apply(expected_vc);
        co_await reader.findPattern(expected_vc, max_pad);
        rc4_in = vc_cipher;

        std::array<std::byte, 6> select_hdr{};
        co_await reader.readExact(select_hdr);
        rc4_in.apply(select_hdr);
        const auto selected =
            be::load_big_u32(reinterpret_cast<const unsigned char*>(select_hdr.data()));
        const auto pad_d =
            be::load_big_u16(reinterpret_cast<const unsigned char*>(select_hdr.data() + 4));
        if (pad_d > max_pad)
            throw ProtocolError("MSE PadD too large");
        if (pad_d)
        {
            std::vector<std::byte> pad(pad_d);
            co_await reader.readExact(pad);
            rc4_in.apply(pad);
        }

        const bool use_rc4 = (selected & crypto_rc4) != 0;
        const bool use_plain = (selected & crypto_plain) != 0;
        if (use_rc4 && use_plain)
            throw ProtocolError("Ambiguous MSE crypto selection");
        if (!use_rc4 && (!use_plain || policy.requireRc4()))
            throw ProtocolError("Incompatible MSE crypto selection");

        auto leftover = reader.takeLeftover();
        co_return net::AnyStream(pro::make_proxy<net::StreamFacade, CryptoStreamImpl>(
            std::move(stream), std::vector<std::byte>{}, std::move(leftover), rc4_in, rc4_out,
            use_rc4, use_rc4));
    }

    auto acceptMseHandshake(net::AnyStream stream, std::span<const std::byte, 20> first_bytes,
                            const MseRouteMatcher& matcher) -> co::promise<MseInboundResult>
    {
        Reader reader{stream, {}};
        std::array<std::byte, dh_size> ya{};
        std::memcpy(ya.data(), first_bytes.data(), 20);
        co_await reader.readExact(std::span(ya).subspan(20));

        const auto priv = generatePrivateKey();
        const auto yb = computePublicKey(priv.get());
        co_await stream.writeAll(toBytes(yb));

        const auto secret = computeSharedSecret(ya, priv.get());
        const auto req1 = sha1Parts("req1", secret);
        co_await reader.findPattern(toBytes(req1), max_pad);

        std::array<std::byte, 20> req23{};
        co_await reader.readExact(req23);
        const auto req3 = sha1Parts("req3", secret);
        InfoHash req2{};
        for (std::size_t i = 0; i < 20; ++i)
            req2[i] = req23[i] ^ static_cast<std::byte>(req3[i]);

        const auto matched = matcher(req2);
        if (!matched)
            throw ProtocolError("Unknown MSE torrent identity");
        const auto& [skey, policy] = *matched;

        const std::span<const unsigned char> key_span(
            reinterpret_cast<const unsigned char*>(skey.data()), skey.size());
        const auto key_a = sha1Parts("keyA", secret, key_span);
        const auto key_b = sha1Parts("keyB", secret, key_span);
        Rc4 rc4_in, rc4_out;
        rc4_in.init(key_a);
        rc4_out.init(key_b);

        std::array<std::byte, vc_size + 4 + 2> hdr{};
        co_await reader.readExact(hdr);
        rc4_in.apply(hdr);
        if (!std::ranges::all_of(std::span(hdr).first(vc_size),
                                 [](std::byte b) { return b == std::byte{0}; }))
            throw ProtocolError("Invalid MSE verification constant");
        const auto provide =
            be::load_big_u32(reinterpret_cast<const unsigned char*>(hdr.data() + vc_size));
        const auto pad_c =
            be::load_big_u16(reinterpret_cast<const unsigned char*>(hdr.data() + vc_size + 4));
        if (pad_c > max_pad)
            throw ProtocolError("MSE PadC too large");
        if (pad_c)
        {
            std::vector<std::byte> pad(pad_c);
            co_await reader.readExact(pad);
            rc4_in.apply(pad);
        }

        std::array<std::byte, 2> ia_len_bytes{};
        co_await reader.readExact(ia_len_bytes);
        rc4_in.apply(ia_len_bytes);
        const auto ia_len =
            be::load_big_u16(reinterpret_cast<const unsigned char*>(ia_len_bytes.data()));
        if (ia_len > 16384)
            throw ProtocolError("MSE initial payload too large");
        std::vector<std::byte> ia(ia_len);
        if (ia_len)
        {
            co_await reader.readExact(ia);
            rc4_in.apply(ia);
        }

        bool use_rc4 = false;
        if ((provide & crypto_rc4) && (policy.requireRc4() || policy.enabled()))
            use_rc4 = true;
        else if ((provide & crypto_rc4) && !(provide & crypto_plain))
            use_rc4 = true;
        else if ((provide & crypto_plain) && !policy.requireRc4())
            use_rc4 = false;
        else
            throw ProtocolError("Incompatible MSE crypto offer");

        const std::uint32_t selected = use_rc4 ? crypto_rc4 : crypto_plain;
        std::array<std::byte, vc_size + 4 + 2> reply{};
        be::store_big_u32(reinterpret_cast<unsigned char*>(reply.data() + vc_size), selected);
        rc4_out.apply(reply);
        co_await stream.writeAll(reply);

        auto leftover = reader.takeLeftover();
        co_return MseInboundResult{
            skey,
            net::AnyStream(pro::make_proxy<net::StreamFacade, CryptoStreamImpl>(
                std::move(stream), std::move(ia), std::move(leftover), rc4_in, rc4_out, use_rc4,
                use_rc4)),
            use_rc4};
    }
} // namespace aria2_next::bt::native
