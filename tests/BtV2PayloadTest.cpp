#define BOOST_TEST_MODULE Aria2NextBtV2PayloadTests
#include "protocol/bt/native/V2Payload.hpp"

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace
{
    using namespace aria2_next::bt::native;

    auto parse(std::string_view data) -> V2Payload
    {
        return V2Payload(std::as_bytes(std::span(data)));
    }
} // namespace

BOOST_AUTO_TEST_CASE(invalidMetadata)
{
    BOOST_CHECK_THROW(parse(""), ProtocolError);
    BOOST_CHECK_THROW(parse("de"), ProtocolError);
    BOOST_CHECK_THROW(parse("d4:infoi1ee"), ProtocolError);
    BOOST_CHECK_THROW(
        parse(
            "d4:infod6:lengthi3e4:name1:x12:piece lengthi16384e6:pieces20:01234567890123456789ee"),
        ProtocolError);
}

BOOST_AUTO_TEST_CASE(shortFileRoot)
{
    using namespace std::string_literals;
    // SHA-256("abc"). The root is one leaf even with a 64 KiB piece size.
    const std::string metadata = "d4:infod9:file treed1:xd0:d6:lengthi3e11:pieces root32:"
                                 "\xba\x78\x16\xbf\x8f\x01\xcf\xea\x41\x41\x40\xde\x5d\xae\x22\x23"
                                 "\xb0\x03\x61\xa3\x96\x17\x7a\x9c\xb4\x10\xff\x61\xf2\x00\x15\xad"
                                 "eee12:meta versioni2e4:name1:x12:piece lengthi65536eee"s;
    const auto file = parse(metadata);
    BOOST_CHECK(!file.v1Hash());
    BOOST_REQUIRE_EQUAL(file.pieceCount(), 1U);
    BOOST_CHECK_EQUAL(file.piece(0).tree_blocks_, 1U);
    BOOST_CHECK_EQUAL(file.piece(0).wire_size_, 3U);
    const auto abc = std::as_bytes(std::span("abc", 3));
    BOOST_CHECK(file.verifyPiece(0, abc));
    BOOST_CHECK(!file.verifyPiece(1, abc));
    BOOST_CHECK(!file.verifyPiece(0, {}));
    BOOST_CHECK_THROW(static_cast<void>(file.piece(1)), ProtocolError);
    BOOST_CHECK_THROW(parse(metadata + "x"), ProtocolError);
}

namespace
{
    auto readFixture() -> std::string
    {
        std::ifstream input("test.torrent", std::ios::binary | std::ios::ate);
        const auto size = input.tellg();
        if (size <= 0 || size > 11000000)
            throw std::runtime_error("Invalid test fixture size");
        std::string raw(static_cast<std::size_t>(size), '\0');
        if (!input.seekg(0).read(raw.data(), size))
            throw std::runtime_error("Cannot read torrent fixture");
        return raw;
    }

    auto hex(std::span<const std::byte> bytes) -> std::string
    {
        constexpr std::string_view digits = "0123456789abcdef";
        std::string result;
        for (auto b : bytes)
        {
            const auto n = std::to_integer<unsigned>(b);
            result += digits[n >> 4];
            result += digits[n & 15];
        }
        return result;
    }
} // namespace

// The Python driver compares each row against an independent file layout.
// Never take a path from the torrent, even in this offline test.
BOOST_AUTO_TEST_CASE(fixture)
{
    const auto& suite = boost::unit_test::framework::master_test_suite();
    if (suite.argc == 1)
        return;
    BOOST_REQUIRE_EQUAL(suite.argc, 2);
    const std::string_view mode(suite.argv[1]);
    if (mode == "reject")
    {
        BOOST_CHECK_THROW(parse(readFixture()), ProtocolError);
        return;
    }
    const auto file = parse(readFixture());
    std::cout << "hash " << hex(file.infoHash()) << " "
              << (file.v1Hash() ? hex(*file.v1Hash()) : "-") << " " << file.length() << " "
              << file.pieceSize() << " " << file.pieceCount() << '\n';
    if (mode == "layout")
    {
        // Sample the last file without reading the entire logical payload.
        const auto last = file.piece(file.pieceCount() - 1);
        std::cout << "piece " << last.slot_ << " " << last.offset_ << " " << last.size_ << " "
                  << hex(last.hash_) << '\n';
        return;
    }
    BOOST_REQUIRE(mode == "verify");
    std::ifstream input("data.bin", std::ios::binary);
    BOOST_REQUIRE(input);
    std::vector<std::byte> bytes;
    for (std::uint32_t i = 0; i < file.pieceCount(); ++i)
    {
        const auto p = file.piece(i);
        BOOST_REQUIRE(p.size_ && p.size_ <= p.wire_size_ && p.wire_size_ <= file.pieceSize());
        bytes.assign(p.wire_size_, std::byte{});
        BOOST_REQUIRE(input.read(reinterpret_cast<char*>(bytes.data()), p.size_));
        const auto valid = file.verifyPiece(i, bytes);
        std::cout << "piece " << p.slot_ << " " << p.offset_ << " " << p.size_ << " "
                  << p.wire_size_ << " " << p.tree_blocks_ << " " << valid << '\n';
        BOOST_CHECK(!file.verifyPiece(i, std::span(bytes).first(p.wire_size_ - 1)));
        bytes.push_back(std::byte{});
        BOOST_CHECK(!file.verifyPiece(i, bytes));
        bytes.pop_back();
        if (valid)
        {
            bytes[p.size_ - 1] ^= std::byte{1};
            BOOST_CHECK(!file.verifyPiece(i, bytes));
            if (p.wire_size_ > p.size_)
            {
                bytes[p.size_ - 1] ^= std::byte{1};
                bytes.back() = std::byte{1};
                BOOST_CHECK(!file.verifyPiece(i, bytes));
            }
        }
    }
    BOOST_CHECK_EQUAL(input.peek(), std::char_traits<char>::eof());
}
