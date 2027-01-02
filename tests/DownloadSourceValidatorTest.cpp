#define BOOST_TEST_MODULE Aria2NextDownloadSourceValidatorTests

#include "core/DownloadSourceValidator.hpp"
#include "protocol/http/HttpClient.hpp"

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <vector>

#include <boost/test/unit_test.hpp>

using namespace aria2_next;

BOOST_AUTO_TEST_CASE(samples_are_bounded_and_never_cross_holes)
{
    segment::ByteRangeSet ranges;
    for (std::uint64_t i = 0; i < 500; ++i)
        ranges.add(i * 1048576, 150000);
    const auto quick = core::validationRanges(ranges, false);
    BOOST_REQUIRE(!quick.empty());
    BOOST_CHECK_LE(quick.size(), 4U);
    BOOST_CHECK_EQUAL(quick.front().offset_, 0U);
    BOOST_CHECK_EQUAL(quick.back().endOffset(), ranges.intervals().back().endOffset());
    std::uint64_t checked = 0;
    for (const auto& r : quick)
    {
        BOOST_CHECK(ranges.contains(r.offset_, r.length_));
        checked += r.length_;
    }
    BOOST_CHECK_LE(checked, 256U * 1024U);
    const auto full = core::validationRanges(ranges, true);
    BOOST_CHECK(std::ranges::equal(full, ranges.intervals()));
}

BOOST_AUTO_TEST_CASE(small_and_high_offset_samples)
{
    segment::ByteRangeSet ranges;
    ranges.add(1ULL << 40U, 95);
    ranges.add((1ULL << 40U) + 132U, 4);
    BOOST_CHECK(std::ranges::equal(core::validationRanges(ranges, false), ranges.intervals()));
}

BOOST_AUTO_TEST_CASE(credentials_remain_scoped)
{
    BOOST_CHECK_EQUAL(core::replacementOrigin("HTTPS://EXAMPLE.org:443/a?signature=foo"),
                      "https://example.org");
    for (const auto* uri :
         {"http://user:pass@host/x", "file:///foo", "ftp://host/", "http://", "https://x/y#secret"})
        BOOST_CHECK_THROW(core::replacementOrigin(uri), std::invalid_argument);
    protocol::http::HttpClientConfig cfg;
    cfg.http_user_ = "user";
    cfg.http_passwd_ = "secret";
    cfg.custom_headers_ = {
        {"Authorization",   "secret"},
        {        "Range", "bytes=1-"},
        {         "Host",    "wrong"}
    };
    cfg.referer_ = "https://example.org/secret";
    core::protectReplacement(cfg, "https://example.org", {"https://EXAMPLE.org:443/new"});
    BOOST_CHECK_EQUAL(cfg.custom_headers_.size(), 1U);
    core::protectReplacement(cfg, "https://example.org", {"https://example.org:8443/new"});
    BOOST_CHECK(cfg.custom_headers_.empty());
    BOOST_CHECK(cfg.http_user_.empty());
    BOOST_CHECK(cfg.http_passwd_.empty());
    BOOST_CHECK(cfg.referer_.empty());
}
