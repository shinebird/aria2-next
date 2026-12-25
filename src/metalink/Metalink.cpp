#include "metalink/Metalink.hpp"
#include "checksum/DigestEngine.hpp"
#include "util/PathUtil.hpp"
#include "util/StringUtil.hpp"

#include <algorithm>
#include <charconv>
#include <filesystem>
#include <set>
#include <stdexcept>

#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/uri.h>

#include <boost/url.hpp>

namespace aria2_next::metalink
{
    namespace
    {
        using option::PrefId;
        using Node = xmlNode*;
        std::string owned(xmlChar* ptr)
        {
            std::unique_ptr<xmlChar, xmlFreeFunc> value(ptr, xmlFree);
            return ptr ? reinterpret_cast<const char*>(ptr) : "";
        }
        std::string prop(Node n, const char* k) { return owned(xmlGetProp(n, BAD_CAST k)); }
        bool named(Node n, const char* k)
        {
            return n && n->ns && xmlStrEqual(n->ns->href, xmlDocGetRootElement(n->doc)->ns->href) &&
                   xmlStrEqual(n->name, BAD_CAST k);
        }
        std::string value(Node n) { return owned(xmlNodeGetContent(n)); }
        void validatePath(const std::string& name)
        {
            if (name.empty() || name.find_first_of("\\:\r\n\t") != name.npos ||
                name.starts_with('/') || name.ends_with('/') || name.find("//") != name.npos)
                throw std::invalid_argument("Invalid Metalink output path");
            for (const auto& part : util::pathFromUtf8(name))
            {
                auto utf8 = part.u8string();
                std::string path(utf8.begin(), utf8.end());
                auto stem = util::toLowerAscii(path.substr(0, path.find('.')));
                if (path == "." || path == ".." || path.ends_with('.') || path.ends_with(' ') ||
                    path.find_first_of("<>\"|?*") != path.npos || stem == "con" || stem == "nul" ||
                    stem == "prn" || stem == "aux" ||
                    ((stem.starts_with("com") || stem.starts_with("lpt")) && stem.size() == 4 &&
                     stem.back() >= '1' && stem.back() <= '9'))
                    throw std::invalid_argument("Invalid Metalink path component");
            }
        }
        struct Mirror
        {
                bool preferred_region;
                bool preferred_protocol;
                int priority;
                std::string uri;
        };
        struct Entry
        {
                std::vector<Mirror> mirrors;
                std::string checksum;
                std::string size = "-";
                std::string pieces;
                uint64_t piece_count = 0;
                uint64_t piece_length = 0;
                size_t piece_strength = 0;
                size_t digestLength = 0;
        };
        void readFields(Node parent, Entry& file, bool legacy, const option::OptionStore& options)
        {
            for (auto n = xmlFirstElementChild(parent); n; n = xmlNextElementSibling(n))
            {
                if (legacy && (named(n, "resources") || named(n, "verification")))
                {
                    readFields(n, file, legacy, options);
                    continue;
                }
                if (named(n, "size"))
                {
                    file.size = value(n);
                    std::uint64_t size = 0;
                    auto [end, ec] = std::from_chars(file.size.data(),
                                                     file.size.data() + file.size.size(), size);
                    if (ec != std::errc{} || end != file.size.data() + file.size.size())
                        throw std::invalid_argument("Invalid Metalink size");
                }
                else if (named(n, "pieces"))
                {
                    auto alg = prop(n, "type");
                    auto digest = checksum::DigestEngine::create(alg);
                    if (!digest)
                        continue;
                    auto strength = digest->finalizeHex().size();
                    if (strength <= file.piece_strength)
                        continue;
                    auto length = prop(n, "length");
                    uint64_t bytes = 0;
                    auto [end, err] =
                        std::from_chars(length.data(), length.data() + length.size(), bytes);
                    if (!bytes || err != std::errc{} || end != length.data() + length.size())
                        throw std::invalid_argument("Invalid Metalink piece length");
                    std::string pieces = length + " " + alg;
                    uint64_t index = 0;
                    for (auto h = xmlFirstElementChild(n); h; h = xmlNextElementSibling(h))
                    {
                        if (!named(h, "hash"))
                            continue;
                        if (legacy && prop(h, "piece") != std::to_string(index))
                            throw std::invalid_argument("Unexpected Metalink piece index");
                        auto hex = util::toLowerAscii(value(h));
                        if (hex.size() != strength || !util::isValidHex(hex))
                            throw std::invalid_argument("Invalid piece hash");
                        pieces += " " + hex;
                        ++index;
                    }
                    file.piece_length = bytes;
                    file.piece_count = index;
                    file.pieces = std::move(pieces);
                    file.piece_strength = strength;
                }
                else if (named(n, "url"))
                {
                    auto uri = value(n);
                    auto resolved = owned(xmlBuildURI(
                        BAD_CAST uri.c_str(), BAD_CAST owned(xmlNodeGetBase(n->doc, n)).c_str()));
                    auto parsed = boost::urls::parse_uri(resolved);
                    if (!parsed || parsed->host().empty())
                        continue;
                    auto scheme = util::toLowerAscii(parsed->scheme());
                    if (scheme != "http" && scheme != "https" && scheme != "ftp" &&
                        scheme != "ftps" && scheme != "sftp")
                        continue;
                    int priority = legacy ? 0 : 999999;
                    auto attr = prop(n, legacy ? "preference" : "priority");
                    if (!attr.empty())
                    {
                        auto [end, ec] =
                            std::from_chars(attr.data(), attr.data() + attr.size(), priority);
                        if (ec != std::errc{} || end != attr.data() + attr.size() || priority < 0)
                            throw std::invalid_argument("Invalid mirror priority");
                    }
                    auto locations =
                        "," + util::toLowerAscii(options.getView(PrefId::metalink_location)) + ",";
                    auto location = util::toLowerAscii(prop(n, "location"));
                    file.mirrors.push_back(
                        {!location.empty() &&
                             locations.find("," + location + ",") != locations.npos,
                         scheme == options.getView(PrefId::metalink_preferred_protocol),
                         legacy ? -priority : priority, std::move(resolved)});
                }
                else if (named(n, "hash"))
                {
                    auto alg = util::toLowerAscii(prop(n, "type"));
                    if (alg.starts_with("sha") && alg.size() > 3 && alg[3] != '-')
                        alg.insert(3, "-");
                    auto engine = checksum::DigestEngine::create(alg);
                    if (!engine)
                        continue;
                    auto len = engine->finalizeHex().size();
                    auto digest = value(n);
                    if (digest.size() != len || !util::isValidHex(digest))
                        throw std::invalid_argument("Invalid Metalink digest");
                    if (len > file.digestLength)
                    {
                        file.digestLength = len;
                        file.checksum = alg + "=" + digest;
                    }
                }
            }
        }
    } // namespace
    std::vector<option::DownloadRequest> parse(std::string_view document,
                                               const option::OptionStore& options)
    {
        if (document.empty() || document.size() > 64 * 1024 * 1024)
            throw std::invalid_argument("Invalid Metalink document size");
        std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
            xmlReadMemory(document.data(), static_cast<int>(document.size()),
                          options.isBlank(PrefId::metalink_base_uri)
                              ? nullptr
                              : std::string(options.getView(PrefId::metalink_base_uri)).c_str(),
                          nullptr, XML_PARSE_NONET),
            xmlFreeDoc);
        if (!doc || doc->intSubset || doc->extSubset)
            throw std::invalid_argument("Invalid Metalink XML");
        auto root = xmlDocGetRootElement(doc.get());
        if (!root || !root->ns || !named(root, "metalink"))
            throw std::invalid_argument("Missing Metalink root");
        bool legacy = xmlStrEqual(root->ns->href, BAD_CAST "http://www.metalinker.org/");
        if (!legacy && !xmlStrEqual(root->ns->href, BAD_CAST "urn:ietf:params:xml:ns:metalink"))
            throw std::invalid_argument("Unknown Metalink namespace");
        auto parent = root;
        if (legacy)
        {
            parent = xmlFirstElementChild(root);
            while (parent && !named(parent, "files"))
                parent = xmlNextElementSibling(parent);
        }
        std::vector<option::DownloadRequest> result;
        std::set<std::string> names;
        auto selected = util::parseIntSegments(options.getView(PrefId::select_file), {1, 1048576});
        int file_index = 0;
        for (auto n = parent ? xmlFirstElementChild(parent) : nullptr; n;
             n = xmlNextElementSibling(n))
        {
            if (!named(n, "file"))
                continue;
            ++file_index;
            if (selected && !selected->empty() && !std::ranges::any_of(*selected, [&](auto range) {
                    return range.first <= file_index && file_index <= range.second;
                }))
                continue;
            auto matches = [&](const char* tag, PrefId key)
            {
                auto filter = options.getView(key);
                if (filter.empty())
                    return true;
                bool present = false;
                for (auto f = xmlFirstElementChild(n); f; f = xmlNextElementSibling(f))
                    if (named(f, tag))
                    {
                        present = true;
                        if (util::iequalsAscii(value(f), filter))
                            return true;
                    }
                return !present;
            };
            if (!matches("language", PrefId::metalink_language) ||
                !matches("os", PrefId::metalink_os) ||
                !matches("version", PrefId::metalink_version))
                continue;
            auto name = prop(n, "name");
            validatePath(name);
            if (!names.insert(util::toLowerAscii(name)).second)
                throw std::invalid_argument("Duplicate Metalink output path");
            Entry entry;
            readFields(n, entry, legacy, options);
            if (entry.size != "-" && entry.piece_length)
            {
                auto bytes = std::stoull(entry.size);
                if (entry.piece_count !=
                    bytes / entry.piece_length + (bytes % entry.piece_length != 0))
                    throw std::invalid_argument("Metalink piece count does not match size");
            }
            if (entry.mirrors.empty())
                throw std::invalid_argument("No supported mirror for " + name);
            std::stable_sort(
                entry.mirrors.begin(), entry.mirrors.end(),
                [](const Mirror& a, const Mirror& b)
                {
                    return std::tuple(!a.preferred_region, !a.preferred_protocol, a.priority) <
                           std::tuple(!b.preferred_region, !b.preferred_protocol, b.priority);
                });
            option::DownloadRequest req{{}, options, {}};
            req.options_.put(PrefId::out, name);
            req.options_.put(PrefId::follow_metalink, "false");
            if (!result.empty())
                req.options_.put(PrefId::gid, "");
            req.options_.put(PrefId::force_sequential, "false");
            req.options_.put(PrefId::metalink_integrity, entry.size + " " + entry.pieces);
            if (!entry.checksum.empty())
                req.options_.put(PrefId::checksum, entry.checksum);
            const auto primary_scheme =
                entry.mirrors.front().uri.substr(0, entry.mirrors.front().uri.find(':'));
            for (auto& m : entry.mirrors)
            {
                if (options.getBool(PrefId::metalink_enable_unique_protocol) &&
                    !util::iequalsAscii(std::string_view(m.uri).substr(0, m.uri.find(':')),
                                        primary_scheme))
                    continue;
                req.uris_.push_back(std::move(m.uri));
            }
            result.push_back(std::move(req));
        }
        if (result.empty())
            throw std::invalid_argument("Empty Metalink");
        return result;
    }
} // namespace aria2_next::metalink
