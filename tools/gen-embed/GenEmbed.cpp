#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <openssl/evp.h>

namespace fs = std::filesystem;

namespace
{
    auto toLowerAscii(std::string value) -> std::string
    {
        for (char& ch : value)
        {
            if (ch >= 'A' && ch <= 'Z')
            {
                ch = static_cast<char>(ch - 'A' + 'a');
            }
        }
        return value;
    }

    auto mimeTypeFor(const fs::path& file_path) -> std::string_view
    {
        const std::string ext = toLowerAscii(file_path.extension().string());
        if (ext == ".html" || ext == ".htm")
            return "text/html; charset=utf-8";
        if (ext == ".js" || ext == ".mjs")
            return "application/javascript; charset=utf-8";
        if (ext == ".css")
            return "text/css; charset=utf-8";
        if (ext == ".json")
            return "application/json; charset=utf-8";
        if (ext == ".svg")
            return "image/svg+xml";
        if (ext == ".png")
            return "image/png";
        if (ext == ".jpg" || ext == ".jpeg")
            return "image/jpeg";
        if (ext == ".webp")
            return "image/webp";
        if (ext == ".ico")
            return "image/x-icon";
        if (ext == ".woff2")
            return "font/woff2";
        if (ext == ".woff")
            return "font/woff";
        if (ext == ".wasm")
            return "application/wasm";
        if (ext == ".txt" || ext == ".map")
            return "text/plain; charset=utf-8";
        return "application/octet-stream";
    }

    auto toUtf8String(const std::u8string& text) -> std::string
    {
        return {reinterpret_cast<const char*>(text.data()), text.size()};
    }

    auto sha256Hex(const std::vector<char>& bytes) -> std::string
    {
        std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
        unsigned int digest_len = 0U;
        if (EVP_Digest(bytes.data(), bytes.size(), digest.data(), &digest_len, EVP_sha256(),
                       nullptr) != 1)
        {
            throw std::runtime_error("EVP_Digest(SHA-256) failed");
        }
        static constexpr char hex[] = "0123456789abcdef";
        std::string out;
        out.reserve(digest_len * 2U);
        for (unsigned int i = 0U; i < digest_len; ++i)
        {
            const unsigned char b = digest[i];
            out.push_back(hex[(b >> 4U) & 0x0FU]);
            out.push_back(hex[b & 0x0FU]);
        }
        return out;
    }

    struct AssetRecord
    {
            std::string url_path_;
            std::string abs_file_path_;
            std::string etag_;
            std::string mime_type_;
            bool empty_ = false;
    };
} // namespace

auto main(int argc, char* argv[]) -> int
{
    std::string base_path;
    std::string output_cpp;
    std::string url_prefix = "/ui";

    for (int i = 1; i < argc; ++i)
    {
        const std::string_view arg = argv[i];
        if (arg == "--base-path" && i + 1 < argc)
        {
            base_path = argv[++i];
        }
        else if ((arg == "--output" || arg == "-o") && i + 1 < argc)
        {
            output_cpp = argv[++i];
        }
        else if (arg == "--url-prefix" && i + 1 < argc)
        {
            url_prefix = argv[++i];
        }
        else
        {
            std::cerr << "Unknown or incomplete argument: " << arg << '\n';
            return 1;
        }
    }

    if (base_path.empty() || output_cpp.empty())
    {
        std::cerr << "Usage: gen-embed --base-path <dir> [--url-prefix /ui] --output <file.cpp>\n";
        return 1;
    }

    const fs::path root(base_path);
    if (!fs::exists(root) || !fs::is_directory(root))
    {
        std::cerr << "Invalid --base-path directory: " << base_path << '\n';
        return 1;
    }

    if (!url_prefix.empty() && url_prefix.back() == '/')
    {
        url_prefix.pop_back();
    }

    std::vector<AssetRecord> assets;
    for (const auto& entry : fs::recursive_directory_iterator(root))
    {
        if (!entry.is_regular_file())
        {
            continue;
        }
        const fs::path rel = entry.path().lexically_relative(root);
        const std::string url = url_prefix + "/" + toUtf8String(rel.generic_u8string());

        std::ifstream in(entry.path(), std::ios::binary);
        if (!in.is_open())
        {
            std::cerr << "Failed to open asset: " << entry.path() << '\n';
            return 1;
        }
        std::vector<char> content((std::istreambuf_iterator<char>(in)),
                                  std::istreambuf_iterator<char>());
        AssetRecord rec;
        rec.url_path_ = url;
        rec.abs_file_path_ = toUtf8String(fs::absolute(entry.path()).generic_u8string());
        rec.etag_ = "\"" + sha256Hex(content) + "\"";
        rec.mime_type_ = std::string(mimeTypeFor(entry.path()));
        rec.empty_ = content.empty();
        assets.push_back(std::move(rec));
    }

    std::ranges::sort(assets, {}, &AssetRecord::url_path_);

    const fs::path cpp_path(output_cpp);
    if (cpp_path.has_parent_path())
    {
        fs::create_directories(cpp_path.parent_path());
    }
    fs::path hpp_path = cpp_path;
    hpp_path.replace_extension(".hpp");

    std::ofstream hpp(hpp_path, std::ios::binary | std::ios::trunc);
    std::ofstream cpp(cpp_path, std::ios::binary | std::ios::trunc);
    if (!hpp.is_open() || !cpp.is_open())
    {
        std::cerr << "Failed to open output files for writing\n";
        return 1;
    }

    hpp << "#pragma once\n\n"
        << "#include <cstddef>\n"
        << "#include <optional>\n"
        << "#include <span>\n"
        << "#include <string_view>\n\n"
        << "namespace aria2_next::webui\n"
        << "{\n"
        << "    struct EmbedEntry\n"
        << "    {\n"
        << "            std::string_view path_;\n"
        << "            std::span<const unsigned char> data_;\n"
        << "            std::string_view etag_;\n"
        << "            std::string_view mime_type_;\n"
        << "    };\n\n"
        << "    [[nodiscard]] auto findEmbeddedAsset(std::string_view path) noexcept\n"
        << "        -> std::optional<EmbedEntry>;\n"
        << "} // namespace aria2_next::webui\n";

    cpp << "#include \"" << toUtf8String(hpp_path.filename().generic_u8string()) << "\"\n\n"
        << "#include <algorithm>\n"
        << "#include <array>\n"
        << "#include <cstddef>\n"
        << "#include <optional>\n"
        << "#include <span>\n"
        << "#include <string_view>\n\n"
        << "namespace aria2_next::webui\n"
        << "{\n"
        << "    namespace\n"
        << "    {\n";

    for (std::size_t i = 0U; i < assets.size(); ++i)
    {
        if (assets[i].empty_)
        {
            continue;
        }
        cpp << "        static constexpr unsigned char kAsset" << i << "[] = {\n"
            << "#embed \"" << assets[i].abs_file_path_ << "\"\n"
            << "        };\n";
    }

    cpp << "        static constexpr std::array<EmbedEntry, " << assets.size()
        << "> kAssets = {{\n";
    for (std::size_t i = 0U; i < assets.size(); ++i)
    {
        const auto& a = assets[i];
        cpp << "            {R\"(" << a.url_path_ << ")\", ";
        if (a.empty_)
        {
            cpp << "std::span<const unsigned char>{}";
        }
        else
        {
            cpp << "std::span<const unsigned char>(kAsset" << i << ", sizeof(kAsset" << i << "))";
        }
        cpp << ", R\"(" << a.etag_ << ")\", R\"(" << a.mime_type_ << ")\"},\n";
    }
    cpp << "        }};\n"
        << "    } // namespace\n\n"
        << "    auto findEmbeddedAsset(std::string_view path) noexcept\n"
        << "        -> std::optional<EmbedEntry>\n"
        << "    {\n"
        << "        const auto it = std::ranges::lower_bound(kAssets, path, {}, "
           "&EmbedEntry::path_);\n"
        << "        if (it == kAssets.end() || it->path_ != path)\n"
        << "        {\n"
        << "            return std::nullopt;\n"
        << "        }\n"
        << "        return *it;\n"
        << "    }\n"
        << "} // namespace aria2_next::webui\n";

    return 0;
}
