#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aria2_next::bt::native
{
    struct BencodeLimits
    {
            int max_depth_{100};
            int max_tokens_{1'000'000};
            bool strict_keys_{false};
    };

    class BencodeDoc;

    // Non-owning view over a parsed node inside a BencodeDoc.
    // Valid as long as both the BencodeDoc and the original input buffer remain alive.
    class BencodeView
    {
        public:
            enum class Type : std::uint8_t
            {
                none,
                integer,
                string,
                list,
                dict
            };

            BencodeView() noexcept = default;
            explicit operator bool() const noexcept { return doc_ != nullptr; }

            [[nodiscard]] auto type() const noexcept -> Type;
            [[nodiscard]] auto offset() const noexcept -> std::size_t;
            [[nodiscard]] auto raw() const noexcept -> std::string_view;
            [[nodiscard]] auto stringValue() const noexcept -> std::string_view;
            [[nodiscard]] auto intValue(std::int64_t fallback = 0) const noexcept -> std::int64_t;

            [[nodiscard]] auto listSize() const noexcept -> std::size_t;
            [[nodiscard]] auto listAt(std::size_t index) const noexcept -> BencodeView;

            [[nodiscard]] auto dictSize() const noexcept -> std::size_t;
            [[nodiscard]] auto dictAt(std::size_t index) const noexcept
                -> std::pair<std::string_view, BencodeView>;
            [[nodiscard]] auto dictAtNodes(std::size_t index) const noexcept
                -> std::pair<BencodeView, BencodeView>;
            [[nodiscard]] auto dictFind(std::string_view key) const noexcept -> BencodeView;
            [[nodiscard]] auto dictFindDict(std::string_view key) const noexcept -> BencodeView;
            [[nodiscard]] auto dictFindString(std::string_view key,
                                              std::string_view fallback = {}) const noexcept
                -> std::string_view;
            [[nodiscard]] auto dictFindInt(std::string_view key,
                                           std::int64_t fallback = 0) const noexcept
                -> std::int64_t;

        private:
            friend class BencodeDoc;
            BencodeView(const BencodeDoc* doc, std::uint32_t index) noexcept
                : doc_(doc), index_(index)
            {
            }

            const BencodeDoc* doc_{};
            std::uint32_t index_{};
    };

    class BencodeDoc
    {
        public:
            struct Node
            {
                    std::uint32_t offset_{}, length_{}, next_{};
                    std::uint32_t val_off_{}, val_len_{};
                    std::uint32_t count_{}; // item count for list, pair count for dict
                    std::int64_t int_val_{};
                    BencodeView::Type type_{BencodeView::Type::none};
            };

            BencodeDoc() noexcept = default;
            [[nodiscard]] auto valid() const noexcept -> bool { return !nodes_.empty(); }
            [[nodiscard]] auto root() const noexcept -> BencodeView
            {
                return nodes_.empty() ? BencodeView{} : BencodeView(this, 0);
            }
            [[nodiscard]] auto input() const noexcept -> std::string_view { return input_; }

        private:
            friend class BencodeView;
            friend auto bdecode(std::string_view input, BencodeLimits limits)
                -> std::expected<BencodeDoc, std::string>;

            std::string_view input_;
            std::vector<Node> nodes_;
    };

    [[nodiscard]] auto bdecode(std::string_view input, BencodeLimits limits = {})
        -> std::expected<BencodeDoc, std::string>;
} // namespace aria2_next::bt::native
