#include "protocol/bt/native/Bencode.hpp"

#include <charconv>
#include <limits>
#include <system_error>

namespace aria2_next::bt::native
{
    auto BencodeView::type() const noexcept -> Type
    {
        return doc_ ? doc_->nodes_[index_].type_ : Type::none;
    }

    auto BencodeView::offset() const noexcept -> std::size_t
    {
        return doc_ ? doc_->nodes_[index_].offset_ : 0;
    }

    auto BencodeView::raw() const noexcept -> std::string_view
    {
        if (!doc_)
            return {};
        const auto& n = doc_->nodes_[index_];
        return doc_->input_.substr(n.offset_, n.length_);
    }

    auto BencodeView::stringValue() const noexcept -> std::string_view
    {
        if (!doc_ || doc_->nodes_[index_].type_ != Type::string)
            return {};
        const auto& n = doc_->nodes_[index_];
        return doc_->input_.substr(n.val_off_, n.val_len_);
    }

    auto BencodeView::intValue(std::int64_t fallback) const noexcept -> std::int64_t
    {
        if (!doc_ || doc_->nodes_[index_].type_ != Type::integer)
            return fallback;
        return doc_->nodes_[index_].int_val_;
    }

    auto BencodeView::listSize() const noexcept -> std::size_t
    {
        if (!doc_ || doc_->nodes_[index_].type_ != Type::list)
            return 0;
        return doc_->nodes_[index_].count_;
    }

    auto BencodeView::listAt(std::size_t target) const noexcept -> BencodeView
    {
        if (!doc_ || doc_->nodes_[index_].type_ != Type::list ||
            target >= doc_->nodes_[index_].count_)
            return {};
        auto cur = index_ + 1;
        for (std::size_t i = 0; i < target; ++i)
            cur = doc_->nodes_[cur].next_;
        return {doc_, cur};
    }

    auto BencodeView::dictSize() const noexcept -> std::size_t
    {
        if (!doc_ || doc_->nodes_[index_].type_ != Type::dict)
            return 0;
        return doc_->nodes_[index_].count_;
    }

    auto BencodeView::dictAtNodes(std::size_t target) const noexcept
        -> std::pair<BencodeView, BencodeView>
    {
        if (!doc_ || doc_->nodes_[index_].type_ != Type::dict ||
            target >= doc_->nodes_[index_].count_)
            return {};
        auto key_idx = index_ + 1;
        for (std::size_t i = 0; i < target; ++i)
        {
            const auto val_idx = doc_->nodes_[key_idx].next_;
            key_idx = doc_->nodes_[val_idx].next_;
        }
        return {
            {doc_,                     key_idx},
            {doc_, doc_->nodes_[key_idx].next_}
        };
    }

    auto BencodeView::dictAt(std::size_t target) const noexcept
        -> std::pair<std::string_view, BencodeView>
    {
        const auto [k, v] = dictAtNodes(target);
        if (!k)
            return {};
        return {k.stringValue(), v};
    }

    auto BencodeView::dictFind(std::string_view key) const noexcept -> BencodeView
    {
        if (!doc_ || doc_->nodes_[index_].type_ != Type::dict)
            return {};
        const auto end = doc_->nodes_[index_].next_;
        auto k = index_ + 1;
        while (k < end)
        {
            const auto& kn = doc_->nodes_[k];
            const auto v = kn.next_;
            if (doc_->input_.substr(kn.val_off_, kn.val_len_) == key)
                return {doc_, v};
            k = doc_->nodes_[v].next_;
        }
        return {};
    }

    auto BencodeView::dictFindDict(std::string_view key) const noexcept -> BencodeView
    {
        const auto node = dictFind(key);
        return node.type() == Type::dict ? node : BencodeView{};
    }

    auto BencodeView::dictFindString(std::string_view key, std::string_view fallback) const noexcept
        -> std::string_view
    {
        const auto node = dictFind(key);
        return node.type() == Type::string ? node.stringValue() : fallback;
    }

    auto BencodeView::dictFindInt(std::string_view key, std::int64_t fallback) const noexcept
        -> std::int64_t
    {
        const auto node = dictFind(key);
        return node.type() == Type::integer ? node.intValue(fallback) : fallback;
    }

    auto bdecode(std::string_view input, BencodeLimits limits)
        -> std::expected<BencodeDoc, std::string>
    {
        if (input.empty())
            return std::unexpected("Empty bencode input");
        if (input.size() > std::numeric_limits<std::uint32_t>::max())
            return std::unexpected("Bencode input too large");
        if (limits.max_depth_ <= 0 || limits.max_tokens_ <= 0)
            return std::unexpected("Invalid bencode limits");

        struct Frame
        {
                std::uint32_t node_index_{};
                bool is_dict_{};
                bool expect_key_{};
                bool has_key_{};
                std::string_view last_key_;
        };

        BencodeDoc doc;
        doc.input_ = input;
        std::vector<Frame> stack;
        stack.reserve(std::min<std::size_t>(limits.max_depth_, 64));

        std::size_t pos = 0;
        const auto size = input.size();
        bool root_done = false;

        auto finishValue = [&](std::uint32_t node_index) -> std::expected<void, std::string>
        {
            if (stack.empty())
            {
                root_done = true;
                return {};
            }
            auto& top = stack.back();
            if (top.is_dict_)
            {
                if (top.expect_key_)
                {
                    const auto& kn = doc.nodes_[node_index];
                    if (kn.type_ != BencodeView::Type::string)
                        return std::unexpected("Expected bencode dictionary key string");
                    const auto key = input.substr(kn.val_off_, kn.val_len_);
                    if (limits.strict_keys_ && top.has_key_ && key <= top.last_key_)
                        return std::unexpected("Unordered or duplicate bencode dictionary key");
                    top.has_key_ = true;
                    top.last_key_ = key;
                    top.expect_key_ = false;
                }
                else
                {
                    ++doc.nodes_[top.node_index_].count_;
                    top.expect_key_ = true;
                }
            }
            else
            {
                ++doc.nodes_[top.node_index_].count_;
            }
            return {};
        };

        while (!root_done)
        {
            if (pos >= size)
                return std::unexpected("Unexpected EOF in bencode input");

            const char ch = input[pos];
            if (ch == 'e')
            {
                if (stack.empty())
                    return std::unexpected("Unexpected 'e' in bencode input");
                const auto top = stack.back();
                if (top.is_dict_ && !top.expect_key_)
                    return std::unexpected("Missing value in bencode dictionary");
                stack.pop_back();
                ++pos;
                auto& node = doc.nodes_[top.node_index_];
                node.length_ = static_cast<std::uint32_t>(pos - node.offset_);
                node.next_ = static_cast<std::uint32_t>(doc.nodes_.size());
                if (auto ok = finishValue(top.node_index_); !ok)
                    return std::unexpected(ok.error());
                continue;
            }

            if (doc.nodes_.size() >= static_cast<std::size_t>(limits.max_tokens_))
                return std::unexpected("Bencode token limit exceeded");

            if (ch == 'i')
            {
                const auto start = pos++;
                const auto end = input.find('e', pos);
                if (end == std::string_view::npos || end == pos)
                    return std::unexpected("Invalid bencode integer");
                const auto digits = input.substr(pos, end - pos);
                if (digits == "-0" || (digits.size() > 1 && digits[0] == '0') ||
                    (digits.size() > 2 && digits[0] == '-' && digits[1] == '0'))
                    return std::unexpected("Non-canonical bencode integer");
                std::int64_t val = 0;
                const auto res = std::from_chars(digits.data(), digits.data() + digits.size(), val);
                if (res.ec != std::errc{} || res.ptr != digits.data() + digits.size())
                    return std::unexpected("Malformed or overflowing bencode integer");
                pos = end + 1;
                const auto idx = static_cast<std::uint32_t>(doc.nodes_.size());
                doc.nodes_.push_back({static_cast<std::uint32_t>(start),
                                      static_cast<std::uint32_t>(pos - start), idx + 1,
                                      static_cast<std::uint32_t>(start + 1),
                                      static_cast<std::uint32_t>(digits.size()), 0, val,
                                      BencodeView::Type::integer});
                if (auto ok = finishValue(idx); !ok)
                    return std::unexpected(ok.error());
            }
            else if (ch == 'l' || ch == 'd')
            {
                if (static_cast<int>(stack.size()) >= limits.max_depth_)
                    return std::unexpected("Bencode nesting depth limit exceeded");
                const bool is_dict = (ch == 'd');
                if (!stack.empty() && stack.back().is_dict_ && stack.back().expect_key_)
                    return std::unexpected("Expected bencode dictionary key string");
                const auto idx = static_cast<std::uint32_t>(doc.nodes_.size());
                doc.nodes_.push_back({static_cast<std::uint32_t>(pos), 0, 0, 0, 0, 0, 0,
                                      is_dict ? BencodeView::Type::dict : BencodeView::Type::list});
                stack.push_back({idx, is_dict, is_dict, false, {}});
                ++pos;
            }
            else if (ch >= '0' && ch <= '9')
            {
                const auto start = pos;
                const auto colon = input.find(':', pos);
                if (colon == std::string_view::npos || colon == pos)
                    return std::unexpected("Invalid bencode string length");
                const auto len_str = input.substr(pos, colon - pos);
                if (len_str.size() > 1 && len_str[0] == '0')
                    return std::unexpected("Non-canonical bencode string length");
                std::size_t str_len = 0;
                const auto res =
                    std::from_chars(len_str.data(), len_str.data() + len_str.size(), str_len);
                if (res.ec != std::errc{} || res.ptr != len_str.data() + len_str.size() ||
                    str_len > size - (colon + 1))
                    return std::unexpected("Bencode string length out of bounds");
                const auto val_off = colon + 1;
                pos = val_off + str_len;
                const auto idx = static_cast<std::uint32_t>(doc.nodes_.size());
                doc.nodes_.push_back(
                    {static_cast<std::uint32_t>(start), static_cast<std::uint32_t>(pos - start),
                     idx + 1, static_cast<std::uint32_t>(val_off),
                     static_cast<std::uint32_t>(str_len), 0, 0, BencodeView::Type::string});
                if (auto ok = finishValue(idx); !ok)
                    return std::unexpected(ok.error());
            }
            else
            {
                return std::unexpected("Unexpected character in bencode input");
            }
        }
        return doc;
    }
} // namespace aria2_next::bt::native
