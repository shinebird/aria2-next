#include "option/OptionStore.hpp"
#include "option/OptionSpec.hpp"
#include "util/StringUtil.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace aria2_next::option
{
    namespace
    {
        constexpr auto toIndex(PrefId id) noexcept -> std::size_t
        {
            return static_cast<std::size_t>(id);
        }
    } // namespace

    OptionStore::OptionStore(std::shared_ptr<const OptionStore> parent) noexcept
        : parent_(std::move(parent))
    {
    }

    auto OptionStore::setParent(std::shared_ptr<const OptionStore> parent) noexcept -> void
    {
        parent_ = std::move(parent);
    }

    auto OptionStore::parent() const noexcept -> const std::shared_ptr<const OptionStore>&
    {
        return parent_;
    }

    auto OptionStore::put(PrefId id, std::string value) -> void
    {
        const auto idx = toIndex(id);
        if (idx < values_.size())
        {
            values_.at(idx) = std::move(value);
        }
    }

    auto OptionStore::appendLine(PrefId id, std::string_view line) -> void
    {
        std::string combined(getView(id));
        combined.append(line);
        combined.push_back('\n');
        put(id, std::move(combined));
    }

    auto OptionStore::remove(PrefId id) noexcept -> void
    {
        const auto idx = toIndex(id);
        if (idx < values_.size())
        {
            values_.at(idx).reset();
        }
    }

    auto OptionStore::isDefinedLocal(PrefId id) const noexcept -> bool
    {
        const auto idx = toIndex(id);
        return idx < values_.size() && values_.at(idx).has_value();
    }

    auto OptionStore::isDefined(PrefId id) const noexcept -> bool
    {
        if (isDefinedLocal(id))
        {
            return true;
        }
        return parent_ != nullptr && parent_->isDefined(id);
    }

    auto OptionStore::isBlank(PrefId id) const noexcept -> bool { return getView(id).empty(); }

    auto OptionStore::getView(PrefId id) const noexcept -> std::string_view
    {
        const auto idx = toIndex(id);
        if (idx < values_.size() && values_.at(idx).has_value())
        {
            return *values_.at(idx);
        }
        if (parent_ != nullptr)
        {
            return parent_->getView(id);
        }
        return {};
    }

    auto OptionStore::getBool(PrefId id) const noexcept -> bool { return getView(id) == "true"; }

    auto OptionStore::getInt64(PrefId id) const noexcept -> std::int64_t
    {
        return util::parseInt64(getView(id)).value_or(0);
    }

    auto OptionStore::getDouble(PrefId id) const noexcept -> double
    {
        return util::parseDouble(getView(id)).value_or(0.0);
    }

    auto applyDefaultValues(OptionStore& store) -> void
    {
        for (const auto& spec : allOptionSpecs())
        {
            auto resolved = resolveDefaultValue(spec);
            if (!resolved.empty())
            {
                store.put(spec.id_, std::move(resolved));
            }
        }
    }
} // namespace aria2_next::option
