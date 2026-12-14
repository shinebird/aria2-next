#pragma once

#include "option/PrefId.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace aria2_next::option
{
    class OptionStore
    {
        public:
            OptionStore() = default;
            explicit OptionStore(std::shared_ptr<const OptionStore> parent) noexcept;

            auto setParent(std::shared_ptr<const OptionStore> parent) noexcept -> void;
            [[nodiscard]] auto parent() const noexcept -> const std::shared_ptr<const OptionStore>&;

            auto put(PrefId id, std::string value) -> void;
            auto appendLine(PrefId id, std::string_view line) -> void;
            auto remove(PrefId id) noexcept -> void;

            [[nodiscard]] auto isDefined(PrefId id) const noexcept -> bool;
            [[nodiscard]] auto isDefinedLocal(PrefId id) const noexcept -> bool;
            [[nodiscard]] auto isBlank(PrefId id) const noexcept -> bool;

            [[nodiscard]] auto getView(PrefId id) const noexcept -> std::string_view;
            [[nodiscard]] auto getBool(PrefId id) const noexcept -> bool;
            [[nodiscard]] auto getInt64(PrefId id) const noexcept -> std::int64_t;
            [[nodiscard]] auto getDouble(PrefId id) const noexcept -> double;

        private:
            [[nodiscard]] auto localValue(PrefId pref) const noexcept -> const std::string*;

            std::shared_ptr<const OptionStore> parent_;
            // Defaults fill most slots. Child stores usually override just a few of them.
            std::vector<std::optional<std::string>> values_;
            std::map<PrefId, std::string> overrides_;
    };

    auto applyDefaultValues(OptionStore& store) -> void;
} // namespace aria2_next::option
