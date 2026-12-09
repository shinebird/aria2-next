#pragma once

#include "core/BlockingPool.hpp"

#include <cstddef>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <boost/cobalt/promise.hpp>

namespace aria2_next::checksum
{
    class DigestEngine
    {
        public:
            ~DigestEngine();
            DigestEngine(DigestEngine&&) noexcept;
            auto operator=(DigestEngine&&) noexcept -> DigestEngine&;

            DigestEngine(const DigestEngine&) = delete;
            auto operator=(const DigestEngine&) -> DigestEngine& = delete;

            [[nodiscard]] static auto create(std::string_view algorithm)
                -> std::optional<DigestEngine>;
            [[nodiscard]] static auto isSupported(std::string_view algorithm) noexcept -> bool;

            auto update(std::span<const std::byte> data) -> void;
            [[nodiscard]] auto finalizeHex() -> std::string;
            [[nodiscard]] auto finalizeBytes() -> std::vector<std::byte>;

            [[nodiscard]] static auto asyncHashFileHex(core::BlockingPool& pool,
                                                       const std::filesystem::path& file_path,
                                                       std::string_view algorithm)
                -> boost::cobalt::promise<std::string>;

            [[nodiscard]] static auto asyncVerifyFile(core::BlockingPool& pool,
                                                      const std::filesystem::path& file_path,
                                                      std::string_view checksum_expr)
                -> boost::cobalt::promise<bool>;

        private:
            struct Impl;
            explicit DigestEngine(std::unique_ptr<Impl> impl) noexcept;

            std::unique_ptr<Impl> impl_;
    };
} // namespace aria2_next::checksum
