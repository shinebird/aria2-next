#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include <boost/cobalt/promise.hpp>

#include <proxy/proxy.h>
#include <proxy/proxy_macros.h>

namespace aria2_next::segment
{
    PRO_DEF_MEM_DISPATCH(MemOpenRange, openRange);
    PRO_DEF_MEM_DISPATCH(MemReadChunk, readChunk);
    PRO_DEF_MEM_DISPATCH(MemCloseSource, close);

    struct RangeSourceFacade
        : pro::facade_builder::add_convention<
              MemOpenRange,
              auto(std::uint64_t, std::optional<std::uint64_t>)->boost::cobalt::promise<bool>>::
              add_convention<MemReadChunk,
                             auto(std::span<std::byte>)->boost::cobalt::promise<std::size_t>>::
                  add_convention<MemCloseSource, auto() noexcept -> void>::build
    {
    };
} // namespace aria2_next::segment
