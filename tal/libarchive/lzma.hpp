#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "tal/bytes.hpp"

namespace tal::adapters::libarchive::lzma {

[[nodiscard]] Bytes decoded(std::span<const std::byte> properties, std::span<const std::byte> packed, std::size_t size);

}
