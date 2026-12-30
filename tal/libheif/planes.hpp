#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>

#include "tal/bytes.hpp"
#include "tal/pixels.hpp"

namespace tal::adapters::libheif {

struct Plane {
    const std::uint8_t* at = nullptr;
    std::size_t stride = 0;
    media::Size size;
    int bits = 8;
};

enum class Matrix { bt601, bt709, bt2020, fcc, smpte240, identity };

struct Frame {
    Plane luma;
    std::optional<Plane> blue;
    std::optional<Plane> red;
    std::optional<Plane> alpha;
    Matrix matrix = Matrix::bt601;
    bool full = true;
};

[[nodiscard]] media::Size reduced(media::Size source, std::uint32_t by);

[[nodiscard]] Bytes rgba_reduced(const Frame& frame, std::uint32_t by);

}
