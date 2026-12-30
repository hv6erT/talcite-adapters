#pragma once

#include <memory>

#include "tal/pixels.hpp"

namespace tal::adapters::libheif {

struct Reads {
    bool heic = false;
    bool avif = false;

    friend bool operator==(const Reads&, const Reads&) = default;
};

[[nodiscard]] Reads reads();

[[nodiscard]] std::shared_ptr<media::Decoding> decoding();

}
