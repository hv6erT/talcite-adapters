#pragma once

#include <memory>

#include "tal/pixels.hpp"

namespace tal::adapters::stb {

[[nodiscard]] std::shared_ptr<media::Decoding> decoding();

}
