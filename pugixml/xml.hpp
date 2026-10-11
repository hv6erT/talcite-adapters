#pragma once

#include <cstddef>
#include <memory>

#include "talcite/seam.hpp"
#include "talcite/xml.hpp"

namespace talcite::adapters::pugixml {

struct Setting {
    std::size_t deepest = 128;
    std::size_t largest = std::size_t{1} << 30;
};

[[nodiscard]] std::shared_ptr<Codec<xml::Document>> codec(Setting setting = {});

}
