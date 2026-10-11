#pragma once

#include <cstddef>
#include <memory>

#include "talcite/json.hpp"
#include "talcite/seam.hpp"

namespace talcite::adapters::nlohmann {

struct Setting {
    int indent = 2;
    std::size_t deepest = 128;
    std::size_t largest = std::size_t{1} << 30;
};

std::shared_ptr<Codec<json::Value>> codec(Setting setting = {});

}
