#pragma once

#include <memory>

#include "tal/archive.hpp"

namespace tal::adapters::libarchive {

[[nodiscard]] std::shared_ptr<archive::Archiving> archiving();

}
