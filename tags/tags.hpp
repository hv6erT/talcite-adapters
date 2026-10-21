#pragma once

#include <memory>

#include "talcite/meta.hpp"
#include "talcite/seam.hpp"
#include "talcite/unpack.hpp"

namespace talcite::adapters::tags {

std::shared_ptr<MetaProvider> provider(Seam<UnpackProvider> unpacking);

}
