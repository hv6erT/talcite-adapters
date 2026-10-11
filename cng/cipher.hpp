#pragma once

#include <memory>

#include "talcite/cipher.hpp"

namespace talcite::adapters::cng {

[[nodiscard]] std::shared_ptr<CipherProvider> cipher();

}
