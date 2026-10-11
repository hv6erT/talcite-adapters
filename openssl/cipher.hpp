#pragma once

#include <memory>

#include "talcite/cipher.hpp"

namespace talcite::adapters::openssl {

[[nodiscard]] std::shared_ptr<CipherProvider> cipher();

}
