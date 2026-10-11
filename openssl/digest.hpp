#pragma once

#include <memory>

#include "talcite/digest.hpp"

namespace talcite::adapters::openssl {

[[nodiscard]] std::shared_ptr<DigestProvider> digests();

}
