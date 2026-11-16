#pragma once

#include <memory>

#include "tal/crypto.hpp"
#include "tal/tls.hpp"

namespace tal::adapters::openssl {

[[nodiscard]] std::shared_ptr<crypto::Cipher> cipher();

[[nodiscard]] std::shared_ptr<net::Tls> tls(net::Credentials given = {});

}
