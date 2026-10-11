#pragma once

#include <memory>
#include <string>

#include "talcite/tls.hpp"

namespace talcite::adapters::openssl {

struct Setting {
    std::string certificate;
    std::string key;
    std::string trusted;
    bool checking = true;
};

[[nodiscard]] std::shared_ptr<net::TlsProvider> provider(Setting setting = {});

}
