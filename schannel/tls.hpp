#pragma once

#include <memory>
#include <string>

#include "talcite/bytes.hpp"
#include "talcite/tls.hpp"

namespace talcite::adapters::schannel {

struct Setting {
    Bytes identity;
    std::string password;
    std::string trusted;
    bool checking = true;
};

[[nodiscard]] std::shared_ptr<net::TlsProvider> provider(Setting setting = {});

}
