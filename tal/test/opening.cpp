#include <memory>
#include <utility>

#include "tal/testing.hpp"

#include "ciphering.hpp"
#include "handshaking.hpp"
#include "openssl.hpp"

// The adapter of OpenSSL for tal against the trials of its ports, the same that Windows's built-in
// cipher and TLS pass in tal's own trials.

TRIAL("tal OpenSSL: the cipher passes the trials of the port") { tal::testing::ciphered(*tal::adapters::openssl::cipher()); }

TRIAL("tal OpenSSL: TLS passes the trials of the port") {
    tal::testing::handshaken([](tal::net::Credentials given) { return tal::adapters::openssl::tls(std::move(given)); });
}
