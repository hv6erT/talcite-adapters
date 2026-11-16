#include <memory>
#include <utility>

#include "tal/testing.hpp"

#include "agreeing.hpp"
#include "ciphering.hpp"
#include "handshaking.hpp"
#include "openssl.hpp"

// The adapter of OpenSSL for tal against the trials of its ports, the same that Windows's built-in
// cipher and TLS pass in tal's own trials, and those of what stands on the cipher.

TRIAL("tal OpenSSL: the cipher passes the trials of the port") { tal::testing::ciphered(*tal::adapters::openssl::cipher()); }

TRIAL("tal OpenSSL: the cipher passes the trials of the key agreements and the sealed channel") { tal::testing::agreed(tal::adapters::openssl::cipher()); }

TRIAL("tal OpenSSL: TLS passes the trials of the port") {
    tal::testing::handshaken([](tal::net::Credentials given) { return tal::adapters::openssl::tls(std::move(given)); });
}
