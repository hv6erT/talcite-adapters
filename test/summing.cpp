#include "tal/testing.hpp"

#include <memory>
#include <string>

#include "talcite/bytes.hpp"
#include "talcite/digest.hpp"

#include "digest.hpp"

using namespace talcite;

// Digests from libcrypto as the talcite fallback (`spared`): vectors from FIPS 180, RFC 1321,
// RFC 4231 and RFC 5869. First the adapter alone, then talcite with the fallback: where the kernel
// provides no digests, the fallback computes them, where it does, the system computes them, and
// the result must be the same.
namespace {

// The bytes as lowercase hexadecimal, two digits per byte, for comparing with the vectors.
std::string spelled(const Bytes& what) {
    static const char* signs = "0123456789abcdef";

    std::string made;

    for (const std::byte one : what) {
        made += signs[std::to_integer<unsigned>(one) >> 4];
        made += signs[std::to_integer<unsigned>(one) & 15];
    }

    return made;
}

// The bytes with the values from `from` to `to`, both included, in increasing order (the salt and
// the info of the RFC 5869 vector).
Bytes counted(unsigned from, unsigned to) {
    Bytes made;

    for (unsigned one = from; one <= to; ++one) made.push_back(static_cast<std::byte>(one));

    return made;
}

// The digest of `what` from `provider` itself, without talcite choosing a provider, as lowercase
// hexadecimal; an HMAC when `key` is given.
std::string straight(const std::shared_ptr<DigestProvider>& provider, Sum which, const Bytes* key, const Bytes& what) {
    const std::unique_ptr<Digesting> running = provider->started(which, key);

    // In pieces: the first byte alone, then the rest at once; the result must match the whole.
    if (!what.empty()) {
        running->feed(Bytes(what.begin(), what.begin() + 1));
        running->feed(Bytes(what.begin() + 1, what.end()));
    }

    return spelled(running->done());
}

}

TRIAL("libcrypto digests: MD5, SHA-1, SHA-256, SHA-512 and HMAC vectors") {
    const std::shared_ptr<DigestProvider> provider = adapters::openssl::digests();

    OUGHT(!provider->name().empty());

    SAME(straight(provider, Sum::md5, nullptr, Bytes{}), std::string{"d41d8cd98f00b204e9800998ecf8427e"});
    SAME(straight(provider, Sum::sha1, nullptr, bytes("abc")), std::string{"a9993e364706816aba3e25717850c26c9cd0d89d"});
    SAME(straight(provider, Sum::sha256, nullptr, bytes("abc")),
         std::string{"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"});
    SAME(straight(provider, Sum::sha512, nullptr, bytes("abc")),
         std::string{"ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                     "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"});

    const Bytes jefe = bytes("Jefe");

    SAME(straight(provider, Sum::sha256, &jefe, bytes("what do ya want for nothing?")),
         std::string{"5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"});
    SAME(straight(provider, Sum::sha512, &jefe, bytes("what do ya want for nothing?")),
         std::string{"164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
                     "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"});
}

TRIAL("libcrypto digests: talcite with the fallback computes the same, HKDF included") {
    spared(adapters::openssl::digests());

    OUGHT(summing());

    SAME(spelled(summed(Sum::sha256, bytes("abc"))),
         std::string{"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"});
    SAME(spelled(stamped(Sum::sha256, bytes("Jefe"), bytes("what do ya want for nothing?"))),
         std::string{"5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"});

    // RFC 5869, test case 1 (SHA-256 there).
    SAME(spelled(derived(Sum::sha256, counted(0, 12), Bytes(22, std::byte{0x0b}), counted(0xf0, 0xf9), 42)),
         std::string{"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"});

    Digest running{Sum::sha1};

    running.feed(bytes("ab"));
    running.feed(bytes("c"));

    SAME(spelled(running.done()), std::string{"a9993e364706816aba3e25717850c26c9cd0d89d"});
    THREW(static_cast<void>(running.done()));
}
