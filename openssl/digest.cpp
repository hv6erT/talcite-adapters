#include "digest.hpp"

#include <memory>
#include <string_view>

#include <openssl/evp.h>

#include "talcite/trouble.hpp"

namespace talcite::adapters::openssl {

// Digests from libcrypto: a fallback for talcite when the Linux kernel provides no digests (no
// AF_ALG: a trimmed virtual machine kernel, a syscall filter in a container). The same library
// carries TLS, so no new dependency comes in. MD5, SHA-1, SHA-256 and SHA-512 go through the
// EVP_Digest* calls, HMAC through an `EVP_PKEY_HMAC` key and the EVP_DigestSign* calls; this works
// the same in OpenSSL 1.1.1 and 3.
namespace {

// The deleter that lets `std::unique_ptr` own OpenSSL objects.
struct Freed {
    // Frees a digest context.
    void operator()(EVP_MD_CTX* one) const { EVP_MD_CTX_free(one); }

    // Frees a key.
    void operator()(EVP_PKEY* one) const { EVP_PKEY_free(one); }
};

// The libcrypto digest for `which`. The return after the switch is never reached; it only satisfies
// compilers that do not see the switch as exhaustive.
const EVP_MD* picked(Sum which) {
    switch (which) {
        case Sum::md5: return EVP_md5();
        case Sum::sha1: return EVP_sha1();
        case Sum::sha256: return EVP_sha256();
        case Sum::sha512: return EVP_sha512();
    }

    return EVP_sha256();
}

class Running : public Digesting {
public:
    // Starts a plain digest, or, when `key` is given, an HMAC with that key over the same digest.
    // Throws when libcrypto cannot start it.
    Running(Sum which, const Bytes* key) : context_(EVP_MD_CTX_new()) {
        if (!context_) throw Trouble{"libcrypto cannot start a digest."};

        if (key == nullptr) {
            if (EVP_DigestInit_ex(context_.get(), picked(which), nullptr) != 1) throw Trouble{"libcrypto cannot start a digest."};

            return;
        }

        key_.reset(EVP_PKEY_new_raw_private_key(EVP_PKEY_HMAC, nullptr, reinterpret_cast<const unsigned char*>(key->data()),
                                                key->size()));

        if (!key_ || EVP_DigestSignInit(context_.get(), nullptr, picked(which), nullptr, key_.get()) != 1)
            throw Trouble{"libcrypto cannot start a keyed digest."};
    }

    // Adds `what` to the digest; empty input is skipped. Throws when libcrypto fails.
    void feed(const Bytes& what) override {
        if (what.empty()) return;

        const int fine = key_ ? EVP_DigestSignUpdate(context_.get(), what.data(), what.size())
                              : EVP_DigestUpdate(context_.get(), what.data(), what.size());

        if (fine != 1) throw Trouble{"libcrypto cannot feed the digest."};
    }

    // Finishes the digest (or the HMAC) and returns it, cut to the digest's length. Throws when
    // libcrypto fails.
    [[nodiscard]] Bytes done() override {
        Bytes made(EVP_MAX_MD_SIZE);

        if (key_) {
            std::size_t much = made.size();

            if (EVP_DigestSignFinal(context_.get(), reinterpret_cast<unsigned char*>(made.data()), &much) != 1)
                throw Trouble{"libcrypto cannot finish the keyed digest."};

            made.resize(much);

            return made;
        }

        unsigned int much = 0;

        if (EVP_DigestFinal_ex(context_.get(), reinterpret_cast<unsigned char*>(made.data()), &much) != 1)
            throw Trouble{"libcrypto cannot finish the digest."};

        made.resize(much);

        return made;
    }

private:
    std::unique_ptr<EVP_MD_CTX, Freed> context_;
    std::unique_ptr<EVP_PKEY, Freed> key_;
};

class Provider : public DigestProvider {
public:
    // The name this provider is known by in messages and trials.
    [[nodiscard]] std::string_view name() const override { return "libcrypto digests"; }

    // A new running digest of the kind `which`; a keyed HMAC when `key` is not null.
    [[nodiscard]] std::unique_ptr<Digesting> started(Sum which, const Bytes* key) override {
        return std::make_unique<Running>(which, key);
    }
};

}

// The digest provider backed by libcrypto, which talcite takes as its fallback.
std::shared_ptr<DigestProvider> digests() { return std::make_shared<Provider>(); }

}
