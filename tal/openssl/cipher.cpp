#include "openssl.hpp"

#include <cstddef>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>

#include <openssl/evp.h>

#include "tal/trouble.hpp"

// The cipher of libcrypto, ported from talcite-adapters' openssl: X25519 (RFC 7748) and
// AES-256-GCM, by EVP calls alone. libcrypto computes the public half of a given scalar itself,
// and refuses by itself a peer's key of the wrong length and an agreement whose secret is zero.
namespace tal::adapters::openssl {

namespace {

constexpr std::size_t wide = 32;

constexpr int tag = 16;

// The deleter of libcrypto's objects.
struct Freed {
    // Frees a key.
    void operator()(EVP_PKEY* one) const { EVP_PKEY_free(one); }

    // Frees a key's operation.
    void operator()(EVP_PKEY_CTX* one) const { EVP_PKEY_CTX_free(one); }

    // Frees a cipher's operation.
    void operator()(EVP_CIPHER_CTX* one) const { EVP_CIPHER_CTX_free(one); }
};

using Key = std::unique_ptr<EVP_PKEY, Freed>;

using KeyContext = std::unique_ptr<EVP_PKEY_CTX, Freed>;

using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, Freed>;

// The bytes `one` as libcrypto takes them.
const unsigned char* raw(const Bytes& one) { return reinterpret_cast<const unsigned char*>(one.data()); }

// The bytes `one` as libcrypto fills them.
unsigned char* raw(Bytes& one) { return reinterpret_cast<unsigned char*>(one.data()); }

// Throws `Trouble` unless the key has 32 bytes (AES-256) and the nonce 12 (GCM).
void checked(const Bytes& key, const Bytes& nonce) {
    if (key.size() != 32) throw Trouble{Kind::other, "An AES-256 key has 32 bytes."};

    if (nonce.size() != 12) throw Trouble{Kind::other, "An AES-GCM nonce has 12 bytes."};
}

// Our half of X25519.
class Mine final : public crypto::Agreement {
public:
    // The key `key`.
    explicit Mine(Key key) : key_(std::move(key)) {}

    // Our public u, in the order of RFC 7748.
    [[nodiscard]] Bytes mine() const override {
        Bytes made(wide);
        std::size_t much = made.size();

        if (EVP_PKEY_get_raw_public_key(key_.get(), raw(made), &much) != 1 || much != wide) throw Trouble{Kind::broken, "Cannot read the X25519 key."};

        return made;
    }

    // The secret shared with the peer of the public u `theirs`; nothing when libcrypto refuses it.
    [[nodiscard]] std::optional<Bytes> shared(const Bytes& theirs) const override {
        const Key peer{EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, raw(theirs), theirs.size())};

        if (!peer) return std::nullopt;

        const KeyContext context{EVP_PKEY_CTX_new(key_.get(), nullptr)};

        if (!context || EVP_PKEY_derive_init(context.get()) != 1 || EVP_PKEY_derive_set_peer(context.get(), peer.get()) != 1) return std::nullopt;

        Bytes made(wide);
        std::size_t much = made.size();

        if (EVP_PKEY_derive(context.get(), raw(made), &much) != 1 || much != wide) return std::nullopt;

        return made;
    }

private:
    Key key_;
};

// The cipher of libcrypto.
class Libcrypto final : public crypto::Cipher {
public:
    // Its name.
    [[nodiscard]] std::string_view name() const override { return "OpenSSL"; }

    // A fresh key pair of X25519.
    [[nodiscard]] std::unique_ptr<crypto::Agreement> agreement() override {
        const KeyContext context{EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr)};
        EVP_PKEY* made = nullptr;

        if (!context || EVP_PKEY_keygen_init(context.get()) != 1 || EVP_PKEY_keygen(context.get(), &made) != 1)
            throw Trouble{Kind::broken, "Cannot make an X25519 key."};

        return std::make_unique<Mine>(Key{made});
    }

    // The key pair of the scalar `secret`.
    [[nodiscard]] std::unique_ptr<crypto::Agreement> agreement(const Bytes& secret) override {
        if (secret.size() != wide) throw Trouble{Kind::other, "An X25519 key has 32 bytes."};

        Key made{EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, raw(secret), secret.size())};

        if (!made) throw Trouble{Kind::broken, "Cannot take the X25519 key."};

        return std::make_unique<Mine>(std::move(made));
    }

    // `plain` sealed with AES-256-GCM: the ciphertext and then the tag of 16 bytes.
    [[nodiscard]] Bytes sealed(const Bytes& key, const Bytes& nonce, const Bytes& extra, const Bytes& plain) override {
        checked(key, nonce);

        const CipherContext context{EVP_CIPHER_CTX_new()};
        Bytes made(plain.size() + tag);
        int much = 0;
        int done = 0;

        if (!context || EVP_EncryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
            EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
            EVP_EncryptInit_ex(context.get(), nullptr, nullptr, raw(key), raw(nonce)) != 1)
            throw Trouble{Kind::broken, "Cannot start AES-GCM."};

        if (!extra.empty() && EVP_EncryptUpdate(context.get(), nullptr, &much, raw(extra), static_cast<int>(extra.size())) != 1)
            throw Trouble{Kind::broken, "Cannot seal."};

        if (!plain.empty() && EVP_EncryptUpdate(context.get(), raw(made), &done, raw(plain), static_cast<int>(plain.size())) != 1)
            throw Trouble{Kind::broken, "Cannot seal."};

        if (EVP_EncryptFinal_ex(context.get(), raw(made) + done, &much) != 1 ||
            EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_GET_TAG, tag, raw(made) + plain.size()) != 1)
            throw Trouble{Kind::broken, "Cannot seal."};

        return made;
    }

    // What `sealed` made, opened; nothing when it is shorter than the tag or anything was changed.
    [[nodiscard]] std::optional<Bytes> opened(const Bytes& key, const Bytes& nonce, const Bytes& extra, const Bytes& sealed) override {
        checked(key, nonce);

        if (sealed.size() < static_cast<std::size_t>(tag)) return std::nullopt;

        const std::size_t body = sealed.size() - tag;
        const CipherContext context{EVP_CIPHER_CTX_new()};
        Bytes made(body);
        Bytes expected(sealed.end() - tag, sealed.end());
        int much = 0;
        int done = 0;

        if (!context || EVP_DecryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
            EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
            EVP_DecryptInit_ex(context.get(), nullptr, nullptr, raw(key), raw(nonce)) != 1)
            throw Trouble{Kind::broken, "Cannot start AES-GCM."};

        if (!extra.empty() && EVP_DecryptUpdate(context.get(), nullptr, &much, raw(extra), static_cast<int>(extra.size())) != 1) return std::nullopt;

        if (body > 0 && EVP_DecryptUpdate(context.get(), raw(made), &done, raw(sealed), static_cast<int>(body)) != 1) return std::nullopt;

        if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_TAG, tag, raw(expected)) != 1 || EVP_DecryptFinal_ex(context.get(), raw(made) + done, &much) != 1)
            return std::nullopt;

        return made;
    }
};

}

// The cipher of libcrypto.
std::shared_ptr<crypto::Cipher> cipher() { return std::make_shared<Libcrypto>(); }

}
