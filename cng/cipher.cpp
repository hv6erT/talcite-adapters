#include "cipher.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include <bcrypt.h>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <string_view>
#include <utility>
#include <vector>

#include "talcite/random.hpp"
#include "talcite/trouble.hpp"
#include "talcite/x25519.hpp"

// Names from the newer bcrypt.h (Windows 10) that MinGW does not know yet.
#ifndef BCRYPT_ECDH_ALGORITHM
#define BCRYPT_ECDH_ALGORITHM L"ECDH"
#endif

#ifndef BCRYPT_ECC_CURVE_NAME
#define BCRYPT_ECC_CURVE_NAME L"ECCCurveName"
#endif

#ifndef BCRYPT_ECC_CURVE_25519
#define BCRYPT_ECC_CURVE_25519 L"curve25519"
#endif

#ifndef STATUS_AUTH_TAG_MISMATCH
#define STATUS_AUTH_TAG_MISMATCH static_cast<NTSTATUS>(0xC000A002L)
#endif

namespace talcite::adapters::cng {

// Ciphers from CNG: X25519 (Windows 10 since 1607) and AES-256-GCM, with no library alongside.
// Outside Windows, libcrypto fills the same seam (openssl/).
//
// Older Windows: support for curve 25519 is checked once, when the provider is opened. When
// CNG does not know the curve (Windows 7, 8 and 8.1, Wine), talcite computes X25519 itself,
// with the same ladder that the RFC 7748 vectors and the comparison with libcrypto verify. CNG has
// had AES-GCM since Vista, so there is no fallback for it: a system without it gets "This Windows
// has no AES-GCM.".
//
// Byte order: for curve 25519 CNG keeps the u coordinate and the scalar in key blobs least
// significant byte first, as RFC 7748 writes them, so keys cross the boundary unchanged. The secret
// from `BCRYPT_KDF_RAW_SECRET` comes the other way round, most significant byte first, and is
// reversed into the RFC order. The RFC 7748 vectors in the adapter trials check both, under
// Windows only, since under Wine the fallback runs.
//
// What CNG checks: a private key must be clamped, and with the default validation the public key
// in its blob must belong to it; a peer's u must be below p, and newer Windows (from build 26100)
// also refuses a u outside the prime-order subgroup. RFC 7748 defines X25519 for every u, so a
// peer's key is reduced modulo p and imported without validation; a low-order point still gives the
// zero secret, which is refused.
namespace {

constexpr std::size_t wide = 32;
constexpr ULONG tag = 16;

struct Handles {
    BCRYPT_ALG_HANDLE agreeing = nullptr;
    BCRYPT_ALG_HANDLE sealing = nullptr;
};

// Opens a provider with one property set, or returns null. When the system does not know the
// property (curve 25519 before Windows 10), the handle is closed and null tells what is missing.
BCRYPT_ALG_HANDLE opened(LPCWSTR algorithm, LPCWSTR property, std::wstring_view value) {
    BCRYPT_ALG_HANDLE made = nullptr;

    if (::BCryptOpenAlgorithmProvider(&made, algorithm, nullptr, 0) < 0) return nullptr;

    if (::BCryptSetProperty(made, property, reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(value.data())),
                            static_cast<ULONG>((value.size() + 1) * sizeof(wchar_t)), 0) < 0) {
        ::BCryptCloseAlgorithmProvider(made, 0);

        return nullptr;
    }

    return made;
}

// Providers are opened once per program, like the digests in talcite: opening is expensive, and the
// handles are stateless and safe to use from many threads.
Handles& handles() {
    static Handles only;
    static std::once_flag once;

    std::call_once(once, [] {
        only.agreeing = opened(BCRYPT_ECDH_ALGORITHM, BCRYPT_ECC_CURVE_NAME, BCRYPT_ECC_CURVE_25519);
        only.sealing = opened(BCRYPT_AES_ALGORITHM, BCRYPT_CHAINING_MODE, BCRYPT_CHAIN_MODE_GCM);
    });

    return only;
}

// The ECDH provider set to curve 25519, or null when this Windows does not know the curve (then
// the `Portable` fallback is used).
BCRYPT_ALG_HANDLE agreeing() { return handles().agreeing; }

// The AES provider in GCM mode. Throws when this Windows has no AES-GCM, for which there is no
// fallback.
BCRYPT_ALG_HANDLE sealing() {
    BCRYPT_ALG_HANDLE made = handles().sealing;

    if (made == nullptr) throw Trouble{"This Windows has no AES-GCM."};

    return made;
}

// The buffer as the pointer type CNG takes.
PUCHAR raw(Bytes& one) { return reinterpret_cast<PUCHAR>(one.data()); }

// The same for a read-only buffer: CNG takes a non-const pointer even for input it only reads, so
// the const is cast away.
PUCHAR raw(const Bytes& one) { return reinterpret_cast<PUCHAR>(const_cast<std::byte*>(one.data())); }

// The bytes in reverse order: the secret from `BCRYPT_KDF_RAW_SECRET` into the RFC 7748 order.
Bytes turned(Bytes one) {
    std::reverse(one.begin(), one.end());

    return one;
}

// A peer's u as CNG takes it: bit 255 cleared, as RFC 7748 says to ignore it, and a value from p to
// 2²⁵⁵ − 1 reduced modulo p = 2²⁵⁵ − 19, which leaves only its lowest byte, less 0xed.
Bytes canonical(Bytes u) {
    u.back() &= std::byte{0x7f};

    const bool past = u.back() == std::byte{0x7f} &&
                      std::all_of(u.begin() + 1, u.end() - 1, [](std::byte one) { return one == std::byte{0xff}; }) &&
                      std::to_integer<unsigned>(u.front()) >= 0xedU;

    if (past) {
        const auto low = static_cast<std::byte>(std::to_integer<unsigned>(u.front()) - 0xedU);

        std::fill(u.begin(), u.end(), std::byte{0});

        u.front() = low;
    }

    return u;
}

struct Key {
    BCRYPT_KEY_HANDLE handle = nullptr;

    Key() = default;

    explicit Key(BCRYPT_KEY_HANDLE given) : handle(given) {}

    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;
    Key(Key&&) = delete;
    Key& operator=(Key&&) = delete;

    // Destroys the CNG key, if one is held.
    ~Key() {
        if (handle != nullptr) ::BCryptDestroyKey(handle);
    }
};

struct Secret {
    BCRYPT_SECRET_HANDLE handle = nullptr;

    Secret() = default;

    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
    Secret(Secret&&) = delete;
    Secret& operator=(Secret&&) = delete;

    // Destroys the agreed secret, if one was made.
    ~Secret() {
        if (handle != nullptr) ::BCryptDestroySecret(handle);
    }
};

// Key blob: a header, then X and Y (and d for a private key), 32 bytes each, in the RFC 7748 order.
// Curve 25519 has only the u coordinate; it takes the place of X, and Y is zeros.
Bytes blob(ULONG magic, const Bytes& u, const Bytes* secret) {
    BCRYPT_ECCKEY_BLOB head{};

    head.dwMagic = magic;
    head.cbKey = static_cast<ULONG>(wide);

    Bytes made(sizeof head + wide * (secret != nullptr ? 3 : 2));

    std::memcpy(made.data(), &head, sizeof head);

    std::memcpy(made.data() + sizeof head, u.data(), wide);

    if (secret != nullptr) std::memcpy(made.data() + sizeof head + 2 * wide, secret->data(), wide);

    return made;
}

class Mine : public Agreement {
public:
    explicit Mine(BCRYPT_KEY_HANDLE key) : key_(key) {}

    // Our public key in the RFC 7748 byte order: CNG exports it as a public blob, from which the X
    // coordinate (the u coordinate) is cut out as it stands. Throws when CNG cannot export it.
    [[nodiscard]] Bytes mine() const override {
        ULONG much = 0;

        if (::BCryptExportKey(key_.handle, nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &much, 0) < 0)
            throw Trouble{"Cannot read the X25519 public key."};

        Bytes made(much);

        if (::BCryptExportKey(key_.handle, nullptr, BCRYPT_ECCPUBLIC_BLOB, raw(made), much, &much, 0) < 0 ||
            much < sizeof(BCRYPT_ECCKEY_BLOB) + wide)
            throw Trouble{"Cannot read the X25519 public key."};

        return Bytes(made.begin() + sizeof(BCRYPT_ECCKEY_BLOB),
                     made.begin() + static_cast<std::ptrdiff_t>(sizeof(BCRYPT_ECCKEY_BLOB) + wide));
    }

    // The secret shared with the peer whose public key is `theirs` (32 bytes, RFC order). Returns
    // nothing when the key has the wrong length, CNG rejects it, or the result is all zeros (a
    // low-order point, which RFC 7748 section 6.1 allows us to refuse).
    [[nodiscard]] std::optional<Bytes> shared(const Bytes& theirs) const override {
        if (theirs.size() != wide) return std::nullopt;

        Bytes given = blob(BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC, canonical(theirs), nullptr);

        Key peer;

        if (::BCryptImportKeyPair(agreeing(), nullptr, BCRYPT_ECCPUBLIC_BLOB, &peer.handle, raw(given),
                                  static_cast<ULONG>(given.size()), BCRYPT_NO_KEY_VALIDATION) < 0)
            return std::nullopt;

        Secret secret;

        if (::BCryptSecretAgreement(key_.handle, peer.handle, &secret.handle, 0) < 0) return std::nullopt;

        Bytes made(wide);
        ULONG much = 0;

        if (::BCryptDeriveKey(secret.handle, BCRYPT_KDF_RAW_SECRET, nullptr, raw(made), static_cast<ULONG>(made.size()),
                              &much, 0) < 0 ||
            much != wide)
            return std::nullopt;

        if (std::all_of(made.begin(), made.end(), [](std::byte one) { return one == std::byte{0}; })) return std::nullopt;

        return turned(std::move(made));
    }

private:
    Key key_;
};

// The base point of curve 25519, u = 9, in the RFC 7748 byte order.
Bytes based() {
    Bytes made(wide);

    made.front() = std::byte{9};

    return made;
}

// Fallback without CNG: we hold the secret ourselves and zero it on destruction. The public key is
// computed once and is never zero: the clamped scalar is 8·k′ with 0 < k′ < 2²⁵² < ℓ, and the base
// point has prime order ℓ.
class Portable : public Agreement {
public:
    explicit Portable(Bytes secret) : secret_(std::move(secret)), public_(x25519(secret_, based()).value()) {}

    // Zeroes the secret before its memory is released.
    ~Portable() override { ::SecureZeroMemory(secret_.data(), secret_.size()); }

    Portable(const Portable&) = delete;
    Portable& operator=(const Portable&) = delete;
    Portable(Portable&&) = delete;
    Portable& operator=(Portable&&) = delete;

    // Our public key, computed once in the constructor.
    [[nodiscard]] Bytes mine() const override { return public_; }

    // The shared secret computed by talcite's own ladder. Returns nothing when `theirs` does not
    // have 32 bytes or the result is zero.
    [[nodiscard]] std::optional<Bytes> shared(const Bytes& theirs) const override { return x25519(secret_, theirs); }

private:
    Bytes secret_;
    Bytes public_;
};

class Provided : public CipherProvider {
public:
    // The name under which this provider appears in talcite's diagnostics.
    [[nodiscard]] std::string_view name() const override { return "CNG"; }

    // A fresh X25519 key pair. CNG generates it when it knows curve 25519; otherwise the `Portable`
    // fallback gets a random 32-byte secret. Throws when CNG fails to make or finalize the key.
    [[nodiscard]] std::unique_ptr<Agreement> agreement() override {
        if (agreeing() == nullptr) return std::make_unique<Portable>(random(wide));

        BCRYPT_KEY_HANDLE made = nullptr;

        if (::BCryptGenerateKeyPair(agreeing(), &made, 255, 0) < 0) throw Trouble{"Cannot make an X25519 key."};

        if (::BCryptFinalizeKeyPair(made, 0) < 0) {
            ::BCryptDestroyKey(made);

            throw Trouble{"Cannot make an X25519 key."};
        }

        return std::make_unique<Mine>(made);
    }

    // A key given from outside (RFC vectors, restoring a key). CNG takes only a clamped scalar, and
    // with it the public key, which talcite's ladder computes from the base point u = 9; CNG then
    // checks that the two belong together.
    [[nodiscard]] std::unique_ptr<Agreement> agreement(const Bytes& secret) override {
        if (secret.size() != wide) throw Trouble{"An X25519 key has 32 bytes."};

        if (agreeing() == nullptr) return std::make_unique<Portable>(secret);

        Bytes clamped = secret;

        clamped.front() &= std::byte{0xf8};
        clamped.back() &= std::byte{0x7f};
        clamped.back() |= std::byte{0x40};

        Bytes whole = blob(BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC, x25519(clamped, based()).value(), &clamped);

        ::SecureZeroMemory(clamped.data(), clamped.size());

        BCRYPT_KEY_HANDLE made = nullptr;

        const bool taken = ::BCryptImportKeyPair(agreeing(), nullptr, BCRYPT_ECCPRIVATE_BLOB, &made, raw(whole),
                                                 static_cast<ULONG>(whole.size()), 0) >= 0;

        ::SecureZeroMemory(whole.data(), whole.size());

        if (!taken) throw Trouble{"Cannot take the X25519 key."};

        return std::make_unique<Mine>(made);
    }

    // Encrypts `plain` with AES-256-GCM, authenticating `extra` along with it, and returns the
    // ciphertext followed by the 16-byte tag. Throws on a wrong key or nonce length and when CNG
    // fails.
    [[nodiscard]] Bytes sealed(const Bytes& key, const Bytes& nonce, const Bytes& extra, const Bytes& plain) override {
        checked(key, nonce);

        Key handle;

        if (::BCryptGenerateSymmetricKey(sealing(), &handle.handle, nullptr, 0, raw(key), static_cast<ULONG>(key.size()), 0) < 0)
            throw Trouble{"Cannot start AES-GCM."};

        Bytes made(plain.size() + tag);

        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;

        BCRYPT_INIT_AUTH_MODE_INFO(info);

        info.pbNonce = raw(nonce);
        info.cbNonce = static_cast<ULONG>(nonce.size());
        info.pbAuthData = extra.empty() ? nullptr : raw(extra);
        info.cbAuthData = static_cast<ULONG>(extra.size());
        info.pbTag = raw(made) + plain.size();
        info.cbTag = tag;

        ULONG much = 0;

        if (::BCryptEncrypt(handle.handle, plain.empty() ? nullptr : raw(plain), static_cast<ULONG>(plain.size()), &info,
                            nullptr, 0, plain.empty() ? nullptr : raw(made), static_cast<ULONG>(plain.size()), &much, 0) < 0)
            throw Trouble{"Cannot seal."};

        return made;
    }

    // Decrypts what `sealed` made (ciphertext followed by the 16-byte tag) and verifies the tag
    // over it and `extra`. Returns nothing when the input is shorter than the tag or decryption
    // fails, which includes a tag mismatch. Throws on a wrong key or nonce length.
    [[nodiscard]] std::optional<Bytes> opened(const Bytes& key, const Bytes& nonce, const Bytes& extra,
                                              const Bytes& sealed) override {
        checked(key, nonce);

        if (sealed.size() < tag) return std::nullopt;

        const std::size_t body = sealed.size() - tag;

        Key handle;

        if (::BCryptGenerateSymmetricKey(sealing(), &handle.handle, nullptr, 0, raw(key), static_cast<ULONG>(key.size()), 0) < 0)
            throw Trouble{"Cannot start AES-GCM."};

        Bytes made(body);
        Bytes expected(sealed.begin() + static_cast<std::ptrdiff_t>(body), sealed.end());

        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;

        BCRYPT_INIT_AUTH_MODE_INFO(info);

        info.pbNonce = raw(nonce);
        info.cbNonce = static_cast<ULONG>(nonce.size());
        info.pbAuthData = extra.empty() ? nullptr : raw(extra);
        info.cbAuthData = static_cast<ULONG>(extra.size());
        info.pbTag = raw(expected);
        info.cbTag = tag;

        ULONG much = 0;

        if (::BCryptDecrypt(handle.handle, body == 0 ? nullptr : raw(sealed), static_cast<ULONG>(body), &info, nullptr, 0,
                            body == 0 ? nullptr : raw(made), static_cast<ULONG>(body), &much, 0) < 0)
            return std::nullopt;

        return made;
    }

private:
    // Throws unless the key has 32 bytes (AES-256) and the nonce 12 bytes (the GCM nonce size used
    // here).
    static void checked(const Bytes& key, const Bytes& nonce) {
        if (key.size() != 32) throw Trouble{"An AES-256 key has 32 bytes."};

        if (nonce.size() != 12) throw Trouble{"An AES-GCM nonce has 12 bytes."};
    }
};

}

// The cipher provider backed by CNG, with the talcite X25519 fallback for older Windows.
std::shared_ptr<CipherProvider> cipher() { return std::make_shared<Provided>(); }

}
