#include "tal/testing.hpp"

#include <cstddef>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "talcite/address.hpp"
#include "talcite/channel.hpp"
#include "talcite/cipher.hpp"
#include "talcite/digest.hpp"
#include "talcite/handshake.hpp"
#include "talcite/listener.hpp"
#include "talcite/random.hpp"
#include "talcite/seam.hpp"
#include "talcite/stream.hpp"
#include "talcite/x25519.hpp"

#include "cipher.hpp"

#ifndef _WIN32
#include "digest.hpp"
#endif

using namespace talcite;

// Ciphers from the system: X25519 and AES-256-GCM behind the `CipherProvider` seam, CNG on Windows
// and libcrypto elsewhere. The same trials for both: the vectors from RFC 7748 (X25519) and from
// the GCM specification (McGrew and Viega, test cases 13–16), refusal of a small-order point, and
// refusal of a forged ciphertext.
namespace {

// The cipher provider under trial: CNG on Windows, libcrypto elsewhere.
std::shared_ptr<CipherProvider> provided() {
#ifdef _WIN32
    return adapters::cng::cipher();
#else
    return adapters::openssl::cipher();
#endif
}

// Bytes from hexadecimal text, two digits per byte; an odd last digit is ignored.
Bytes lump(std::string_view hex) {
    Bytes made;

    for (std::size_t at = 0; at + 1 < hex.size(); at += 2)
        made.push_back(static_cast<std::byte>(std::stoi(std::string{hex.substr(at, 2)}, nullptr, 16)));

    return made;
}

// The bytes as lowercase hexadecimal, two digits per byte, for comparing with the vectors.
std::string spelled(const Bytes& one) {
    static constexpr char digits[] = "0123456789abcdef";

    std::string made;

    for (const std::byte each : one) {
        made += digits[static_cast<unsigned>(each) >> 4];
        made += digits[static_cast<unsigned>(each) & 15];
    }

    return made;
}

}

// RFC 7748 §6.1: Alice's and Bob's keys, their public keys and the shared secret, the same from
// both sides.
TRIAL("Ciphers: X25519 per RFC 7748, the same secret on both sides") {
    const auto one = provided();

    const auto alice = one->agreement(lump("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
    const auto bob = one->agreement(lump("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"));

    SAME(spelled(alice->mine()), std::string{"8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"});
    SAME(spelled(bob->mine()), std::string{"de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"});

    const std::optional<Bytes> left = alice->shared(bob->mine());
    const std::optional<Bytes> right = bob->shared(alice->mine());

    OUGHT(left.has_value() && right.has_value());

    if (left && right) {
        SAME(spelled(*left), std::string{"4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"});
        SAME(spelled(*right), spelled(*left));
    }
}

// RFC 7748 §5.2: the first vector, a scalar and a u other than the base point.
TRIAL("Ciphers: X25519 on an arbitrary u per RFC 7748") {
    const auto one = provided();

    const auto mine = one->agreement(lump("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"));

    const std::optional<Bytes> made = mine->shared(lump("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"));

    OUGHT(made.has_value());

    if (made) SAME(spelled(*made), std::string{"c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"});
}

// Fresh pairs agree with each other, while a small-order point (u = 0, u = 1) and a wrong length
// are refused.
TRIAL("Ciphers: fresh pairs agree, a small-order point is refused") {
    const auto one = provided();

    const auto left = one->agreement();
    const auto right = one->agreement();

    SAME(left->mine().size(), std::size_t{32});
    OUGHT(left->mine() != right->mine());

    const std::optional<Bytes> a = left->shared(right->mine());
    const std::optional<Bytes> b = right->shared(left->mine());

    OUGHT(a.has_value() && b.has_value() && *a == *b);

    OUGHT(!left->shared(Bytes(32)).has_value());

    Bytes unit(32);

    unit.front() = std::byte{1};

    OUGHT(!left->shared(unit).has_value());
    OUGHT(!left->shared(Bytes(31)).has_value());
}

// The talcite ladder (the CNG fallback before Windows 10) against the seam, on random scalars and
// coordinates, with bit 255 set and clear, and on all nineteen non-canonical u values (from p to
// 2²⁵⁵ − 1). Outside Windows this compares with libcrypto, on Windows 10 with CNG; under Wine the
// seam itself runs the fallback, so the trial proves nothing there.
TRIAL("Ciphers: talcite's X25519 agrees with the seam") {
    const auto one = provided();

    Bytes base(32);

    base.front() = std::byte{9};

    for (int round = 0; round < 200; ++round) {
        const Bytes secret = random(32);
        Bytes u = random(32);

        if (round % 2 == 0) u.back() |= std::byte{0x80};

        const auto mine = one->agreement(secret);

        SAME(spelled(x25519(secret, base).value_or(Bytes{})), spelled(mine->mine()));
        SAME(spelled(x25519(secret, u).value_or(Bytes{})), spelled(mine->shared(u).value_or(Bytes{})));
    }

    const Bytes secret = random(32);
    const auto mine = one->agreement(secret);

    for (int past = 0; past < 19; ++past) {
        Bytes u(32, std::byte{0xff});

        u.front() = static_cast<std::byte>(0xed + past);
        u.back() = std::byte{0x7f};

        SAME(spelled(x25519(secret, u).value_or(Bytes{})), spelled(mine->shared(u).value_or(Bytes{})));

        u.back() = std::byte{0xff};

        SAME(spelled(x25519(secret, u).value_or(Bytes{})), spelled(mine->shared(u).value_or(Bytes{})));
    }
}

// GCM test cases 13–16 from the McGrew and Viega specification: a 256-bit key, with and without
// plaintext, with and without additional data.
TRIAL("Ciphers: AES-256-GCM per the vectors from the GCM specification") {
    const auto one = provided();

    const Bytes zero_key(32);
    const Bytes zero_nonce(12);

    SAME(spelled(one->sealed(zero_key, zero_nonce, {}, {})), std::string{"530f8afbc74536b9a963b4f1c4cb738b"});
    SAME(spelled(one->sealed(zero_key, zero_nonce, {}, Bytes(16))),
         std::string{"cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"});

    const Bytes key = lump("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    const Bytes nonce = lump("cafebabefacedbaddecaf888");
    const Bytes plain = lump("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                             "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255");

    SAME(spelled(one->sealed(key, nonce, {}, plain)),
         std::string{"522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                     "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad"
                     "b094dac5d93471bdec1a502270e3cc6c"});

    const Bytes partial = lump("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                               "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
    const Bytes extra = lump("feedfacedeadbeeffeedfacedeadbeefabaddad2");

    SAME(spelled(one->sealed(key, nonce, extra, partial)),
         std::string{"522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                     "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
                     "76fc6ece0f4e1768cddf8853bb2d551b"});
}

// Opening returns the plaintext; a changed byte of the ciphertext, the tag or the additional data,
// or a wrong key, is a refusal, not garbage.
TRIAL("Ciphers: opening returns the plaintext, a forgery is refused") {
    const auto one = provided();

    const Bytes key = lump("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const Bytes nonce = lump("000000000000000000000001");
    const Bytes extra = lump("0102");
    const Bytes plain = lump("48656c6c6f2c20537a796672");

    const Bytes made = one->sealed(key, nonce, extra, plain);

    SAME(made.size(), plain.size() + 16);

    const std::optional<Bytes> back = one->opened(key, nonce, extra, made);

    OUGHT(back.has_value() && *back == plain);

    for (const std::size_t at : {std::size_t{0}, plain.size() - 1, plain.size(), made.size() - 1}) {
        Bytes broken = made;

        broken[at] ^= std::byte{1};

        OUGHT(!one->opened(key, nonce, extra, broken).has_value());
    }

    OUGHT(!one->opened(key, nonce, lump("0103"), made).has_value());
    OUGHT(!one->opened(lump("ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), nonce, extra, made).has_value());
    OUGHT(!one->opened(key, nonce, extra, Bytes(15)).has_value());

    // A wrong key or nonce size is the caller's error, not the refusal of a forgery.
    THREW((void)one->sealed(Bytes(16), nonce, extra, plain));
    THREW((void)one->sealed(key, Bytes(11), extra, plain));
    THREW((void)one->opened(key, Bytes(16), extra, made));

    const std::optional<Bytes> empty = one->opened(key, nonce, {}, one->sealed(key, nonce, {}, {}));

    OUGHT(empty.has_value() && empty->empty());
}

TRIAL("Ciphers: the seam says what it is") {
    const Seam<CipherProvider> seam{provided()};

    OUGHT(seam.bound());
    SAME(std::string{CipherProvider::kind()}, std::string{"Cipher"});
    OUGHT(!seam.provider().name().empty());
}

// The whole thing on real ciphers: an agreement with a long-term key and a channel over loopback.
// HKDF is computed by the system digests; where there are none, the trial is skipped.
TRIAL("Ciphers: a channel with a long-term key over the network, refused with another key") {
#ifndef _WIN32
    // Where the kernel provides no digests, libcrypto computes them, as in the program.
    spared(adapters::openssl::digests());
#endif

    if (!summing()) {
        std::cout << "        this system provides no digests; trial skipped\n";
        return;
    }

    const Seam<CipherProvider> seam{provided()};
    const net::Patience soon{4000};
    const net::Listener gate{net::Address::loopback(net::Family::four, 0)};
    const Bytes key = random(32);

    for (const bool alike : {true, false}) {
        auto meeting = gate.accept(soon);
        auto joining = net::Stream::connect(gate.mine(), soon);

        net::Stream answering_end = std::move(meeting).get();
        net::Stream calling_end = std::move(joining).get();

        const Bytes theirs = alike ? key : random(32);

        auto answering = net::Channel::opened(std::move(answering_end),
                                              net::keyed(net::Side::answering, theirs, "twa 1", seam), seam, soon);
        auto calling =
            net::Channel::opened(std::move(calling_end), net::keyed(net::Side::calling, key, "twa 1", seam), seam, soon);

        if (!alike) {
            THREW(std::move(calling).get());
            THREW(std::move(answering).get());
            continue;
        }

        const net::Channel one = std::move(answering).get();
        const net::Channel two = std::move(calling).get();

        two.send(bytes("dzień dobry"), soon).get();
        one.send(bytes("dobry wieczór"), soon).get();

        OUGHT(one.receive(soon).get() == bytes("dzień dobry"));
        OUGHT(two.receive(soon).get() == bytes("dobry wieczór"));
    }
}
