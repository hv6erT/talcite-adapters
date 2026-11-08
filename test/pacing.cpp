#include "tal/testing.hpp"

#include <cstddef>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "talcite/address.hpp"
#include "talcite/channel.hpp"
#include "talcite/cipher.hpp"
#include "talcite/digest.hpp"
#include "talcite/handshake.hpp"
#include "talcite/listener.hpp"
#include "talcite/seam.hpp"
#include "talcite/stream.hpp"

#include "cipher.hpp"
#include "cpacing.hpp"

#ifndef _WIN32
#include "digest.hpp"
#endif

using namespace talcite;

// CPace on real X25519 (the invitation code in twa). Vectors from draft-irtf-cfrg-cpace-21,
// appendix B.1: the messages Ya and Yb, the shared point K, and the low-order points from B.1.10,
// which must cause an abort. Then the whole talcite path byte for byte (messages, confirmation tags
// and channel keys computed independently, in Python, from the specification: §7, §10.4 and
// HKDF-SHA-512), and a conversation over loopback: the same password connects, while a different
// password or a different context is refused.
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

// The text as bytes, one byte per char.
Bytes text(std::string_view said) {
    Bytes made;

    for (const char one : said) made.push_back(static_cast<std::byte>(one));

    return made;
}

// The bytes of `one` followed by those of `two`.
Bytes joined(const Bytes& one, const Bytes& two) {
    Bytes made = one;

    made.insert(made.end(), two.begin(), two.end());

    return made;
}

// Whether the trial has to be skipped because the system provides no digests. Outside Windows it
// first installs libcrypto as the fallback, so only a system without both skips; a skip is
// announced on the output.
bool missing() {
#ifndef _WIN32
    // Where the kernel provides no digests, libcrypto computes them, as in the program.
    spared(adapters::openssl::digests());
#endif

    if (summing()) return false;

    std::cout << "        this system provides no digests; trial skipped\n";

    return true;
}

// A conversation in memory, without a network.
void talked(net::Handshake& calling, net::Handshake& answering) {
    for (int turn = 0; turn < 8 && !(calling.ready() && answering.ready()); ++turn) {
        while (const std::optional<Bytes> one = calling.said()) answering.heard(*one);
        while (const std::optional<Bytes> one = answering.said()) calling.heard(*one);
    }
}

const Bytes scalar_a = lump("21b4f4bd9e64ed355c3eb676a28ebedaf6d8f17bdc365995b319097153044080");
const Bytes scalar_b = lump("848b0779ff415f0af4ea14df9dd1d3c29ac41d836c7808896c4eba19c51ac40a");

// The low-order points from B.1.10: those on which multiplication must give zero (also after bit
// 255 is cleared).
const std::vector<std::string_view> low_order{
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
};

}

// B.1.2–B.1.4: the generator from vector B.1.1, Ya = ya·g, Yb = yb·g, and the same K from both
// sides.
TRIAL("CPace: messages and the shared point per vectors B.1.2–B.1.4") {
    const Seam<CipherProvider> seam{provided()};
    const Bytes g = lump("d04bf6d41f6a289632a2e929fa29bebd51092512a7829fdde7d314b62f05a73f");

    const std::optional<Bytes> ya = net::cpacing::multiplied(seam, scalar_a, g);
    const std::optional<Bytes> yb = net::cpacing::multiplied(seam, scalar_b, g);

    OUGHT(ya.has_value() && yb.has_value());

    if (!ya || !yb) return;

    SAME(spelled(*ya), std::string{"1d13c89278cdadd826f6d8d7f887701430f8380ddc17611cdd6dc989ce0c9f32"});
    SAME(spelled(*yb), std::string{"248cccf6d5cdc3646f0ad593f9e6cef4e69d4945f8372e623512ecea32185623"});

    const std::optional<Bytes> left = net::cpacing::multiplied(seam, scalar_a, *yb);
    const std::optional<Bytes> right = net::cpacing::multiplied(seam, scalar_b, *ya);

    OUGHT(left.has_value() && right.has_value());

    if (left && right) {
        SAME(spelled(*left), std::string{"5b067effbdc0b2a0e1d907b21ebb25cfedb96a852179a847c37e43ee71322c6b"});
        SAME(spelled(*right), spelled(*left));
    }
}

// B.1.10: low-order points cause an abort; the others (bit 255 set) give the result from the
// vector.
TRIAL("CPace: low-order points per vectors B.1.10") {
    const Seam<CipherProvider> seam{provided()};
    const Bytes s = lump("af46e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449aff");

    for (const std::string_view one : low_order) OUGHT(!net::cpacing::multiplied(seam, s, lump(one)).has_value());

    const std::vector<std::pair<std::string_view, std::string_view>> valid{
        {"daffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
         "d8e2c776bbacd510d09fd9278b7edcd25fc5ae9adfba3b6e040e8d3b71b21806"},
        {"dbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
         "c85c655ebe8be44ba9c0ffde69f2fe10194458d137f09bbff725ce58803cdb38"},
        {"d9ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
         "db64dafa9b8fdd136914e61461935fe92aa372cb056314e1231bc4ec12417456"},
        {"cdeb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
         "e062dcd5376d58297be2618c7498f55baa07d7e03184e8aada20bca28888bf7a"},
        {"4c9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
         "993c6ad11c4c29da9a56f7691fd0ff8d732e49de6250b6c2e80003ff4629a175"},
    };

    for (const auto& [u, q] : valid) {
        const std::optional<Bytes> made = net::cpacing::multiplied(seam, s, lump(u));

        OUGHT(made.has_value());

        if (made) SAME(spelled(*made), std::string{q});
    }
}

// The whole talcite path on fixed scalars: Ya; Yb with the tag Tb; Ta; the channel keys crosswise.
TRIAL("CPace: exchange bytes and keys match the specified path") {
    if (missing()) return;

    const Seam<CipherProvider> seam{provided()};

    const auto calling = net::cpacing::made(net::Side::calling, text("Password"), "twa share 1 test", seam, scalar_a);
    const auto answering =
        net::cpacing::made(net::Side::answering, text("Password"), "twa share 1 test", seam, scalar_b);

    const std::optional<Bytes> first = calling->said();

    OUGHT(first.has_value());

    if (!first) return;

    SAME(spelled(*first), std::string{"411268e33bd4592be472fb8fcd9c8d2f9fb5c202535a56d3542e07c4425d4d34"});
    OUGHT(!calling->said().has_value());

    answering->heard(*first);

    const std::optional<Bytes> second = answering->said();

    OUGHT(second.has_value());

    if (!second) return;

    SAME(spelled(*second),
         std::string{"4e1e79f44c6c2938fb16d24f25bffd2067a36094f252b6ffd32b75a3c717eb59"
                     "c4ad962a1b5695858484197310fccf0ba0db6fab5648ff2a408e48c9c1604ac0"
                     "bfebda33db342b3efb7d21b4655111f4f720ecfe0f6a089900a2fd0dacaf25aa"});
    OUGHT(!answering->ready());

    calling->heard(*second);

    const std::optional<Bytes> third = calling->said();

    OUGHT(third.has_value());

    if (!third) return;

    SAME(spelled(*third), std::string{"10c05bdba469ef3a0be8432d6e540b33364db4b450de32ba7f762785de738015"
                                      "1a41d9faffae40a31a3424ddcc914d3c66df32e01d9a2c674c81b4a2ab168ef0"});
    OUGHT(calling->ready());

    answering->heard(*third);

    OUGHT(answering->ready());

    const std::string calling_key = "87879e291439f81d3cd59ed4ca64eabe8297a70fe734aaa4638ce8a8e5117a47";
    const std::string answering_key = "81558d359125c28b64e5eda00692e84cb55c25ce7d15cb9127a420552907d8e7";

    SAME(spelled(calling->keys().sending), calling_key);
    SAME(spelled(calling->keys().receiving), answering_key);
    SAME(spelled(answering->keys().sending), answering_key);
    SAME(spelled(answering->keys().receiving), calling_key);

    OUGHT(!calling->said().has_value());
    OUGHT(!answering->said().has_value());
    THREW(calling->heard(*third));
}

TRIAL("CPace: the same password connects, another password or context is refused") {
    if (missing()) return;

    const Seam<CipherProvider> seam{provided()};

    const auto calling = net::cpace(net::Side::calling, text("7KQ2-MX4P"), "twa share 1 Filmy", seam);
    const auto answering = net::cpace(net::Side::answering, text("7KQ2-MX4P"), "twa share 1 Filmy", seam);

    talked(*calling, *answering);

    OUGHT(calling->ready() && answering->ready());
    SAME(calling->keys().sending.size(), std::size_t{32});
    OUGHT(calling->keys().sending == answering->keys().receiving);
    OUGHT(calling->keys().receiving == answering->keys().sending);
    OUGHT(calling->keys().sending != calling->keys().receiving);
    THREW(static_cast<void>(net::cpace(net::Side::calling, text("x"), "", seam)->keys()));

    const auto stranger = net::cpace(net::Side::calling, text("7KQ2-MX4Q"), "twa share 1 Filmy", seam);
    const auto listening = net::cpace(net::Side::answering, text("7KQ2-MX4P"), "twa share 1 Filmy", seam);

    listening->heard(*stranger->said());

    THREW(stranger->heard(*listening->said()));
    OUGHT(!stranger->ready());

    const auto elsewhere = net::cpace(net::Side::calling, text("7KQ2-MX4P"), "twa share 1 Seriale", seam);
    const auto hearing = net::cpace(net::Side::answering, text("7KQ2-MX4P"), "twa share 1 Filmy", seam);

    hearing->heard(*elsewhere->said());

    THREW(elsewhere->heard(*hearing->said()));
}

// The answering side checks the calling side's tag: a forged one, or one from another
// conversation, is refused.
TRIAL("CPace: the answering side rejects a foreign tag") {
    if (missing()) return;

    const Seam<CipherProvider> seam{provided()};

    const auto calling = net::cpace(net::Side::calling, text("kod"), "twa share 1", seam);
    const auto answering = net::cpace(net::Side::answering, text("kod"), "twa share 1", seam);

    answering->heard(*calling->said());
    calling->heard(*answering->said());

    const Bytes tag = *calling->said();

    Bytes forged = tag;

    forged[5] ^= std::byte{1};

    THREW(answering->heard(forged));
    OUGHT(!answering->ready());
    THREW(static_cast<void>(answering->keys()));

    Bytes longer = tag;

    longer.push_back(std::byte{0});

    THREW(answering->heard(longer));
    THREW(answering->heard(Bytes(tag.begin(), tag.end() - 1)));
    OUGHT(!answering->ready());

    // A refusal breaks nothing: the right tag still completes the exchange.
    answering->heard(tag);

    OUGHT(answering->ready());
}

// Low-order points in either side's message cause an abort (B.1.10), and so does a wrong length.
TRIAL("CPace: a low-order point or a wrong length in a message is refused") {
    if (missing()) return;

    const Seam<CipherProvider> seam{provided()};

    for (const std::string_view one : low_order) {
        const auto answering = net::cpace(net::Side::answering, text("kod"), "twa share 1", seam);

        THREW(answering->heard(lump(one)));
        OUGHT(!answering->said().has_value());

        const auto calling = net::cpace(net::Side::calling, text("kod"), "twa share 1", seam);

        static_cast<void>(calling->said());

        THREW(calling->heard(joined(lump(one), Bytes(64))));
    }

    const auto answering = net::cpace(net::Side::answering, text("kod"), "twa share 1", seam);

    THREW(answering->heard(Bytes(31, std::byte{9})));

    const auto calling = net::cpace(net::Side::calling, text("kod"), "twa share 1", seam);

    THREW(calling->heard(Bytes(96, std::byte{9})));

    const auto early = net::cpace(net::Side::calling, text("kod"), "twa share 1", seam);

    static_cast<void>(early->said());

    THREW(early->heard(Bytes(95, std::byte{9})));

    THREW(static_cast<void>(net::cpacing::made(net::Side::calling, text("kod"), "", seam, Bytes(31))));
}

// The whole thing over loopback: a channel with CPace; with the same password the sides talk, with
// a different one both sides refuse.
TRIAL("CPace: a channel over the network, refused with another password") {
    if (missing()) return;

    const Seam<CipherProvider> seam{provided()};
    const net::Patience soon{4000};
    const net::Listener gate{net::Address::loopback(net::Family::four, 0)};

    for (const bool alike : {true, false}) {
        auto meeting = gate.accept(soon);
        auto joining = net::Stream::connect(gate.mine(), soon);

        net::Stream answering_end = std::move(meeting).get();
        net::Stream calling_end = std::move(joining).get();

        auto answering = net::Channel::opened(
            std::move(answering_end), net::cpace(net::Side::answering, text("7KQ2-MX4P"), "twa share 1", seam), seam,
            soon);
        auto calling = net::Channel::opened(
            std::move(calling_end),
            net::cpace(net::Side::calling, text(alike ? "7KQ2-MX4P" : "7KQ2-MX4R"), "twa share 1", seam), seam, soon);

        if (!alike) {
            THREW(std::move(calling).get());
            THREW(std::move(answering).get());
            continue;
        }

        const net::Channel one = std::move(answering).get();
        const net::Channel two = std::move(calling).get();

        two.send(text("dzień dobry"), soon).get();
        one.send(text("dobry wieczór"), soon).get();

        OUGHT(one.receive(soon).get() == text("dzień dobry"));
        OUGHT(two.receive(soon).get() == text("dobry wieczór"));
    }
}
