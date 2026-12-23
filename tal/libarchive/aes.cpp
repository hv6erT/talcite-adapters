#include "aes.hpp"

#include <algorithm>

// AES-256 (FIPS 197) and its chaining of blocks (CBC), which 7z archives are encrypted by: the
// rounds go by tables that join the substitution with the mixing of columns, worked out when the
// program is compiled. It serves files read and written on this computer, where no one times it:
// the tables are looked up by secret bytes, so it is no cipher for a network.
namespace tal::adapters::libarchive::aes {

namespace {

constexpr int rounds = 14;

// `value` times x in the field of AES.
constexpr std::uint8_t doubled(std::uint8_t value) { return static_cast<std::uint8_t>((value << 1) ^ ((value & 0x80) != 0 ? 0x1B : 0)); }

// The product of `one` and `two` in the field of AES.
constexpr std::uint8_t multiplied(std::uint8_t one, std::uint8_t two) {
    std::uint8_t made = 0;

    for (; two != 0; two = static_cast<std::uint8_t>(two >> 1), one = doubled(one))
        if ((two & 1) != 0) made = static_cast<std::uint8_t>(made ^ one);

    return made;
}

// `value` turned left by `by` bits.
constexpr std::uint8_t turned(std::uint8_t value, int by) { return static_cast<std::uint8_t>((value << by) | (value >> (8 - by))); }

// `value` turned right by `by` bits.
constexpr std::uint32_t turned(std::uint32_t value, int by) { return by == 0 ? value : (value >> by) | (value << (32 - by)); }

// The bytes `one` to `four` as a word, the first the highest.
constexpr std::uint32_t word(std::uint8_t one, std::uint8_t two, std::uint8_t three, std::uint8_t four) {
    return static_cast<std::uint32_t>(one) << 24 | static_cast<std::uint32_t>(two) << 16 | static_cast<std::uint32_t>(three) << 8 | four;
}

// What the rounds look up: the substitution and its inverse, and each joined with the mixing of a
// column, for the byte at its top (the others are the same turned).
struct Tables {
    std::array<std::uint8_t, 256> sub{};
    std::array<std::uint8_t, 256> back{};
    std::array<std::uint32_t, 256> mixed{};
    std::array<std::uint32_t, 256> unmixed{};
};

// The tables worked out: powers of the generator 3 walk every element with its inverse.
constexpr Tables tabled() {
    Tables made;
    std::uint8_t power = 1;
    std::uint8_t inverse = 1;

    do {
        power = static_cast<std::uint8_t>(power ^ doubled(power));
        inverse = multiplied(inverse, 0xF6);

        const auto value = static_cast<std::uint8_t>(inverse ^ turned(inverse, 1) ^ turned(inverse, 2) ^ turned(inverse, 3) ^ turned(inverse, 4) ^ 0x63);

        made.sub[power] = value;
        made.back[value] = power;
    } while (power != 1);

    made.sub[0] = 0x63;
    made.back[0x63] = 0;

    for (std::size_t at = 0; at < 256; ++at) {
        const std::uint8_t to = made.sub[at];
        const std::uint8_t from = made.back[at];

        made.mixed[at] = word(multiplied(to, 2), to, to, multiplied(to, 3));
        made.unmixed[at] = word(multiplied(from, 14), multiplied(from, 9), multiplied(from, 13), multiplied(from, 11));
    }

    return made;
}

constexpr Tables tables = tabled();

// The byte of `value` numbered `at` from the top.
std::size_t part(std::uint32_t value, int at) { return value >> (24 - 8 * at) & 0xFF; }

// Each byte of `value` substituted.
std::uint32_t substituted(std::uint32_t value) { return word(tables.sub[part(value, 0)], tables.sub[part(value, 1)], tables.sub[part(value, 2)], tables.sub[part(value, 3)]); }

// The word of `from` at the column `at`.
std::uint32_t loaded(const std::byte* from) {
    return word(std::to_integer<std::uint8_t>(from[0]), std::to_integer<std::uint8_t>(from[1]), std::to_integer<std::uint8_t>(from[2]), std::to_integer<std::uint8_t>(from[3]));
}

// The four words of `state` as the bytes of a block.
Block stored(const std::array<std::uint32_t, 4>& state) {
    Block made{};

    for (std::size_t at = 0; at < block; ++at) made[at] = static_cast<std::byte>(part(state[at / 4], static_cast<int>(at % 4)));

    return made;
}

}

// The keys of the rounds, forth and back, made from `key`.
Aes256::Aes256(std::span<const std::byte, 32> key) {
    std::uint8_t constant = 1;

    for (std::size_t at = 0; at < 8; ++at) forward_[at] = loaded(key.data() + 4 * at);

    for (std::size_t at = 8; at < words; ++at) {
        std::uint32_t next = forward_[at - 1];

        if (at % 8 == 0) {
            next = substituted(turned(next, 24)) ^ static_cast<std::uint32_t>(constant) << 24;
            constant = doubled(constant);
        } else if (at % 8 == 4) {
            next = substituted(next);
        }

        forward_[at] = forward_[at - 8] ^ next;
    }

    for (std::size_t round = 0; round <= rounds; ++round) {
        for (std::size_t at = 0; at < 4; ++at) {
            const std::uint32_t given = forward_[4 * (rounds - round) + at];

            backward_[4 * round + at] = given;

            if (round == 0 || round == rounds) continue;

            std::uint32_t mixed = 0;

            for (int one = 0; one < 4; ++one) mixed ^= turned(tables.unmixed[tables.sub[part(given, one)]], 8 * one);

            backward_[4 * round + at] = mixed;
        }
    }
}

// The keys wiped, through volatile so that no compiler leaves it out.
Aes256::~Aes256() {
    for (std::array<std::uint32_t, words>* keys : {&forward_, &backward_})
        for (std::uint32_t& one : *keys) *static_cast<volatile std::uint32_t*>(&one) = 0;
}

// One block encrypted.
Block Aes256::encrypted(const Block& plain) const {
    std::array<std::uint32_t, 4> state{};

    for (std::size_t at = 0; at < 4; ++at) state[at] = loaded(plain.data() + 4 * at) ^ forward_[at];

    for (std::size_t round = 1; round < rounds; ++round) {
        std::array<std::uint32_t, 4> next{};

        for (std::size_t at = 0; at < 4; ++at)
            next[at] = tables.mixed[part(state[at], 0)] ^ turned(tables.mixed[part(state[(at + 1) % 4], 1)], 8) ^ turned(tables.mixed[part(state[(at + 2) % 4], 2)], 16) ^
                       turned(tables.mixed[part(state[(at + 3) % 4], 3)], 24) ^ forward_[4 * round + at];

        state = next;
    }

    std::array<std::uint32_t, 4> last{};

    for (std::size_t at = 0; at < 4; ++at)
        last[at] = word(tables.sub[part(state[at], 0)], tables.sub[part(state[(at + 1) % 4], 1)], tables.sub[part(state[(at + 2) % 4], 2)], tables.sub[part(state[(at + 3) % 4], 3)]) ^
                   forward_[4 * rounds + at];

    return stored(last);
}

// One block decrypted.
Block Aes256::decrypted(const Block& locked) const {
    std::array<std::uint32_t, 4> state{};

    for (std::size_t at = 0; at < 4; ++at) state[at] = loaded(locked.data() + 4 * at) ^ backward_[at];

    for (std::size_t round = 1; round < rounds; ++round) {
        std::array<std::uint32_t, 4> next{};

        for (std::size_t at = 0; at < 4; ++at)
            next[at] = tables.unmixed[part(state[at], 0)] ^ turned(tables.unmixed[part(state[(at + 3) % 4], 1)], 8) ^ turned(tables.unmixed[part(state[(at + 2) % 4], 2)], 16) ^
                       turned(tables.unmixed[part(state[(at + 1) % 4], 3)], 24) ^ backward_[4 * round + at];

        state = next;
    }

    std::array<std::uint32_t, 4> last{};

    for (std::size_t at = 0; at < 4; ++at)
        last[at] = word(tables.back[part(state[at], 0)], tables.back[part(state[(at + 3) % 4], 1)], tables.back[part(state[(at + 2) % 4], 2)], tables.back[part(state[(at + 1) % 4], 3)]) ^
                   backward_[4 * rounds + at];

    return stored(last);
}

// `blocks` (whole ones) encrypted in place, each joined with the encrypted one before it, the
// first with `before`, which becomes the last of them.
void encrypt_chain(const Aes256& key, Block& before, std::span<std::byte> blocks) {
    for (std::size_t at = 0; at + block <= blocks.size(); at += block) {
        for (std::size_t one = 0; one < block; ++one) before[one] ^= blocks[at + one];

        before = key.encrypted(before);
        std::copy(before.begin(), before.end(), blocks.begin() + static_cast<std::ptrdiff_t>(at));
    }
}

// `blocks` (whole ones) decrypted in place, `before` the encrypted block before the first, which
// becomes the last of them as it was encrypted.
void decrypt_chain(const Aes256& key, Block& before, std::span<std::byte> blocks) {
    for (std::size_t at = 0; at + block <= blocks.size(); at += block) {
        Block locked{};

        std::copy_n(blocks.begin() + static_cast<std::ptrdiff_t>(at), block, locked.begin());

        const Block plain = key.decrypted(locked);

        for (std::size_t one = 0; one < block; ++one) blocks[at + one] = plain[one] ^ before[one];

        before = locked;
    }
}

}
