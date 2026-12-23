#include "lzma.hpp"

#include <algorithm>
#include <array>
#include <vector>

#include "tal/trouble.hpp"

// LZMA unpacked, for the headers of 7z archives, which are packed by it: their bytes are needed
// before libarchive sees the archive, and it unpacks no bare LZMA. Everything unpacked stays in
// memory as its own window, so it is for headers, not for what an archive holds.
namespace tal::adapters::libarchive::lzma {

namespace {

using Chance = std::uint16_t;

constexpr int chance_bits = 11;
constexpr Chance even = 1 << (chance_bits - 1);
constexpr std::uint32_t range_least = 1U << 24;

// The trouble of bytes that are not LZMA.
[[noreturn]] void refuse() { throw Trouble{Kind::malformed, "The packed header of the archive is damaged."}; }

// The decoder of the range coder: bits by their chances, or even ones.
class Ranged {
public:
    // The first five bytes of `packed` start it, the first of them zero.
    explicit Ranged(std::span<const std::byte> packed) : packed_(packed) {
        if (packed_.size() < 5 || packed_[0] != std::byte{0}) refuse();

        for (at_ = 1; at_ < 5; ++at_) code_ = code_ << 8 | std::to_integer<std::uint32_t>(packed_[at_]);
    }

    // The next bit, `chance` moved toward it.
    [[nodiscard]] unsigned bit(Chance& chance) {
        const std::uint32_t bound = (range_ >> chance_bits) * chance;
        unsigned made = 0;

        if (code_ < bound) {
            range_ = bound;
            chance = static_cast<Chance>(chance + (((1U << chance_bits) - chance) >> 5));
        } else {
            range_ -= bound;
            code_ -= bound;
            chance = static_cast<Chance>(chance - (chance >> 5));
            made = 1;
        }

        refill();

        return made;
    }

    // The next `count` bits, each as likely as not, the highest first.
    [[nodiscard]] std::uint32_t direct(unsigned count) {
        std::uint32_t made = 0;

        for (; count > 0; --count) {
            range_ >>= 1;

            const bool set = code_ >= range_;

            if (set) code_ -= range_;

            made = made << 1 | (set ? 1U : 0U);
            refill();
        }

        return made;
    }

private:
    // Another byte taken once the range is narrow; none are left past the end.
    void refill() {
        if (range_ >= range_least) return;

        if (at_ >= packed_.size()) refuse();

        range_ <<= 8;
        code_ = code_ << 8 | std::to_integer<std::uint32_t>(packed_[at_++]);
    }

    std::span<const std::byte> packed_;
    std::size_t at_ = 0;
    std::uint32_t range_ = 0xFFFFFFFF;
    std::uint32_t code_ = 0;
};

// The bits of a number, each with a chance for what came before it.
template <unsigned bits>
class Tree {
public:
    // Every chance even.
    Tree() { chances_.fill(even); }

    // The next number, its highest bit first.
    [[nodiscard]] unsigned next(Ranged& from) {
        unsigned at = 1;

        for (unsigned one = 0; one < bits; ++one) at = at << 1 | from.bit(chances_[at]);

        return at - (1U << bits);
    }

    // The next number, its lowest bit first.
    [[nodiscard]] unsigned next_reversed(Ranged& from) {
        unsigned at = 1;
        unsigned made = 0;

        for (unsigned one = 0; one < bits; ++one) {
            const unsigned bit = from.bit(chances_[at]);

            at = at << 1 | bit;
            made |= bit << one;
        }

        return made;
    }

private:
    std::array<Chance, std::size_t{1} << bits> chances_{};
};

// The length of a match less two, by the place in the output (`side`).
class Length {
public:
    // Every chance even.
    Length() { choice_.fill(even); }

    // The next length.
    [[nodiscard]] unsigned next(Ranged& from, std::size_t side) {
        if (from.bit(choice_[0]) == 0) return low_[side].next(from);

        if (from.bit(choice_[1]) == 0) return 8 + middle_[side].next(from);

        return 16 + high_.next(from);
    }

private:
    std::array<Chance, 2> choice_{};
    std::array<Tree<3>, 16> low_;
    std::array<Tree<3>, 16> middle_;
    Tree<8> high_;
};

// The state of the decoder: what was unpacked, the last four distances and every chance.
class Decoder {
public:
    // For `size` bytes unpacked from `packed`, by the byte `mixed` of the parameters.
    Decoder(unsigned mixed, std::span<const std::byte> packed, std::size_t size)
        : from_(packed), size_(size), context_(mixed % 9), low_mask_((1U << (mixed / 9 % 5)) - 1), side_mask_((1U << (mixed / 45)) - 1), literals_(std::size_t{0x300} << (context_ + mixed / 9 % 5), even) {
        for (std::array<Chance, 12 * 16>* some : {&match_, &long_repeat_}) some->fill(even);

        for (std::array<Chance, 12>* some : {&repeat_, &repeat_first_, &repeat_second_, &repeat_third_}) some->fill(even);

        near_.fill(even);
        made_.reserve(size);
    }

    // Everything unpacked.
    [[nodiscard]] Bytes run() {
        while (made_.size() < size_) step();

        return std::move(made_);
    }

private:
    // One literal, match or repeated match; a mark of the end before the end is damage.
    void step() {
        const std::size_t side = made_.size() & side_mask_;

        if (from_.bit(match_[state_ * 16 + side]) == 0) {
            literal();
            state_ = state_ < 4 ? 0 : state_ < 10 ? state_ - 3 : state_ - 6;

            return;
        }

        std::size_t much = 0;

        if (from_.bit(repeat_[state_]) != 0) {
            if (made_.empty()) refuse();

            if (from_.bit(repeat_first_[state_]) == 0) {
                if (from_.bit(long_repeat_[state_ * 16 + side]) == 0) {
                    state_ = state_ < 7 ? 9 : 11;
                    copy(1);

                    return;
                }
            } else {
                std::uint32_t distance = 0;

                if (from_.bit(repeat_second_[state_]) == 0) {
                    distance = last_[1];
                } else {
                    if (from_.bit(repeat_third_[state_]) == 0) {
                        distance = last_[2];
                    } else {
                        distance = last_[3];
                        last_[3] = last_[2];
                    }

                    last_[2] = last_[1];
                }

                last_[1] = last_[0];
                last_[0] = distance;
            }

            much = repeated_.next(from_, side);
            state_ = state_ < 7 ? 8 : 11;
        } else {
            last_[3] = last_[2];
            last_[2] = last_[1];
            last_[1] = last_[0];
            much = fresh_.next(from_, side);
            state_ = state_ < 7 ? 7 : 10;
            last_[0] = distance(much);
        }

        copy(much + 2);
    }

    // One byte by the bits of the one before it, and after a match by the byte the match goes on
    // to.
    void literal() {
        const unsigned before = made_.empty() ? 0 : std::to_integer<unsigned>(made_.back());
        const std::size_t which = ((made_.size() & low_mask_) << context_) + (before >> (8 - context_));
        Chance* const chances = literals_.data() + 0x300 * which;
        unsigned made = 1;

        if (state_ >= 7) {
            unsigned match = std::to_integer<unsigned>(back());

            while (made < 0x100) {
                const unsigned ahead = match >> 7 & 1;
                const unsigned bit = from_.bit(chances[((1 + ahead) << 8) + made]);

                match <<= 1;
                made = made << 1 | bit;

                if (ahead != bit) break;
            }
        }

        while (made < 0x100) made = made << 1 | from_.bit(chances[made]);

        made_.push_back(static_cast<std::byte>(made & 0xFF));
    }

    // The distance less one of a match of the length `much` (less two).
    [[nodiscard]] std::uint32_t distance(std::size_t much) {
        const unsigned slot = slots_[std::min<std::size_t>(much, 3)].next(from_);

        if (slot < 4) return slot;

        const unsigned direct = (slot >> 1) - 1;
        std::uint32_t made = (2U | (slot & 1)) << direct;

        if (slot < 14) {
            Chance* const chances = near_.data() + made - slot;
            unsigned at = 1;

            for (unsigned one = 0; one < direct; ++one) {
                const unsigned bit = from_.bit(chances[at]);

                at = at << 1 | bit;
                made |= bit << one;
            }

            return made;
        }

        made += from_.direct(direct - 4) << 4;

        return made + aligned_.next_reversed(from_);
    }

    // The byte the last distance leads back to.
    [[nodiscard]] std::byte back() const {
        if (last_[0] >= made_.size()) refuse();

        return made_[made_.size() - last_[0] - 1];
    }

    // `much` bytes copied from the last distance, no further than the end.
    void copy(std::size_t much) {
        if (much > size_ - made_.size()) refuse();

        for (; much > 0; --much) made_.push_back(back());
    }

    Ranged from_;
    std::size_t size_;
    unsigned context_;
    std::size_t low_mask_;
    std::size_t side_mask_;
    std::vector<Chance> literals_;
    std::array<Chance, 12 * 16> match_{};
    std::array<Chance, 12 * 16> long_repeat_{};
    std::array<Chance, 12> repeat_{};
    std::array<Chance, 12> repeat_first_{};
    std::array<Chance, 12> repeat_second_{};
    std::array<Chance, 12> repeat_third_{};
    std::array<Tree<6>, 4> slots_;
    std::array<Chance, 128> near_{};
    Tree<4> aligned_;
    Length fresh_;
    Length repeated_;
    std::array<std::uint32_t, 4> last_{};
    std::size_t state_ = 0;
    Bytes made_;
};

}

// The `size` bytes `packed` unpacks to by `properties` (five bytes: the parameters mixed in one,
// then the size of the window, which nothing here needs). Throws `Trouble` (malformed) for damage.
Bytes decoded(std::span<const std::byte> properties, std::span<const std::byte> packed, std::size_t size) {
    if (properties.size() != 5 || std::to_integer<unsigned>(properties[0]) >= 9 * 5 * 5) refuse();

    if (size == 0) return Bytes{};

    return Decoder{std::to_integer<unsigned>(properties[0]), packed, size}.run();
}

}
