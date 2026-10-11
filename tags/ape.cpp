#include <algorithm>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>

#include "parsing.hpp"

// APEv2 and APEv1: the tag of Monkey's Audio, WavPack and Musepack, also found in MP3 (foobar2000,
// MP3Gain). It usually sits at the end of the file, before ID3v1 and Lyrics3v2, with an "APETAGEX"
// footer; less often at the start, with a header of the same layout. APE keys are case-insensitive,
// so they are stored in upper case: "Album Artist" from foobar2000 and "ALBUM ARTIST" from Mp3tag
// are one field. A text value with several strings separated by zeros gives several fields.
//
// A picture is a binary value with the key "Cover Art (…)": a file name, a zero, the bytes. The
// picture type is recognized from the bytes, because APE does not record it; the role comes from
// the parentheses.
namespace talcite::adapters::tags {

namespace {

constexpr std::uint32_t headed_flag = 0x80000000u;
constexpr std::uint32_t header_flag = 0x20000000u;

// Whether 32 bytes form an APE header or footer: they start with "APETAGEX".
[[nodiscard]] bool ape_at(std::span<const std::byte> head) {
    return head.size() >= 32 && std::memcmp(head.data(), "APETAGEX", 8) == 0;
}

// A little-endian 32-bit number at offset `at`; the caller makes sure that four bytes are there.
[[nodiscard]] std::uint32_t le32_of(std::span<const std::byte> given, std::size_t at) {
    return std::to_integer<std::uint32_t>(given[at]) | (std::to_integer<std::uint32_t>(given[at + 1]) << 8) |
           (std::to_integer<std::uint32_t>(given[at + 2]) << 16) | (std::to_integer<std::uint32_t>(given[at + 3]) << 24);
}

// The picture role from the parentheses of a "Cover Art (…)" key, which is already in upper case by
// then.
[[nodiscard]] meta::Role covered(const std::string& key) {
    if (key.find("(FRONT)") != std::string::npos) return meta::Role::front;

    if (key.find("(BACK)") != std::string::npos) return meta::Role::back;

    if (key.find("(ARTIST)") != std::string::npos) return meta::Role::artist;

    return meta::Role::other;
}

// A picture in a binary value: the file name up to a zero (the description), then the bytes.
void cover(Walk& value, std::string key, Gathered& out) {
    const std::uintmax_t size = value.left();
    const Bytes head = value.take(static_cast<std::size_t>(std::min<std::uintmax_t>(size, 4096)));
    const std::span<const std::byte> all{head};

    std::size_t named = 0;

    while (named < all.size() && std::to_integer<int>(all[named]) != 0) ++named;

    if (named == all.size()) return out.damaged();

    const std::size_t data_at = named + 1;
    const std::uintmax_t data = size - data_at;

    meta::Picture one{covered(key), image_type(all.subspan(data_at)), utf8(all.first(named)), static_cast<std::size_t>(data)};

    if (!out.pictured(std::move(one))) return;

    value.seek(value.end() - data);
    out.took(value.take(static_cast<std::size_t>(data)));
}

// The items of a tag: value length, flags, key up to a zero, value.
void items(Walk& walk, std::uint32_t count, Gathered& out) {
    for (std::uint32_t which = 0; which < count && walk.left() >= 8 && !out.done(); ++which) {
        const std::uint32_t size = walk.le32();
        const std::uint32_t flags = walk.le32();

        std::string key;

        while (walk.left() > 0 && key.size() < 256) {
            const std::uint8_t one = walk.u8();

            if (one == 0) break;

            key += static_cast<char>(one);
        }

        if (key.size() < 2 || key.size() >= 256) return out.damaged();

        if (size > walk.left()) out.damaged();

        Walk value = walk.part(size);

        key = upper(std::move(key));

        const std::uint32_t kind = (flags >> 1) & 3u;

        if (kind == 1) {
            if (key.starts_with("COVER ART")) cover(value, std::move(key), out);

            continue;
        }

        if (out.wanted || size > most_text) continue;

        const Bytes raw = value.take(size);
        std::span<const std::byte> rest{raw};

        while (!rest.empty()) {
            std::size_t cut = 0;

            while (cut < rest.size() && std::to_integer<int>(rest[cut]) != 0) ++cut;

            if (std::string text = utf8(rest.first(cut)); !text.empty()) out.field(meta::Scheme::ape, key, std::move(text));

            rest = rest.subspan(cut < rest.size() ? cut + 1 : cut);
        }
    }
}

}

// APEv2 (and APEv1) ending at `end`, skipping a Lyrics3v2 block before ID3v1; returns the new end.
std::uintmax_t ape(meta::Reader& from, std::uintmax_t end, Gathered& out) {
    // Lyrics3v2 between APE and ID3v1: "LYRICSBEGIN", the content, six digits of length,
    // "LYRICS200".
    if (end >= 15 + 11) {
        const Bytes tail = from.read(end - 15, 15);

        if (tail.size() == 15 && std::memcmp(tail.data() + 6, "LYRICS200", 9) == 0) {
            std::uintmax_t much = 0;
            bool digits = true;

            for (std::size_t at = 0; at < 6; ++at) {
                const int one = std::to_integer<int>(tail[at]);

                digits = digits && one >= '0' && one <= '9';
                much = much * 10 + static_cast<std::uintmax_t>(one - '0');
            }

            if (digits && much + 15 <= end) {
                const Bytes begun = from.read(end - 15 - much, 11);

                if (begun.size() == 11 && std::memcmp(begun.data(), "LYRICSBEGIN", 11) == 0) end -= 15 + much;
            }
        }
    }

    if (end < 32) return end;

    const Bytes footer = from.read(end - 32, 32);

    if (!ape_at(footer)) return end;

    const std::uint32_t size = le32_of(footer, 12);
    const std::uint32_t count = le32_of(footer, 16);
    const std::uint32_t flags = le32_of(footer, 20);

    if (size < 32 || size > end) {
        out.damaged();

        return end;
    }

    const std::uintmax_t began = end - size;

    Walk walk{from, began, end - 32};

    items(walk, count, out);

    const std::uintmax_t header = (flags & headed_flag) != 0 && began >= 32 ? 32 : 0;

    return began - header;
}

// APEv2 with a header at the start of the file (Monkey's Audio and WavPack files do not put it
// there, but it happens).
std::uintmax_t ape_ahead(Walk& walk, Gathered& out) {
    if (walk.left() < 32) return walk.at();

    const Bytes head = walk.reader().read(walk.at(), 32);

    if (!ape_at(head) || (le32_of(head, 20) & header_flag) == 0) return walk.at();

    walk.skip(32);

    const std::uint32_t size = le32_of(head, 12);
    const std::uint32_t count = le32_of(head, 16);

    if (size < 32) {
        out.damaged();

        return walk.at();
    }

    Walk body = walk.part(size - 32);

    items(body, count, out);

    walk.skip(32);

    return walk.at();
}

}
