#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "parsing.hpp"

// ID3v2 (2.2, 2.3, 2.4) and ID3v1. A field key is the frame identifier in the 2.3/2.4 spelling: 2.2
// frames have three letters and are rewritten to four (TT2 → TIT2, PIC → APIC), because it is the
// same vocabulary in an older spelling and twa should parse only one. Nothing else is translated:
// TYER from 2.3 and TDRC from 2.4 stay as they are, and "(13)Pop" in TCON stays a string; the
// caller gives it meaning.
//
// Frames with a description (TXXX, WXXX, COMM, USLT, UFID) carry the description in the key after a
// colon, as in "TXXX:MusicBrainz Album Id", because only the pair says what the field is. A frame
// with several values (2.4 separates them with a zero) gives several fields with the same key, in
// file order. Pictures (APIC, PIC) are not fields: they go to the picture list, and their bytes are
// read only on request.
//
// Compressed and encrypted frames are not parsed (zlib is third-party code, and music hardly ever
// uses them), nor is the rest of the vocabulary (PRIV, GEOB, POPM and the like), because it does
// not carry the identity of a track.
namespace talcite::adapters::tags {

namespace {

// A byte as an unsigned number, ready to be shifted into a wider integer.
[[nodiscard]] constexpr std::uint32_t sample(std::byte one) { return std::to_integer<std::uint32_t>(one); }

// A "synchsafe" size: seven bits per byte, the eighth always zero. A byte with the eighth bit set
// means the size is not synchsafe.
[[nodiscard]] bool synchsafe(std::span<const std::byte> four) {
    return std::all_of(four.begin(), four.end(), [](std::byte one) { return sample(one) < 0x80; });
}

// Four bytes that may not have arrived (a tag truncated in its header): then zero, and the cursor
// they were taken from reports the damage.
[[nodiscard]] std::uint32_t unsafe(std::span<const std::byte> four) {
    if (four.size() < 4) return 0;

    return (sample(four[0]) << 21) | (sample(four[1]) << 14) | (sample(four[2]) << 7) | sample(four[3]);
}

// Four bytes as an ordinary big-endian number (2.3 sizes, and 2.4 sizes that are not synchsafe);
// zero when fewer than four arrived.
[[nodiscard]] std::uint32_t plain(std::span<const std::byte> four) {
    if (four.size() < 4) return 0;

    return (sample(four[0]) << 24) | (sample(four[1]) << 16) | (sample(four[2]) << 8) | sample(four[3]);
}

// Undoing unsynchronization: every FF 00 turns back into FF.
[[nodiscard]] Bytes resynced(const Bytes& given) {
    Bytes made;

    made.reserve(given.size());

    for (std::size_t at = 0; at < given.size(); ++at) {
        made.push_back(given[at]);

        if (sample(given[at]) == 0xFF && at + 1 < given.size() && sample(given[at + 1]) == 0) ++at;
    }

    return made;
}

// Whether a character may stand in a frame identifier: an upper-case letter or a digit.
[[nodiscard]] bool frame_char(std::uint32_t one) { return (one >= 'A' && one <= 'Z') || (one >= '0' && one <= '9'); }

// The 2.2 vocabulary in the 2.3 spelling, only for the frames that are parsed; the rest is skipped
// anyway.
constexpr std::array<std::pair<std::string_view, std::string_view>, 37> renamed{{
    {"BUF", "RBUF"}, {"COM", "COMM"}, {"PIC", "APIC"}, {"TAL", "TALB"}, {"TBP", "TBPM"}, {"TCM", "TCOM"},
    {"TCO", "TCON"}, {"TCP", "TCMP"}, {"TCR", "TCOP"}, {"TDA", "TDAT"}, {"TEN", "TENC"}, {"TKE", "TKEY"},
    {"TLA", "TLAN"}, {"TLE", "TLEN"}, {"TOA", "TOPE"}, {"TOR", "TORY"}, {"TOT", "TOAL"}, {"TP1", "TPE1"},
    {"TP2", "TPE2"}, {"TP3", "TPE3"}, {"TP4", "TPE4"}, {"TPA", "TPOS"}, {"TPB", "TPUB"}, {"TRC", "TSRC"},
    {"TRK", "TRCK"}, {"TS2", "TSO2"}, {"TSA", "TSOA"}, {"TSC", "TSOC"}, {"TSP", "TSOP"}, {"TST", "TSOT"},
    {"TT1", "TIT1"}, {"TT2", "TIT2"}, {"TT3", "TIT3"}, {"TXX", "TXXX"}, {"TYE", "TYER"}, {"UFI", "UFID"},
    {"ULT", "USLT"},
}};

// The frame identifier in the 2.3/2.4 spelling. A four-letter identifier stays as it is; a
// three-letter 2.2 one is looked up in `renamed`.
[[nodiscard]] std::string spelled(std::string id) {
    if (id.size() != 3) return id;

    if (id == "WXX") return "WXXX";

    for (const auto& [old, now] : renamed)
        if (id == old) return std::string{now};

    // A 2.2 frame outside the vocabulary keeps its three letters; there is no 2.3 spelling for it.
    return id;
}

// The end of a string: its length (`text`) and its length with the terminator (`taken`).
struct Cut {
    std::size_t text;
    std::size_t taken;
};

// Where the first string in `given` ends in the given encoding: at two aligned zeros for UTF-16
// (encodings 1 and 2), at one zero for Latin-1 and UTF-8. Without a terminator both lengths are the
// whole span.
[[nodiscard]] Cut terminated(std::span<const std::byte> given, std::uint8_t encoding) {
    if (encoding == 1 || encoding == 2) {
        for (std::size_t at = 0; at + 1 < given.size(); at += 2)
            if (sample(given[at]) == 0 && sample(given[at + 1]) == 0) return {at, at + 2};

        return {given.size(), given.size()};
    }

    for (std::size_t at = 0; at < given.size(); ++at)
        if (sample(given[at]) == 0) return {at, at + 1};

    return {given.size(), given.size()};
}

// A string in the frame's encoding. With UTF-16 and a byte order mark (encoding 1) each value may
// have its own mark; a value without one takes the order of the previous one, which is how programs
// write it in practice.
[[nodiscard]] std::string decoded(std::span<const std::byte> given, std::uint8_t encoding, bool& big) {
    switch (encoding) {
        case 0: return latin1(given);
        case 1:
            if (given.size() >= 2 && sample(given[0]) == 0xFE && sample(given[1]) == 0xFF) {
                big = true;

                return utf16(given.subspan(2), true);
            }

            if (given.size() >= 2 && sample(given[0]) == 0xFF && sample(given[1]) == 0xFE) {
                big = false;

                return utf16(given.subspan(2), false);
            }

            return utf16(given, big);
        case 2: return utf16(given, true);
        default: return utf8(given);
    }
}

// All values of a text frame: separated by the terminator, without an empty tail.
[[nodiscard]] std::vector<std::string> values(std::span<const std::byte> given, std::uint8_t encoding) {
    std::vector<std::string> made;
    bool big = false;

    while (!given.empty()) {
        const Cut cut = terminated(given, encoding);

        made.push_back(decoded(given.first(cut.text), encoding, big));

        given = given.subspan(cut.taken);
    }

    while (!made.empty() && made.back().empty()) made.pop_back();

    return made;
}

// A frame to parse: the identifier in the 2.3 spelling, the tag version (2.2 lays out pictures
// differently) and whether unsynchronization has to be undone on the content.
struct Frame {
    std::string id;
    std::uint8_t version = 3;
    bool resync = false;
};

// A picture: only its header (type, role, description) is parsed from the piece; the bytes are read
// when someone asks for them.
void picture(Walk& body, const Frame& frame, Gathered& out) {
    const std::uintmax_t size = body.left();
    const Bytes head = body.take(static_cast<std::size_t>(std::min<std::uintmax_t>(size, 64 * 1024)));

    if (head.empty()) return;

    const std::uint8_t encoding = static_cast<std::uint8_t>(sample(head[0]));
    std::size_t at = 1;
    std::string type;

    if (frame.version == 2) {
        if (head.size() < 5) return out.damaged();

        type = latin1(std::span{head}.subspan(1, 3));
        at = 4;
    } else {
        const Cut cut = terminated(std::span{head}.subspan(1), 0);

        if (cut.taken == head.size() - 1 && cut.text == cut.taken) return out.damaged();

        type = latin1(std::span{head}.subspan(1, cut.text));
        at = 1 + cut.taken;
    }

    // A picture given as a link instead of bytes: there is nothing to hand out.
    if (type == "-->") return;

    if (at >= head.size()) return out.damaged();

    const std::uint32_t kind = sample(head[at++]);
    const Cut said = terminated(std::span{head}.subspan(at), encoding);

    if (said.text == said.taken && at + said.taken == head.size() && head.size() < size) return out.damaged();

    bool big = false;
    std::string described = decoded(std::span{head}.subspan(at, said.text), encoding, big);

    at += said.taken;

    const std::uintmax_t data = size - at;

    meta::Picture one{role_of(kind), image_named(type), std::move(described), static_cast<std::size_t>(data)};

    if (one.type.empty() || one.type == "image/") {
        const std::size_t seen = std::min<std::size_t>(head.size() - at, 16);

        one.type = image_type(std::span{head}.subspan(at, seen));
    }

    if (!out.pictured(std::move(one))) return;

    // The bytes start at the data within the frame: part of them is already in the head, the rest
    // comes straight from the file.
    body.seek(body.end() - data);
    out.took(body.take(static_cast<std::size_t>(data)));
}

// Parses the content of one frame: APIC goes to the picture list; URL frames, UFID, TXXX and WXXX,
// COMM and USLT, and text frames become fields; any other frame is ignored. Content over
// `most_text` is skipped, and while the bytes of a picture are wanted only pictures are looked at.
void frame_read(Walk& body, const Frame& frame, Gathered& out) {
    const std::string& id = frame.id;

    if (id == "APIC") return picture(body, frame, out);

    // When looking for the bytes of a picture, the fields are not needed and are not read at all.
    if (out.wanted) return;

    if (body.left() > most_text) return;

    const Bytes raw = body.take(static_cast<std::size_t>(body.left()));
    const std::span<const std::byte> all{raw};

    if (all.empty()) return;

    // URL frames: just the address, in Latin-1, without an encoding byte.
    if (id[0] == 'W' && id != "WXXX") {
        if (std::string url = latin1(all); !url.empty()) out.field(meta::Scheme::id3v2, id, std::move(url));

        return;
    }

    const std::uint8_t encoding = static_cast<std::uint8_t>(sample(all[0]));
    const std::span<const std::byte> rest = all.subspan(1);

    if (id == "UFID") {
        const Cut owner = terminated(all, 0);

        out.field(meta::Scheme::id3v2, "UFID:" + latin1(all.first(owner.text)), latin1(all.subspan(owner.taken)));

        return;
    }

    if (encoding > 3) return out.damaged();

    if (id == "TXXX" || id == "WXXX") {
        const Cut cut = terminated(rest, encoding);
        bool big = false;
        const std::string key = id + ":" + decoded(rest.first(cut.text), encoding, big);

        if (id == "WXXX") {
            if (std::string url = latin1(rest.subspan(cut.taken)); !url.empty())
                out.field(meta::Scheme::id3v2, key, std::move(url));

            return;
        }

        for (std::string& one : values(rest.subspan(cut.taken), encoding))
            out.field(meta::Scheme::id3v2, key, std::move(one));

        return;
    }

    if (id == "COMM" || id == "USLT") {
        if (rest.size() < 3) return out.damaged();

        const std::span<const std::byte> text = rest.subspan(3);
        const Cut cut = terminated(text, encoding);
        bool big = false;
        const std::string said = decoded(text.first(cut.text), encoding, big);
        std::string body_text = decoded(text.subspan(cut.taken), encoding, big);

        if (!body_text.empty()) out.field(meta::Scheme::id3v2, said.empty() ? id : id + ":" + said, std::move(body_text));

        return;
    }

    if (id[0] == 'T') {
        for (std::string& one : values(rest, encoding)) out.field(meta::Scheme::id3v2, id, std::move(one));
    }
}

// Whether a frame header, padding or the end lies at `at` in the content. It recognizes 2.4 sizes
// written as plain numbers instead of synchsafe ones (old iTunes).
[[nodiscard]] bool framed_at(meta::Reader& from, std::uintmax_t at, std::uintmax_t end) {
    if (at == end) return true;

    if (at > end || end - at < 4) return at <= end;

    const Bytes four = from.read(at, 4);

    if (four.size() < 4) return false;

    if (sample(four[0]) == 0) return true;

    return std::all_of(four.begin(), four.end(), [](std::byte one) { return frame_char(sample(one)); });
}

// The frames of a tag, from the current position to the end of the cursor.
void frames(Walk& body, std::uint8_t version, bool resync_all, Gathered& out) {
    const std::size_t named = version == 2 ? 3 : 4;
    const std::size_t headed = version == 2 ? 6 : 10;

    while (body.left() >= headed && !out.done()) {
        const std::uintmax_t began = body.at();

        if (body.ahead(std::string_view{"\0", 1})) return;

        const std::string raw_id = body.chars(named);

        if (!std::all_of(raw_id.begin(), raw_id.end(), [](char one) { return frame_char(static_cast<unsigned char>(one)); }))
            return out.damaged();

        std::uint32_t size = 0;
        std::uint16_t flags = 0;

        if (version == 2) {
            size = body.be24();
        } else {
            const Bytes four = body.take(4);

            if (version == 3) {
                size = plain(four);
            } else if (!synchsafe(four)) {
                size = plain(four);
            } else {
                size = unsafe(four);

                const std::uint32_t other = plain(four);

                if (other != size && !framed_at(body.reader(), began + headed + size, body.end()) &&
                    framed_at(body.reader(), began + headed + other, body.end()))
                    size = other;
            }

            flags = body.be16();
        }

        if (size > body.left()) out.damaged();

        Walk part = body.part(size);
        Frame frame{spelled(raw_id), version, false};

        if (version == 3) {
            if ((flags & 0x00C0) != 0) continue;

            if ((flags & 0x0020) != 0) part.skip(1);
        } else if (version == 4) {
            if ((flags & 0x000C) != 0) continue;

            if ((flags & 0x0040) != 0) part.skip(1);

            if ((flags & 0x0001) != 0) part.skip(4);

            frame.resync = resync_all || (flags & 0x0002) != 0;
        }

        if (frame.resync) {
            if (part.left() > most_block) continue;

            Held held{resynced(part.take(static_cast<std::size_t>(part.left())))};
            Walk inner{held};

            frame_read(inner, frame, out);

            continue;
        }

        frame_read(part, frame, out);
    }
}

// Whether ten bytes form a valid ID3v2 header: "ID3", version 2 to 4, a revision other than FF and
// a synchsafe size.
[[nodiscard]] bool headed(std::span<const std::byte> head) {
    if (head.size() < 10 || std::memcmp(head.data(), "ID3", 3) != 0) return false;

    const std::uint32_t version = sample(head[3]);

    return version >= 2 && version <= 4 && sample(head[4]) != 0xFF && synchsafe(head.subspan(6, 4));
}

}

// Whether an ID3v2 header starts at the current position.
bool id3v2_at(Walk& walk) {
    if (walk.left() < 10) return false;

    return headed(walk.reader().read(walk.at(), 10));
}

// ID3v2 from `walk.at()`, including several tags one after another; returns the position past the
// last one.
std::uintmax_t id3v2(Walk& walk, Gathered& out) {
    while (id3v2_at(walk) && !out.done()) {
        const Bytes head = walk.take(10);
        const std::uint8_t version = static_cast<std::uint8_t>(sample(head[3]));
        const std::uint8_t flags = static_cast<std::uint8_t>(sample(head[5]));
        const std::uint32_t size = unsafe(std::span{head}.subspan(6, 4));
        const std::uintmax_t ending = walk.at() + size + (version == 4 && (flags & 0x10) != 0 ? 10 : 0);

        if (size > walk.left()) out.damaged();

        Walk body = walk.part(size);

        walk.seek(std::min(ending, walk.end()));

        // 2.2 with the whole tag compressed: the standard does not say how, so there is nothing to
        // read.
        if (version == 2 && (flags & 0x40) != 0) continue;

        // Unsynchronization of the whole tag in 2.2 and 2.3 is undone on the whole tag in memory.
        // In 2.4 it only announces that every frame is unsynchronized, and each frame says so in
        // its own flags as well.
        if (version < 4 && (flags & 0x80) != 0) {
            if (body.left() > most_block) {
                out.damaged();

                continue;
            }

            Held held{resynced(body.take(static_cast<std::size_t>(body.left())))};
            Walk inner{held};

            if (version == 3 && (flags & 0x40) != 0) inner.skip(inner.be32());

            frames(inner, version, false, out);

            continue;
        }

        if (version == 3 && (flags & 0x40) != 0) body.skip(body.be32());

        if (version == 4 && (flags & 0x40) != 0) {
            const Bytes four = body.take(4);

            body.skip(unsafe(four) >= 4 ? unsafe(four) - 4 : 0);
        }

        frames(body, version, version == 4 && (flags & 0x80) != 0, out);
    }

    return walk.at();
}

// --- ID3v1 ----------------------------------------------------------------------------------------

// ID3v1 (and 1.1) in the last 128 bytes before `end`; returns the new end (the start of the tag),
// or `end` when there is no tag. While the bytes of a picture are wanted, only the end is computed.
std::uintmax_t id3v1(meta::Reader& from, std::uintmax_t end, Gathered& out) {
    if (end < 128) return end;

    const Bytes tag = from.read(end - 128, 128);

    if (tag.size() < 128 || std::memcmp(tag.data(), "TAG", 3) != 0) return end;

    if (out.wanted) return end - 128;

    const std::span<const std::byte> all{tag};

    // A fixed-width string: up to a zero, without trailing padding spaces. The code page is unknown
    // by design; Latin-1 is what can be read without guessing.
    const auto text = [&](std::size_t at, std::size_t much) {
        std::string made = latin1(all.subspan(at, much));

        while (!made.empty() && made.back() == ' ') made.pop_back();

        return made;
    };

    const auto put = [&](std::string_view key, std::string value) {
        if (!value.empty()) out.field(meta::Scheme::id3v1, std::string{key}, std::move(value));
    };

    put("title", text(3, 30));
    put("artist", text(33, 30));
    put("album", text(63, 30));
    put("year", text(93, 4));

    // 1.1: a zero in the next-to-last byte of the comment and a nonzero last byte give the track
    // number.
    const bool tracked = sample(all[125]) == 0 && sample(all[126]) != 0;

    put("comment", text(97, tracked ? 28 : 30));

    if (tracked) out.field(meta::Scheme::id3v1, "track", static_cast<std::int64_t>(sample(all[126])));

    if (sample(all[127]) != 0xFF) out.field(meta::Scheme::id3v1, "genre", static_cast<std::int64_t>(sample(all[127])));

    return end - 128;
}

}
