#include <bit>
#include <chrono>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "parsing.hpp"

// ISO-BMFF: m4a, m4b, mp4, mov. The file is a tree of atoms (size, four-character type, content).
// The fields sit in moov/udta/meta/ilst: each atom there is one field with a four-character key
// ("©nam", "aART", "trkn"), and a program's own field is "----" with a namespace and a name, which
// are joined into a key like "----:com.apple.iTunes:MusicBrainz Album Id". The values are carried
// by one or more "data" atoms with a type: UTF-8 and UTF-16 text, signed and unsigned numbers,
// pictures (JPEG, PNG, BMP).
//
// The number/total pair in "trkn" and "disk" is two numbers in one atom; it is given as the string
// "5/12" in the spelling of ID3 TRCK, so that the caller parses one notation for both formats.
// "gnre" is the ID3v1 genre number plus one; it stays a number, as in the file.
//
// Properties: the duration from mvhd (or from the mdhd of the sound track), channels and sample
// rate from the sample entry, bit depth only for lossless codecs (ALAC, FLAC), since the 16 in an
// AAC entry is a nominal value, not a depth. A video track makes the file a video; without one it
// is audio.
//
// The moov atom often comes after mdat, that is at the end of a file of several hundred megabytes,
// so the content of atoms that do not matter here is skipped instead of read.
namespace talcite::adapters::tags {

namespace {

struct Box {
    std::string type;
    Walk body;
};

// The next atom from the parent's cursor, or none when the parent has ended. Size 1 means a 64-bit
// size right after the type; size 0 means up to the end of the parent. An atom shorter than its own
// header means a broken file.
[[nodiscard]] std::optional<Box> next(Walk& parent, Gathered& out) {
    if (parent.left() < 8) return std::nullopt;

    std::uint64_t size = parent.be32();
    std::string type = parent.chars(4);
    std::uint64_t header = 8;

    if (size == 1) {
        size = parent.be64();
        header = 16;
    } else if (size == 0) {
        size = parent.left() + header;
    }

    if (size < header) {
        out.damaged();
        parent.seek(parent.end());

        return std::nullopt;
    }

    if (size - header > parent.left()) out.damaged();

    return Box{std::move(type), parent.part(size - header)};
}

// The duration from an mvhd or mdhd atom: a 32-bit time scale and a duration that is 32-bit in
// version 0 and 64-bit in version 1. None when the atom is truncated, the scale is zero or the
// duration is the all-ones "unknown" value.
[[nodiscard]] std::optional<std::chrono::milliseconds> lasting(Walk& body) {
    const std::uint8_t version = body.u8();

    body.skip(3);

    std::uint64_t scale = 0;
    std::uint64_t duration = 0;

    if (version == 1) {
        body.skip(16);
        scale = body.be32();
        duration = body.be64();
    } else {
        body.skip(8);
        scale = body.be32();
        duration = body.be32();
    }

    if (body.spoiled() || scale == 0 || duration == ~std::uint64_t{0} || duration == 0xFFFFFFFFull) return std::nullopt;

    return std::chrono::milliseconds{static_cast<std::int64_t>(duration * 1000 / scale)};
}

// The length of an MPEG-4 descriptor: up to four bytes of seven bits each.
[[nodiscard]] std::uint32_t described_size(Walk& body) {
    std::uint32_t made = 0;

    for (int which = 0; which < 4; ++which) {
        const std::uint8_t one = body.u8();

        made = (made << 7) | (one & 0x7Fu);

        if ((one & 0x80u) == 0) break;
    }

    return made;
}

// esds: an ES_Descriptor containing a DecoderConfigDescriptor with the average bitrate.
[[nodiscard]] std::optional<std::uint32_t> average(Walk& body) {
    body.skip(4);

    if (body.u8() != 0x03) return std::nullopt;

    (void)described_size(body);
    body.skip(2);

    const std::uint8_t flags = body.u8();

    if ((flags & 0x80u) != 0) body.skip(2);

    if ((flags & 0x40u) != 0) body.skip(body.u8());

    if ((flags & 0x20u) != 0) body.skip(2);

    if (body.u8() != 0x04) return std::nullopt;

    (void)described_size(body);
    body.skip(1 + 1 + 3 + 4);

    const std::uint32_t made = body.be32();

    if (body.spoiled() || made == 0) return std::nullopt;

    return made;
}

struct Track {
    std::string handler;
    std::optional<std::chrono::milliseconds> duration;
    meta::Properties sound;
};

// An audio sample entry (mp4a, alac, fLaC, Opus…): channels and sample rate in the common part, or
// elsewhere in QuickTime version 2; the codec atoms follow.
void sampled(Box& entry, Track& track, Gathered& out) {
    Walk& body = entry.body;

    body.skip(8);

    const std::uint16_t version = body.be16();

    body.skip(6);

    std::uint32_t channels = body.be16();

    body.skip(6);

    std::uint32_t rate = body.be32() >> 16;

    if (version == 1) {
        body.skip(16);
    } else if (version == 2) {
        body.skip(4);

        const double precise = std::bit_cast<double>(body.be64());

        channels = body.be32();
        body.skip(20);

        rate = precise > 0 && precise < 1e7 ? static_cast<std::uint32_t>(precise) : 0;
    }

    if (rate > 0) track.sound.rate = rate;

    if (channels > 0 && channels < 0x10000) track.sound.channels = static_cast<std::uint16_t>(channels);

    while (std::optional<Box> inner = next(body, out)) {
        if (inner->type == "esds") {
            if (const std::optional<std::uint32_t> made = average(inner->body)) track.sound.bitrate = made;
        } else if (inner->type == "alac") {
            Walk& alac = inner->body;

            alac.skip(4 + 4 + 1);

            const std::uint8_t depth = alac.u8();

            alac.skip(3);

            const std::uint8_t heard = alac.u8();

            alac.skip(2 + 4);

            const std::uint32_t bitrate = alac.be32();
            const std::uint32_t sampled_at = alac.be32();

            if (!alac.spoiled()) {
                if (depth > 0) track.sound.depth = depth;

                if (heard > 0) track.sound.channels = heard;

                if (bitrate > 0) track.sound.bitrate = bitrate;

                if (sampled_at > 0) track.sound.rate = sampled_at;
            }
        } else if (inner->type == "dfLa") {
            // FLAC in MP4: ordinary FLAC blocks after the full atom header, the first one being
            // STREAMINFO.
            Walk& flac = inner->body;

            flac.skip(4 + 4);

            meta::Description seen;
            Gathered aside{seen};

            streaminfo(flac, aside);

            if (seen.properties.depth) track.sound.depth = seen.properties.depth;
        }
    }
}

// Reads a trak atom into `track`, descending through mdia, minf and stbl: the duration from mdhd,
// the handler ("soun", "vide") from hdlr and, for a sound track, the properties of the first sample
// entry in stsd.
void track_read(Walk& body, Track& track, Gathered& out) {
    while (std::optional<Box> box = next(body, out)) {
        if (box->type == "mdia" || box->type == "minf" || box->type == "stbl") {
            track_read(box->body, track, out);
        } else if (box->type == "mdhd") {
            track.duration = lasting(box->body);
        } else if (box->type == "hdlr") {
            box->body.skip(8);
            track.handler = box->body.chars(4);
        } else if (box->type == "stsd" && track.handler == "soun") {
            box->body.skip(8);

            if (std::optional<Box> entry = next(box->body, out)) sampled(*entry, track, out);
        }
    }
}

// A big-endian integer of up to eight bytes from a "data" atom; with `signed_` a shorter value is
// sign-extended.
[[nodiscard]] std::int64_t number(const Bytes& given, bool signed_) {
    std::uint64_t made = 0;

    for (const std::byte one : given) made = (made << 8) | std::to_integer<std::uint64_t>(one);

    if (signed_ && !given.empty() && given.size() < 8 && (std::to_integer<int>(given[0]) & 0x80) != 0)
        made |= ~std::uint64_t{0} << (given.size() * 8);

    return static_cast<std::int64_t>(made);
}

// One ilst field: "data" atoms (and for "----", "mean" and "name" before them).
void item(Box& box, Gathered& out) {
    std::string key = latin1(std::span{reinterpret_cast<const std::byte*>(box.type.data()), box.type.size()});
    std::string mean;
    std::string name;

    while (std::optional<Box> inner = next(box.body, out)) {
        if (out.done()) return;

        Walk& body = inner->body;

        if (inner->type == "mean" || inner->type == "name") {
            body.skip(4);

            std::string& into = inner->type == "mean" ? mean : name;

            into = utf8(body.take(static_cast<std::size_t>(std::min<std::uintmax_t>(body.left(), 1024))));

            continue;
        }

        if (inner->type != "data") continue;

        const std::uint32_t kind = body.be32() & 0x00FFFFFFu;

        body.skip(4);

        const std::uintmax_t size = body.left();

        if (box.type == "covr") {
            const Bytes head = body.reader().read(body.at(), 16);
            std::string type = kind == 13 ? "image/jpeg" : kind == 14 ? "image/png" : kind == 27 ? "image/bmp" : image_type(head);

            if (out.pictured({meta::Role::front, std::move(type), {}, static_cast<std::size_t>(size)}))
                out.took(body.take(static_cast<std::size_t>(size)));

            continue;
        }

        if (out.wanted || size > most_text) continue;

        if (box.type == "----") key = "----:" + mean + ":" + name;

        const Bytes value = body.take(static_cast<std::size_t>(size));

        if ((box.type == "trkn" || box.type == "disk") && value.size() >= 6) {
            const std::uint32_t one = (std::to_integer<std::uint32_t>(value[2]) << 8) | std::to_integer<std::uint32_t>(value[3]);
            const std::uint32_t all = (std::to_integer<std::uint32_t>(value[4]) << 8) | std::to_integer<std::uint32_t>(value[5]);

            out.field(meta::Scheme::itunes, key, all > 0 ? std::to_string(one) + "/" + std::to_string(all) : std::to_string(one));

            continue;
        }

        switch (kind) {
            case 1: out.field(meta::Scheme::itunes, key, utf8(value)); break;
            case 2: out.field(meta::Scheme::itunes, key, utf16(value, true)); break;
            case 0:
            case 21:
            case 22:
                if (!value.empty() && value.size() <= 8 && (kind != 0 || box.type == "gnre"))
                    out.field(meta::Scheme::itunes, key, number(value, kind == 21));

                break;
            default: break;
        }
    }
}

// The fields of an ilst atom, one child atom per field, until the search is done.
void listed(Walk& body, Gathered& out) {
    while (std::optional<Box> box = next(body, out)) {
        item(*box, out);

        if (out.done()) return;
    }
}

// meta is a full atom in MP4 (version and flags before the children) and a plain one in QuickTime.
// A peek tells them apart: when an hdlr atom follows right after the header, there are no four
// version bytes.
void meta_read(Walk& body, Gathered& out) {
    const Bytes head = body.reader().read(body.at(), 8);

    if (!(head.size() == 8 && std::memcmp(head.data() + 4, "hdlr", 4) == 0)) body.skip(4);

    while (std::optional<Box> box = next(body, out)) {
        if (box->type == "ilst") listed(box->body, out);

        if (out.done()) return;
    }
}

}

// Parses an ISO-BMFF file: the brand from ftyp, then the first moov with the duration (mvhd), the
// tracks and the metadata (meta in udta or directly in moov). Sets the type (video with a video
// track, audio/mp4 with a sound track or an "M4" brand), the properties of the first sound track,
// and a bitrate averaged over the file size when the codec gives none. A file without moov is
// marked damaged.
void mp4(meta::Reader& from, Gathered& out) {
    Walk file{from};

    std::string brand;
    bool moov = false;
    bool video = false;
    std::optional<std::chrono::milliseconds> whole;
    std::optional<Track> sound;

    while (std::optional<Box> top = next(file, out)) {
        if (top->type == "ftyp") {
            brand = top->body.chars(4);

            continue;
        }

        if (top->type != "moov") continue;

        moov = true;

        while (std::optional<Box> box = next(top->body, out)) {
            if (box->type == "mvhd") {
                whole = lasting(box->body);
            } else if (box->type == "trak") {
                Track track;

                track_read(box->body, track, out);

                if (track.handler == "vide") video = true;

                if (track.handler == "soun" && !sound) sound = std::move(track);
            } else if (box->type == "udta") {
                while (std::optional<Box> inner = next(box->body, out))
                    if (inner->type == "meta") meta_read(inner->body, out);
            } else if (box->type == "meta") {
                meta_read(box->body, out);
            }

            if (out.done()) return;
        }

        break;
    }

    const bool quick = brand == "qt  ";

    if (video) out.into.type = quick ? "video/quicktime" : "video/mp4";
    else if (sound || brand.starts_with("M4")) out.into.type = "audio/mp4";
    else out.into.type = quick ? "video/quicktime" : "video/mp4";

    if (!moov) return out.damaged();

    meta::Properties& made = out.into.properties;

    // The duration from mvhd is the presentation time (after the edit list, without the AAC priming
    // samples); the track's mdhd counts the media samples including the priming, and is used only
    // when mvhd says nothing.
    if (sound) made = sound->sound;

    made.duration = whole ? whole : sound ? sound->duration : std::nullopt;

    if (!made.bitrate && made.duration && made.duration->count() > 0)
        made.bitrate = static_cast<std::uint32_t>(from.size() * 8 * 1000 / static_cast<std::uint64_t>(made.duration->count()));
}

}
