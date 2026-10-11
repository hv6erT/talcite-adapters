#include <algorithm>
#include <bit>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <optional>
#include <string>

#include "parsing.hpp"

// Matroska and WebM (mkv, mka, webm). The file is a tree of EBML elements: an id of one to four
// bytes that keeps its marker bits (0x1A45DFA3 for the EBML header), a size of one to eight bytes
// without them, and the content. A size of all ones means "unknown": the element lasts to the end
// of its parent, which live recordings write for the Segment and the Clusters.
//
// Read here: the document type from the EBML header (matroska or webm), and from the Segment the
// Info (the duration in units of the timestamp scale, by default a millisecond) and the Tracks
// (whether there is a video track). Both stand before the first Cluster in what mkvmerge and
// ffmpeg write, and the reading stops at the first Cluster: past it come the frames, possibly
// gigabytes of them. The tags of the Tags element are not read.
namespace talcite::adapters::tags {

namespace {

constexpr std::uint32_t ebml_head = 0x1A45DFA3;
constexpr std::uint32_t doc_type = 0x4282;
constexpr std::uint32_t segment = 0x18538067;
constexpr std::uint32_t info = 0x1549A966;
constexpr std::uint32_t timestamp_scale = 0x2AD7B1;
constexpr std::uint32_t duration = 0x4489;
constexpr std::uint32_t tracks = 0x1654AE6B;
constexpr std::uint32_t track_entry = 0xAE;
constexpr std::uint32_t track_type = 0x83;
constexpr std::uint32_t cluster = 0x1F43B675;

// The default timestamp scale: nanoseconds per unit of the duration, so a unit is a millisecond.
constexpr std::uint64_t millisecond = 1'000'000;

// Longer than this is not a running time but garbage: a hundred thousand hours, in milliseconds.
constexpr double longest = 3.6e11;

struct Element {
    std::uint32_t id = 0;
    Walk body;
};

// The id of the next element, with its marker bits, as the specification writes ids. None for a
// first byte that marks no length of one to four bytes, or past the parent.
[[nodiscard]] std::optional<std::uint32_t> identified(Walk& parent) {
    const std::uint8_t first = parent.u8();
    const int length = first >= 0x80 ? 1 : first >= 0x40 ? 2 : first >= 0x20 ? 3 : first >= 0x10 ? 4 : 0;

    std::uint32_t made = first;

    for (int at = 1; at < length; ++at) made = (made << 8) | parent.u8();

    if (length == 0 || parent.spoiled()) return std::nullopt;

    return made;
}

struct Size {
    std::uint64_t value = 0;
    bool unknown = false;
};

// The size of the next element: the leading zeros of the first byte give its length, the marker
// bit is dropped, and all ones that remain mean an unknown size. None for a first byte of zero
// (a length over eight bytes) or past the parent.
[[nodiscard]] std::optional<Size> sized(Walk& parent) {
    const std::uint8_t first = parent.u8();

    if (first == 0) return std::nullopt;

    const int length = std::countl_zero(first) + 1;
    const std::uint8_t marker = static_cast<std::uint8_t>(0x80u >> (length - 1));

    std::uint64_t value = first & (marker - 1u);
    std::uint64_t ones = marker - 1u;

    for (int at = 1; at < length; ++at) {
        value = (value << 8) | parent.u8();
        ones = (ones << 8) | 0xFFu;
    }

    if (parent.spoiled()) return std::nullopt;

    return Size{value, value == ones};
}

// The next element from the parent's cursor, or none when the parent has ended. An element of
// unknown size takes the rest of the parent; one that promises more than the parent holds is
// clipped, and a broken id or size ends the parent: the file is damaged.
[[nodiscard]] std::optional<Element> next(Walk& parent, Gathered& out) {
    if (parent.left() < 2) return std::nullopt;

    const std::optional<std::uint32_t> id = identified(parent);
    const std::optional<Size> size = id ? sized(parent) : std::nullopt;

    if (!size) {
        out.damaged();
        parent.seek(parent.end());

        return std::nullopt;
    }

    if (size->unknown) return Element{*id, parent.part(parent.left())};

    if (size->value > parent.left()) out.damaged();

    return Element{*id, parent.part(size->value)};
}

// An unsigned integer element: up to eight bytes, big-endian. None when it is longer or truncated.
[[nodiscard]] std::optional<std::uint64_t> unsigned_of(Walk& body) {
    if (body.left() > 8 || body.spoiled()) return std::nullopt;

    std::uint64_t made = 0;

    while (body.left() > 0) made = (made << 8) | body.u8();

    if (body.spoiled()) return std::nullopt;

    return made;
}

// A float element: four or eight bytes, IEEE 754 big-endian; an empty one is zero. None for any
// other length.
[[nodiscard]] std::optional<double> float_of(Walk& body) {
    if (body.spoiled()) return std::nullopt;

    double made = 0;

    if (body.left() == 4) made = std::bit_cast<float>(body.be32());
    else if (body.left() == 8) made = std::bit_cast<double>(body.be64());
    else if (body.left() != 0) return std::nullopt;

    if (body.spoiled()) return std::nullopt;

    return made;
}

struct Seen {
    std::optional<double> duration;
    std::uint64_t scale = millisecond;
    bool info = false;
    bool tracks = false;
    bool video = false;
    bool audio = false;
};

// The Info element: the timestamp scale and the duration in its units.
void info_read(Walk& body, Seen& seen, Gathered& out) {
    seen.info = true;

    while (std::optional<Element> one = next(body, out)) {
        if (one->id == timestamp_scale) {
            if (const std::optional<std::uint64_t> scale = unsigned_of(one->body); scale && *scale > 0) seen.scale = *scale;
        } else if (one->id == duration) {
            seen.duration = float_of(one->body);
        }
    }
}

// The Tracks element: whether a track entry is a video (type 1) or an audio track (type 2).
void tracks_read(Walk& body, Seen& seen, Gathered& out) {
    seen.tracks = true;

    while (std::optional<Element> entry = next(body, out)) {
        if (entry->id != track_entry) continue;

        while (std::optional<Element> one = next(entry->body, out)) {
            if (one->id != track_type) continue;

            const std::optional<std::uint64_t> kind = unsigned_of(one->body);

            if (kind == 1u) seen.video = true;
            if (kind == 2u) seen.audio = true;
        }
    }
}

}

// Parses a Matroska or WebM file: the document type from the EBML header, then the Info and the
// Tracks of the first Segment, up to its first Cluster. Sets the type (video with a video track or
// without tracks, audio with sound tracks only) and the duration. A file without a Segment, or
// whose header is not EBML, is marked damaged.
void matroska(meta::Reader& from, Gathered& out) {
    Walk file{from};

    const std::optional<Element> head = next(file, out);

    if (!head || head->id != ebml_head) return out.damaged();

    std::string document = "matroska";

    for (Walk header = head->body; std::optional<Element> one = next(header, out);)
        if (one->id == doc_type) document = one->body.chars(static_cast<std::size_t>(std::min<std::uintmax_t>(one->body.left(), 16)));

    const bool web = document == "webm";

    Seen seen;
    bool found = false;

    while (std::optional<Element> top = next(file, out)) {
        if (top->id != segment) continue;

        found = true;

        while (std::optional<Element> child = next(top->body, out)) {
            if (child->id == cluster) break;

            if (child->id == info) info_read(child->body, seen, out);
            else if (child->id == tracks) tracks_read(child->body, seen, out);

            if (seen.info && seen.tracks) break;
        }

        break;
    }

    const bool sound = seen.audio && !seen.video;

    out.into.type = web ? (sound ? "audio/webm" : "video/webm") : (sound ? "audio/x-matroska" : "video/x-matroska");

    if (!found) return out.damaged();

    if (!seen.duration) return;

    const double lasting = *seen.duration * static_cast<double>(seen.scale) / 1e6;

    if (std::isfinite(lasting) && lasting > 0 && lasting < longest)
        out.into.properties.duration = std::chrono::milliseconds{static_cast<std::int64_t>(std::llround(lasting))};
}

}
