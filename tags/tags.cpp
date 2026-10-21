#include "tags.hpp"

#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include "parsing.hpp"

// Our own parser of embedded metadata, behind the `MetaProvider` seam. This file recognizes the
// container by its magic bytes (never by the file name: the provider does not know it, and a file
// manager looks at other people's disks, where the extension may not match the content) and sets
// the order of the parsers, which is the order in the file: ID3v2 at the start (MP3, sometimes
// FLAC), then the container, and APE and ID3v1 at the end.
//
// Trailing tags are read only for the families in which they occur: MPEG audio, WavPack, Monkey's
// Audio, Musepack. They are not looked for in FLAC, Ogg and MP4: "TAG" in the last 128 bytes of a
// FLAC stream is a coincidence, not a tag.
//
// An unknown file gives an empty description, not a refusal: "I do not know what this is" is an
// answer, not an error. The exception: when an ID3v2 tag stood before the unknown content, its
// fields stay, because the tag was real even though the stream behind it was not recognized.
namespace talcite::adapters::tags {

namespace {

// Whether the head of the file holds the magic bytes at offset `at`.
[[nodiscard]] bool starts(const Bytes& head, std::string_view magic, std::size_t at = 0) {
    return head.size() >= at + magic.size() && std::memcmp(head.data() + at, magic.data(), magic.size()) == 0;
}

// APE and ID3v1 from the end, in file order: first APE, then ID3v1, although they have to be read
// from the back, because only the end of ID3v1 tells where APE ends. Returns the end of the stream
// before the tags.
[[nodiscard]] std::uintmax_t trailing(meta::Reader& from, Gathered& out) {
    meta::Description last;
    Gathered aside{last};

    const std::uintmax_t before = id3v1(from, from.size(), aside);
    const std::uintmax_t made = ape(from, before, out);

    for (meta::Field& one : last.fields) out.into.fields.push_back(std::move(one));

    if (last.damaged) out.damaged();

    return made;
}

// Reads the whole file into `out`: ID3v2 and a leading APE tag first, then the container recognized
// by its magic bytes, which decides whether the trailing tags are read and where the stream ends.
// Describing a file and handing out a picture both go through here. PDF is looked for after every
// other signature and before MPEG audio, which has none: readers allow junk before "%PDF-".
void gathered(meta::Reader& from, Gathered& out, const Seam<UnpackProvider>& unpacking) {
    Walk walk{from};

    const bool tagged = id3v2_at(walk);
    std::uintmax_t audio = id3v2(walk, out);

    if (out.done()) return;

    audio = ape_ahead(walk, out);

    if (out.done()) return;

    const Bytes head = from.read(audio, 12);

    if (starts(head, "fLaC")) {
        Walk stream{from, audio, from.size()};

        return flac(stream, out);
    }

    if (!tagged && starts(head, "OggS")) return ogg(from, out);

    if (!tagged && starts(head, "ftyp", 4)) return mp4(from, out);

    if (!tagged && starts(head, "\x1A\x45\xDF\xA3")) return matroska(from, out);

    if (!tagged && starts(head, "RIFF") && starts(head, "AVI ", 8)) return avi(from, out);

    if (starts(head, "wvpk")) {
        const std::uintmax_t end = trailing(from, out);
        Walk stream{from, audio, end};

        return wavpack(stream, out);
    }

    if (starts(head, "MAC ")) {
        out.into.type = "audio/x-ape";
        out.codec = "ape";
        (void)trailing(from, out);

        return;
    }

    if (starts(head, "MPCK") || starts(head, "MP+")) {
        out.into.type = "audio/x-musepack";
        out.codec = "musepack";
        (void)trailing(from, out);

        return;
    }

    if (!tagged && pdf_ahead(from)) return pdf_document(from, out, unpacking);

    // MPEG audio has no signature, so we look for frames, and only when there are some (or an ID3v2
    // tag stood before the content) do the trailing tags belong to this file. They have to be read
    // earlier, though, because they mark the end of the stream, so they are collected aside and
    // joined only after recognition. The aside picture list starts with the pictures already
    // gathered, so that picture numbers from APE continue after those from ID3v2.
    meta::Description trail;
    Gathered after{trail, out.wanted, out.bytes};

    trail.pictures = out.into.pictures;

    const std::uintmax_t end = trailing(from, after);
    Walk stream{from, audio, end};

    if (!mpeg(stream, out) && !tagged) return;

    for (meta::Field& one : trail.fields) out.into.fields.push_back(std::move(one));

    for (std::size_t at = out.into.pictures.size(); at < trail.pictures.size(); ++at)
        out.into.pictures.push_back(std::move(trail.pictures[at]));

    out.found = out.found || after.found;
    out.refused = out.refused.empty() ? after.refused : out.refused;

    if (trail.damaged) out.damaged();
}

class Adapter final : public MetaProvider {
public:
    // The provider, with the unpacking seam for compressed PDF streams.
    explicit Adapter(Seam<UnpackProvider> unpacking) : unpacking_(std::move(unpacking)) {}

    // The name of this provider, as talcite shows it.
    [[nodiscard]] std::string_view name() const override { return "talcite tags"; }

    // Describes the file. Never refuses: an unknown or damaged file still gives a description,
    // possibly empty or marked `damaged`. A file of one sound (MP3, FLAC, Ogg, WavPack…) has no
    // track list, so its one stream is made from the codec the format names and the properties.
    [[nodiscard]] std::string describe(meta::Reader& from, meta::Description& into) override {
        Gathered out{into};

        gathered(from, out, unpacking_);

        if (into.streams.empty() && !out.codec.empty()) {
            meta::Stream sound;

            sound.kind = meta::Stream::Kind::audio;
            sound.codec = out.codec;
            sound.channels = into.properties.channels;
            sound.rate = into.properties.rate;
            sound.depth = into.properties.depth;
            sound.bitrate = into.properties.bitrate;

            into.streams.push_back(std::move(sound));
        }

        return {};
    }

    // The bytes of picture number `which`, counted as in the description's picture list. Returns
    // the reason for a refusal: a picture over the limit, or no picture with that number.
    [[nodiscard]] std::string picture(meta::Reader& from, std::size_t which, Bytes& into) override {
        meta::Description seen;
        Gathered out{seen, which, &into};

        gathered(from, out, unpacking_);

        if (!out.refused.empty()) return out.refused;

        if (!out.found) return "There is no such picture.";

        return {};
    }

private:
    Seam<UnpackProvider> unpacking_;
};

}

// The provider to bind to talcite's `MetaProvider` seam. The unpacking seam opens compressed PDF
// streams; an unbound one leaves them shut, and a PDF of PDF 1.5 and later then says less.
std::shared_ptr<MetaProvider> provider(Seam<UnpackProvider> unpacking) { return std::make_shared<Adapter>(std::move(unpacking)); }

}
