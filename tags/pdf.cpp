#include "pdf.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "talcite/seam.hpp"
#include "talcite/unpack.hpp"

#include "parsing.hpp"

// The structure of a PDF file (ISO 32000-2, 7.5 and 7.7), read for the description of a document:
// the version, the pages and their sizes, which pages carry text, the fonts and whether they are
// embedded, links, bookmarks, a form, the protection and the fields of the document information
// dictionary. Nothing is rendered: content streams are never interpreted, fonts and images never
// decoded, scripts never looked at. That is where the dangerous parts of PDF readers are, and
// none of it is needed to say what a document is.
//
// The way through the file: the header gives the version and where the file starts (writers put
// junk before it, and then offsets may count from the header); "startxref" at the end gives the
// newest cross-reference section, a table or a stream (PDF 1.5), and each section points to the
// one before it (`/Prev`), so that an incrementally updated file is read newest first and older
// entries never cover newer ones. A hybrid file has a table for old readers and a stream for new
// ones (`/XRefStm`); the stream's entries come first, because the table marks the objects in
// object streams as free. Objects live either at an offset or inside an object stream, which is
// one compressed stream holding many objects.
//
// A damaged file is read as far as it goes, and the description says it is `damaged`: when the
// cross-reference is missing or lies, the whole file is scanned for "N G obj" and "trailer"
// (`rebuild`), the way every reader repairs files, and the object streams found are indexed too.
//
// Limits, because the file is foreign: one object's text at most `most_block`, a decoded stream at
// most `most_packet`, `most_resolved` objects per file, `most_sections` cross-reference sections,
// a page tree `tree_depth` deep, and a scan of damaged files only up to `most_scanned`. Every
// reference is followed with a guard against cycles. DEFLATE goes through the unpacking seam
// (miniz in twa) in pieces of `piece` bytes, so a small stream that unpacks to gigabytes stops at
// the limit, after at most one piece's worth of output past it.
//
// Encrypted files (step one): strings and streams are encrypted, so the information dictionary and
// object streams cannot be read, but the structure outside them can: the pages of a file without
// object streams, and the permissions, which stand in the clear (`Protection`).
namespace talcite::adapters::tags {

namespace {

using pdf::Array;
using pdf::Dict;
using pdf::Entry;
using pdf::Name;
using pdf::Null;
using pdf::Object;
using pdf::Ref;
using pdf::Stream;
using pdf::Syntax;

// The first read for one object; a larger one follows when the object goes on past it.
constexpr std::size_t first_window = 4096;

// How many objects one file may make us read.
constexpr std::size_t most_resolved = std::size_t{1} << 18;

// How many cross-reference sections we follow through `/Prev`.
constexpr std::size_t most_sections = 512;

// The highest object number we accept; a file of more objects than this is not a document.
constexpr std::uint64_t most_numbers = std::uint64_t{1} << 24;

// How much of a damaged file the scan reads.
constexpr std::uintmax_t most_scanned = std::uintmax_t{1} << 30;

// How many pages we count, how many page sizes we tell apart, how deep the page tree may go.
constexpr std::uint32_t most_pages = std::uint32_t{1} << 20;
constexpr std::size_t most_sheets = 64;
constexpr std::size_t tree_depth = 256;

// How many annotations of one page we look at, how many object streams a scan indexes.
constexpr std::size_t most_annotations = std::size_t{1} << 14;
constexpr std::size_t most_packs = 10000;

// How deep forms inside forms are followed when looking for fonts.
constexpr std::size_t form_depth = 4;

// How many bytes go to the inflater at once.
constexpr std::size_t piece = 1024;

// Where the header may stand and how far from the end "startxref" is looked for.
constexpr std::size_t head_room = 1024;
constexpr std::size_t tail_room = 4096;

// The chunk of a scan and how much of it is read again with the next one, so that a word across
// the border is seen whole.
constexpr std::size_t scan_chunk = std::size_t{1} << 20;
constexpr std::size_t scan_overlap = 64;

// How many filters one stream may chain, and how long a row of a predictor may be.
constexpr std::size_t most_filters = 8;
constexpr std::size_t most_row = std::size_t{1} << 20;

// Where an object lives: nowhere (free), at an offset of the file, or inside an object stream as
// its `index`-th object.
struct Place {
    enum class Kind : std::uint8_t { free, direct, packed };

    Kind kind = Kind::free;
    std::uintmax_t at = 0;
    std::uint32_t index = 0;
};

// A decoded object stream: its bytes, the object numbers with their offsets, counted from `first`.
struct Packed {
    Bytes data;
    std::vector<std::pair<std::uint32_t, std::size_t>> table;
    std::size_t first = 0;
};

// One cross-reference section: its trailer and its entries in file order.
struct Section {
    Dict trailer;
    std::vector<std::pair<std::uint32_t, Place>> entries;
};

// What the scan of a damaged file notes besides the places: where trailers start, which objects
// look like cross-reference or object streams, and which like the catalog.
struct Scan {
    std::set<std::uintmax_t> trailers;
    std::set<std::uint32_t> packs;
    std::set<std::uint32_t> catalogs;
};

// A rectangle as the four numbers PDF writes, lower left and upper right.
using Box = std::array<double, 4>;

// What a page takes from the nodes above it in the tree (ISO 32000-2, 7.7.3.4).
struct Inherited {
    const Object* resources = nullptr;
    Box media{0, 0, 612, 792};
    std::optional<Box> crop;
    std::int64_t rotate = 0;
};

// A view of bytes as a span.
[[nodiscard]] std::span<const std::byte> spanned(const Bytes& bytes) { return {bytes.data(), bytes.size()}; }

// Where the text occurs in the bytes from `from` on, or nothing.
[[nodiscard]] std::optional<std::size_t> found(const Bytes& bytes, std::string_view text, std::size_t from = 0) {
    if (bytes.size() < text.size()) return std::nullopt;

    for (std::size_t at = from; at + text.size() <= bytes.size(); ++at)
        if (std::memcmp(bytes.data() + at, text.data(), text.size()) == 0) return at;

    return std::nullopt;
}

// The byte at `at` as a number, or -1 outside the bytes.
[[nodiscard]] int byte_at(const Bytes& bytes, std::size_t at) {
    return at < bytes.size() ? std::to_integer<int>(bytes[at]) : -1;
}

// Undoes the predictor of a Flate stream (ISO 32000-2, 7.4.4.4): the PNG filters, one per row with
// the filter's number before the row, and TIFF predictor 2 for eight-bit samples. Cross-reference
// streams use PNG Up almost always. Says nothing for a predictor that does not exist or parameters
// out of all proportion (a row over `most_row`); a short last row is kept as far as it goes.
[[nodiscard]] std::optional<Bytes> predicted(Bytes data, const Dict* parms) {
    if (parms == nullptr) return data;

    const auto value = [parms](std::string_view key, std::int64_t fallback) {
        const Object* one = parms->find(key);
        const std::optional<std::int64_t> got = one == nullptr ? std::nullopt : pdf::integer_of(*one);

        return got.value_or(fallback);
    };

    const std::int64_t predictor = value("Predictor", 1);

    if (predictor == 1) return data;

    const std::int64_t colors = value("Colors", 1);
    const std::int64_t bits = value("BitsPerComponent", 8);
    const std::int64_t columns = value("Columns", 1);

    if (colors < 1 || colors > 32 || columns < 1 || columns > (std::int64_t{1} << 20)) return std::nullopt;

    if (bits != 1 && bits != 2 && bits != 4 && bits != 8 && bits != 16) return std::nullopt;

    const auto step = static_cast<std::size_t>(std::max<std::int64_t>(1, colors * bits / 8));
    const auto row = static_cast<std::size_t>((colors * bits * columns + 7) / 8);

    if (row > most_row) return std::nullopt;

    if (predictor == 2) {
        if (bits != 8) return std::nullopt;

        for (std::size_t start = 0; start < data.size(); start += row)
            for (std::size_t at = start + step; at < std::min(start + row, data.size()); ++at)
                data[at] = static_cast<std::byte>(std::to_integer<int>(data[at]) + std::to_integer<int>(data[at - step]));

        return data;
    }

    if (predictor < 10 || predictor > 15) return std::nullopt;

    Bytes made;
    std::vector<int> prior(row, 0);
    std::vector<int> current(row, 0);

    made.reserve(data.size());

    for (std::size_t at = 0; at < data.size(); at += row + 1) {
        const int filter = std::to_integer<int>(data[at]);
        const std::size_t much = std::min(row, data.size() - at - 1);

        for (std::size_t one = 0; one < row; ++one) {
            const int raw = one < much ? std::to_integer<int>(data[at + 1 + one]) : 0;
            const int left = one >= step ? current[one - step] : 0;
            const int up = prior[one];
            const int corner = one >= step ? prior[one - step] : 0;

            int guess = 0;

            switch (filter) {
                case 0: break;
                case 1: guess = left; break;
                case 2: guess = up; break;
                case 3: guess = (left + up) / 2; break;
                case 4: {
                    const int all = left + up - corner;
                    const int to_left = std::abs(all - left);
                    const int to_up = std::abs(all - up);
                    const int to_corner = std::abs(all - corner);

                    guess = to_left <= to_up && to_left <= to_corner ? left : to_up <= to_corner ? up : corner;

                    break;
                }
                default: return std::nullopt;
            }

            current[one] = (raw + guess) & 0xFF;
        }

        for (std::size_t one = 0; one < much; ++one) made.push_back(static_cast<std::byte>(current[one]));

        std::swap(prior, current);
    }

    return made;
}

// A rectangle from an array of four numbers, its corners put in order; nothing for anything else.
[[nodiscard]] std::optional<Box> box_of(const Array* numbers) {
    if (numbers == nullptr || numbers->size() != 4) return std::nullopt;

    Box made{};

    for (std::size_t at = 0; at < 4; ++at) {
        const std::optional<double> one = pdf::number_of((*numbers)[at]);

        if (!one || !std::isfinite(*one)) return std::nullopt;

        made[at] = *one;
    }

    return Box{std::min(made[0], made[2]), std::min(made[1], made[3]), std::max(made[0], made[2]), std::max(made[1], made[3])};
}

// A name's bytes as UTF-8: names are bytes, almost always ASCII, and a broken sequence becomes the
// replacement character instead of passing on.
[[nodiscard]] std::string cleaned(std::string_view name) {
    return utf8(std::span<const std::byte>{reinterpret_cast<const std::byte*>(name.data()), name.size()});
}

// Whether the character can be part of a keyword or a number (neither white space nor a delimiter).
[[nodiscard]] bool regular(int one) { return one >= 0 && !pdf::spacing(one) && !pdf::delimiting(one); }

// Whether the character is a decimal digit.
[[nodiscard]] bool digit(int one) { return one >= '0' && one <= '9'; }

// The reader of one file. It lives for one description and holds what was learned on the way: the
// places of objects, the objects already read, the decoded object streams.
class File {
public:
    // A reader of the file, with the unpacking seam for compressed streams.
    File(meta::Reader& from, Gathered& out, const Seam<UnpackProvider>& unpacking) : from_(from), out_(out), unpacking_(unpacking) {}

    // Reads the file into the description.
    void read();

private:
    void headed();

    [[nodiscard]] std::optional<std::uintmax_t> started();

    [[nodiscard]] bool chained(std::uintmax_t first);

    [[nodiscard]] std::optional<Section> section(std::uintmax_t at);

    [[nodiscard]] std::optional<Section> tabled(std::uintmax_t at);

    [[nodiscard]] std::optional<Section> streamed(std::uintmax_t at);

    void placed(const std::vector<std::pair<std::uint32_t, Place>>& entries);

    void merged(const Dict& older);

    void rebuild();

    void scanned(const Bytes& text, std::uintmax_t at, Scan& into);

    [[nodiscard]] std::optional<Object> indirect(std::uintmax_t at, std::optional<std::uint32_t> number);

    [[nodiscard]] std::optional<Object> loaded(std::uint32_t number, bool& missing);

    [[nodiscard]] const Object& numbered(std::uint32_t number);

    [[nodiscard]] const Object& resolved(const Object& one);

    [[nodiscard]] const Object& resolved(const Object* one);

    [[nodiscard]] const Packed* unpacked(std::uint32_t number);

    [[nodiscard]] std::optional<Bytes> data_of(const Stream& one);

    [[nodiscard]] std::optional<Bytes> ended(std::uintmax_t at);

    [[nodiscard]] std::optional<Bytes> decoded(const Stream& one);

    [[nodiscard]] std::optional<Bytes> inflated(const Bytes& packed);

    // Whether the file is encrypted: its trailer names an encryption dictionary.
    [[nodiscard]] bool sealed() const { return trailer_.find("Encrypt") != nullptr; }

    void protection();

    void paged(const Object& root);

    void page(const Dict& leaf, const Inherited& from);

    void sheet(double width, double height);

    [[nodiscard]] bool lettered(const Object* resources, std::size_t depth);

    [[nodiscard]] bool formed(const Object& value, std::size_t depth);

    void font(const Object& value);

    [[nodiscard]] bool embedded(const Dict* font);

    void bookmarked(const Dict& catalog);

    void informed();

    meta::Reader& from_;
    Gathered& out_;
    const Seam<UnpackProvider>& unpacking_;
    meta::Document document_;
    std::uintmax_t shift_ = 0;
    std::string version_;
    Dict trailer_;
    std::map<std::uint32_t, Place> places_;
    std::map<std::uint32_t, Object> cache_;
    std::map<std::uint32_t, std::optional<Packed>> packed_;
    std::set<std::uint32_t> resolving_;
    std::map<std::uint32_t, bool> letters_;
    std::set<std::uint32_t> fonts_;
    std::set<const Object*> loose_fonts_;
    std::size_t spent_ = 0;
    bool rebuilt_ = false;
    bool settled_ = false;
    const Object none_{Null{}};
};

// The header: where "%PDF-" stands among the first bytes, which is where the file starts, and the
// version after it.
void File::headed() {
    const Bytes head = from_.read(0, head_room);
    const std::optional<std::size_t> at = found(head, "%PDF-");

    if (!at) return;

    shift_ = *at;

    const std::size_t from = *at + 5;

    if (digit(byte_at(head, from)) && byte_at(head, from + 1) == '.' && digit(byte_at(head, from + 2)))
        version_ = {static_cast<char>(byte_at(head, from)), '.', static_cast<char>(byte_at(head, from + 2))};
}

// The offset after the last "startxref" near the end of the file, or nothing when there is none or
// it points past the file.
std::optional<std::uintmax_t> File::started() {
    const std::uintmax_t size = from_.size();
    const auto much = static_cast<std::size_t>(std::min<std::uintmax_t>(size, tail_room));
    const Bytes tail = from_.read(size - much, much);

    std::optional<std::size_t> last;

    for (std::optional<std::size_t> at = found(tail, "startxref"); at; at = found(tail, "startxref", *at + 1)) last = at;

    if (!last) return std::nullopt;

    Syntax syntax{spanned(tail), *last + 9};

    const std::optional<std::int64_t> offset = syntax.integer();

    if (!offset || *offset < 0 || static_cast<std::uintmax_t>(*offset) >= size) return std::nullopt;

    return static_cast<std::uintmax_t>(*offset);
}

// Follows the cross-reference sections from the newest one through `/Prev`, newest entries first,
// and says whether a trailer with a catalog came of it. A section that cannot be read after the
// first ends the chain and marks the file damaged; a loop in the chain ends it quietly.
bool File::chained(std::uintmax_t first) {
    std::set<std::uintmax_t> seen;
    std::optional<std::uintmax_t> next = first;
    std::size_t sections = 0;
    bool any = false;

    while (next && sections++ < most_sections) {
        const std::uintmax_t at = *next;

        next.reset();

        if (!seen.insert(at).second) break;

        std::optional<Section> got = section(at);

        if (!got && shift_ > 0) got = section(at + shift_);

        if (!got) {
            if (any) out_.damaged();

            break;
        }

        if (const Object* hybrid = got->trailer.find("XRefStm")) {
            const std::optional<std::int64_t> where = pdf::integer_of(*hybrid);

            if (where && *where >= 0) {
                if (std::optional<Section> stream = streamed(static_cast<std::uintmax_t>(*where))) placed(stream->entries);
            }
        }

        placed(got->entries);
        merged(got->trailer);

        any = true;

        if (const Object* prev = got->trailer.find("Prev")) {
            const std::optional<std::int64_t> where = pdf::integer_of(*prev);

            if (where && *where >= 0) next = static_cast<std::uintmax_t>(*where);
        }
    }

    return any && trailer_.find("Root") != nullptr;
}

// The cross-reference section at the offset: a table, or else a stream.
std::optional<Section> File::section(std::uintmax_t at) {
    if (std::optional<Section> table = tabled(at)) return table;

    return streamed(at);
}

// A cross-reference table (ISO 32000-2, 7.5.4) with its trailer. Entries are read as words, not as
// the twenty bytes the standard fixes, because writers end the lines in every way. An entry in use
// at offset zero is a lie and is left out.
std::optional<Section> File::tabled(std::uintmax_t at) {
    const std::uintmax_t size = from_.size();

    if (at >= size) return std::nullopt;

    for (std::size_t window = 64 * 1024;; window *= 4) {
        const auto much = static_cast<std::size_t>(std::min<std::uintmax_t>(window, size - at));
        const Bytes text = from_.read(at, much);
        const bool whole = text.size() < much || at + text.size() >= size || window >= most_packet;

        Syntax syntax{spanned(text)};

        if (!syntax.keyword("xref")) return std::nullopt;

        Section made;
        bool broken = false;

        for (;;) {
            if (syntax.keyword("trailer")) {
                std::optional<Object> trailer = syntax.object();

                if (trailer && std::holds_alternative<Dict>(trailer->value)) {
                    made.trailer = std::get<Dict>(std::move(trailer->value));

                    return made;
                }

                broken = true;

                break;
            }

            const std::optional<std::int64_t> start = syntax.integer();
            const std::optional<std::int64_t> count = start ? syntax.integer() : std::nullopt;

            if (!count || *start < 0 || *count < 0 || static_cast<std::uint64_t>(*start) + static_cast<std::uint64_t>(*count) > most_numbers) {
                broken = true;

                break;
            }

            for (std::int64_t one = 0; one < *count && !broken; ++one) {
                const std::optional<std::int64_t> offset = syntax.integer();
                const std::optional<std::int64_t> generation = offset ? syntax.integer() : std::nullopt;

                if (!generation) {
                    broken = true;

                    break;
                }

                const auto number = static_cast<std::uint32_t>(*start + one);

                if (syntax.keyword("n")) {
                    if (*offset > 0) made.entries.emplace_back(number, Place{Place::Kind::direct, static_cast<std::uintmax_t>(*offset), 0});
                } else if (syntax.keyword("f")) {
                    made.entries.emplace_back(number, Place{});
                } else {
                    broken = true;
                }
            }

            if (broken) break;
        }

        if (!syntax.cut() || whole) return std::nullopt;
    }
}

// A cross-reference stream (ISO 32000-2, 7.5.8): three fields per entry as wide as `/W` says, for
// the object numbers `/Index` gives (by default all of them from zero); type 0 is free, 1 at an
// offset, 2 inside an object stream. The stream's dictionary is the trailer. These streams are
// never encrypted. Data shorter than the entries promise ends them and marks the file damaged.
std::optional<Section> File::streamed(std::uintmax_t at) {
    std::optional<Object> made = indirect(at, std::nullopt);

    if (!made) return std::nullopt;

    const Stream* stream = pdf::stream_of(*made);

    if (stream == nullptr || !pdf::named(stream->dict.find("Type"), "XRef")) return std::nullopt;

    const Object* widths = stream->dict.find("W");
    const Array* list = widths == nullptr ? nullptr : pdf::array_of(*widths);

    if (list == nullptr || list->size() != 3) return std::nullopt;

    std::array<std::size_t, 3> wide{};

    for (std::size_t one = 0; one < 3; ++one) {
        const std::optional<std::int64_t> width = pdf::integer_of((*list)[one]);

        if (!width || *width < 0 || *width > 8) return std::nullopt;

        wide[one] = static_cast<std::size_t>(*width);
    }

    const std::size_t entry = wide[0] + wide[1] + wide[2];

    if (entry == 0) return std::nullopt;

    std::vector<std::pair<std::int64_t, std::int64_t>> ranges;

    if (const Object* index = stream->dict.find("Index")) {
        const Array* pairs = pdf::array_of(*index);

        if (pairs == nullptr) return std::nullopt;

        for (std::size_t one = 0; one + 1 < pairs->size(); one += 2) {
            const std::optional<std::int64_t> start = pdf::integer_of((*pairs)[one]);
            const std::optional<std::int64_t> count = pdf::integer_of((*pairs)[one + 1]);

            if (!start || !count) return std::nullopt;

            ranges.emplace_back(*start, *count);
        }
    } else {
        const Object* size = stream->dict.find("Size");
        const std::optional<std::int64_t> count = size == nullptr ? std::nullopt : pdf::integer_of(*size);

        if (!count) return std::nullopt;

        ranges.emplace_back(0, *count);
    }

    const std::optional<Bytes> data = decoded(*stream);

    if (!data) return std::nullopt;

    Section section;
    std::size_t read = 0;

    const auto field = [&data, &read](std::size_t width) {
        std::uint64_t value = 0;

        for (std::size_t one = 0; one < width; ++one) value = (value << 8) | std::to_integer<std::uint64_t>((*data)[read++]);

        return value;
    };

    for (const auto& [start, count] : ranges) {
        if (start < 0 || count < 0 || static_cast<std::uint64_t>(start) + static_cast<std::uint64_t>(count) > most_numbers) {
            out_.damaged();

            break;
        }

        bool short_of = false;

        for (std::int64_t one = 0; one < count; ++one) {
            if (read + entry > data->size()) {
                short_of = true;

                break;
            }

            const std::uint64_t type = wide[0] == 0 ? 1 : field(wide[0]);
            const std::uint64_t second = field(wide[1]);
            const std::uint64_t third = field(wide[2]);
            const auto number = static_cast<std::uint32_t>(start + one);

            if (type == 0) section.entries.emplace_back(number, Place{});
            else if (type == 1 && second > 0) section.entries.emplace_back(number, Place{Place::Kind::direct, second, 0});
            else if (type == 2 && second < most_numbers && third <= 0xFFFFFFFF)
                section.entries.emplace_back(number, Place{Place::Kind::packed, second, static_cast<std::uint32_t>(third)});
        }

        if (short_of) {
            out_.damaged();

            break;
        }
    }

    section.trailer = stream->dict;

    return section;
}

// Takes the entries of a section for every object not yet placed: sections come newest first, so
// what is already there is newer.
void File::placed(const std::vector<std::pair<std::uint32_t, Place>>& entries) {
    for (const auto& [number, place] : entries) places_.try_emplace(number, place);
}

// Takes the keys of an older trailer that the newer ones did not have.
void File::merged(const Dict& older) {
    for (const Entry& one : older.entries)
        if (trailer_.find(one.key) == nullptr) trailer_.entries.push_back(one);
}

// Scans the whole file for objects and trailers, the way readers repair a file whose
// cross-reference is missing or lies: every "N G obj" places object N there (a later one wins,
// because an update is appended), every "trailer" gives a dictionary (newer ones win), and so does
// every cross-reference stream. Object streams found on the way are indexed for the objects not
// found directly. Without a catalog in any trailer, the last object that is one becomes the root:
// among those whose dictionary starts with "/Catalog" in sight, then among the packed ones, which
// are in memory already.
// Runs at most once per file, only before the walk begins, and marks it damaged. Object streams
// that could not be read before are tried again, since their places were the ones that lied.
void File::rebuild() {
    if (rebuilt_) return;

    rebuilt_ = true;
    out_.damaged();

    const std::uintmax_t size = from_.size();

    if (size > most_scanned) return;

    places_.clear();

    std::erase_if(packed_, [](const auto& one) { return !one.second.has_value(); });

    Scan scan;

    for (std::uintmax_t at = 0; at < size; at += scan_chunk - scan_overlap) {
        const Bytes text = from_.read(at, scan_chunk);

        scanned(text, at, scan);

        if (text.size() < scan_chunk) break;
    }

    Dict before = std::move(trailer_);

    trailer_ = {};

    for (auto at = scan.trailers.rbegin(); at != scan.trailers.rend(); ++at) {
        const Bytes text = from_.read(*at, 64 * 1024);

        Syntax syntax{spanned(text)};

        std::optional<Object> one = syntax.object();

        if (one && std::holds_alternative<Dict>(one->value)) merged(std::get<Dict>(one->value));
    }

    for (auto at = places_.rbegin(); at != places_.rend(); ++at) {
        if (!scan.packs.contains(at->first)) continue;

        const std::optional<Object> one = indirect(at->second.at, at->first);
        const Stream* stream = one ? pdf::stream_of(*one) : nullptr;

        if (stream != nullptr && pdf::named(stream->dict.find("Type"), "XRef")) merged(stream->dict);
    }

    merged(before);

    std::size_t indexed = 0;

    for (const std::uint32_t number : scan.packs) {
        if (indexed++ >= most_packs) break;

        const Packed* pack = unpacked(number);

        if (pack == nullptr) continue;

        for (std::size_t one = 0; one < pack->table.size(); ++one) {
            const std::uint32_t inside = pack->table[one].first;

            places_.try_emplace(inside, Place{Place::Kind::packed, number, static_cast<std::uint32_t>(one)});
        }
    }

    const Object* root = trailer_.find("Root");

    if (root != nullptr && pdf::dict_of(resolved(*root)) != nullptr) return;

    std::optional<std::uint32_t> catalog;

    const auto catalogued = [this](std::uint32_t number) {
        const Dict* dict = pdf::dict_of(numbered(number));

        return dict != nullptr && pdf::named(dict->find("Type"), "Catalog");
    };

    for (auto at = scan.catalogs.rbegin(); !catalog && at != scan.catalogs.rend(); ++at)
        if (catalogued(*at)) catalog = *at;

    for (auto at = places_.rbegin(); !catalog && at != places_.rend() && spent_ < most_resolved; ++at)
        if (at->second.kind == Place::Kind::packed && catalogued(at->first)) catalog = at->first;

    if (!catalog) return;

    std::erase_if(trailer_.entries, [](const Entry& one) { return one.key == "Root"; });

    trailer_.entries.push_back(Entry{"Root", Object{Ref{*catalog, 0}}});
}

// Looks through one chunk of the scan: "N G obj" places object N, with a look at the start of its
// dictionary for a cross-reference stream, an object stream or the catalog; "trailer" notes where a
// trailer dictionary starts. Words in the first `scan_overlap` bytes of a chunk after the first
// belong to the chunk before, which saw them whole; here a number could be cut at the start.
void File::scanned(const Bytes& text, std::uintmax_t at, Scan& into) {
    const std::size_t from = at == 0 ? 0 : scan_overlap;

    for (std::optional<std::size_t> word = found(text, "trailer", from); word; word = found(text, "trailer", *word + 1))
        if (!regular(byte_at(text, *word + 7)) && (*word == 0 || !regular(byte_at(text, *word - 1)))) into.trailers.insert(at + *word + 7);

    for (std::optional<std::size_t> word = found(text, "obj", from); word; word = found(text, "obj", *word + 1)) {
        if (regular(byte_at(text, *word + 3)) || *word == 0) continue;

        std::size_t back = *word;

        const auto spaces = [&text, &back] {
            std::size_t many = 0;

            while (back > 0 && pdf::spacing(byte_at(text, back - 1))) {
                --back;
                ++many;
            }

            return many;
        };

        const auto digits = [&text, &back] {
            std::size_t many = 0;

            while (back > 0 && digit(byte_at(text, back - 1)) && many < 10) {
                --back;
                ++many;
            }

            return many;
        };

        if (spaces() == 0 || digits() == 0 || spaces() == 0) continue;

        const std::size_t number_end = back;

        if (digits() == 0 || (back > 0 && regular(byte_at(text, back - 1)))) continue;

        std::uint64_t number = 0;

        for (std::size_t one = back; one < number_end; ++one) number = number * 10 + static_cast<std::uint64_t>(byte_at(text, one) - '0');

        if (number >= most_numbers) continue;

        places_[static_cast<std::uint32_t>(number)] = Place{Place::Kind::direct, at + back, 0};

        const Bytes head(text.begin() + static_cast<std::ptrdiff_t>(*word), text.begin() + static_cast<std::ptrdiff_t>(std::min(text.size(), *word + 256)));

        if (found(head, "/XRef") || found(head, "/ObjStm")) into.packs.insert(static_cast<std::uint32_t>(number));

        if (found(head, "/Catalog")) into.catalogs.insert(static_cast<std::uint32_t>(number));
    }
}

// The object at the offset: "N G obj", the object, and for a dictionary followed by "stream" the
// stream, whose data starts after the end of that line. The first read is small; while the object
// goes on past it, a larger one follows, up to `most_block`. With a number given, an object of
// another number is no answer: the offset lies.
std::optional<Object> File::indirect(std::uintmax_t at, std::optional<std::uint32_t> number) {
    const std::uintmax_t size = from_.size();

    if (at >= size) return std::nullopt;

    for (std::size_t window = first_window;; window *= 4) {
        const auto much = static_cast<std::size_t>(std::min<std::uintmax_t>(window, size - at));
        const Bytes text = from_.read(at, much);
        const bool whole = text.size() < much || at + text.size() >= size || window >= most_block;

        Syntax syntax{spanned(text)};

        const std::optional<std::int64_t> said = syntax.integer();
        const std::optional<std::int64_t> generation = said ? syntax.integer() : std::nullopt;

        if (generation && syntax.keyword("obj")) {
            if (number && *said != static_cast<std::int64_t>(*number)) return std::nullopt;

            std::optional<Object> made = syntax.object();

            const bool streaming = made && std::holds_alternative<Dict>(made->value) && syntax.keyword("stream");

            if (!syntax.cut() || whole) {
                if (!made) return std::nullopt;

                if (!streaming) return made;

                (void)syntax.eol();

                return Object{Stream{std::get<Dict>(std::move(made->value)), at + syntax.at()}};
            }
        } else if (!syntax.cut() || whole) {
            return std::nullopt;
        }
    }
}

// The object of the number from where the cross-reference places it. Nothing with `missing` set:
// the number is free or unknown, which makes it the null object, as the standard says; nothing
// without it: the place was there but held no such object.
std::optional<Object> File::loaded(std::uint32_t number, bool& missing) {
    missing = false;

    const auto place = places_.find(number);

    if (place == places_.end() || place->second.kind == Place::Kind::free) {
        missing = true;

        return std::nullopt;
    }

    if (place->second.kind == Place::Kind::direct) {
        std::optional<Object> made = indirect(place->second.at, number);

        if (!made && shift_ > 0) made = indirect(place->second.at + shift_, number);

        return made;
    }

    if (sealed()) {
        missing = true;

        return std::nullopt;
    }

    const Place inside = place->second;
    const Packed* pack = inside.at < most_numbers ? unpacked(static_cast<std::uint32_t>(inside.at)) : nullptr;

    if (pack == nullptr) return std::nullopt;

    std::optional<std::size_t> offset;

    if (inside.index < pack->table.size() && pack->table[inside.index].first == number) offset = pack->table[inside.index].second;

    for (std::size_t one = 0; !offset && one < pack->table.size(); ++one)
        if (pack->table[one].first == number) offset = pack->table[one].second;

    if (!offset || pack->first + *offset >= pack->data.size()) return std::nullopt;

    Syntax syntax{spanned(pack->data), pack->first + *offset};

    return syntax.object();
}

// The object of the number, read once and kept; what is kept is never removed, so a reference to
// it stays good for the whole reading. A number being read already (a reference to itself along
// the way), one that is not there and a file over its budget give the null object, which is not
// kept: after a repair the number may be found. A place that holds no such object sends the file
// to `rebuild` once, while the structure is still being read (`settled` is not yet set: later, the
// trailer that the walk holds parts of must not change), and the object is looked for again.
const Object& File::numbered(std::uint32_t number) {
    if (const auto kept = cache_.find(number); kept != cache_.end()) return kept->second;

    if (resolving_.contains(number) || spent_ >= most_resolved) return none_;

    ++spent_;
    resolving_.insert(number);

    bool missing = false;

    std::optional<Object> made = loaded(number, missing);

    if (!made && !missing && !rebuilt_ && !settled_) {
        rebuild();
        made = loaded(number, missing);
    }

    resolving_.erase(number);

    if (!made) return none_;

    return cache_.emplace(number, std::move(*made)).first->second;
}

// The object a reference points to, and any other object as it is. A chain of references is
// followed a few steps; longer chains do not occur in real files.
const Object& File::resolved(const Object& one) {
    const Object* at = &one;

    for (int step = 0; step < 8; ++step) {
        const std::optional<Ref> ref = pdf::ref_of(*at);

        if (!ref) return *at;

        at = &numbered(ref->number);
    }

    return none_;
}

// `resolved` for an object that may be missing: a missing one is the null object.
const Object& File::resolved(const Object* one) { return one == nullptr ? none_ : resolved(*one); }

// The decoded object stream of the number (ISO 32000-2, 7.5.7), read once and kept: the pairs of
// object number and offset in its first `/First` bytes, then the objects. An object stream lives
// at an offset, never in another object stream. In an encrypted file its data is encrypted, so
// there is none.
const Packed* File::unpacked(std::uint32_t number) {
    if (sealed()) return nullptr;

    if (const auto kept = packed_.find(number); kept != packed_.end()) return kept->second ? &*kept->second : nullptr;

    packed_.emplace(number, std::nullopt);

    const auto place = places_.find(number);

    if (place == places_.end() || place->second.kind != Place::Kind::direct) return nullptr;

    const std::optional<Object> made = indirect(place->second.at, number);
    const Stream* stream = made ? pdf::stream_of(*made) : nullptr;

    if (stream == nullptr || !pdf::named(stream->dict.find("Type"), "ObjStm")) return nullptr;

    const std::optional<std::int64_t> many = pdf::integer_of(resolved(stream->dict.find("N")));
    const std::optional<std::int64_t> first = pdf::integer_of(resolved(stream->dict.find("First")));

    if (!many || !first || *many < 0 || *many > static_cast<std::int64_t>(pdf::most_items) || *first < 0) return nullptr;

    std::optional<Bytes> data = decoded(*stream);

    if (!data || static_cast<std::uint64_t>(*first) > data->size()) return nullptr;

    Packed pack;

    pack.first = static_cast<std::size_t>(*first);

    Syntax syntax{std::span<const std::byte>{data->data(), pack.first}};

    for (std::int64_t one = 0; one < *many; ++one) {
        const std::optional<std::int64_t> inside = syntax.integer();
        const std::optional<std::int64_t> offset = inside ? syntax.integer() : std::nullopt;

        if (!offset || *inside < 0 || static_cast<std::uint64_t>(*inside) >= most_numbers || *offset < 0) {
            out_.damaged();

            break;
        }

        pack.table.emplace_back(static_cast<std::uint32_t>(*inside), static_cast<std::size_t>(*offset));
    }

    pack.data = std::move(*data);

    auto& kept = packed_[number];

    kept = std::move(pack);

    return &*kept;
}

// The raw data of a stream: `/Length` bytes when "endstream" follows them, as it should; otherwise
// (a length missing, wrong, or too large) up to the "endstream" that ends it.
std::optional<Bytes> File::data_of(const Stream& one) {
    const std::uintmax_t size = from_.size();

    if (one.at > size) return std::nullopt;

    const std::optional<std::int64_t> said = pdf::integer_of(resolved(one.dict.find("Length")));

    if (said && *said >= 0 && static_cast<std::uintmax_t>(*said) <= size - one.at && static_cast<std::uint64_t>(*said) <= most_packet) {
        const auto much = static_cast<std::size_t>(*said);

        Bytes made = from_.read(one.at, much);

        const Bytes after = from_.read(one.at + much, 32);

        Syntax syntax{spanned(after)};

        if (made.size() == much && syntax.keyword("endstream")) return made;
    }

    return ended(one.at);
}

// The data from the offset to the next "endstream", without the end of line before it, at most
// `most_packet` bytes; a stream found this way had a wrong length, so the file is damaged.
std::optional<Bytes> File::ended(std::uintmax_t at) {
    constexpr std::string_view mark = "endstream";

    Bytes made;

    while (made.size() < most_packet) {
        const Bytes chunk = from_.read(at + made.size(), 64 * 1024);

        if (chunk.empty()) return std::nullopt;

        const std::size_t before = made.size();

        made.insert(made.end(), chunk.begin(), chunk.end());

        const std::optional<std::size_t> end = found(made, mark, before >= mark.size() ? before - mark.size() : 0);

        if (end) {
            made.resize(*end);

            if (!made.empty() && made.back() == std::byte{'\n'}) made.pop_back();
            if (!made.empty() && made.back() == std::byte{'\r'}) made.pop_back();

            out_.damaged();

            return made;
        }
    }

    return std::nullopt;
}

// The decoded data of a stream through its filters. Only FlateDecode is needed for the streams we
// read (cross-reference and object streams), so any other filter means there is no data for us.
std::optional<Bytes> File::decoded(const Stream& one) {
    std::optional<Bytes> data = data_of(one);

    if (!data) return std::nullopt;

    const Object& filter = resolved(one.dict.find("Filter"));
    const Object& parms = resolved(one.dict.find("DecodeParms"));

    std::vector<std::pair<std::string, const Dict*>> filters;

    if (const Name* name = pdf::name_of(filter)) {
        filters.emplace_back(name->text, pdf::dict_of(parms));
    } else if (const Array* names = pdf::array_of(filter)) {
        const Array* each = pdf::array_of(parms);

        for (std::size_t at = 0; at < names->size(); ++at) {
            const Name* listed = pdf::name_of(resolved((*names)[at]));

            if (listed == nullptr) return std::nullopt;

            const Dict* given = each != nullptr && at < each->size() ? pdf::dict_of(resolved((*each)[at])) : nullptr;

            filters.emplace_back(listed->text, given);
        }
    }

    if (filters.size() > most_filters) return std::nullopt;

    for (const auto& [name, given] : filters) {
        if (name != "FlateDecode" && name != "Fl") return std::nullopt;

        data = inflated(*data);

        if (!data) return std::nullopt;

        data = predicted(std::move(*data), given);

        if (!data) return std::nullopt;
    }

    return data;
}

// The data unpacked from the zlib format through the seam, in pieces, the checksum fed alone at the
// end. Past `most_packet` there is no data at all; a damaged stream gives what came out before the
// damage, and marks the file. Bytes after a whole stream are left alone: some writers count an end
// of line into the length.
std::optional<Bytes> File::inflated(const Bytes& packed) {
    if (!unpacking_.bound()) return std::nullopt;

    const std::unique_ptr<Unpacking> unpacking = unpacking_.provider().started(Packing::zlib);
    const std::size_t body = packed.size() > 4 ? packed.size() - 4 : packed.size();

    Bytes made;

    try {
        for (std::size_t at = 0; at < packed.size() && !unpacking->ended();) {
            const std::size_t end = at < body ? std::min(body, at + piece) : packed.size();
            const Bytes got = unpacking->fed(std::span<const std::byte>{packed.data() + at, end - at});

            made.insert(made.end(), got.begin(), got.end());

            if (made.size() > most_packet) return std::nullopt;

            at = end;
        }
    } catch (const Refused&) {
        if (!unpacking->ended()) {
            out_.damaged();

            if (made.empty()) return std::nullopt;
        }

        return made;
    }

    if (!unpacking->ended()) out_.damaged();

    return made;
}

// The protection of an encrypted file: the permissions, which stand in the clear in `/P` (ISO
// 32000-2, Table 22: bit 3 printing, bit 4 changing, bit 5 copying). The content is not opened yet.
void File::protection() {
    const Object* encrypt = trailer_.find("Encrypt");

    if (encrypt == nullptr) return;

    meta::Protection made;

    if (const Dict* dict = pdf::dict_of(resolved(*encrypt))) {
        if (const std::optional<std::int64_t> said = pdf::integer_of(resolved(dict->find("P")))) {
            const auto bits = static_cast<std::uint32_t>(static_cast<std::uint64_t>(*said) & 0xFFFFFFFFu);

            made.printing = (bits & 4u) != 0;
            made.changing = (bits & 8u) != 0;
            made.copying = (bits & 16u) != 0;
        }
    }

    document_.protection = made;
}

// Walks the page tree from its root, depth first in document order, carrying down what pages
// inherit. A node met twice is a loop and marks the file damaged; a node with neither kids nor a
// type is taken as a page, as readers do.
void File::paged(const Object& root) {
    struct Step {
        const Object* node;
        Inherited from;
        std::size_t depth;
    };

    std::vector<Step> steps{Step{&root, Inherited{}, 0}};
    std::set<std::uint32_t> visited;

    while (!steps.empty() && document_.pages < most_pages) {
        const Step step = steps.back();

        steps.pop_back();

        const Object* node = step.node;

        if (const std::optional<Ref> ref = pdf::ref_of(*node)) {
            if (!visited.insert(ref->number).second) {
                out_.damaged();

                continue;
            }

            node = &numbered(ref->number);
        }

        const pdf::Dict* dict = pdf::dict_of(*node);

        if (dict == nullptr) continue;

        Inherited here = step.from;

        if (const Object* resources = dict->find("Resources")) here.resources = resources;

        if (const std::optional<Box> media = box_of(pdf::array_of(resolved(dict->find("MediaBox"))))) here.media = *media;

        if (const std::optional<Box> crop = box_of(pdf::array_of(resolved(dict->find("CropBox"))))) here.crop = crop;

        if (const std::optional<std::int64_t> rotate = pdf::integer_of(resolved(dict->find("Rotate")))) here.rotate = *rotate;

        const Object* kids = dict->find("Kids");
        const Object* type = dict->find("Type");

        if (pdf::named(type, "Page") || (kids == nullptr && !pdf::named(type, "Pages"))) {
            page(*dict, here);

            continue;
        }

        const Array* list = pdf::array_of(resolved(kids));

        if (list == nullptr) continue;

        if (step.depth >= tree_depth) {
            out_.damaged();

            continue;
        }

        for (auto kid = list->rbegin(); kid != list->rend(); ++kid) steps.push_back(Step{&*kid, here, step.depth + 1});
    }
}

// One page: its size as shown (the crop box within the media box, times the user unit, turned by
// the rotation), whether it carries text, and its links. A size that overflows is no size; the page
// still counts.
void File::page(const Dict& leaf, const Inherited& from) {
    Box shown = from.media;

    if (from.crop) {
        const Box cut{std::max(shown[0], (*from.crop)[0]), std::max(shown[1], (*from.crop)[1]), std::min(shown[2], (*from.crop)[2]),
                      std::min(shown[3], (*from.crop)[3])};

        if (cut[2] > cut[0] && cut[3] > cut[1]) shown = cut;
    }

    double unit = 1;

    if (const std::optional<double> said = pdf::number_of(resolved(leaf.find("UserUnit")))) {
        if (std::isfinite(*said) && *said > 0) unit = *said;
    }

    double width = (shown[2] - shown[0]) * unit;
    double height = (shown[3] - shown[1]) * unit;

    const std::int64_t turned = ((from.rotate % 360) + 360) % 360;

    if (turned == 90 || turned == 270) std::swap(width, height);

    if (std::isfinite(width) && std::isfinite(height)) sheet(width, height);

    ++document_.pages;

    if (lettered(from.resources, 0)) ++document_.with_text;

    if (const Array* annotations = pdf::array_of(resolved(leaf.find("Annots")))) {
        for (std::size_t at = 0; at < std::min(annotations->size(), most_annotations); ++at) {
            const Dict* annotation = pdf::dict_of(resolved((*annotations)[at]));

            if (annotation != nullptr && pdf::named(annotation->find("Subtype"), "Link")) ++document_.links;
        }
    }
}

// Counts a page of the size into its sheet: sizes within a point of each other are one size,
// because writers round differently (595.276 and 595.28 are both A4).
void File::sheet(double width, double height) {
    for (meta::Sheet& one : document_.sheets) {
        if (std::abs(one.width - width) < 1 && std::abs(one.height - height) < 1) {
            ++one.pages;

            return;
        }
    }

    if (document_.sheets.size() < most_sheets) document_.sheets.push_back(meta::Sheet{width, height, 1});
}

// Whether resources name a font, their own or those of the forms they draw, followed `form_depth`
// deep; the fonts found are counted. A page that names a font has text: its content is never
// interpreted, so a font that is named and not used counts too, and a scan with a text layer laid
// over it (OCR) has text, which is the truth. Shared resources are looked at once, and so is every
// form (`formed`); both are kept in `letters_` by object number, which is unique in a file.
bool File::lettered(const Object* resources, std::size_t depth) {
    if (resources == nullptr) return false;

    const std::optional<Ref> ref = pdf::ref_of(*resources);

    if (ref) {
        if (const auto kept = letters_.find(ref->number); kept != letters_.end()) return kept->second;

        letters_.emplace(ref->number, false);
    }

    bool made = false;

    if (const Dict* dict = pdf::dict_of(resolved(*resources))) {
        if (const Dict* fonts = pdf::dict_of(resolved(dict->find("Font")))) {
            for (const Entry& one : fonts->entries) {
                made = true;
                font(one.value);
            }
        }

        if (depth < form_depth) {
            if (const Dict* objects = pdf::dict_of(resolved(dict->find("XObject")))) {
                for (const Entry& one : objects->entries)
                    if (formed(one.value, depth + 1)) made = true;
            }
        }
    }

    if (ref) letters_[ref->number] = made;

    return made;
}

// Whether a form XObject has text, by its resources; any other XObject (an image) has none. A
// form is a stream, so it is always a reference, and the answer is kept by its number: a form that
// draws itself, or forms drawing each other a thousand times over, cost one look each.
bool File::formed(const Object& value, std::size_t depth) {
    const std::optional<Ref> ref = pdf::ref_of(value);

    if (!ref) return false;

    if (const auto kept = letters_.find(ref->number); kept != letters_.end()) return kept->second;

    letters_.emplace(ref->number, false);

    const Stream* form = pdf::stream_of(resolved(value));
    const bool made = form != nullptr && pdf::named(form->dict.find("Subtype"), "Form") && lettered(form->dict.find("Resources"), depth);

    letters_[ref->number] = made;

    return made;
}

// Counts a font once, and whether it is embedded.
void File::font(const Object& value) {
    if (const std::optional<Ref> ref = pdf::ref_of(value)) {
        if (!fonts_.insert(ref->number).second) return;
    } else if (!loose_fonts_.insert(&value).second) {
        return;
    }

    ++document_.fonts;

    if (embedded(pdf::dict_of(resolved(value)))) ++document_.embedded;
}

// Whether a font is embedded: a Type 3 font is drawn by the document itself; a composite font
// (Type 0) is embedded when its descendant is; any other when its descriptor holds a font file.
bool File::embedded(const Dict* font) {
    if (font == nullptr) return false;

    const Object* subtype = font->find("Subtype");

    if (pdf::named(subtype, "Type3")) return true;

    const Dict* real = font;

    if (pdf::named(subtype, "Type0")) {
        const Array* descendants = pdf::array_of(resolved(font->find("DescendantFonts")));

        real = descendants == nullptr || descendants->empty() ? nullptr : pdf::dict_of(resolved(descendants->front()));
    }

    if (real == nullptr) return false;

    const Dict* descriptor = pdf::dict_of(resolved(real->find("FontDescriptor")));

    return descriptor != nullptr &&
           (descriptor->find("FontFile") != nullptr || descriptor->find("FontFile2") != nullptr || descriptor->find("FontFile3") != nullptr);
}

// Counts the bookmarks (the outline items, ISO 32000-2, 12.3.3) by walking them, children and
// siblings, because `/Count` says how many are open, not how many there are. An item met twice is a
// loop and marks the file damaged.
void File::bookmarked(const Dict& catalog) {
    const Dict* outlines = pdf::dict_of(resolved(catalog.find("Outlines")));

    if (outlines == nullptr) return;

    std::vector<const Object*> items;
    std::set<std::uint32_t> seen;
    std::set<const Object*> loose;

    if (const Object* first = outlines->find("First")) items.push_back(first);

    while (!items.empty() && document_.bookmarks < most_pages) {
        const Object* item = items.back();

        items.pop_back();

        const std::optional<Ref> ref = pdf::ref_of(*item);

        if ((ref && !seen.insert(ref->number).second) || (!ref && !loose.insert(item).second)) {
            out_.damaged();

            continue;
        }

        const Dict* dict = pdf::dict_of(resolved(*item));

        if (dict == nullptr) continue;

        ++document_.bookmarks;

        if (const Object* next = dict->find("Next")) items.push_back(next);
        if (const Object* first = dict->find("First")) items.push_back(first);
    }
}

// The fields of the document information dictionary, in file order, as text: dates stay as PDF
// writes them ("D:20260302141137+01'00'"), because the meaning is the caller's. In an encrypted
// file the strings are encrypted and are left out.
void File::informed() {
    if (sealed()) return;

    const Dict* info = pdf::dict_of(resolved(trailer_.find("Info")));

    if (info == nullptr) return;

    for (const Entry& one : info->entries) {
        const Object& value = resolved(one.value);

        if (const std::string* text = pdf::string_of(value)) out_.field(meta::Scheme::pdf, cleaned(one.key), pdf::text_of(*text));
        else if (const Name* name = pdf::name_of(value)) out_.field(meta::Scheme::pdf, cleaned(one.key), cleaned(name->text));
    }
}

// The whole reading: the header, the cross-reference (repaired when it fails), the catalog, the
// pages, the bookmarks, the form, the protection and the information dictionary.
void File::read() {
    out_.into.type = "application/pdf";

    headed();

    const std::optional<std::uintmax_t> start = started();

    if (!start || !chained(*start)) rebuild();

    const Dict* catalog = pdf::dict_of(resolved(trailer_.find("Root")));

    if (catalog == nullptr && !rebuilt_) {
        rebuild();

        catalog = pdf::dict_of(resolved(trailer_.find("Root")));
    }

    settled_ = true;
    document_.version = version_;

    protection();

    if (catalog != nullptr) {
        if (const Name* said = pdf::name_of(resolved(catalog->find("Version")))) {
            if (said->text.size() == 3 && digit(said->text[0]) && said->text[1] == '.' && digit(said->text[2]) && said->text > document_.version)
                document_.version = said->text;
        }

        if (const Object* pages = catalog->find("Pages")) paged(*pages);

        if (document_.pages == 0) {
            const Dict* root = pdf::dict_of(resolved(catalog->find("Pages")));
            const std::optional<std::int64_t> count = root == nullptr ? std::nullopt : pdf::integer_of(resolved(root->find("Count")));

            if (count && *count > 0) document_.pages = static_cast<std::uint32_t>(std::min<std::int64_t>(*count, most_pages));
        }

        bookmarked(*catalog);

        if (const Dict* form = pdf::dict_of(resolved(catalog->find("AcroForm")))) {
            const Array* fields = pdf::array_of(resolved(form->find("Fields")));

            document_.form = (fields != nullptr && !fields->empty()) || form->find("XFA") != nullptr;
        }
    }

    informed();

    out_.into.document = std::move(document_);
}

}

// Whether the file is PDF: "%PDF-" among its first bytes, where readers look for it.
bool pdf_ahead(meta::Reader& from) { return found(from.read(0, head_room), "%PDF-").has_value(); }

// Describes a PDF document; a request for a picture gets nothing, because a document's pictures
// are not embedded metadata.
void pdf_document(meta::Reader& from, Gathered& out, const Seam<UnpackProvider>& unpacking) {
    if (out.wanted) return;

    File file{from, out, unpacking};

    file.read();
}

}
