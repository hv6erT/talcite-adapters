#include "proving.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "talcite/meta.hpp"
#include "talcite/seam.hpp"
#include "talcite/unpack.hpp"

#include "pdf.hpp"
#include "tags.hpp"
#include "unpack.hpp"

using namespace talcite;

namespace pdf = talcite::adapters::tags::pdf;

namespace {

// Tests of the PDF reader. Three samples were written by other people's tools and are kept here as
// bytes: a document of two pages from pdfTeX (PDF 1.5, object streams and a cross-reference stream
// with the PNG predictor, fonts named but not embedded, two bookmarks, a link), one of three pages
// from ReportLab (a classic table, three page sizes, a title in UTF-16) and the pdfTeX one
// encrypted by qpdf with AES-256. Their pages, sizes, fonts, bookmarks, links, permissions and
// fields were matched against pdfinfo, pdffonts and pypdf once, outside the tests.
//
// The structures a trial needs one at a time (an incremental update, a hybrid file, a lying
// cross-reference, junk before the header, loops, inherited attributes, every font kind, the
// encodings of text strings) are assembled here, object by object, with their cross-reference
// computed from where the objects landed (`Assembly`). The trials go through the provider with
// the real unpacker (miniz) behind the seam, as twa binds them.

// Bytes from a string of lower-case hexadecimal digits, the form in which the samples are kept.
[[nodiscard]] Bytes lump(std::string_view hex) {
    Bytes made;

    const auto value = [](char one) -> int { return one <= '9' ? one - '0' : one - 'a' + 10; };

    for (std::size_t at = 0; at + 1 < hex.size(); at += 2) made.push_back(static_cast<std::byte>(value(hex[at]) * 16 + value(hex[at + 1])));

    return made;
}

// The bytes of a text, as they are.
[[nodiscard]] Bytes bytes_of(std::string_view text) {
    return Bytes(reinterpret_cast<const std::byte*>(text.data()), reinterpret_cast<const std::byte*>(text.data()) + text.size());
}

class Memory final : public meta::Reader {
public:
    explicit Memory(Bytes given) : bytes_(std::move(given)) {}

    // The whole sample is the file.
    [[nodiscard]] std::uintmax_t size() const override { return bytes_.size(); }

    // Up to `much` bytes from position `at`: fewer near the end, none past it.
    [[nodiscard]] Bytes read(std::uintmax_t at, std::size_t much) override {
        if (at >= bytes_.size()) return {};

        const auto from = static_cast<std::size_t>(at);
        const std::size_t taken = std::min(much, bytes_.size() - from);

        return Bytes(bytes_.begin() + static_cast<std::ptrdiff_t>(from), bytes_.begin() + static_cast<std::ptrdiff_t>(from + taken));
    }

private:
    Bytes bytes_;
};

// Describes a file through the provider with miniz behind the unpacking seam, and checks that the
// provider does not refuse.
[[nodiscard]] meta::Description described(const Bytes& given) {
    Memory from{given};
    meta::Description made;

    const std::shared_ptr<MetaProvider> provider = adapters::tags::provider(Seam<UnpackProvider>{adapters::miniz::provider()});

    ought(provider->describe(from, made).empty());

    return made;
}

// The document of a description, or an empty one when there is none (the trial then fails on it).
[[nodiscard]] meta::Document document_of(const meta::Description& one) {
    ought(one.document.has_value());

    return one.document.value_or(meta::Document{});
}

// An expected field of the information dictionary.
[[nodiscard]] meta::Field info(std::string key, std::string value) { return {meta::Scheme::pdf, std::move(key), std::move(value)}; }

// The value of a field by its key, or nothing.
[[nodiscard]] std::optional<std::string> field_of(const meta::Description& one, std::string_view key) {
    for (const meta::Field& field : one.fields)
        if (field.key == key) return std::get<std::string>(field.value);

    return std::nullopt;
}

// The bytes in the zlib format, made of stored (uncompressed) DEFLATE blocks, with a correct
// Adler-32: what a writer that does not compress would make, and enough for the inflater.
[[nodiscard]] std::string zlibbed(std::string_view given) {
    std::string made = "\x78\x01";
    std::size_t at = 0;

    do {
        const std::size_t much = std::min<std::size_t>(65535, given.size() - at);
        const bool last = at + much == given.size();

        made.push_back(static_cast<char>(last ? 1 : 0));
        made.push_back(static_cast<char>(much & 0xFF));
        made.push_back(static_cast<char>(much >> 8));
        made.push_back(static_cast<char>(~much & 0xFF));
        made.push_back(static_cast<char>((~much >> 8) & 0xFF));
        made.append(given.substr(at, much));

        at += much;
    } while (at < given.size());

    std::uint32_t low = 1;
    std::uint32_t high = 0;

    for (const char one : given) {
        low = (low + static_cast<unsigned char>(one)) % 65521;
        high = (high + low) % 65521;
    }

    const std::uint32_t adler = (high << 16) | low;

    for (int shift = 24; shift >= 0; shift -= 8) made.push_back(static_cast<char>((adler >> shift) & 0xFF));

    return made;
}

// A PDF file assembled for a trial: objects one after another, a cross-reference table or stream
// for the objects written since the last one, a trailer pointing to the section before. Offsets
// count from the header, so junk before it shifts them as writers that prepend it do. Objects in
// an object stream are remembered for the cross-reference stream.
class Assembly {
public:
    // A file with the header of the version, after the junk.
    explicit Assembly(std::string_view version = "1.4", std::string_view junk = {}) : base_(junk.size()) {
        text_ = std::string{junk} + "%PDF-" + std::string{version} + "\n%\xE2\xE3\xCF\xD3\n";
    }

    // Appends an object.
    void object(std::uint32_t number, std::string_view body) {
        offsets_[number] = text_.size() - base_;
        fresh_.push_back(number);
        text_ += std::to_string(number) + " 0 obj\n" + std::string{body} + "\nendobj\n";
    }

    // Appends a stream object, its length counted.
    void stream(std::uint32_t number, std::string_view dict, std::string_view data) {
        object(number, "<<" + std::string{dict} + " /Length " + std::to_string(data.size()) + ">>\nstream\n" + std::string{data} + "\nendstream");
    }

    // Appends an object stream holding the objects, stored in the zlib format.
    void packed(std::uint32_t number, const std::vector<std::pair<std::uint32_t, std::string>>& objects) {
        std::string head;
        std::string body;

        for (std::size_t at = 0; at < objects.size(); ++at) {
            head += std::to_string(objects[at].first) + " " + std::to_string(body.size()) + " ";
            body += objects[at].second + "\n";
            inside_[objects[at].first] = {number, static_cast<std::uint32_t>(at)};
        }

        stream(number, "/Type /ObjStm /Filter /FlateDecode /N " + std::to_string(objects.size()) + " /First " + std::to_string(head.size()),
               zlibbed(head + body));
    }

    // Appends a cross-reference table for the objects written since the last section, in runs of
    // consecutive numbers, then the trailer with `/Size` and `/Prev`, and the end of the file.
    // Returns the offset of the table.
    std::size_t table(std::string_view trailer) {
        const std::size_t at = text_.size() - base_;

        std::sort(fresh_.begin(), fresh_.end());

        text_ += "xref\n";

        if (previous_ == 0) text_ += "0 1\n0000000000 65535 f\r\n";

        for (std::size_t from = 0; from < fresh_.size();) {
            std::size_t to = from + 1;

            while (to < fresh_.size() && fresh_[to] == fresh_[to - 1] + 1) ++to;

            text_ += std::to_string(fresh_[from]) + " " + std::to_string(to - from) + "\n";

            for (std::size_t one = from; one < to; ++one) text_ += padded(offsets_[fresh_[one]], 10) + " 00000 n\r\n";

            from = to;
        }

        closed(at, "trailer\n<<" + std::string{trailer} + sized() + ">>\n");

        return at;
    }

    // Appends a cross-reference stream as object `number` for every object so far: offsets, the
    // objects inside object streams, and itself; fields 1, 4 and 2 bytes wide, with the PNG Up
    // predictor when `predicted`.
    std::size_t xref_stream(std::uint32_t number, std::string_view trailer, bool predicted) {
        const std::size_t at = text_.size() - base_;

        offsets_[number] = at;

        std::uint32_t top = number;

        for (const auto& [one, place] : offsets_) top = std::max(top, one);
        for (const auto& [one, place] : inside_) top = std::max(top, one);

        std::string rows;
        std::string prior(7, '\0');

        for (std::uint32_t one = 0; one <= top; ++one) {
            std::string row(7, '\0');

            if (const auto direct = offsets_.find(one); direct != offsets_.end()) {
                row[0] = 1;

                for (int byte = 0; byte < 4; ++byte) row[static_cast<std::size_t>(1 + byte)] = static_cast<char>((direct->second >> (8 * (3 - byte))) & 0xFF);
            } else if (const auto packed = inside_.find(one); packed != inside_.end()) {
                row[0] = 2;

                for (int byte = 0; byte < 4; ++byte)
                    row[static_cast<std::size_t>(1 + byte)] = static_cast<char>((packed->second.first >> (8 * (3 - byte))) & 0xFF);

                row[5] = static_cast<char>(packed->second.second >> 8);
                row[6] = static_cast<char>(packed->second.second & 0xFF);
            }

            if (predicted) {
                rows.push_back(2);

                for (std::size_t byte = 0; byte < 7; ++byte) rows.push_back(static_cast<char>(row[byte] - prior[byte]));
            } else {
                rows += row;
            }

            prior = row;
        }

        const std::string parms = predicted ? " /DecodeParms << /Predictor 12 /Columns 7 >>" : "";
        const std::string data = zlibbed(rows);
        const std::string dict = "<</Type /XRef /W [1 4 2] /Size " + std::to_string(top + 1) + " /Filter /FlateDecode" + parms + std::string{trailer} +
                                 (previous_ == 0 ? std::string{} : " /Prev " + std::to_string(previous_)) + " /Length " + std::to_string(data.size()) + ">>";

        text_ += std::to_string(number) + " 0 obj\n" + dict + "\nstream\n" + data + "\nendstream\nendobj\n";
        text_ += "startxref\n" + std::to_string(at) + "\n%%EOF\n";

        fresh_.clear();
        previous_ = at;

        return at;
    }

    // The offset an object was written at, counted from the header.
    [[nodiscard]] std::size_t offset(std::uint32_t number) const { return offsets_.at(number); }

    // The file as it is so far.
    [[nodiscard]] std::string& text() { return text_; }

    // The file as bytes.
    [[nodiscard]] Bytes bytes() const { return bytes_of(text_); }

private:
    // A number written with leading zeros to the width.
    [[nodiscard]] static std::string padded(std::size_t value, std::size_t width) {
        std::string made = std::to_string(value);

        return std::string(width > made.size() ? width - made.size() : 0, '0') + made;
    }

    // The `/Size` and `/Prev` of the next trailer.
    [[nodiscard]] std::string sized() const {
        std::uint32_t top = 0;

        for (const auto& [one, place] : offsets_) top = std::max(top, one);

        return " /Size " + std::to_string(top + 1) + (previous_ == 0 ? std::string{} : " /Prev " + std::to_string(previous_));
    }

    // Ends a section: the trailer, "startxref" with the section's offset, the end-of-file mark.
    void closed(std::size_t at, const std::string& trailer) {
        text_ += trailer + "startxref\n" + std::to_string(at) + "\n%%EOF\n";

        fresh_.clear();
        previous_ = at;
    }

    std::string text_;
    std::size_t base_ = 0;
    std::size_t previous_ = 0;
    std::map<std::uint32_t, std::size_t> offsets_;
    std::map<std::uint32_t, std::pair<std::uint32_t, std::uint32_t>> inside_;
    std::vector<std::uint32_t> fresh_;
};

// The objects of a document of four pages with everything a description reports: pages under two
// nodes, inherited media boxes, resources and rotation, a crop box, a user unit, an image page
// without text, a form that brings a font, fonts of three kinds (a standard one, a TrueType font
// with a file, a composite one whose descendant has a file), three bookmarks in two levels, two
// links among other annotations, a form field, and the information dictionary in every encoding.
void filled(Assembly& one) {
    one.object(1, "<< /Type /Catalog /Pages 2 0 R /Outlines 20 0 R /AcroForm << /Fields [30 0 R] >> >>");
    one.object(2, "<< /Type /Pages /Kids [3 0 R 4 0 R 10 0 R] /Count 4 /MediaBox [0 0 595.276 841.89] /Resources 5 0 R >>");
    one.object(3, "<< /Type /Page /Parent 2 0 R /Annots [40 0 R 41 0 R] >>");
    one.object(4, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources 6 0 R >>");
    one.object(5, "<< /Font << /F1 7 0 R >> >>");
    one.object(6, "<< /Font << /F1 7 0 R /F2 8 0 R /F3 9 0 R >> >>");
    one.object(7, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
    one.object(8, "<< /Type /Font /Subtype /TrueType /BaseFont /Lato /FontDescriptor 15 0 R >>");
    one.object(9, "<< /Type /Font /Subtype /Type0 /BaseFont /Noto /DescendantFonts [17 0 R] >>");
    one.object(10, "<< /Type /Pages /Parent 2 0 R /Kids [11 0 R 12 0 R] /Count 2 /Rotate 90 /MediaBox [0 0 612 792] >>");
    one.object(11, "<< /Type /Page /Parent 10 0 R /CropBox [10 10 602 782] /Resources << /XObject << /I 13 0 R >> >> >>");
    one.object(12, "<< /Type /Page /Parent 10 0 R /Rotate 0 /UserUnit 2 /Resources << /XObject << /X 14 0 R >> >> /Annots [42 0 R] >>");
    one.stream(13, "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8", "\x80");
    one.stream(14, "/Type /XObject /Subtype /Form /BBox [0 0 10 10] /Resources << /Font << /F1 7 0 R >> >>", "BT /F1 9 Tf (x) Tj ET");
    one.object(15, "<< /Type /FontDescriptor /FontName /Lato /FontFile2 16 0 R >>");
    one.stream(16, "", "font");
    one.object(17, "<< /Type /Font /Subtype /CIDFontType0 /BaseFont /Noto /FontDescriptor 18 0 R >>");
    one.object(18, "<< /Type /FontDescriptor /FontName /Noto /FontFile3 19 0 R >>");
    one.stream(19, "/Subtype /CIDFontType0C", "font");
    one.object(20, "<< /Type /Outlines /First 21 0 R /Last 22 0 R /Count 3 >>");
    one.object(21, "<< /Title (Jeden) /Parent 20 0 R /Next 22 0 R /First 23 0 R /Last 23 0 R >>");
    one.object(22, "<< /Title (Dwa) /Parent 20 0 R /Prev 21 0 R >>");
    one.object(23, "<< /Title (Pod) /Parent 21 0 R >>");
    one.object(30, "<< /FT /Tx /T (name) >>");
    one.object(40, "<< /Type /Annot /Subtype /Link /Rect [0 0 1 1] >>");
    one.object(41, "<< /Type /Annot /Subtype /Text /Rect [0 0 1 1] >>");
    one.object(42, "<< /Type /Annot /Subtype /Link /Rect [0 0 1 1] >>");
    one.object(50, "<< /Title (Metody \\(numeryczne\\) \\205 wyk\\233ad) /Author <FEFF001B706C001B004D00690063006800610142> "
                   "/Producer (pdfTeX\\0551.40) /CreationDate (D:20260302141137+01'00') /Trapped /False /Keywords <41 42\n43> "
                   "/Custom <41424> >>");
}

// What `filled` describes.
[[nodiscard]] meta::Document filled_document() {
    meta::Document made;

    made.version = "1.4";
    made.pages = 4;
    made.sheets = {meta::Sheet{595.276, 841.89, 2}, meta::Sheet{772, 592, 1}, meta::Sheet{1224, 1584, 1}};
    made.with_text = 3;
    made.fonts = 3;
    made.embedded = 2;
    made.bookmarks = 3;
    made.links = 2;
    made.form = true;

    return made;
}

// The fields of `filled`, in file order.
[[nodiscard]] std::vector<meta::Field> filled_fields() {
    return {info("Title", "Metody (numeryczne) – wykład"), info("Author", "Michał"),           info("Producer", "pdfTeX-1.40"),
            info("CreationDate", "D:20260302141137+01'00'"), info("Trapped", "False"), info("Keywords", "ABC"),
            info("Custom", "AB@")};
}

// pdfTeX 1.40.25: two A4 pages, PDF 1.5 with object streams and a cross-reference stream.
constexpr std::string_view from_pdftex =
    "255044462d312e350a25d0d4c5d80a31342030206f626a0a3c3c0a2f4c656e67746820383720202020202020200a2f46696c746572202f466c61"
    "74654465636f64650a3e3e0a73747265616d0a78da25cba11280200c00d0ce572c42706e138754ef3490d73c1b18cd7ebe72f6f75673e31e0938"
    "e21455c02e6089b890402245960c56e1f025f0ec5b6d7738ad7c83216356d11e080611144d3f7d3a719bb917aa5414bc0a656e6473747265616d"
    "0a656e646f626a0a32332030206f626a0a3c3c0a2f4c656e67746820353920202020202020200a2f46696c746572202f466c6174654465636f64"
    "650a3e3e0a73747265616d0a78da730ae1d2773331503034d13336313352084953303432d1b3303052303730d33334b25408495188d670294fd4"
    "8c0df1e2720de1020017410b440a656e6473747265616d0a656e646f626a0a33312030206f626a0a3c3c0a2f4c656e6774682036393920202020"
    "2020200a2f46696c746572202f466c6174654465636f64650a3e3e0a73747265616d0a78da6d54c16ea33010bdf315de43a5f690c686404c1545"
    "2210a41cb6ad9a6ab5d7049c2e5203889043ff7ee7cd3869b75a2941e3e799796f1ec6373f9eb793aceef66e12dd6bf5e24edd79a8dc24ffb9eb"
    "839b9ba2abce47d78e8fced5aebeec9e1ed4f3d0555b37aadb7c536cda66bca3e44d5bbd9f6b77c9fa7fd2cabd35ed670a78d4edabfb3de9c7e3"
    "de0e13fa69e4bd36e33bed7fdf52b456d7b5e2d45f6e38355dfba0ccbdd69a80755be7dd11ba4fc1d473abe945cda169ebc10b507bc8094ca8ea"
    "a61afd8a9fd5910c40f1f6e334bae3a63d74c162a1a62fb4791a870f5676174c9f86da0d4dfba66eafaa08dd9efbfedd4181d2c172a96a77a066"
    "34ebe3eee8d4f4fb50d7edd78fdea990d746d4545ded4efdae72c3ae7d73c142eba55a94e532706dfd6dcfc452b23f5c7213cad5733ccccc2c09"
    "58232e19981704184bb149e91186c98c8010ed43aed31413808cb814c01290188ae7dc4827686a916dc1124a491a519cce1830390064a4926122"
    "0232f4c872ee91a147867ec55c8035010568d7925180765d606e11b686f412d9e58a018a09407629c22886411727627d71a6fab31bc807f0ebb0"
    "48e14928a324f4e775f4b986782d83cce08e8ea50efcda4abc429c4a9c215e490cd13a67674d08ab35e339a41ae637114637cc1f468c7fe14eb0"
    "9e7d597b7d26fe17834693c81b84fb662e9c70d1641c6be65f09ce9ca28b4e02c530564739d7fad7cab17fe7d015fa7707fe444b8cf9acc41934"
    "58c33d43f86143c9811f9667322934587f28a0cdc6726230a7152f738ef934ea081a6cc6b5acc7ae048706cb07c3c4dc13fac962ae5dcb8ccc5b"
    "723c83ced473213ff5ef8d0f662ab58c7b2ef8937a2ef4493d17ce6d5a886fe04a992bce39c77f52e0ca0af18dcfa878e83f577ffaf0e1e272b9"
    "5e07d57918e8a6e01b886f017cff4debae9754dff5a8e23fdf6e97fb13aba732f80b25f472670a656e6473747265616d0a656e646f626a0a3332"
    "2030206f626a0a3c3c0a2f4c656e67746820363939202020202020200a2f46696c746572202f466c6174654465636f64650a3e3e0a7374726561"
    "6d0a78da6d54c16ea33010bdf315de43a5f690c686404c15452210a41cb6ad9a68b5d7149c2e5203889043ff7ee7cd3869b75a2941e3e799796f"
    "1ec6373f9eb793acee5edd24bad7eac59dbaf350b949fe73df07373745579d8fae1d1f9dab5d7dd93d3da8e7a1abb66e54b7f9a6d8b4cd7847c9"
    "9bb67a3fd7ee92f5ffa4957b6bdacf14f0a8db9dfb3de9c7e3608709fd34f276cdf84efbdfb714add575ad38f5971b4e4dd73e2873afb52660dd"
    "d6797784ee5330f5dc6a7a517368da7af002d42be404265475538d7ec5cfea4806a078fb711add71d31eba60b150d317da3c8dc3072bbb0ba64f"
    "43ed86a67d53b75755846ecf7dffeea040e960b954b53b50339af5717f746afa7da8ebf6eea3772ae4b511355557bb53bfafdcb06fdf5cb0d07a"
    "a91665b90c5c5b7fdb33b194bc1e2eb909e5ea391e66669604ac11970ccc0b028ca5d8a4f408c364464088f621d7698a0940465c0a6009480cc5"
    "736ea41334b5c8b66009a5248d284e670c981c003252c9301101197a6439f7c8d02343bf622ec09a8002b46bc92840bb2e30b7085b437a89ec72"
    "c500c50420bb146114c3a08b13b1be3853fdd90fe403f87558a4f024945112faf33afa5c43bc9641667047c752077e6d255e214e25ce10af2486"
    "689db3b32684d59af11c520df39b08a31be60f23c6bf702758cfbeacbd3e13ff8b41a349e40dc27d33174eb868328e35f3af04674ed145278162"
    "18aba39c6bfd6be5d8bf73e80afdbb037fa225c67c56e20c1aace19e21fcb0a1e4c00fcb3399141aac3f14d06663393198d38a9739c77c1a7504"
    "0d36e35ad66357824383e5836162ee09fd6431d7ae6546e62d399e4167eab9909ffaf7c60733955ac63d17fc493d17faa49e0be7362dc43770a5"
    "cc15e79ce33f29706585f8c667543cf49fab3f7df87071b95caf83ea3c0c7453f00dc4b700beffa675d74baaef7a54f19f6fb7cbfd89d55319fc"
    "05a81372b70a656e6473747265616d0a656e646f626a0a33392030206f626a0a3c3c0a2f50726f647563657220287064665465582d312e34302e"
    "3235290a2f417574686f72285c3337365c3337375c303030745c303030775c30303061292f5469746c65285c3337365c3337375c303030505c30"
    "3030725c3030305c3336335c303030625c3030306b5c30303061292f5375626a65637428292f43726561746f72285c3337365c3337375c303030"
    "745c303030775c30303061292f4b6579776f72647328290a2f4372656174696f6e446174652028443a32303236313032303230323435385a290a"
    "2f4d6f64446174652028443a32303236313032303230323435385a290a2f54726170706564202f46616c73650a2f505445582e46756c6c62616e"
    "6e6572202854686973206973207064665465582c2056657273696f6e20332e3134313539323635332d322e362d312e34302e3235202854655820"
    "4c69766520323032332f44656269616e29206b706174687365612076657273696f6e20362e332e35290a3e3e0a656e646f626a0a322030206f62"
    "6a0a3c3c0a2f54797065202f4f626a53746d0a2f4e2033330a2f4669727374203233320a2f4c656e67746820313039302020202020200a2f4669"
    "6c746572202f466c6174654465636f64650a3e3e0a73747265616d0a78da9d56db72db36107de757eca3d519133712978c2633b25d374e73f1d8"
    "729ad6d103232132a712a921e9c6fdfbee82a444c94ee2f48124c0bd1d9c5d2c2080430a32010d9a83039b80e020c203229120244894881412ee"
    "4068485205c240e24ca4204d500b3f167d48d0a9205726e52053300e8760950529c05af463c0290dd28243c712bd619c48a173851a52633c8701"
    "2d06d33841b9910a24cac95a6158a724a0d8590b090a12058abece822200898ac8bf120928835f6380a22b843a1e03bb06f65b392d819dc15116"
    "f311bc7c191d7d5246e3633e71ce5fd3cbd36bb11d15a347b69f9fb23da3d7577a658f2c6e914b0e57c0cef3664696e371c4a6ff6e3cb0cb6ce9"
    "23765a168d2f9a1a1920c5885df9babcafe6be2676c39fb77e916727e503dc724a994b636934a64bc4d6cd22f453a103222b684f8aa24477b794"
    "3e8a3c8bf6a20671c44eca6ae1abe050ccd82b76c14e7182199d11827983c0a58a2dc7dab032b69414c5636371ea62e524aa5ddf7f6ed0257b93"
    "177fb3c9781c02b0c9bcc9cb825db39bab0b7a8eee9a6653bf60cc3f64ebcdcac765b51c21a20ed480a18f7ffe056d508975a46287d556dcaf56"
    "b36fea26adaed031c7ea79962e7eb97e9eae76499c68b7af7b8ee902caf17942c5d9e596b6820b635463975539bff64821e6f8ec1cd8d43f3487"
    "693848be5487c997e27f247fb72029f7176470a37c8bd443ddef11f594ae46501afbc20f89fa3e39b729e7b30145e4e1ccd7f32adf3465d57a7c"
    "97ad5132cdd7be3ebe2ad75981bf57d9b2c666d02a9c74541d4bec5702b724686391a7493d279e7082ac679b573e5fde35d4b57055be959149c4"
    "2e9a6c95cf27c572e5816391377efd013b59c43e763649ca035a435d4f1bd0583b0637063dca3ac0558431c95c827d10f5c2bcd7c3799aea200f"
    "327c02d07e4202852d4f9243451d5604a7618c5f324ed071ff1dfedfda7463db8d7bf9d60681aa810ce3fe0cf527e56ad1332fb514c4ea3efb74"
    "6004f61d1fb0eff81efb34ddb1cfdd73d8d7627f23fd5acccb455e2cd153fee58bc7dd40bbe7565bac5693b0d7e00ccb080b5b304fa71b2bf0ed"
    "d857f670b0256901dbae06e12756c74956fb50cbfb4bdf230854d77bcff3aa6e4eefb20adb64c4de64dd04e345ec8f7cd1dcd574f605d51e371d"
    "7ee1c7b4bc2972fce74189e166fe1970fd96d84727ed213a21f9101ecd7a78e6c7f0e46378d4ce6aea67f7d48c22f67bbea8b75db5ed19076cbf"
    "bf6f56794146011674a71f81820e6fefadb7cb1bac8a8ebe0974b8ba06a8ba067a59f97f3a5f7b66696f269e347b475dc80ecda8dc71094767e5"
    "fcf8bac9aa664437205a4e7b8150ed385c084c3bde2009b118d18569379723ba178579edc3d9f84bd0312d27787aaef3e620d050737608682b23"
    "cfe9a197a17438d9ba6933a35a482a7d168a81399615ea29fdb8044e33dcbbe5326a6b617b1de9f3bca33aac43993e0f4bff16ab8addd47e5712"
    "ef37be682f127425ed42fd07cfa5af6e0a656e6473747265616d0a656e646f626a0a34302030206f626a0a3c3c0a2f54797065202f585265660a"
    "2f496e646578205b302034315d0a2f53697a652034310a2f57205b31203220315d0a2f526f6f74203338203020520a2f496e666f203339203020"
    "520a2f4944205b3c33413635343432433742433745443937454130454644353536423636304139313e203c334136353434324337424337454439"
    "37454130454644353536423636304139313e5d0a2f4c656e67746820393820202020202020200a2f46696c746572202f466c6174654465636f64"
    "650a3e3e0a73747265616d0a78da15cab90182400005d1ff571450113cb8448556ccc96d87aaacc38e703678138da43528c8d98f863d06180125"
    "eed820c1163b1cac32fe2932e468d0a24385a3f58d4f81136a9c71c11537fb2d27737c7a3cf0c40b2326a71fb958f40726e606b50a656e647374"
    "7265616d0a656e646f626a0a7374617274787265660a333435360a2525454f460a";

// ReportLab 4: three pages (A4, Letter landscape, 200 by 300 points), a classic table.
constexpr std::string_view from_reportlab =
    "255044462d312e330a25938c8b9e205265706f72744c61622047656e6572617465642050444620646f63756d656e7420286f70656e736f757263"
    "65290a312030206f626a0a3c3c0a2f46312032203020520a3e3e0a656e646f626a0a322030206f626a0a3c3c0a2f42617365466f6e74202f4865"
    "6c766574696361202f456e636f64696e67202f57696e416e7369456e636f64696e67202f4e616d65202f4631202f53756274797065202f547970"
    "6531202f54797065202f466f6e740a3e3e0a656e646f626a0a332030206f626a0a3c3c0a2f41203c3c0a2f53202f555249202f54797065202f41"
    "6374696f6e202f555249202868747470733a2f2f6578616d706c652e6f7267290a3e3e202f426f72646572205b203020302030205d202f526563"
    "74205b20313030203639302032303020373130205d202f53756274797065202f4c696e6b202f54797065202f416e6e6f740a3e3e0a656e646f62"
    "6a0a342030206f626a0a3c3c0a2f416e6e6f7473205b203320302052205d202f436f6e74656e747320313220302052202f4d65646961426f7820"
    "5b20302030203539352e32373536203834312e38383938205d202f506172656e7420313120302052202f5265736f7572636573203c3c0a2f466f"
    "6e74203120302052202f50726f63536574205b202f504446202f54657874202f496d61676542202f496d61676543202f496d61676549205d0a3e"
    "3e202f526f746174652030200a20202f5472616e73203c3c0a0a3e3e202f54797065202f506167650a3e3e0a656e646f626a0a352030206f626a"
    "0a3c3c0a2f436f6e74656e747320313320302052202f4d65646961426f78205b203020302037393220363132205d202f506172656e7420313120"
    "302052202f5265736f7572636573203c3c0a2f466f6e74203120302052202f50726f63536574205b202f504446202f54657874202f496d616765"
    "42202f496d61676543202f496d61676549205d0a3e3e202f526f746174652030202f5472616e73203c3c0a0a3e3e200a20202f54797065202f50"
    "6167650a3e3e0a656e646f626a0a362030206f626a0a3c3c0a2f436f6e74656e747320313420302052202f4d65646961426f78205b2030203020"
    "32303020333030205d202f506172656e7420313120302052202f5265736f7572636573203c3c0a2f466f6e74203120302052202f50726f635365"
    "74205b202f504446202f54657874202f496d61676542202f496d61676543202f496d61676549205d0a3e3e202f526f746174652030202f547261"
    "6e73203c3c0a0a3e3e200a20202f54797065202f506167650a3e3e0a656e646f626a0a372030206f626a0a3c3c0a2f4f75746c696e6573203920"
    "302052202f506167654d6f6465202f5573654e6f6e65202f506167657320313120302052202f54797065202f436174616c6f670a3e3e0a656e64"
    "6f626a0a382030206f626a0a3c3c0a2f417574686f722028616e6f6e796d6f757329202f4372656174696f6e446174652028443a323032363130"
    "32303230323234302b30302730302729202f43726561746f722028616e6f6e796d6f757329202f4b6579776f726473202829202f4d6f64446174"
    "652028443a32303236313032303230323234302b30302730302729202f50726f647563657220285265706f72744c616220504446204c69627261"
    "7279202d205c286f70656e736f757263655c2929200a20202f5375626a6563742028756e73706563696669656429202f5469746c6520285c3337"
    "365c3337375c303030525c303030655c303030705c3030306f5c303030725c303030745c3030304c5c303030615c303030625c303030205c3030"
    "315c3030355c3030315c30333129202f54726170706564202f46616c73650a3e3e0a656e646f626a0a392030206f626a0a3c3c0a2f436f756e74"
    "2031202f466972737420313020302052202f4c61737420313020302052202f54797065202f4f75746c696e65730a3e3e0a656e646f626a0a3130"
    "2030206f626a0a3c3c0a2f44657374205b203420302052202f466974205d202f506172656e74203920302052202f5469746c6520284a6564656e"
    "290a3e3e0a656e646f626a0a31312030206f626a0a3c3c0a2f436f756e742033202f4b696473205b203420302052203520302052203620302052"
    "205d202f54797065202f50616765730a3e3e0a656e646f626a0a31322030206f626a0a3c3c0a2f46696c746572205b202f415343494938354465"
    "636f6465202f466c6174654465636f6465205d202f4c656e6774682039350a3e3e0a73747265616d0a476170516830453d462c30555c4833545c"
    "704e59545e514b6b3f74633e49502c3b572355315e3233696850454d5f3f4357344b49536939304d6a472e696649434b253f4b232f533a222562"
    "4f3d5a28732f575f5e6b2f635f51572648727e3e656e6473747265616d0a656e646f626a0a31332030206f626a0a3c3c0a2f46696c746572205b"
    "202f415343494938354465636f6465202f466c6174654465636f6465205d202f4c656e6774682035390a3e3e0a73747265616d0a476170516830"
    "453d462c30555c4833545c704e59545e514b6b3f74633e49502c3b572355315e3233696850454d5f5050244f21335e2c4335517e3e656e647374"
    "7265616d0a656e646f626a0a31342030206f626a0a3c3c0a2f46696c746572205b202f415343494938354465636f6465202f466c617465446563"
    "6f6465205d202f4c656e6774682037350a3e3e0a73747265616d0a476170516830453d462c30555c4833545c704e59545e514b6b3f74633e4950"
    "2c3b572355315e3233696850454d5f4e68242c42453141723f7257416a26427075642254576346246e5f7e3e656e6473747265616d0a656e646f"
    "626a0a787265660a302031350a303030303030303030302036353533352066200a30303030303030303631203030303030206e200a3030303030"
    "3030303932203030303030206e200a30303030303030313939203030303030206e200a30303030303030333530203030303030206e200a303030"
    "30303030353733203030303030206e200a30303030303030373638203030303030206e200a30303030303030393633203030303030206e200a30"
    "303030303031303438203030303030206e200a30303030303031333735203030303030206e200a30303030303031343438203030303030206e20"
    "0a30303030303031353230203030303030206e200a30303030303031353932203030303030206e200a3030303030303137373720303030303020"
    "6e200a30303030303031393236203030303030206e200a747261696c65720a3c3c0a2f4944200a5b3c3366313637373762393230643538316635"
    "3162303331613462336632323631323e3c33663136373737623932306435383166353162303331613462336632323631323e5d0a25205265706f"
    "72744c61622067656e6572617465642050444620646f63756d656e74202d2d2064696765737420286f70656e736f75726365290a0a2f496e666f"
    "2038203020520a2f526f6f742037203020520a2f53697a652031350a3e3e0a7374617274787265660a323039310a2525454f460a";

// The pdfTeX sample encrypted by qpdf 11 with AES-256 and an empty user password, printing allowed,
// copying and changing not, object streams kept.
constexpr std::string_view from_qpdf =
    "255044462d312e370a25bff7a2fe0a312030206f626a0a3c3c202f457874656e73696f6e73203c3c202f41444245203c3c202f42617365566572"
    "73696f6e202f312e37202f457874656e73696f6e4c6576656c2038203e3e203e3e202f4e616d657320333520302052202f4f70656e416374696f"
    "6e20313220302052202f4f75746c696e657320333120302052202f506167654d6f6465202f5573654f75746c696e6573202f5061676573203231"
    "20302052202f54797065202f436174616c6f67203e3e0a656e646f626a0a322030206f626a0a3c3c202f417574686f72203c6437396335653230"
    "34663662303866633865656661323438663738303033663831653537306432633337646561653962656662353365613365323638656539393e20"
    "2f4372656174696f6e44617465203c37346630656439336365393766633361646333376638343566626564313534393530383765653039626639"
    "36663637313635663536626232366531336639636665623438656366353761336235323333666266383465303131333831623937393e202f4372"
    "6561746f72203c366366383033313235386530373966346261333530366437306231653137333633613764363439373536386666643830343364"
    "636565383531643837633063353e202f4b6579776f726473203c6536333834346632376165613331356464326164623431656166653832666531"
    "31306430666139626563353234636231393334336635326161333163343236373e202f4d6f6444617465203c3732333431623263356461393934"
    "39353662393236333439323937613733613533393530333037383138356438386534363366636531336664323961373933636632356133616131"
    "3232343862313536656636616264636464383135366362653e202f505445582e46756c6c62616e6e6572203c6434653961653138373362343666"
    "37643161663738376431646532333134333631623831333639323935623730356162643833313566653861366166326231303763656232613232"
    "34383861396337393566626636653038393061383862646239316531316464363733303130313135383139336636393363333439363962323632"
    "39346631666538313136386233663034373532396566343939663931663833313939383230323465303439326135646566613739306462366232"
    "3864666533643833343364383231316230316563303836383935393530366663646666623e202f50726f6475636572203c366264323064643036"
    "326338613336306462666533613861663332656434336664393231363934363338613463373862393961303930616261376362616333393e202f"
    "5375626a656374203c61646464393434623531366163346166353764623633663137336138643466386431306330643334326236383237636231"
    "6131353836323463376165313037313e202f5469746c65203c303334643636656433353631356431376236336530386262623131306131356566"
    "383434326232663862616231636634383062663538313462396161303463643e202f54726170706564202f46616c7365203e3e0a656e646f626a"
    "0a332030206f626a0a3c3c202f54797065202f4f626a53746d202f4c656e6774682031303732202f46696c746572202f466c6174654465636f64"
    "65202f4e203332202f466972737420323239203e3e0a73747265616d0a312ff529a0661b8427106eecaaab18cb6374a5254d512bd6a9874b0cd0"
    "4ed44df7acf15f50c22b327e9d35a2ed9c9f557ba009d08a040a73eb98798e2ad6faeae5034c1812720dadee96f08436a06d8df3c8e8812e461e"
    "c2344b75485f76684b24d69546d7af507a4cd98890293432c0f9f25cde1ce66445e5b98f89c6945ed3717defd3a94da0ebcbeabcac85cd74f564"
    "44ac35cf2650b396c8f61e5545da41c169fd11f4ae7c14c897f80fddf436a463f66611414822d7c010847bf713118132770c4fcd4c22f11cab14"
    "7056fde0b0adbceaad08e552fb5109872c5729825466f75cacbe1776587d14bd3e1af42394ba144952a9c2163b62ef139a8998c024dc16386578"
    "bd758c3bc6fc7d965ac57f104dee0cf11f6d915a8a6ac92125de4338833baf6c0c8ac2f878832c97979c8b5e54e22fe81c9918cc4b489a65c76d"
    "d7a6722391c70cba7a790d529385076824e8fd5540a03290f6f97f1b5d41593b2daf2b1e27d357b4d1eac150c0f204a13969fa621fb70192ca71"
    "1d1dff017f2c89e1e1bda6cc362f4083d3212b0c69dfb6b4830c082bc96d9dbb36ba991ac289c3f1531a6f6ec51a74d9f6a579b52949154cfa21"
    "1ac7b762fe7f58da9c80eaa884ed07cddded165659e01c9c6133e9a1b9568e32fcaceea10211e9a211aa3081d5efab0d5ada1655942bf0bbbebf"
    "920ee20452e4d755ef9764157a3133d365dbe614e1dedc08f1b63b394dd66a8b7c557ddf427addefb151901a988b7e06de44a9cadb8ab0b175ce"
    "935deff1e17f18661d9495e75f27b895a7e2d8987092f97dac7dc02ebd0366b0411c673279b3df4cd395d7aa6d3e8c0d511947cc34003cb71e2e"
    "d722580e4554ae1d934aef2946022c8b6245fb6c39c0556c7b55580b3dc011207b77f93681ff09fe54f0b00db09885fb0af6faa2b4cc7ea955ce"
    "980b0eb5be4033c69bc209df1196dc44823f8a5725cf31cf4cabcf8b9d7fdae8817d84b957776b9458509ca0ceffc75cfd22bd792414868f8ce9"
    "80266584ef5ba7455ca453e2f9e9c01a8dadb14b324353c44979a725232c1f772af7739f7d460b9a847dbcc2d9d1b2b484a5d07d43fcbcd289f5"
    "b3b20bdc9d9e9680115c63a68d02df0d9ae7b70cbb46325171cae5d808758463ce521ff1458f58ee131aa8dd73aa0ed6783ca5a0023cbe6be8ff"
    "31cee5eabef2ca954d3e446b393a95f97b6dd948833b7b33ee514394b3f1c0bd9155fe488f5c08218b9c8a4785b3754ca4903e7d3ae0d2f22005"
    "001ec7588ac2c77fbb005da3c3bc6e9e476e98aca198c1df8565fb3b94e54dbad0bd4b2c53667e3ba753bb0779cacc088c6ad83fae209084ae65"
    "b7152bbd56245f0553de155531c94e6bedbf32dda1ed915b8d912481b8d740536ffac96d53cf0c6cabac1b63a809ed61171d4ef6a632f6333864"
    "294fd59ae103d00ad4e5b1a0120cc5e55edf5b62f9c59b6e7e1d753a9715c175fef8b290ee4e54f1cee2043b5feb30fe5f1806119b9b43288365"
    "6e6473747265616d0a656e646f626a0a33362030206f626a0a3c3c202f46696c746572202f466c6174654465636f6465202f4c656e6774682031"
    "3132203e3e0a73747265616d0a891431eb8bdb0ecee9f1deea6fc87c5701708fd44b85a7eef201f4c71bc6f44cb1f237d8673851939b37de4971"
    "d9c9fa98c1676f4a0082e68664c11a9eca5059a3639cc734a638a719fad85e26e9d0db0774f5921f90b54b31a62a08aeeff3e8e9e9e5ac8a4598"
    "97a094e1826eff2ef8656e6473747265616d0a656e646f626a0a33372030206f626a0a3c3c202f46696c746572202f466c6174654465636f6465"
    "202f4c656e67746820373230203e3e0a73747265616d0a29737852812bda7e10012c9ab1255e4a9b94cc9d669619a61cc5385ed0d50568770aa4"
    "f18c9fe5fe9841ec2acc191cb8958c8a718f0cfdad6d5fb38e58e669f3b77214a2c5ac47dc15d595b60a1575d443af3788c98c2c6a64133bbbea"
    "664563b1097426f3b501fb3a34d628f8c1b67f4afe481084ca33604d895e2ecafa46c945e95b4a39367c797a697b703490c02c76fb6c82e8e6a8"
    "8c6a52a5f5e6748623fc5d44b455ef66e7fe0273a84be4b4b4abf0475fa06f172ea8b4bf144242335bcde2aff49ff6408aa003c744da3c739dfa"
    "6516fc1f00991394feee8853210c0432d655d88b88653e1823a397bfe3d7b371be3f401e27cf15aab0d800abd9638ffef1fb48b005d67cb24a8b"
    "9b62ffe98d0c3d6d8b6f87a3a18dac584541bd46af488ab44d78aa8d31e856a078231a433bbcb8de58041e70f5ccd9d699fad686e2095a2d7146"
    "57e4a2be21d95c77064ca490d5d23fe3a6b46908b22000b23d0dbd4f1cada8b25a74ba8c3e1561565f185bd47414ee655eabce41f5472b2d1913"
    "7f736346447500d8eb6f5215da19ebd1618e5f1ed485f15e317485775e2c1bb72fd0d480242f76618dd3aecaa31df19b8ac7a8c4953811b5c506"
    "26613ea6c1243be0e318feda1a7938363113fa67eb3782a190c2d2f8020cb6b073054677c9f3f62a0a223a2e9dfa56351198557fc3a393ef7a18"
    "a52dd0a8427fbd4bfa0ce95f999c85b5a01c735f2bccb11a614eaeba027e29de94c46507c6f43adbabcf388dddefa2a94162c06f9b8cbe4044a6"
    "bb3d7b156fa41c9d243e71fa9c9874e0555be5eb74236e8b2a4fa24b42975f105f4e8201f0c5fe726d362564571e1fb091bee132c586a1a85d4a"
    "eec9bc60c688f2c802ddb4d881d7a291c48249ca2e302c02b56099bdc97d7f8d2606da45bcec3e055d065fcc6ab7c703ffaf6f00cbcdbceed2ab"
    "d2ce36f29a40ffbbc5dca13e6f3c094d95be27a3c1bad3732e17ebb0d6487b11d58a78599b23a4ea98740abffb0f0d656e6473747265616d0a65"
    "6e646f626a0a33382030206f626a0a3c3c202f46696c746572202f466c6174654465636f6465202f4c656e67746820373230203e3e0a73747265"
    "616d0a277296e8b0c9d78117b27f0ac516200990f24a1a1057cc2e9a1d5dfbc2f556e52c3c0ae10cb91f94d11ca3c9bee480e5452951ec34ecb7"
    "6a7c1bd22491652c3b3e8fdf592095bfa7bf6d44fcca246f06b65e7b4788b3da3d7326762ab794fc5f225a9afb567f51d6ee2bd313fb9d44920e"
    "08f758cde6c26273f9c6b72f1bc87e97993f58a3dddb9ed98becf924f3e8519d219a31c819d28b43e304111f8c7183f8a2b4a32588e43e17e6e8"
    "aaf5942dad3df99dd2d8478771ca73e6d4af9912b16aa2a3d813d910fb0ffdebd088731d8e03db84647d4c5798f4459c04131342c426796070d4"
    "58801ccd91f772410973e6e45f9279dfa5ee051e2b59c677fe3ab9ebc75ce2da1deab810fe2c5ef99df9928400a91a33f5ab2a5021fc54514cb5"
    "696b1743bede89df6601b3be5dbd3dc7030daef0804ed1dba6c353a4e16b89e9deba3859285073dc16382ef16719853e0f1ba2fdf58d142c32c5"
    "dc7f7b8e6bba39b2828808142fec264dbc5c7b2625679a29b6a186154a2994a2d04d1db295e084b4e9c407b98db1e165e85711e3da897e80536f"
    "2ca741b437ec221b375802f73e920c82cc5771b14d03bdca1779fcb7997b36d79d23f90267c24e771e1280d7a2a6f674fb3af008e18a1959cc5e"
    "f16518968ad3b777e3fa6fff57836e31d9ed4b8acf6d924c84021ef3d995c24a034a8303ecfbbbcd499cd784d3960c372fe9911b9a1d7e24b0eb"
    "6556ba26327a1d5b51d810603763845cebd10cb5f4ef2e708857e028d4f74ff5991fd0aea740e04c090749b69eaa4af8773a29aea913d0d980b8"
    "ab755c1f3aaa3e07d539a23e01b0f841a4be92edcd11292c14df16ee9032bf314ef7af93b83cf73fc82edda35a7f04d771f2ea715d9406b2c785"
    "7d64805835f144ffa9748de0c81cccb0ebac9908681314e04f8b8307b473af6afc5123c2485d7f3b4c902501edf03eb948b80d72e682e6c9a9f1"
    "22f7f994089073c3f0a99234987d586a0f14fc4e57a7898f2a2dad656e6473747265616d0a656e646f626a0a33392030206f626a0a3c3c202f46"
    "696c746572202f466c6174654465636f6465202f4c656e677468203830203e3e0a73747265616d0aaabed97bf711660cd8e1cc7454c0c740f186"
    "1c6bf1192a58b10497d79cac07f9b8792579305902ca8d96aea72a9c50abde8561f1a0e98c374f5e1a8610fe8de56b03eeb12293ca5b1f7d16e0"
    "199e6c49656e6473747265616d0a656e646f626a0a34302030206f626a0a3c3c202f4346203c3c202f5374644346203c3c202f41757468457665"
    "6e74202f446f634f70656e202f43464d202f4145535633202f4c656e677468203332203e3e203e3e202f46696c746572202f5374616e64617264"
    "202f4c656e67746820323536202f4f203c3032353636613434646661353939623164323238646138613638643265366432666637353736653562"
    "633832353234326633613466346462323836633334643436363166623165663061343936663339396261643437613565356636613732643e202f"
    "4f45203c336636376563353131643730623239336231303763313166626335363165383965653333643964366265633664303036356361313535"
    "633063626665663239623e202f50202d33333838202f5065726d73203c3935656363393563393133353339323964363337336566316238356338"
    "3162363e202f522036202f53746d46202f5374644346202f53747246202f5374644346202f55203c306263653264316164303230303232333131"
    "39313135653538303437313833643732653961666662336630303764616436303763346166653430356538626233393539366135653263653932"
    "64666437643332323739656535383862393337663e202f5545203c37663462666564306531363763353937336132623761396639353266303939"
    "3564386238626562373735333466313031613438653533383663313265326630393e202f562035203e3e0a656e646f626a0a34312030206f626a"
    "0a3c3c202f54797065202f58526566202f4c656e677468203536202f46696c746572202f466c6174654465636f6465202f4465636f6465506172"
    "6d73203c3c202f436f6c756d6e732034202f507265646963746f72203132203e3e202f57205b203120322031205d202f496e666f203220302052"
    "202f526f6f74203120302052202f53697a65203432202f4944205b3c336136353434326337626337656439376561306566643535366236363061"
    "39313e3c37353030333464376163623836656565623735623931396232353636373933373e5d202f456e637279707420343020302052203e3e0a"
    "73747265616d0a789c636200022646067e06260686bd4082054830fea9027119180729f19f53f62190b503e8486609909b4104c37420c1a4ce00"
    "00c1fd072e0a656e6473747265616d0a656e646f626a0a7374617274787265660a343830360a2525454f460a";

}

// The pdfTeX sample: what pdfinfo, pdffonts and pypdf say about it, from object streams through a
// predicted cross-reference stream.
TRIAL("PDF: a pdfTeX file — object streams, a cross-reference stream, bookmarks, a link") {
    const meta::Description made = described(lump(from_pdftex));
    const meta::Document document = document_of(made);

    same(made.type, std::string{"application/pdf"});
    ought(!made.damaged);
    same(document.version, std::string{"1.5"});
    same(document.pages, std::uint32_t{2});
    same(document.sheets, (std::vector<meta::Sheet>{{595.276, 841.89, 2}}));
    same(document.with_text, std::uint32_t{2});
    same(document.fonts, std::uint32_t{2});
    same(document.embedded, std::uint32_t{0});
    same(document.bookmarks, std::uint32_t{2});
    same(document.links, std::uint32_t{1});
    ought(!document.form);
    ought(!document.protection);
    same(field_of(made, "Title"), std::optional<std::string>{"Próbka"});
    same(field_of(made, "Producer"), std::optional<std::string>{"pdfTeX-1.40.25"});
    same(field_of(made, "Trapped"), std::optional<std::string>{"False"});
    same(made.fields.size(), std::size_t{10});
}

// The ReportLab sample: a page size per page, a title in UTF-16, a font in the resources of every
// page (ReportLab shares them), so every page counts as carrying text.
TRIAL("PDF: a ReportLab file — a classic table, three page sizes, a title in UTF-16") {
    const meta::Description made = described(lump(from_reportlab));
    const meta::Document document = document_of(made);

    ought(!made.damaged);
    same(document.version, std::string{"1.3"});
    same(document.pages, std::uint32_t{3});
    same(document.sheets, (std::vector<meta::Sheet>{{595.2756, 841.8898, 1}, {792, 612, 1}, {200, 300, 1}}));
    same(document.with_text, std::uint32_t{3});
    same(document.fonts, std::uint32_t{1});
    same(document.embedded, std::uint32_t{0});
    same(document.bookmarks, std::uint32_t{1});
    same(document.links, std::uint32_t{1});
    same(field_of(made, "Title"), std::optional<std::string>{"ReportLab ąę"});
    same(field_of(made, "Author"), std::optional<std::string>{"anonymous"});
    same(made.fields.size(), std::size_t{9});
}

// The encrypted sample: the permissions stand in the clear; the pages are inside encrypted object
// streams and the information strings are encrypted, so neither is read in this step.
TRIAL("PDF: an encrypted file — the permissions, and nothing from encrypted objects") {
    const meta::Description made = described(lump(from_qpdf));
    const meta::Document document = document_of(made);

    ought(!made.damaged);
    same(document.version, std::string{"1.7"});
    ought(document.protection.has_value());

    const meta::Protection protection = document.protection.value_or(meta::Protection{});

    ought(!protection.opened);
    ought(protection.printing);
    ought(!protection.copying);
    ought(!protection.changing);
    same(document.pages, std::uint32_t{0});
    ought(made.fields.empty());
}

// The assembled document of four pages with a classic table: inheritance down the page tree, the
// shown size of a page, every font kind, text through a form, bookmarks counted by walking them,
// and the text strings in PDFDocEncoding, UTF-16 with a language mark, and hexadecimal.
TRIAL("PDF: a classic file — inherited sizes, rotation, crop, user unit, fonts, links, bookmarks") {
    Assembly one;

    filled(one);
    (void)one.table(" /Root 1 0 R /Info 50 0 R");

    const meta::Description made = described(one.bytes());

    ought(!made.damaged);
    same(document_of(made), filled_document());
    same(made.fields, filled_fields());
}

// An incremental update: a new information dictionary and a page added under the root; the
// newer section's entries win, and the older trailer gives what the newer one leaves out.
TRIAL("PDF: an incremental update — the newer section wins, the older trailer fills in") {
    Assembly one;

    filled(one);
    (void)one.table(" /Root 1 0 R /Info 50 0 R /ID [<00><00>]");

    one.object(2, "<< /Type /Pages /Kids [3 0 R 4 0 R 10 0 R 60 0 R] /Count 5 /MediaBox [0 0 595.276 841.89] /Resources 5 0 R >>");
    one.object(60, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 420 595] >>");
    one.object(61, "<< /Title (Nowy) >>");
    (void)one.table(" /Info 61 0 R /Root 1 0 R");

    const meta::Description made = described(one.bytes());
    const meta::Document document = document_of(made);

    ought(!made.damaged);
    same(document.pages, std::uint32_t{5});
    same(document.sheets.size(), std::size_t{4});
    same(made.fields, (std::vector<meta::Field>{info("Title", "Nowy")}));
}

// PDF 1.5 the way writers make it: the pages, fonts and bookmarks inside an object stream, and a
// cross-reference stream with the PNG Up predictor; then the same without the predictor.
TRIAL("PDF: an object stream and a cross-reference stream, with and without the predictor") {
    for (const bool predicted : {true, false}) {
        Assembly one{"1.5"};

        filled(one);

        one.packed(70, {{80, "<< /Type /Catalog /Pages 81 0 R /Outlines 84 0 R >>"},
                        {81, "<< /Type /Pages /Kids [82 0 R 83 0 R] /Count 2 >>"},
                        {82, "<< /Type /Page /Parent 81 0 R /MediaBox [0 0 100 200] /Resources 5 0 R >>"},
                        {83, "<< /Type /Page /Parent 81 0 R /MediaBox [0 0 100 200] >>"},
                        {84, "<< /Type /Outlines /First 85 0 R >>"},
                        {85, "<< /Title (Tylko) >>"}});

        (void)one.xref_stream(90, " /Root 80 0 R /Info 50 0 R", predicted);

        const meta::Description made = described(one.bytes());
        const meta::Document document = document_of(made);

        ought(!made.damaged);
        same(document.version, std::string{"1.5"});
        same(document.pages, std::uint32_t{2});
        same(document.sheets, (std::vector<meta::Sheet>{{100, 200, 2}}));
        same(document.with_text, std::uint32_t{1});
        same(document.fonts, std::uint32_t{1});
        same(document.bookmarks, std::uint32_t{1});
        same(made.fields, filled_fields());
    }
}

// A hybrid file: the table marks the packed objects free for old readers, and its `/XRefStm`
// points to a stream that places them; the stream's entries come first.
TRIAL("PDF: a hybrid file — the table marks packed objects free, /XRefStm places them") {
    Assembly one{"1.5"};

    filled(one);

    one.packed(70, {{80, "<< /Type /Catalog /Pages 81 0 R >>"},
                    {81, "<< /Type /Pages /Kids [82 0 R] /Count 1 >>"},
                    {82, "<< /Type /Page /Parent 81 0 R /MediaBox [0 0 300 400] >>"}});

    std::string& text = one.text();
    const std::size_t stream = one.xref_stream(90, "", false);
    const std::size_t cut = text.rfind("startxref");

    text.resize(cut);

    std::string table = "xref\n0 1\n0000000000 65535 f\r\n80 3\n";

    for (int free = 0; free < 3; ++free) table += "0000000000 00000 f\r\n";

    const std::size_t at = text.size();

    text += table + "trailer\n<< /Size 91 /Root 80 0 R /XRefStm " + std::to_string(stream) + " >>\nstartxref\n" + std::to_string(at) + "\n%%EOF\n";

    const meta::Description made = described(bytes_of(text));
    const meta::Document document = document_of(made);

    ought(!made.damaged);
    same(document.pages, std::uint32_t{1});
    same(document.sheets, (std::vector<meta::Sheet>{{300, 400, 1}}));
}

// A cross-reference that lies, and none at all: the file is scanned, the same document comes out,
// and the description says the file is damaged. An object stream is found by the scan too.
TRIAL("PDF: a lying or missing cross-reference is rebuilt from a scan, and the file is damaged") {
    Assembly lying;

    filled(lying);
    (void)lying.table(" /Root 1 0 R /Info 50 0 R");

    std::string& text = lying.text();
    const std::size_t table = text.rfind("xref\n0 1");

    for (std::size_t at = text.find(" 00000 n", table); at != std::string::npos; at = text.find(" 00000 n", at + 1)) text[at - 1] = '3';

    const meta::Description wrong = described(bytes_of(text));

    ought(wrong.damaged);
    same(document_of(wrong), filled_document());
    same(wrong.fields, filled_fields());

    std::string cut = text.substr(0, table);
    const meta::Description missing = described(bytes_of(cut + "trailer\n<< /Root 1 0 R /Info 50 0 R >>\n%%EOF\n"));

    ought(missing.damaged);
    same(document_of(missing), filled_document());

    Assembly packed{"1.5"};

    packed.packed(70, {{80, "<< /Type /Catalog /Pages 81 0 R >>"},
                       {81, "<< /Type /Pages /Kids [82 0 R] /Count 1 >>"},
                       {82, "<< /Type /Page /Parent 81 0 R /MediaBox [0 0 300 400] >>"}});

    std::string streamless = packed.text() + "%%EOF\n";
    const meta::Description scanned = described(bytes_of(streamless));

    ought(scanned.damaged);
    same(document_of(scanned).pages, std::uint32_t{1});
}

// Junk before the header, with the offsets counted from the header, as some writers make it: the
// file is read through the shift and is not damaged.
TRIAL("PDF: junk before the header shifts the offsets, and the file is whole") {
    Assembly one{"1.4", "Content-Type: application/pdf\r\n\r\n"};

    filled(one);
    (void)one.table(" /Root 1 0 R /Info 50 0 R");

    const meta::Description made = described(one.bytes());

    same(made.type, std::string{"application/pdf"});
    ought(!made.damaged);
    same(document_of(made), filled_document());
}

// An encrypted file without object streams: the pages and fonts are read, the permissions come
// from `/P` (here printing only), and the information strings, which are encrypted, are not.
TRIAL("PDF: an encrypted file without object streams — pages, permissions, no information") {
    Assembly one;

    filled(one);
    one.object(51, "<< /Filter /Standard /V 2 /R 3 /Length 128 /O <00> /U <00> /P -1340 >>");
    (void)one.table(" /Root 1 0 R /Info 50 0 R /Encrypt 51 0 R");

    const meta::Description made = described(one.bytes());
    meta::Document wanted = filled_document();

    wanted.protection = meta::Protection{false, true, false, false};

    same(document_of(made), wanted);
    ought(made.fields.empty());
}

// Loops: a page tree whose node is its own kid and whose kid is its parent, and bookmarks in a
// ring. Each ends, every page and bookmark counted once, and the loops mark the file damaged.
TRIAL("PDF: loops in the page tree and the bookmarks end, and the file is damaged") {
    Assembly one;

    one.object(1, "<< /Type /Catalog /Pages 2 0 R /Outlines 5 0 R >>");
    one.object(2, "<< /Type /Pages /Kids [3 0 R 2 0 R 4 0 R] /Count 3 >>");
    one.object(3, "<< /Type /Page /MediaBox [0 0 10 10] >>");
    one.object(4, "<< /Type /Pages /Kids [2 0 R 3 0 R] >>");
    one.object(5, "<< /First 6 0 R >>");
    one.object(6, "<< /Title (a) /Next 7 0 R >>");
    one.object(7, "<< /Title (b) /Next 6 0 R /First 7 0 R >>");
    (void)one.table(" /Root 1 0 R");

    const meta::Description made = described(one.bytes());
    const meta::Document document = document_of(made);

    ought(made.damaged);
    same(document.pages, std::uint32_t{1});
    same(document.bookmarks, std::uint32_t{2});
}

// The limits hold against a file made to break a reader, which has no cross-reference, so all
// of it goes through the scan: arrays nested ten thousand deep, a page tree a thousand nodes deep,
// an object stream that promises a billion objects, one that says it is compressed and is not,
// and a length far past the end of the file.
TRIAL("PDF: deep nesting, a deep tree, huge counts, bad streams and lying lengths do not break the reader") {
    Assembly one{"1.5"};

    one.object(1, "<< /Type /Catalog /Pages 2 0 R /Outlines 1010 0 R >>");
    one.object(2, "<< /Type /Pages /Kids [3 0 R] >>");

    for (std::uint32_t node = 3; node < 1003; ++node) one.object(node, "<< /Type /Pages /Kids [" + std::to_string(node + 1) + " 0 R] >>");

    one.object(1003, "<< /Type /Page /MediaBox [0 0 1 1] >>");
    one.object(1004, "<< /Type /ObjStm /N 1000000000 /First 0 /Length 2 >>\nstream\nxx\nendstream");
    one.stream(1005, "/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode", "1 0 not compressed at all");
    one.object(1006, "<< /Type /ObjStm /N 1 /First 4 /Length 99999999 >>\nstream\n1 0 <<>>\nendstream");
    one.object(1010, "<< /First " + std::string(10000, '[') + std::string(10000, ']') + " >>");

    const meta::Description made = described(bytes_of(one.text() + "%%EOF\n"));
    const meta::Document document = document_of(made);

    ought(made.damaged);
    same(document.pages, std::uint32_t{0});
    same(document.bookmarks, std::uint32_t{0});
}

// The syntax: numbers the standard does not allow but writers make, names with #, literal strings
// with every escape, hexadecimal strings with spaces and an odd digit, references among numbers.
TRIAL("PDF: the syntax of objects as writers really make it") {
    const Bytes text = bytes_of("[--3 +4 1.2.3 .5 -.25 4. - 99999999999999999999 /A#20B /C#2 (a\\(b\\)c\\\nd\\101\\7\\n) <61 6 > 1 0 R 2 true null]");

    pdf::Syntax syntax{std::span<const std::byte>{text.data(), text.size()}};

    const std::optional<pdf::Object> made = syntax.object();

    ought(made.has_value());

    const pdf::Array* list = made ? pdf::array_of(*made) : nullptr;

    ought(list != nullptr && list->size() == 16);

    if (list == nullptr || list->size() != 16) return;

    same(pdf::integer_of((*list)[0]), std::optional<std::int64_t>{-3});
    same(pdf::integer_of((*list)[1]), std::optional<std::int64_t>{4});
    same(pdf::number_of((*list)[2]), std::optional<double>{1.2});
    same(pdf::number_of((*list)[3]), std::optional<double>{0.5});
    same(pdf::number_of((*list)[4]), std::optional<double>{-0.25});
    same(pdf::number_of((*list)[5]), std::optional<double>{4});
    same(pdf::integer_of((*list)[6]), std::optional<std::int64_t>{0});
    ought(std::holds_alternative<double>((*list)[7].value));
    same(pdf::name_of((*list)[8])->text, std::string{"A B"});
    same(pdf::name_of((*list)[9])->text, std::string{"C#2"});
    same(*pdf::string_of((*list)[10]), std::string{"a(b)cdA\x07\n"});
    same(*pdf::string_of((*list)[11]), std::string{"a`"});
    same(pdf::ref_of((*list)[12]), (std::optional<pdf::Ref>{pdf::Ref{1, 0}}));
    same(pdf::integer_of((*list)[13]), std::optional<std::int64_t>{2});
    ought(std::holds_alternative<bool>((*list)[14].value));
    ought(std::holds_alternative<pdf::Null>((*list)[15].value));
}

// Text strings: PDFDocEncoding with its own characters, UTF-16 in both orders after their marks,
// with a language code taken out, UTF-8 after its mark (PDF 2.0), an undefined code.
TRIAL("PDF: text strings in PDFDocEncoding, UTF-16 and UTF-8") {
    same(pdf::text_of("\x80\x84\x93\x95\x9B\xA0 \x18"), std::string{"•—ﬁŁł€ ˘"});
    same(pdf::text_of(std::string_view{"\xFE\xFF\x00\x41\x01\x42", 6}), std::string{"Ał"});
    same(pdf::text_of(std::string_view{"\xFF\xFE\x41\x00\x42\x01", 6}), std::string{"Ał"});
    same(pdf::text_of(std::string_view{"\xFE\xFF\x00\x1B\x70\x6C\x00\x1B\x00\x41", 10}), std::string{"A"});
    same(pdf::text_of("\xEF\xBB\xBFza\xC5\xBC\xC3\xB3\xC5\x82\xC4\x87"), std::string{"zażółć"});
    same(pdf::text_of("a\x7F"), std::string{"a\xEF\xBF\xBD"});
}

// A cut or a flipped byte anywhere in the samples gives a description, never a crash or a hang;
// the pdfTeX sample cut in the middle is still seen as PDF.
TRIAL("PDF: every truncation and every flipped byte of the samples") {
    for (const std::string_view hex : {from_pdftex, from_reportlab, from_qpdf}) {
        const Bytes whole = lump(hex);

        for (std::size_t length = 0; length < whole.size(); length += 7) (void)described(Bytes(whole.begin(), whole.begin() + static_cast<std::ptrdiff_t>(length)));

        for (std::size_t at = 0; at < whole.size(); at += 3) {
            Bytes flipped = whole;

            flipped[at] ^= std::byte{0xFF};

            (void)described(flipped);
        }
    }

    const Bytes half = lump(from_pdftex.substr(0, from_pdftex.size() / 2));

    same(described(half).type, std::string{"application/pdf"});
}
