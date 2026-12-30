#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "tal/executor.hpp"
#include "tal/fs.hpp"
#include "tal/meta.hpp"
#include "tal/pixels.hpp"
#include "tal/testing.hpp"
#include "tal/trouble.hpp"

#include "libheif.hpp"

// The adapter of libheif: photos in HEIC of every shape cameras and programs give them (one image,
// tiles, thumbnails, turns, alpha, ten bits, 4:2:2 and 4:4:4), one in AVIF, and damaged ones. The
// images inside were coded by x265 and libaom, by way of FFmpeg, from flat colors; the files around
// them are put together here, so that each trial says what it needs. Without a decoder of HEVC in
// the system the trials of HEIC check only that such a file is not taken; the second run of this
// suite is one (test/CMakeLists.txt).

namespace {

using tal::Bytes;
using tal::media::Pixels;
using tal::media::Size;

namespace heif = tal::adapters::libheif;

// An image coded with HEVC: what its decoder has to know beforehand (the body of hvcC), and its
// data, each unit after four bytes of its length, both in hexadecimal.
struct Coded {
    std::string_view known;
    std::string_view data;
};

// Red, green, blue and light gray quarters, 64 by 48, 4:2:0, BT.601 of the full range.
constexpr Coded four{
     "0104080000009fa8000000001ef000fcfdf8f800000b03a00001001740010c01ffff0408000003009fa800000300001eba0240a1000100264201010408000003009fa8000003"
     "00001ea02083165baabc2e6c080000030008000003000840a2000100064401c1718312",
     "000001402801ac19d881dc58ec8fd7f000fffff6eaff21f776590729707f2df77ffe66effffbb70417f493162e34cc3860783aeacb3c459b3c2ff8d714950c9039bf0d6323cd"
     "fddd7e90f110f730f36abf0afc7866d7c15854a673865be579e941a73898fc3b1ee88d9af9d85d33bc2ca35ddd71853133cffc90f9d10aee67ecadfd11f4399989d4d92ebdc5"
     "c35db7206f021cc20f786b157c6597742f11c5dbff7b21aa4a14800b03f35b624aa61ae3f16edf639a8cc54027b0582041bf44d89d1e3bb295ab7df2e3b2d987d82e6d027b5e"
     "87d12fe3fbc79f973e576f122c7c65bf1d64d00d6c4bf7e458aa7e0fda80dd2de7cc86d376b99f5bc7e1f6f6bf823e48042ba033059eadc274c95486d38fc1060400e782ecfc"
     "d178258e92f9cd97c9ac3aec80263c77f0f06ecb925d15edc68fde44bcabb9a532cc5be56bddd3de76749fa0"};

// The same in ten bits, BT.2020 of the limited range.
constexpr Coded four_deep{
     "0104080000009da8000000001ef000fcfdfafa00000b03a00001001740010c01ffff0408000003009da800000300001eba0240a1000100264201010408000003009da8000003"
     "00001ea020831365baabc2e6808000000300800000030084a2000100064401c1718312",
     "000000842801ac19d9cec380ec8fd7f0ddfffff307fc87d7d5441ca5c1fd1f61fffa668fffed29b05fd093162e34bd9c3d41d7518ca2cb3c2ff87554950c6c5dafc50c8c34ce"
     "5c4c76e5c81b6ad6ee0fab2479ed1e491d1b54b7a12cc0c9afd3db835fae5f6171afe758cf6c6f24f0bdc33d728d05756b7d2f1f7f4f47f6bfb7d99f3530c2c79740"};

// The same in 4:2:2, BT.709 of the limited range.
constexpr Coded four_wide{
     "0104080000009d28000000001ef000fcfef8f800000b03a00001001740010c01ffff0408000003009d2800000300001eba0240a1000100264201010408000003009d28000003"
     "00001eb02083165baabc2e68080000030008000003000840a2000100064401c1718312",
     "000001022801ac19d881f8e8ed0a38bfcd9fffffefe7fc87d7aba41f2a95dff08ebfffe21dffff82311dbe80e196801ff35246ec3e8cd2ab786f5e69fef471a3ce63dc0fdf93"
     "e47f0e83fffbe05f8eef8039ee700f3b4c32ef54970cb0efc8cfc1265f0065fc248e3630e3fa09adff7130f4246b9ce05c3a3a5bdde553e3dec717bc9a2bd82a71e4678d84d4"
     "a02cbdcf869b931fd57ec7b24ce06ad11e88083eb6efcd017d01de8deb1683cf6541c31f748d93db2b6e79fd932e809a5af291f588e052c1f37ae53aa321ba34f9c312278490"
     "859c02df73befebe4adcd19dc650040669eb10bb2722107d86af710d6cd451d89186764e3bc7e3f767d690fed5fa27fa45288f9c"};

// The same in 4:4:4 as green, blue and red.
constexpr Coded four_plain{
     "0104080000009e28000000001ef000fcfff8f800000b03a00001001740010c01ffff0408000003009e2800000300001eba0240a1000100294201010408000003009e28000003"
     "00001e90041062cb755785cdc08080010000030001000003000108a2000100084401c17030603120",
     "000000e22801ac19d9cde380ec8fd7f92ebfffff578ff21f63ab107340a1fefc7c7fffbc88417e809391c07341b7dfb004fffe9d9255017a1e856b8335adf5ce3f0bb7b1fc09"
     "fd2f9f328b8fcda28e0b7b632243be961e521205774ee984d876a68ada595019732a6f39f0faf7f21f90218bfc57121d6efc0300a05ad75d8c84616de2141a7253288dc673c0"
     "dd29690aa0bca604914ac063f8c0359ef9c5af6dbfc201ad0537ea900bb23c2701f753e717e52160c16c1fc74623109496a56566757ac0697bba49a3e4804d2bc6f188995780"
     "058cda304ef3231ba6d00a17f8ccb3a5b80fe18c"};

// Yellow alone, 32 by 24.
constexpr Coded yellow{
     "0104080000009fa8000000001ef000fcfdf8f800000b03a00001001740010c01ffff0408000003009fa800000300001eba0240a1000100254201010408000003009fa8000003"
     "00001ea0421965baabc2e6c08000000300800000030084a2000100064401c1718112",
     "0000001b2801ac19e0ec8e37f5239fffff45bff21e45a641e5bb80e80cd5de"};

// A tile of 256 by 256, red.
constexpr Coded tile_red{
     "0104080000009fa8000000003cf000fcfdf8f800000b03a00001001740010c01ffff0408000003009fa800000300003cba0240a1000100274201010408000003009fa8000003"
     "00003ca00808040596eaaf0b9b020000030002000003000210a2000100064401c1718312",
     "000001062801ac19c205f460f739ee7358c5ad70ec8fd7f000fffff6eaff21f776590735d90534298d44be7d0c23700000b780e2468ec13153bee30fa1846e0000030002eed6"
     "2fe1512f9f4308dc00000300000301534e12f9f4308dc000000300000300070c5465aeb9300000030000030000049402adc00000030000030000030001cb0000030000030000"
     "03000003000066400000030000030000030000030007c400000300000300000300000300868000000300000300000300000303f2000003000003000003000016700000030000"
     "03000003000087800000030000030000030001e10000030000030000030007040000030000030000030013f0000003000003000003002ae0"};

// A tile of 256 by 256, green.
constexpr Coded tile_green{
     "0104080000009fa8000000003cf000fcfdf8f800000b03a00001001740010c01ffff0408000003009fa800000300003cba0240a1000100274201010408000003009fa8000003"
     "00003ca00808040596eaaf0b9b020000030002000003000210a2000100064401c1718312",
     "000001052801ac19c205ec60f739ee7358c5ad70ec8e37999fffffb6cbffffd5d3e41cd76414d0a63512f9f4308dc00002dee2468ec13153bee30fa1846e0000030002eed62f"
     "e1512f9f4308dc00000300000301534e12f9f4308dc000000300000300070c5465aeb9300000030000030000049402adc00000030000030000030001cb000003000003000003"
     "000003000066400000030000030000030000030007c400000300000300000300000300868000000300000300000300000303f200000300000300000300001670000003000003"
     "000003000087800000030000030000030001e10000030000030000030007040000030000030000030013f0000003000003000003002ae0"};

// A tile of 256 by 256, blue.
constexpr Coded tile_blue{
     "0104080000009fa8000000003cf000fcfdf8f800000b03a00001001740010c01ffff0408000003009fa800000300003cba0240a1000100274201010408000003009fa8000003"
     "00003ca00808040596eaaf0b9b020000030002000003000210a2000100064401c1718312",
     "000001062801ac19c205f460f739ee7358c5ad70ec8fd7f6961febff3b1ffffcbf290735d90534298d44be7d0c23700000b780e2468ec13153bee30fa1846e0000030002eed6"
     "2fe1512f9f4308dc00000300000301534e12f9f4308dc000000300000300070c5465aeb9300000030000030000049402adc00000030000030000030001cb0000030000030000"
     "03000003000066400000030000030000030000030007c400000300000300000300000300868000000300000300000300000303f2000003000003000003000016700000030000"
     "03000003000087800000030000030000030001e10000030000030000030007040000030000030000030013f0000003000003000003002ae0"};

// A tile of 256 by 256, light.
constexpr Coded tile_light{
     "0104080000009fa8000000003cf000fcfdf8f800000b03a00001001740010c01ffff0408000003009fa800000300003cba0240a1000100274201010408000003009fa8000003"
     "00003ca00808040596eaaf0b9b020000030002000003000210a2000100064401c1718312",
     "000000fc2801ac19c205b45ef739ee7318c5ad70ed4e955fe051d282b228ead069eeed726fe39680000df8e2451d5a0d3dddae4dfc72d00000030042c0d62a9eeed726fe3968"
     "000003000007bc4876b937f1cb4000000300000300161054b6d52340000003000003000009e802b1a00000030000030000030002f60000030000030000030000030000928000"
     "00030000030000030000030008c8000003000003000003000003008680000003000003000003000006940000030000030000030000202000000300000300000300008d800000"
     "0300000300000300027a0000030000030000030007dc000003000003000003001530000003000003000003002e60"};

// Gray, its left half white and the right one 64, 64 by 48: a plane of alpha.
constexpr Coded veil{
     "0104080000009fe8000000001ef000fcfcf8f800000b03a00001001740010c01ffff0408000003009fe800000300001eba0240a1000100254201010408000003009fe8000003"
     "00001ec0820c596eaaf0b9b02000000300200000030021a2000100064401c1718312",
     "000000922801ac19d9c63f80f3407fdd00550c1ffeba1627a0ed32b4de7de72abbf0eb5f97e3f8afe3dffbbbf0cc5ffde4e673fa32ee4f8fdb7ff0113fb178ea4baf552e3fcf"
     "4d5139f9d9c6efdeb3ee8f8ee0e7f7c634bfc0afc8d3e8a3bf73d55f94c82e83168e571d2c01f9ff10fc2c6b6d94a84647d138efa5bd2d3d869cf6c1ff46af37de0181eb5973"
     "73fa85ede50007a11bf4"};

// A photo in AVIF of the four quarters of `four`, as FFmpeg wrote it.
constexpr std::string_view avif =
    "00000020667479706176696600000000617669666d6966316d6961664d413142000000f96d657461000000000000002f68646c72000000000000000070696374000000000000"
    "0000000000005069637475726548616e646c6572000000000e7069746d0000000000010000001e696c6f63000000004400000100010000000100000121000000470000002869"
    "696e660000000000010000001a696e6665020000000001000061763031436f6c6f72000000006a697072700000004b6970636f00000014697370650000000000000040000000"
    "30000000107069786900000000030808080000000c6176314381000c0000000013636f6c726e636c78000200020006800000001769706d610000000000000001000104010283"
    "040000004f6d6461740a0918157fbdb204040d08323a445000001000015ade082deab10bd263d882a36a6d1075353ba4f824adbfbe6712f5a5336f686fe0df2b92931e01d475"
    "0e7280b88a2638a9ccea";

// The colors of the quarters of `four`, from the top left, as red, green and blue.
constexpr int quarters[4][3] = {{200, 40, 40}, {40, 200, 40}, {40, 40, 200}, {220, 220, 220}};

// Bytes from a string of lower-case hexadecimal digits, two digits a byte.
[[nodiscard]] Bytes lump(std::string_view hex) {
    Bytes made;

    const auto value = [](char one) { return one >= '0' && one <= '9' ? one - '0' : one - 'a' + 10; };

    for (std::size_t at = 0; at + 1 < hex.size(); at += 2) made.push_back(static_cast<std::byte>(value(hex[at]) * 16 + value(hex[at + 1])));

    return made;
}

// Puts `more` after `into`.
void append(Bytes& into, const Bytes& more) { into.insert(into.end(), more.begin(), more.end()); }

// The bytes of `text`.
[[nodiscard]] Bytes bytes_of(std::string_view text) {
    Bytes made;

    for (const char one : text) made.push_back(static_cast<std::byte>(one));

    return made;
}

// `value` as a big-endian number of `much` bytes.
[[nodiscard]] Bytes big(std::uint64_t value, std::size_t much) {
    Bytes made(much);

    for (std::size_t at = 0; at < much; ++at) made[much - 1 - at] = static_cast<std::byte>(value >> (8 * at));

    return made;
}

// `parts` one after another.
[[nodiscard]] Bytes joined(const std::vector<Bytes>& parts) {
    Bytes made;

    for (const Bytes& one : parts) append(made, one);

    return made;
}

// A box of `type` around `body`.
[[nodiscard]] Bytes box(std::string_view type, const Bytes& body) { return joined({big(8 + body.size(), 4), bytes_of(type), body}); }

// A box of `type` with its version and flags before `body`.
[[nodiscard]] Bytes full(std::string_view type, int version, std::uint64_t flags, const Bytes& body) {
    return box(type, joined({big(static_cast<std::uint64_t>(version), 1), big(flags, 3), body}));
}

// The property that says a size.
[[nodiscard]] Bytes extent(std::uint32_t width, std::uint32_t height) { return full("ispe", 0, 0, joined({big(width, 4), big(height, 4)})); }

// The property that says the colors: the matrix by its number in H.273, and whether the range is
// full.
[[nodiscard]] Bytes colors(int matrix, bool whole) {
    return box("colr", joined({bytes_of("nclx"), big(1, 2), big(13, 2), big(static_cast<std::uint64_t>(matrix), 2), big(whole ? 0x80 : 0, 1)}));
}

// A file of HEIF put together: items with their properties, and what refers to what.
class Assembled {
public:
    // Adds an item of `type` with `data`, turned and described by `properties`, those it has in
    // common with another written once; gives its number.
    int add(std::string_view type, Bytes data, const std::vector<Bytes>& properties = {}) {
        Item made{std::string{type}, std::move(data), {}};

        for (const Bytes& one : properties) {
            const auto found = std::find(properties_.begin(), properties_.end(), one);

            made.properties.push_back(static_cast<std::size_t>(found - properties_.begin()) + 1);

            if (found == properties_.end()) properties_.push_back(one);
        }

        items_.push_back(std::move(made));

        return static_cast<int>(items_.size());
    }

    // Adds the image `coded` of `width` by `height`, with `more` properties.
    int add(const Coded& coded, std::uint32_t width, std::uint32_t height, const std::vector<Bytes>& more = {}) {
        std::vector<Bytes> properties{box("hvcC", lump(coded.known)), extent(width, height)};

        properties.insert(properties.end(), more.begin(), more.end());

        return add("hvc1", lump(coded.data), properties);
    }

    // Says that the item `from` refers to `whom` as `type`.
    void refer(std::string_view type, int from, const std::vector<int>& whom) {
        Bytes made = joined({big(static_cast<std::uint64_t>(from), 2), big(whom.size(), 2)});

        for (const int one : whom) append(made, big(static_cast<std::uint64_t>(one), 2));

        append(references_, box(type, made));
    }

    // The file, its photo the item `primary`.
    [[nodiscard]] Bytes file(int primary) const {
        const Bytes start = box("ftyp", joined({bytes_of("heic"), big(0, 4), bytes_of("mif1heic")}));
        const Bytes meta = described(primary, start.size() + described(primary, 0).size() + 8);
        Bytes data;

        for (const Item& one : items_) append(data, one.data);

        return joined({start, meta, box("mdat", data)});
    }

private:
    struct Item {
        std::string type;
        Bytes data;
        std::vector<std::size_t> properties;
    };

    // The meta box, the data of the items lying one after another from `at` of the file.
    [[nodiscard]] Bytes described(int primary, std::uint64_t at) const {
        Bytes kinds = big(items_.size(), 2);
        Bytes places = joined({lump("4400"), big(items_.size(), 2)});
        Bytes owned = big(items_.size(), 4);
        std::uint64_t number = 0;

        for (const Item& one : items_) {
            ++number;
            append(kinds, full("infe", 2, 0, joined({big(number, 2), big(0, 2), bytes_of(one.type), big(0, 1)})));
            append(places, joined({big(number, 2), big(0, 2), big(1, 2), big(at, 4), big(one.data.size(), 4)}));
            append(owned, joined({big(number, 2), big(one.properties.size(), 1)}));

            for (const std::size_t property : one.properties) append(owned, big(0x80 | property, 1));

            at += one.data.size();
        }

        const Bytes handler = full("hdlr", 0, 0, joined({big(0, 4), bytes_of("pict"), Bytes(13, std::byte{0})}));
        const Bytes properties = box("iprp", joined({box("ipco", joined(properties_)), full("ipma", 0, 0, owned)}));

        return full("meta", 0, 0,
                    joined({handler, full("pitm", 0, 0, big(static_cast<std::uint64_t>(primary), 2)), full("iloc", 0, 0, places), full("iinf", 0, 0, kinds),
                            references_.empty() ? Bytes{} : full("iref", 0, 0, references_), properties}));
    }

    std::vector<Item> items_;
    std::vector<Bytes> properties_;
    Bytes references_;
};

// A file of one photo, `coded`, of 64 by 48, with `more` properties.
[[nodiscard]] Bytes alone(const Coded& coded, const std::vector<Bytes>& more = {}) {
    Assembled made;

    return made.file(made.add(coded, 64, 48, more));
}

// A file of a photo of the four quarters with thumbnails of yellow, each said to be of a size of
// `thumbnails`.
[[nodiscard]] Bytes thumbed(const std::vector<Size>& thumbnails) {
    Assembled made;
    const int photo = made.add(four, 64, 48);

    for (const Size& one : thumbnails) made.refer("thmb", made.add(yellow, one.width, one.height), {photo});

    return made.file(photo);
}

// A photo of `columns` by `rows` tiles, `width` by `height` in all, the colors of `quarters` told
// off in turn.
[[nodiscard]] Bytes tiled(int columns, int rows, std::uint32_t width, std::uint32_t height) {
    constexpr const Coded* colored_tiles[4] = {&tile_red, &tile_green, &tile_blue, &tile_light};
    Assembled made;
    std::vector<int> all;

    for (int y = 0; y < rows; ++y)
        for (int x = 0; x < columns; ++x) all.push_back(made.add(*colored_tiles[(y % 2) * 2 + x % 2], 256, 256));

    const Bytes grid = joined({big(0, 1), big(1, 1), big(static_cast<std::uint64_t>(rows - 1), 1), big(static_cast<std::uint64_t>(columns - 1), 1), big(width, 4), big(height, 4)});
    const int photo = made.add("grid", grid, {extent(width, height)});

    made.refer("dimg", photo, all);

    return made.file(photo);
}

// The photo `given` as the adapter gives it, towards `most`.
[[nodiscard]] Pixels pictured(const Bytes& given, Size most = {}) {
    Pixels made;

    heif::decoding()->decode(
        given,
        [&made](std::span<const std::byte> rgba, Size size, std::chrono::milliseconds after) {
            made = Pixels{size, {tal::media::Still{Bytes(rgba.begin(), rgba.end()), after}}};

            return true;
        },
        most);

    return made;
}

// The band `band` of the pixel at `x`, `y` of `image`.
[[nodiscard]] int band_at(const Pixels& image, std::uint32_t x, std::uint32_t y, std::size_t band) {
    return std::to_integer<int>(image.stills().front().rgba[(std::size_t{y} * image.size().width + x) * 4 + band]);
}

// Whether the pixel at `x`, `y` of `image` is `color`, within the few levels a codec loses.
[[nodiscard]] bool colored(const Pixels& image, std::uint32_t x, std::uint32_t y, const int (&color)[3]) {
    for (std::size_t band = 0; band < 3; ++band)
        if (std::abs(band_at(image, x, y, band) - color[band]) > 4) return false;

    return true;
}

// Whether `image` has the four quarters of color where `four` has them.
[[nodiscard]] bool quartered(const Pixels& image) {
    const Size size = image.size();

    return colored(image, size.width / 4, size.height / 4, quarters[0]) && colored(image, size.width * 3 / 4, size.height / 4, quarters[1]) &&
           colored(image, size.width / 4, size.height * 3 / 4, quarters[2]) && colored(image, size.width * 3 / 4, size.height * 3 / 4, quarters[3]);
}

// The trouble decoding `given` meets, or none.
[[nodiscard]] std::optional<tal::Kind> trouble_of(const Bytes& given) {
    try {
        (void)pictured(given);
    } catch (const tal::Trouble& why) {
        return why.kind();
    }

    return std::nullopt;
}

constexpr int yellow_color[3] = {220, 200, 40};

}

// A file is taken by its marks alone, and only where the system decodes what it needs; whatever is
// not taken is unsupported.
TRIAL("HEIF: taken as far as the system reads it") {
    const heif::Reads reads = heif::reads();
    const Bytes heic = alone(four);
    const std::shared_ptr<tal::media::Decoding> decoding = heif::decoding();

    SAME(decoding->name(), std::string_view{"libheif"});
    SAME(decoding->takes(heic), reads.heic);
    SAME(decoding->takes(std::span{heic}.first(24)), reads.heic);
    SAME(decoding->takes(lump(avif)), reads.avif);
    SAME(decoding->sized(heic).has_value(), reads.heic);

    if (!reads.heic) SAME(trouble_of(heic), std::optional{tal::Kind::unsupported});

    for (const Bytes& one : {Bytes{}, bytes_of("ftyp"), lump("ffd8ffe000104a464946000101000001"), box("ftyp", joined({bytes_of("isom"), big(0, 4), bytes_of("mp41")})),
                             box("ftyp", joined({bytes_of("qt  "), bytes_of("heic"), bytes_of("qt  ")}))}) {
        OUGHT(!decoding->takes(one));
        SAME(decoding->sized(one), std::optional<Size>{});
        SAME(trouble_of(one), std::optional{tal::Kind::unsupported});
    }
}

// The same photo in every sampling and depth comes out in the same colors.
TRIAL("HEIF: one photo in 4:2:0, 4:2:2 and 4:4:4, in eight bits and in ten") {
    if (!heif::reads().heic) return;

    for (const Bytes& one : {alone(four, {colors(6, true)}), alone(four_deep, {colors(9, false)}), alone(four_wide, {colors(1, false)}), alone(four_plain, {colors(0, true)})}) {
        const Pixels made = pictured(one);

        SAME(heif::decoding()->sized(one), (std::optional{Size{64, 48}}));
        SAME(made.size(), (Size{64, 48}));
        OUGHT(quartered(made));
        SAME(band_at(made, 10, 10, 3), 255);
    }

    const Pixels gray = pictured(alone(veil));

    SAME(gray.size(), (Size{64, 48}));
    OUGHT(colored(gray, 10, 10, {255, 255, 255}));
    OUGHT(colored(gray, 50, 40, {64, 64, 64}));
}

// The pixels come as the file has them, however the photo is turned, and the metadata say the turn:
// a preview turns the photo once.
TRIAL("HEIF: a turned photo is turned once") {
    if (!heif::reads().heic) return;

    tal::Loop loop;
    const auto memory = std::make_shared<tal::fs::Memory>();
    const tal::Port<tal::fs::Files> files{memory};
    const auto before = tal::defaults().get<tal::media::Decoding>();

    tal::defaults().set<tal::media::Decoding>(heif::decoding());

    struct Turned {
        std::vector<Bytes> properties;
        int corners[4];
        Size size;
    };

    const tal::Path where{"/turned.heic"};
    const Size lying{32, 24};
    const Size standing{24, 32};
    const Bytes left = box("irot", big(1, 1));
    const Bytes around = box("irot", big(2, 1));
    const Bytes right = box("irot", big(3, 1));
    const Bytes across = box("imir", big(1, 1));
    const Bytes down = box("imir", big(0, 1));

    for (const Turned& one : {Turned{{}, {0, 1, 2, 3}, lying}, Turned{{across}, {1, 0, 3, 2}, lying}, Turned{{around}, {3, 2, 1, 0}, lying}, Turned{{down}, {2, 3, 0, 1}, lying},
                              Turned{{right}, {2, 0, 3, 1}, standing}, Turned{{left}, {1, 3, 0, 2}, standing}, Turned{{right, across}, {0, 2, 1, 3}, standing},
                              Turned{{left, across}, {3, 1, 2, 0}, standing}}) {
        const Bytes file = alone(four, one.properties);

        OUGHT(quartered(pictured(file)));

        tal::wait(loop, files->write(where, file));

        const Pixels shown = tal::wait(loop, tal::media::previewed(where, Size{32, 32}, files));

        SAME(shown.size(), one.size);

        for (std::uint32_t corner = 0; corner < 4; ++corner)
            OUGHT(colored(shown, corner % 2 == 0 ? 4 : shown.size().width - 5, corner / 2 == 0 ? 4 : shown.size().height - 5, quarters[one.corners[corner]]));
    }

    tal::defaults().set<tal::media::Decoding>(before);
}

// Tiles make one photo, cut to its size; one over the ceiling of a frame comes reduced, as far as
// what is wanted lets it.
TRIAL("HEIF: a photo of tiles, and one over the ceiling") {
    if (!heif::reads().heic) return;

    const Pixels small = pictured(tiled(2, 2, 500, 400));

    SAME(small.size(), (Size{500, 400}));
    OUGHT(colored(small, 10, 10, quarters[0]));
    OUGHT(colored(small, 499, 10, quarters[1]));
    OUGHT(colored(small, 10, 399, quarters[2]));
    OUGHT(colored(small, 499, 399, quarters[3]));

    const Bytes large = tiled(14, 10, 3580, 2550);

    SAME(heif::decoding()->sized(large), (std::optional{Size{3580, 2550}}));

    const Pixels halved = pictured(large);

    SAME(halved.size(), (Size{1790, 1275}));
    OUGHT(colored(halved, 0, 0, quarters[0]));
    OUGHT(colored(halved, 128, 0, quarters[1]));
    OUGHT(colored(halved, 1789, 1274, quarters[3]));
    SAME(pictured(large, Size{448, 320}).size(), (Size{895, 638}));
    SAME(pictured(large, Size{400, 300}).size(), (Size{448, 319}));
}

// The smallest thumbnail that covers what is wanted stands for the photo; one too small, of other
// proportions or damaged does not.
TRIAL("HEIF: a thumbnail in place of the photo") {
    if (!heif::reads().heic) return;

    const Bytes file = thumbed({Size{32, 24}});

    SAME(heif::decoding()->sized(file), (std::optional{Size{64, 48}}));
    OUGHT(colored(pictured(file, Size{32, 24}), 5, 5, yellow_color));
    OUGHT(colored(pictured(file, Size{8, 6}), 0, 0, yellow_color));
    OUGHT(quartered(pictured(file, Size{33, 24})));
    OUGHT(quartered(pictured(file)));

    Assembled barred;
    const int photo = barred.add(four, 64, 48);

    barred.refer("thmb", barred.add(tile_red, 256, 256), {photo});
    OUGHT(quartered(pictured(barred.file(photo), Size{8, 6})));

    Assembled spoiled;
    const int whole = spoiled.add(four, 64, 48);

    spoiled.refer("thmb", spoiled.add("hvc1", Bytes(40, std::byte{0}), {box("hvcC", lump(yellow.known)), extent(32, 24)}), {whole});
    OUGHT(quartered(pictured(spoiled.file(whole), Size{16, 12})));
}

// A plane of alpha of its own item is the alpha of the photo.
TRIAL("HEIF: alpha") {
    if (!heif::reads().heic) return;

    Assembled made;
    const int photo = made.add(four, 64, 48);

    made.refer("auxl", made.add(veil, 64, 48, {full("auxC", 0, 0, joined({bytes_of("urn:mpeg:hevc:2015:auxid:1"), big(0, 1)}))}), {photo});

    const Pixels shown = pictured(made.file(photo));

    OUGHT(quartered(shown));
    OUGHT(band_at(shown, 5, 5, 3) >= 252);
    OUGHT(std::abs(band_at(shown, 60, 40, 3) - 64) <= 3);
}

TRIAL("HEIF: a photo in AVIF") {
    if (!heif::reads().avif) return;

    const Pixels made = pictured(lump(avif));

    SAME(made.size(), (Size{64, 48}));
    OUGHT(quartered(made));
}

// A photo of more pixels than are read, and one without any, are refused before they are decoded.
TRIAL("HEIF: a size over the limit, and none") {
    if (!heif::reads().heic) return;

    Assembled vast;

    OUGHT(trouble_of(vast.file(vast.add(four, 60000, 60000))).has_value());

    Assembled empty;

    OUGHT(trouble_of(empty.file(empty.add(four, 0, 48))).has_value());
}

// Every truncation and every flipped byte gives a photo or a trouble, never a crash; ASan and UBSan
// watch it in their builds.
TRIAL("HEIF: every truncation and every flipped byte") {
    if (!heif::reads().heic) return;

    const Bytes file = thumbed({Size{32, 24}});
    const auto tried = [](const Bytes& given) {
        try {
            (void)heif::decoding()->sized(given);
            (void)pictured(given);
            (void)pictured(given, Size{16, 12});
        } catch (const tal::Trouble&) {
        }
    };

    for (std::size_t much = 0; much < file.size(); ++much) tried(Bytes(file.begin(), file.begin() + static_cast<std::ptrdiff_t>(much)));

    for (std::size_t at = 0; at < file.size(); ++at) {
        Bytes spoiled = file;

        spoiled[at] ^= std::byte{0xFF};
        tried(spoiled);
    }
}
