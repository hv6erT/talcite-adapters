#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "tal/executor.hpp"
#include "tal/pixels.hpp"
#include "tal/trouble.hpp"

#include "tal/testing.hpp"

#include "stb.hpp"

// The adapter of stb_image for tal-media's port `Decoding`, on files written by other encoders:
// Pillow for the PNG with alpha, the 16-bit PNG, the BMP and both JPEGs (libjpeg underneath),
// ImageMagick for the interlaced PNG with a palette and a transparent entry, which Pillow cannot
// write. The lossless ones must come out to the byte; the JPEGs within a few levels of the color
// libjpeg decodes them to, since decoders of JPEG may round differently and still be right.

namespace {

using tal::Bytes;
using tal::media::Pixels;
using tal::media::Size;

// Bytes from a string of lower-case hexadecimal digits.
Bytes lump(std::string_view hex) {
    Bytes made;

    made.reserve(hex.size() / 2);

    const auto value = [](char one) { return one >= '0' && one <= '9' ? one - '0' : one - 'a' + 10; };

    for (std::size_t at = 0; at + 1 < hex.size(); at += 2)
        made.push_back(static_cast<std::byte>(value(hex[at]) * 16 + value(hex[at + 1])));

    return made;
}

constexpr std::string_view clear =
    "89504e470d0a1a0a0000000d49484452000000030000000208060000009d74661a000000234944415478da63f8cfc0f0"
    "9fe13f430303c37f06062e11b9ff27528c1cfeffffff1f007b9d0b52a178d1ef0000000049454e44ae426082";

constexpr std::string_view laced =
    "89504e470d0a1a0a0000000d4948445200000004000000040803000001e9285eda0000000c504c5445000000ff000000"
    "ff000000ff9bc013dc0000000174524e530040e6d866000000194944415408d705c1010100000001a0f0ffb34295cc22"
    "1d931e010900194b2259980000000049454e44ae426082";

constexpr std::string_view deep =
    "89504e470d0a1a0a0000000d494844520000000200000001100000000081d9fc150000000d49444154785e636060f8ff"
    "1f00030201ff5ae84d210000000049454e44ae426082";

constexpr std::string_view plain =
    "424d4e0000000000000036000000280000000300000002000000010018000000000018000000c40e0000c40e00000000"
    "0000000000001e140a3264c8ffffff0000000000ff00ff00ff0000000000";

constexpr std::string_view solid =
    "ffd8ffe000104a46494600010100000100010000ffdb0043000201010101010201010102020202020403020202020504"
    "040304060506060605060606070908060709070606080b08090a0a0a0a0a06080b0c0b0a0c090a0a0affdb0043010202"
    "02020202050303050a0706070a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"
    "0a0a0a0a0a0a0a0a0a0a0a0a0a0affc00011080008001003012200021101031101ffc4001f0000010501010101010100"
    "000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d010203000411051221"
    "31410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a"
    "434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a9293949596979899"
    "9aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1"
    "f2f3f4f5f6f7f8f9faffc4001f0100030101010101010101010000000000000102030405060708090a0bffc400b51100"
    "020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f015"
    "6272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a63646566676869"
    "6a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4"
    "c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffda000c03010002110311003f00f4"
    "8a28a2bfcfb3fd0c3fffd9";

constexpr std::string_view steps =
    "ffd8ffe000104a46494600010100000100010000ffdb0043000201010101010201010102020202020403020202020504"
    "040304060506060605060606070908060709070606080b08090a0a0a0a0a06080b0c0b0a0c090a0a0affdb0043010202"
    "02020202050303050a0706070a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"
    "0a0a0a0a0a0a0a0a0a0a0a0a0a0affc20011080008001003012200021101031101ffc400150001010000000000000000"
    "0000000000000006ffc40014010100000000000000000000000000000008ffda000c03010002100310000001a407d437"
    "ffc40014100100000000000000000000000000000010ffda00080101000105023fffc400141101000000000000000000"
    "00000000000000ffda0008010301013f017fffc40014110100000000000000000000000000000000ffda000801020101"
    "3f017fffc40014100100000000000000000000000000000010ffda0008010100063f023fffc400141001000000000000"
    "00000000000000000010ffda0008010100013f213fffda000c0301000200030000001003ffc400141101000000000000"
    "00000000000000000000ffda0008010301013f107fffc40014110100000000000000000000000000000000ffda000801"
    "0201013f107fffc40014100100000000000000000000000000000010ffda0008010100013f103fffd9";

// The image `hex` decoded by stb through tal-media, at `want` (the file's size when empty).
Pixels pixels(std::string_view hex, Size want = {}) {
    tal::Loop loop;

    return tal::wait(loop, tal::media::decoded(lump(hex), want, tal::Optional<tal::media::Decoding>{tal::adapters::stb::decoding()}));
}

// The bands of every pixel of the only frame of `one`, in order, as numbers.
std::vector<int> bands(const Pixels& one) {
    std::vector<int> made;

    for (const std::byte each : one.stills().front().rgba) made.push_back(std::to_integer<int>(each));

    return made;
}

// What decoding `given` with stb directly threw: its kind and message, or "none".
std::string refusal(const Bytes& given) {
    try {
        tal::adapters::stb::decoding()->decoded(given, [](auto, auto, auto) { return true; });
    } catch (const tal::Trouble& why) {
        return std::string{tal::spoken(why.kind())} + ": " + why.what();
    }

    return "none";
}

}

TRIAL("tal stb: PNG with alpha, an interlaced palette with a clear entry, and 16 bits, to the byte") {
    const Pixels clean = pixels(clear);

    OUGHT(clean.size() == (Size{3, 2}));
    SAME(clean.stills().size(), std::size_t{1});
    SAME(clean.stills().front().after.count(), 0LL);
    OUGHT(bands(clean) == (std::vector<int>{255, 0, 0, 255, 0, 255, 0, 128, 0, 0, 255, 0, 10, 20, 30, 255, 200, 100, 50, 64, 255, 255, 255, 255}));

    const Pixels woven = pixels(laced);
    const std::vector<int> tones[4] = {{0, 0, 0, 0}, {255, 0, 0, 255}, {0, 255, 0, 255}, {0, 0, 255, 255}};
    std::vector<int> pattern;

    for (std::uint32_t y = 0; y < 4; ++y)
        for (std::uint32_t x = 0; x < 4; ++x) pattern.insert(pattern.end(), tones[(x + y) % 4].begin(), tones[(x + y) % 4].end());

    OUGHT(woven.size() == (Size{4, 4}));
    OUGHT(bands(woven) == pattern);
    OUGHT(bands(pixels(deep)) == (std::vector<int>{0, 0, 0, 255, 255, 255, 255, 255}));
}

TRIAL("tal stb: BMP bottom-up to the byte, opaque") {
    const Pixels one = pixels(plain);

    OUGHT(one.size() == (Size{3, 2}));
    OUGHT(bands(one) == (std::vector<int>{255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 10, 20, 30, 255, 200, 100, 50, 255, 255, 255, 255, 255}));
}

TRIAL("tal stb: baseline and progressive JPEG within a few levels of libjpeg") {
    for (const std::string_view hex : {solid, steps}) {
        const Pixels one = pixels(hex);
        const std::vector<int> these = bands(one);
        const int expected[4] = {240, 121, 31, 255};
        bool near = these.size() == std::size_t{16 * 8 * 4};

        for (std::size_t at = 0; at < these.size(); ++at) near = near && these[at] - expected[at % 4] <= 3 && expected[at % 4] - these[at] <= 3;

        OUGHT(one.size() == (Size{16, 8}));
        OUGHT(near);
    }
}

TRIAL("tal stb: shrunk through tal-media like any decoder") {
    const Pixels one = pixels(solid, {4, 2});

    OUGHT(one.size() == (Size{4, 2}));
    SAME(one.stills().front().rgba.size(), std::size_t{4 * 2 * 4});
    OUGHT(std::to_integer<int>(one.stills().front().rgba[3]) == 255);
}

// What stb cannot read is malformed with stb's reason; a canvas over the ceiling is refused from
// the header, before stb allocates it (stb reads a PNG's header up to the first IDAT, looking for
// tRNS, so the sample holds an empty one); the name says which stb it is.
TRIAL("tal stb: damage is malformed with stb's reason, a canvas over the ceiling is full") {
    const Bytes whole = lump(clear);

    SAME(refusal(Bytes(whole.begin(), whole.begin() + 40)).rfind("malformed: stb_image: ", 0), std::size_t{0});
    SAME(refusal(lump("424d000000")).rfind("malformed: stb_image: ", 0), std::size_t{0});
    SAME(refusal(lump("89504e470d0a1a0a0000000d4948445200000fa0000007d108060000001dee73010000000049444154" "35af061e")), std::string{"full: The canvas of the image is over the ceiling."});
    SAME(refusal(lump("89504e470d0a1a0a0000000d4948445200000fa0000007d00806000000d6b2a0a40000000049444154" "35af061e")).rfind("malformed: stb_image: ", 0), std::size_t{0});
    SAME(refusal(whole), std::string{"none"});
    SAME(std::string{tal::adapters::stb::decoding()->name()}, std::string{"stb_image 2.30"});

    Bytes torn = lump(solid);

    torn.resize(torn.size() / 2);

    const std::string said = refusal(torn);

    OUGHT(said == "none" || said.rfind("malformed: stb_image: ", 0) == 0);
}

// The adapter takes PNG, JPEG and BMP, and no GIF; chained before tal-media's own decoders it
// decodes a BMP, which theirs do not, while a GIF still goes to theirs.
TRIAL("tal stb: PNG, JPEG and BMP taken; chained before ours, a GIF stays ours") {
    const std::shared_ptr<tal::media::Decoding> stb = tal::adapters::stb::decoding();
    const auto chain = std::make_shared<tal::media::Chain>(std::vector<std::shared_ptr<tal::media::Decoding>>{stb, tal::media::Decoding::builtin()});
    const Bytes dot = lump("47494638396101000100800000000000ffffff2c00000000010001000002024401003b");
    tal::Loop loop;

    for (const std::string_view hex : {clear, plain, solid}) OUGHT(stb->takes(lump(hex)));

    OUGHT(!stb->takes(dot));
    OUGHT(!tal::media::Decoding::builtin()->takes(lump(plain)));
    OUGHT(tal::wait(loop, tal::media::decoded(lump(plain), Size{}, tal::Optional<tal::media::Decoding>{chain})).size() == (Size{3, 2}));
    OUGHT(tal::wait(loop, tal::media::decoded(dot, Size{}, tal::Optional<tal::media::Decoding>{chain})).size() == (Size{1, 1}));
}
