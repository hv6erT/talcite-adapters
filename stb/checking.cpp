#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>

#include "talcite/picture.hpp"
#include "talcite/seam.hpp"

#include "image.hpp"

using namespace talcite;

namespace {

// Bytes from a string of lower-case hexadecimal digits.
Bytes unhexed(std::string_view hex) {
    Bytes made;

    const auto value = [](char one) { return one <= '9' ? one - '0' : one - 'a' + 10; };

    for (std::size_t at = 0; at + 1 < hex.size(); at += 2)
        made.push_back(static_cast<std::byte>(value(hex[at]) * 16 + value(hex[at + 1])));

    return made;
}

// A red 3x2 PNG; a 16x12 GIF with four frames of 40, 100, 100 and 120 ms.
constexpr std::string_view png =
    "89504e470d0a1a0a0000000d49484452000000030000000208020000001216f14d0000001049444154789c63f8cfc0"
    "00410c70160041d205fb87f0b9480000000049454e44ae426082";

constexpr std::string_view gif =
    "47494638396110000c00810000000000ff000000000000000021ff0b4e45545343415045322e300301000000"
    "21f90404040000002c0000000010000c000008220003080c00a0a0c18305071244c85021c386031f4a9c48b1"
    "a2c58b18336adc2831200021f90405000002002c00000000070006008100000000ff00000000000000081900"
    "01080420a0e0408206050658186020c30005053c8cf830200021f90405010002002c03000200070006008100"
    "00000000ff00000000000008190001080420a0e0408206050658186020c30005053c8cf830200021f904050c"
    "0002002c060004000700060081000000ff000000000000000008190001080420a0e0408206050658186020c3"
    "0005053c8cf83020003b";

// The name of a recognized format, for the printout.
const char* named(Format what) {
    switch (what) {
        case Format::gif: return "GIF";
        case Format::png: return "PNG";
        case Format::jpeg: return "JPEG";
        case Format::bmp: return "BMP";
        default: return "unknown";
    }
}

// Decodes one picture and prints its format, size, frame count, delays and first pixel, or why it
// was refused. Returns whether a frame came out.
bool told(const Seam<ImageProvider>& images, std::string_view label, const Bytes& given) {
    std::cout << label << ": " << named(format_of(given)) << ", " << given.size() << " B";

    try {
        const Pixels made = images.decoded(given);

        if (!made.held()) {
            std::cout << " — no frame\n";

            return false;
        }

        std::cout << " → " << made.size().wide << "x" << made.size().high << ", frames "
                  << made.stills().size();

        if (made.stills().size() > 1) {
            std::cout << ", delays";

            for (const Still& one : made.stills()) std::cout << ' ' << one.after.count();
        }

        const Bytes& first = made.stills().front().bytes;

        std::cout << ", first pixel RGBA " << std::to_integer<int>(first[0]) << ' '
                  << std::to_integer<int>(first[1]) << ' ' << std::to_integer<int>(first[2]) << ' '
                  << std::to_integer<int>(first[3]) << "\n";

        return true;
    } catch (const Refused& why) {
        std::cout << " — refused: " << why.what() << "\n";

        return false;
    }
}

}

// A real pass through stb_image: a built-in PNG and a built-in GIF with frames, a refusal of
// garbage, and with an argument a file from disk, because talcite does not link the adapters and
// its image demo shows only pictures made in code.
int main(int argc, char** argv) {
    const Seam<ImageProvider> images{adapters::stb::provider()};

    std::cout << "provider: " << images.provider().name() << "\n";

    bool fine = told(images, "built-in PNG", unhexed(png));

    fine = told(images, "built-in GIF", unhexed(gif)) && fine;

    fine = !told(images, "garbage", unhexed("00112233445566778899")) && fine;

    for (int at = 1; at < argc; ++at) {
        std::ifstream input{argv[at], std::ios::binary};

        const std::string raw{std::istreambuf_iterator<char>{input}, std::istreambuf_iterator<char>{}};

        Bytes given;

        for (const char one : raw) given.push_back(static_cast<std::byte>(static_cast<unsigned char>(one)));

        (void)told(images, argv[at], given);
    }

    return fine ? 0 : 1;
}
