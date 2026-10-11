#include "image.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>

// stb_image 2.30, a single header, public domain. Only the four formats that talcite recognizes
// (`Format`) are built in: every additional decoder inside is attack surface for a foreign file
// that nobody here needs. The header's warnings are silenced around the include alone, because it
// is not our code and not our rules.
#define STB_IMAGE_IMPLEMENTATION
#define STBI_NO_STDIO
#define STBI_ONLY_PNG
#define STBI_ONLY_JPEG
#define STBI_ONLY_BMP
#define STBI_ONLY_GIF

#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wimplicit-fallthrough"
#elif defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4244 4245 4456 4457 4701 4702)
#endif

#include "third_party/stb_image.h"

#if defined(__GNUC__)
#pragma GCC diagnostic pop
#elif defined(_MSC_VER)
#pragma warning(pop)
#endif

// All knowledge of stb_image is contained in this file. The adapter translates the result of stb
// into frames of the image seam and nothing more: RGBA at four bytes per pixel, as `Pixels` wants.
//
// The ceiling is checked from the header, before decoding (`stbi_info_from_memory`): the seam would
// cut off a frame over `ceiling` anyway, but by then stb would already have allocated it, and a
// refusal should be cheaper than an attempt. GIF goes through `stbi_load_gif_from_memory`, which
// unpacks all frames at once; this is the difference from our gif adapter, which streams them, so a
// program that shows heavy animations takes that one for GIF and this one for the rest. stb already
// gives the delays in milliseconds; zero and one hundredth are raised to a hundred, as everywhere.
namespace talcite::adapters::stb {

namespace {

constexpr std::size_t bands = 4;

// Whether the file is a GIF, judged by its first three bytes; a GIF goes through the animated path
// of stb.
[[nodiscard]] bool animated(const Bytes& given) {
    return given.size() >= 6 && std::to_integer<char>(given[0]) == 'G' &&
           std::to_integer<char>(given[1]) == 'I' && std::to_integer<char>(given[2]) == 'F';
}

// The reason stb gives for its last failure, or a general message when it gives none.
[[nodiscard]] std::string said() {
    const char* why = stbi_failure_reason();

    return why != nullptr ? why : "stb_image failed";
}

// A copy of `much` bytes of stb's output in a buffer of our own, because stb's memory is freed
// right after.
[[nodiscard]] Bytes carried(const unsigned char* from, std::size_t much) {
    Bytes made(much);

    std::memcpy(made.data(), from, much);

    return made;
}

class Adapter : public ImageProvider {
public:
    // The name of this provider, with the version of the built-in stb_image.
    [[nodiscard]] std::string_view name() const override { return "stb_image 2.30"; }

    // Decodes a PNG, JPEG, BMP or GIF into RGBA frames for `each`. Refuses with a message a file
    // over 2 GiB (INT32_MAX bytes), a file stb does not recognize or cannot decode, an empty image
    // and a canvas over `ceiling`. A GIF hands out all its frames with their delays, any other
    // format one frame with zero delay.
    [[nodiscard]] std::string decode(const Bytes& given, const Taking& each) override {
        if (given.size() > static_cast<std::size_t>(INT32_MAX)) return "the file is too large";

        const auto* bytes = reinterpret_cast<const unsigned char*>(given.data());
        const int length = static_cast<int>(given.size());

        int wide = 0;
        int high = 0;
        int channels = 0;

        if (stbi_info_from_memory(bytes, length, &wide, &high, &channels) == 0) return said();

        if (wide <= 0 || high <= 0) return "empty image";

        if (static_cast<std::size_t>(wide) * static_cast<std::size_t>(high) > ceiling)
            return "the canvas is over the ceiling";

        const std::size_t much = static_cast<std::size_t>(wide) * static_cast<std::size_t>(high) * bands;

        if (animated(given)) {
            int* delays = nullptr;
            int frames = 0;

            unsigned char* got = stbi_load_gif_from_memory(bytes, length, &delays, &wide, &high, &frames,
                                                           &channels, static_cast<int>(bands));

            if (got == nullptr) return said();

            for (int at = 0; at < frames; ++at) {
                const int delay = delays != nullptr ? delays[at] : 0;
                const std::chrono::milliseconds after{delay <= 10 ? 100 : delay};

                if (!each(carried(got + static_cast<std::size_t>(at) * much, much), {wide, high}, after)) break;
            }

            stbi_image_free(got);
            stbi_image_free(delays);

            return {};
        }

        unsigned char* got = stbi_load_from_memory(bytes, length, &wide, &high, &channels, static_cast<int>(bands));

        if (got == nullptr) return said();

        (void)each(carried(got, much), {wide, high}, std::chrono::milliseconds{0});

        stbi_image_free(got);

        return {};
    }
};

}

// The provider to bind to talcite's `ImageProvider` seam.
std::shared_ptr<ImageProvider> provider() { return std::make_shared<Adapter>(); }

}
