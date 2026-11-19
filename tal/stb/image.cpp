#include "stb.hpp"

#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>

#include "tal/trouble.hpp"

// stb_image 2.30, a single header, public domain, built with three formats: PNG and JPEG, which it
// may decode instead of tal-media's own, and BMP, which tal-media does not decode; GIF stays with
// tal-media's own decoder, and every other decoder inside stb would be attack surface for a
// foreign file that nobody here needs. The adapter takes these three formats alone, so a chain
// with tal-media's decoders after it (`media::Chain`) keeps GIF theirs. The header's warnings are
// silenced around the include alone, because it is not our code and not our rules.
#define STB_IMAGE_IMPLEMENTATION
#define STB_IMAGE_STATIC
#define STBI_NO_STDIO
#define STBI_ONLY_PNG
#define STBI_ONLY_JPEG
#define STBI_ONLY_BMP

#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wimplicit-fallthrough"
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#pragma GCC diagnostic ignored "-Wdouble-promotion"
#pragma GCC diagnostic ignored "-Wshadow"
#pragma GCC diagnostic ignored "-Wold-style-cast"
#pragma GCC diagnostic ignored "-Wcast-qual"
#if !defined(__clang__)
#pragma GCC diagnostic ignored "-Wuseless-cast"
#endif
#elif defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4244 4245 4456 4457 4701 4702)
#endif

#include "../../stb/third_party/stb_image.h"

#if defined(__GNUC__)
#pragma GCC diagnostic pop
#elif defined(_MSC_VER)
#pragma warning(pop)
#endif

// All knowledge of stb_image is in this file: the adapter turns what stb decodes into one frame of
// RGBA for the port `Decoding`, and nothing more. The ceiling is checked from the header before
// decoding (`stbi_info_from_memory`): tal-media would stop a frame over `ceiling` anyway, but by
// then stb would have allocated it, and a refusal ought to be cheaper than an attempt.
namespace tal::adapters::stb {

namespace {

// The reason stb gives for its last failure, as a sentence, or a general one when it gives none.
std::string said() {
    const char* why = stbi_failure_reason();

    return std::string{"stb_image: "} + (why != nullptr ? why : "the image cannot be decoded") + ".";
}

class Stb : public media::Decoding {
public:
    // The name of this adapter, with the version of the built-in stb_image.
    std::string_view name() const override { return "stb_image 2.30"; }

    // Whether `head` starts a PNG, a JPEG or a BMP, as tal-media recognizes them.
    bool takes(std::span<const std::byte> head) const override {
        const media::Format format = media::format_of(head);

        return format == media::Format::png || format == media::Format::jpeg || format == media::Format::bmp;
    }

    // The PNG, JPEG or BMP `given` as one frame of RGBA for `each`, with no delay. Throws
    // `Trouble`: full for a file over 2 GiB or a canvas over `ceiling`, malformed for what stb
    // cannot read.
    void decoded(std::span<const std::byte> given, const media::Taking& each) override {
        if (given.size() > static_cast<std::size_t>(INT_MAX)) throw Trouble{Kind::full, "The image is over 2 GiB."};

        const auto* bytes = reinterpret_cast<const unsigned char*>(given.data());
        const int length = static_cast<int>(given.size());
        int wide = 0;
        int high = 0;
        int channels = 0;

        if (stbi_info_from_memory(bytes, length, &wide, &high, &channels) == 0) throw Trouble{Kind::malformed, said()};

        const std::uint64_t much = std::uint64_t{static_cast<unsigned>(wide)} * static_cast<unsigned>(high);

        if (much > media::ceiling) throw Trouble{Kind::full, "The canvas of the image is over the ceiling."};

        const std::unique_ptr<unsigned char, void (*)(void*)> got{stbi_load_from_memory(bytes, length, &wide, &high, &channels, 4), stbi_image_free};

        if (got == nullptr) throw Trouble{Kind::malformed, said()};

        const media::Size size{static_cast<std::uint32_t>(wide), static_cast<std::uint32_t>(high)};

        (void)each(std::span<const std::byte>{reinterpret_cast<const std::byte*>(got.get()), std::size_t{size.width} * size.height * 4}, size,
                   std::chrono::milliseconds{0});
    }
};

}

// The adapter to set for tal-media's port `Decoding`.
std::shared_ptr<media::Decoding> decoding() { return std::make_shared<Stb>(); }

}
