#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <optional>
#include <span>

#include "tal/pixels.hpp"
#include "tal/trouble.hpp"

#include "stb.hpp"

// One input of libFuzzer as an image for tal-media with the adapter of stb_image: every frame
// that comes out holds four bytes a pixel and, where the header tells a size before decoding, has
// that size. A damaged file may only end in `Trouble`; nothing may crash, read out of bounds or
// leak. A canvas over a million pixels is left out, to keep the runs fast.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    static const tal::Optional<tal::media::Decoding> stb{tal::adapters::stb::decoding()};
    const std::span<const std::byte> given{reinterpret_cast<const std::byte*>(data), size};
    const std::optional<tal::media::Size> header = tal::media::size_of(given);

    if (header && std::uint64_t{header->width} * header->height > (1U << 20)) return 0;

    try {
        tal::media::decoded(
            given,
            [&](std::span<const std::byte> rgba, tal::media::Size seen, std::chrono::milliseconds) {
                if (rgba.size() != std::size_t{seen.width} * seen.height * 4) std::terminate();

                if (header && !(seen == *header)) std::terminate();

                return true;
            },
            stb);
    } catch (const tal::Trouble&) {
        return 0;
    }

    return 0;
}
