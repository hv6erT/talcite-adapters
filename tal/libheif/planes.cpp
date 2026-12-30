#include "planes.hpp"

#include <algorithm>
#include <cstring>
#include <vector>

// The planes a video codec gives (the luma, and the two differences of color at its size or at half
// of it) made into the RGBA of tal, reduced on the way: every plane is averaged first, a row of the
// result at a time, and only the few pixels left are turned into RGB. So a photo of 48 megapixels
// never lies in memory as RGBA, only as the planes the decoder made (a byte and a half a pixel).
namespace tal::adapters::libheif {

namespace {

constexpr std::size_t bands = 4;

// How a matrix weighs red and blue in the luma; green has the rest.
struct Weights {
    float red = 0.299f;
    float blue = 0.114f;
};

// The weights of `matrix` (H.273, table 4).
[[nodiscard]] Weights weights_of(Matrix matrix) {
    switch (matrix) {
        case Matrix::bt709: return {0.2126f, 0.0722f};
        case Matrix::bt2020: return {0.2627f, 0.0593f};
        case Matrix::fcc: return {0.30f, 0.11f};
        case Matrix::smpte240: return {0.212f, 0.087f};
        case Matrix::bt601:
        case Matrix::identity: break;
    }

    return {};
}

// How many pixels of the luma, `whole` across or down, one of a plane of `part` stands for: 1 or 2.
[[nodiscard]] std::uint32_t share(std::uint32_t whole, std::uint32_t part) { return part >= whole ? 1 : 2; }

// Averages the rows of one plane for the reduced image.
class Averager {
public:
    // For `plane` of an image whose luma is of `whole`, reduced `by` times to rows of `wide`.
    Averager(const Plane& plane, media::Size whole, std::uint32_t by, std::uint32_t wide)
        : plane_(plane), by_(by), across_(share(whole.width, plane.size.width)), down_(share(whole.height, plane.size.height)), sums_(wide), row_(wide) {}

    // The row `at` of the reduced image: each pixel the average of those of the plane it covers,
    // one of them at least, those past its edge left out.
    const std::vector<std::uint8_t>& row(std::uint32_t at) {
        const std::uint32_t top = std::min(at * by_ / down_, plane_.size.height - 1);
        const std::uint32_t bottom = std::min(top + std::max<std::uint32_t>(1, by_ / down_), plane_.size.height);
        const std::uint32_t wide = std::max<std::uint32_t>(1, by_ / across_);
        const std::uint32_t whole = std::min<std::uint32_t>(static_cast<std::uint32_t>(sums_.size()), by_ >= across_ ? plane_.size.width / wide : 0);

        std::ranges::fill(sums_, 0);

        for (std::uint32_t y = top; y < bottom; ++y) {
            const std::uint8_t* const line = line_of(y);

            for (std::uint32_t x = 0; x < whole; ++x)
                for (std::uint32_t one = 0; one < wide; ++one) sums_[x] += line[x * wide + one];

            for (std::uint32_t x = whole; x < sums_.size(); ++x)
                for (std::uint32_t one = first(x); one < last(x, wide); ++one) sums_[x] += line[one];
        }

        const std::uint32_t rows = bottom - top;

        for (std::uint32_t x = 0; x < sums_.size(); ++x) {
            const std::uint32_t many = rows * (x < whole ? wide : last(x, wide) - first(x));

            row_[x] = static_cast<std::uint8_t>((sums_[x] + many / 2) / many);
        }

        return row_;
    }

private:
    // The samples of the row `y` of the plane as bytes: as they are, or the high bits of deeper
    // ones, which the decoder keeps two bytes each.
    [[nodiscard]] const std::uint8_t* line_of(std::uint32_t y) {
        const std::uint8_t* const from = plane_.at + y * plane_.stride;

        if (plane_.bits <= 8) return from;

        shallow_.resize(plane_.size.width);

        for (std::size_t x = 0; x < shallow_.size(); ++x) {
            std::uint16_t deep = 0;

            std::memcpy(&deep, from + x * sizeof(deep), sizeof(deep));
            shallow_[x] = static_cast<std::uint8_t>(std::min(deep >> (plane_.bits - 8), 255));
        }

        return shallow_.data();
    }

    // The first column of the plane under the pixel `x` of the reduced image.
    [[nodiscard]] std::uint32_t first(std::uint32_t x) const { return std::min(x * by_ / across_, plane_.size.width - 1); }

    // The column after the last one under it, when it covers `wide` of them.
    [[nodiscard]] std::uint32_t last(std::uint32_t x, std::uint32_t wide) const { return std::min(first(x) + wide, plane_.size.width); }

    Plane plane_;
    std::uint32_t by_;
    std::uint32_t across_;
    std::uint32_t down_;
    std::vector<std::uint32_t> sums_;
    std::vector<std::uint8_t> row_;
    std::vector<std::uint8_t> shallow_;
};

// The averager of `plane`, or none where the image has no such plane.
[[nodiscard]] std::optional<Averager> averager_of(const std::optional<Plane>& plane, media::Size whole, std::uint32_t by, std::uint32_t wide) {
    return plane ? std::optional<Averager>{Averager{*plane, whole, by, wide}} : std::nullopt;
}

// `value` as a byte, the nearest.
[[nodiscard]] std::byte byte_of(float value) { return static_cast<std::byte>(static_cast<std::uint8_t>(std::clamp(value + 0.5f, 0.0f, 255.0f))); }

}

// The size of an image of `source` reduced `by` times each way, a part of a pixel counting whole.
media::Size reduced(media::Size source, std::uint32_t by) { return media::Size{(source.width + by - 1) / by, (source.height + by - 1) / by}; }

// The RGBA of `frame` reduced `by` times each way (`reduced`): gray without the planes of color,
// opaque without the one of alpha. With the matrix of identity the planes are green, blue and red.
Bytes rgba_reduced(const Frame& frame, std::uint32_t by) {
    const media::Size size = reduced(frame.luma.size, by);
    Averager luma{frame.luma, frame.luma.size, by, size.width};
    std::optional<Averager> blue = averager_of(frame.blue, frame.luma.size, by, size.width);
    std::optional<Averager> red = averager_of(frame.red, frame.luma.size, by, size.width);
    std::optional<Averager> alpha = averager_of(frame.alpha, frame.luma.size, by, size.width);
    const std::vector<std::uint8_t> still(size.width, 128);
    const std::vector<std::uint8_t> opaque(size.width, 255);
    const Weights weights = weights_of(frame.matrix);
    const float from = frame.full ? 0.0f : 16.0f;
    const float light = frame.full ? 1.0f : 255.0f / 219.0f;
    const float color = frame.full ? 1.0f : 255.0f / 224.0f;
    const float to_red = 2.0f * (1.0f - weights.red) * color;
    const float to_blue = 2.0f * (1.0f - weights.blue) * color;
    const float green = 1.0f - weights.red - weights.blue;
    const bool plain = frame.matrix == Matrix::identity && blue && red;
    Bytes made(std::size_t{size.width} * size.height * bands);
    std::byte* into = made.data();

    for (std::uint32_t y = 0; y < size.height; ++y) {
        const std::vector<std::uint8_t>& lumas = luma.row(y);
        const std::vector<std::uint8_t>& blues = blue ? blue->row(y) : still;
        const std::vector<std::uint8_t>& reds = red ? red->row(y) : still;
        const std::vector<std::uint8_t>& alphas = alpha ? alpha->row(y) : opaque;

        for (std::uint32_t x = 0; x < size.width; ++x, into += bands) {
            const float bright = (static_cast<float>(lumas[x]) - from) * light;

            if (plain) {
                into[0] = byte_of((static_cast<float>(reds[x]) - from) * light);
                into[1] = byte_of(bright);
                into[2] = byte_of((static_cast<float>(blues[x]) - from) * light);
            } else {
                const float more_red = (static_cast<float>(reds[x]) - 128.0f) * to_red;
                const float more_blue = (static_cast<float>(blues[x]) - 128.0f) * to_blue;

                into[0] = byte_of(bright + more_red);
                into[1] = byte_of(bright - (more_red * weights.red + more_blue * weights.blue) / green);
                into[2] = byte_of(bright + more_blue);
            }

            into[3] = static_cast<std::byte>(alphas[x]);
        }
    }

    return made;
}

}
