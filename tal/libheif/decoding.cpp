#include "libheif.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "tal/trouble.hpp"

#include "library.hpp"
#include "planes.hpp"

// Photos in HEIF (HEIC and AVIF) decoded by libheif behind tal's port `Decoding`. The picture
// decoded is the smallest in the file that is enough for what is wanted: the thumbnail cameras put
// beside the photo when it covers it, a hundred times cheaper than the photo itself, otherwise the
// photo, decoded on several threads and reduced as it leaves the decoder.
//
// Pixels are given as the file has them, not turned, as tal's own decoders give them: how a photo
// is turned to be shown is told by its metadata (`tal::meta::Photo::orientation`), and one turned
// here would be turned twice. Only the photo the file names as its own is read; the map of HDR, the
// depth, the profile of color and the other pictures are left out, and of deeper samples the eight
// high bits are taken.
namespace tal::adapters::libheif {

namespace {

// The most pixels of a photo, and the side of a square of so many, as libheif asks for its limit.
constexpr std::uint64_t most_source = 32 * media::ceiling;
constexpr int most_side = 16000;

// The most threads one photo is decoded on.
constexpr unsigned most_threads = 8;

// How far, in parts of a hundred, the proportions of a thumbnail may be from those of the photo:
// some cameras put black bars around it.
constexpr std::uint64_t shape_apart = 2;

// The marks of the files whose photo is packed with HEVC, and with AV1.
constexpr auto heic_brands = std::to_array<std::string_view>({"heic", "heix", "heim", "heis"});
constexpr auto avif_brands = std::to_array<std::string_view>({"avif"});
constexpr auto open_brands = std::to_array<std::string_view>({"mif1", "mif2", "miaf"});

// The four letters at `at` of `head`.
[[nodiscard]] std::string_view letters(std::span<const std::byte> head, std::size_t at) { return {reinterpret_cast<const char*>(head.data()) + at, 4}; }

// What the marks at the start of the file `head` say it needs a decoder of; neither for another
// file. One that says only that it is HEIF may need either.
[[nodiscard]] Reads needed(std::span<const std::byte> head) {
    if (head.size() < 16 || letters(head, 4) != "ftyp") return {};

    std::uint32_t much = 0;

    for (std::size_t at = 0; at < 4; ++at) much = (much << 8) | std::to_integer<std::uint32_t>(head[at]);

    const std::size_t upto = std::min<std::size_t>(much, head.size());
    Reads made;
    bool open = false;

    for (std::size_t at = 8; at + 4 <= upto; at += at == 8 ? 8 : 4) {
        const std::string_view brand = letters(head, at);
        const auto among = [brand](const auto& brands) { return std::ranges::find(brands, brand) != brands.end(); };

        made.heic = made.heic || among(heic_brands);
        made.avif = made.avif || among(avif_brands);
        open = open || among(open_brands);
    }

    return open && made == Reads{} ? Reads{true, true} : made;
}

// Throws the `Trouble` of `error`, if it is one: unsupported for what libheif cannot decode, full
// for what is over its limits, malformed for damage.
void check(const heif_error& error) {
    if (error.code == heif_error_Ok) return;

    const std::string why = error.message == nullptr ? "The photo cannot be decoded." : error.message;

    switch (error.code) {
        case heif_error_Unsupported_filetype:
        case heif_error_Unsupported_feature: throw Trouble{Kind::unsupported, why};
        case heif_error_Memory_allocation_error: throw Trouble{Kind::full, why};
        case heif_error_Usage_error: throw Trouble{Kind::other, why};
        default: throw Trouble{Kind::malformed, why};
    }
}

// The size `width` by `height` as libheif says it; throws `Trouble` malformed for none, full for
// one over `most_source`.
[[nodiscard]] media::Size size_said(int width, int height) {
    if (width <= 0 || height <= 0) throw Trouble{Kind::malformed, "A photo without a size."};

    const media::Size made{static_cast<std::uint32_t>(width), static_cast<std::uint32_t>(height)};

    if (std::uint64_t{made.width} * made.height > most_source) throw Trouble{Kind::full, "The image is over the ceiling."};

    return made;
}

// Whether `one` has the proportions of `whole`, within `shape_apart`.
[[nodiscard]] bool alike(media::Size one, media::Size whole) {
    const std::uint64_t across = std::uint64_t{one.width} * whole.height;
    const std::uint64_t down = std::uint64_t{one.height} * whole.width;

    return (across > down ? across - down : down - across) * 100 <= down * shape_apart;
}

// How many times to reduce a photo of `source` each way, 1, 2, 4 or 8: the most for which it still
// covers `most` (1 for a `most` without size), and at least as many as bring it within the ceiling
// of a frame.
[[nodiscard]] std::uint32_t reduction(media::Size source, media::Size most) {
    const auto pixels = [&source](std::uint32_t by) { return std::uint64_t{reduced(source, by).width} * reduced(source, by).height; };
    std::uint32_t made = 1;

    if (most.width != 0 && most.height != 0)
        while (made < 8 && reduced(source, made * 2).width >= most.width && reduced(source, made * 2).height >= most.height) made *= 2;

    while (made < 8 && pixels(made) > media::ceiling) made *= 2;

    return made;
}

// A picture in the file: the photo or its thumbnail, let go of with this.
class Handle {
public:
    // Holds `held`, of `library`.
    Handle(const Library& library, heif_image_handle* held) : library_(&library), held_(held) {}

    // Takes what `other` holds, which is left with nothing.
    Handle(Handle&& other) noexcept : library_(other.library_), held_(std::exchange(other.held_, nullptr)) {}

    // Changes places with `other`.
    Handle& operator=(Handle&& other) noexcept {
        std::swap(library_, other.library_);
        std::swap(held_, other.held_);

        return *this;
    }

    // Lets the picture go; none is nothing to libheif.
    ~Handle() { library_->heif_image_handle_release(held_); }

    // What libheif knows it by.
    [[nodiscard]] const heif_image_handle* get() const { return held_; }

    // Its size in the file, before any turn (`size_said`).
    [[nodiscard]] media::Size size() const { return size_said(library_->heif_image_handle_get_ispe_width(held_), library_->heif_image_handle_get_ispe_height(held_)); }

private:
    const Library* library_;
    heif_image_handle* held_;
};

// A picture decoded: its planes, let go of with this.
class Image {
public:
    // Decodes `from` of `library` as its codec has it, not turned nor cut.
    Image(const Library& library, const Handle& from) : library_(&library) {
        heif_decoding_options* const options = library.heif_decoding_options_alloc();

        options->ignore_transformations = 1;

        const heif_error error = library.heif_decode_image(from.get(), &held_, heif_colorspace_undefined, heif_chroma_undefined, options);

        library.heif_decoding_options_free(options);
        check(error);
    }

    Image(const Image&) = delete;

    Image& operator=(const Image&) = delete;

    // Lets the planes go.
    ~Image() { library_->heif_image_release(held_); }

    // Its planes, with what turns them into RGB; throws `Trouble` unsupported for a picture not of
    // planes, malformed for planes that do not fit together.
    [[nodiscard]] Frame frame() const {
        const heif_colorspace space = library_->heif_image_get_colorspace(held_);
        const bool rgb = space == heif_colorspace_RGB;
        const std::optional<Plane> luma = plane(rgb ? heif_channel_G : heif_channel_Y);

        if (!luma) throw Trouble{Kind::unsupported, "A photo of samples this adapter does not read."};

        Frame made{*luma, plane(rgb ? heif_channel_B : heif_channel_Cb), plane(rgb ? heif_channel_R : heif_channel_Cr), plane(heif_channel_Alpha), Matrix::bt601, true};

        for (const std::optional<Plane>* one : {&made.blue, &made.red, &made.alpha})
            if (*one && !fits((*one)->size, luma->size, one == &made.alpha)) throw Trouble{Kind::malformed, "The planes of the photo are not of one size."};

        if (rgb) made.matrix = Matrix::identity;
        else tell_colors(made);

        return made;
    }

private:
    // The plane of `channel`, or none when the picture has no such one.
    [[nodiscard]] std::optional<Plane> plane(heif_channel channel) const {
        int stride = 0;
        const std::uint8_t* const at = library_->heif_image_get_plane_readonly(held_, channel, &stride);

        if (at == nullptr || stride <= 0) return std::nullopt;

        const media::Size size = size_said(library_->heif_image_get_width(held_, channel), library_->heif_image_get_height(held_, channel));
        const int bits = library_->heif_image_get_bits_per_pixel_range(held_, channel);

        if (bits < 8 || bits > 16 || static_cast<std::size_t>(stride) < size.width * (bits > 8 ? std::size_t{2} : std::size_t{1}))
            throw Trouble{Kind::unsupported, "A photo of samples this adapter does not read."};

        return Plane{at, static_cast<std::size_t>(stride), size, bits};
    }

    // Whether a plane of `one` belongs to a luma of `whole`: of its size or, but for alpha
    // (`same`), of half of it either way.
    [[nodiscard]] static bool fits(media::Size one, media::Size whole, bool same) {
        const auto along = [same](std::uint32_t part, std::uint32_t all) { return part == all || (!same && part == (all + 1) / 2); };

        return along(one.width, whole.width) && along(one.height, whole.height);
    }

    // Puts into `made` the matrix and the range the picture says; the usual ones, of a JPEG, when
    // it says none.
    void tell_colors(Frame& made) const {
        heif_color_profile_nclx* said = nullptr;

        if (library_->heif_image_get_nclx_color_profile(held_, &said).code != heif_error_Ok || said == nullptr) return;

        made.full = said->full_range_flag != 0;

        switch (said->matrix_coefficients) {
            case heif_matrix_coefficients_RGB_GBR: made.matrix = Matrix::identity; break;
            case heif_matrix_coefficients_ITU_R_BT_709_5: made.matrix = Matrix::bt709; break;
            case heif_matrix_coefficients_US_FCC_T47: made.matrix = Matrix::fcc; break;
            case heif_matrix_coefficients_SMPTE_240M: made.matrix = Matrix::smpte240; break;
            case heif_matrix_coefficients_ITU_R_BT_2020_2_non_constant_luminance:
            case heif_matrix_coefficients_ITU_R_BT_2020_2_constant_luminance: made.matrix = Matrix::bt2020; break;
            default: break;
        }

        library_->heif_nclx_color_profile_free(said);
    }

    const Library* library_;
    heif_image* held_ = nullptr;
};

// A file of HEIF in memory, which has to outlive this.
class Container {
public:
    // Reads what the file `given` says of its pictures; throws as `check` does.
    Container(const Library& library, std::span<const std::byte> given) : library_(&library), held_(library.heif_context_alloc()) {
        library.heif_context_set_maximum_image_size_limit(held_, most_side);
        library.heif_context_set_max_decoding_threads(held_, static_cast<int>(std::clamp(std::thread::hardware_concurrency(), 1u, most_threads)));

        const heif_error error = library.heif_context_read_from_memory_without_copy(held_, given.data(), given.size(), nullptr);

        if (error.code == heif_error_Ok) return;

        const std::string why = error.message == nullptr ? "" : error.message;
        const heif_error kept{error.code, error.subcode, why.c_str()};

        library.heif_context_free(held_);
        check(kept);
    }

    Container(const Container&) = delete;

    Container& operator=(const Container&) = delete;

    // Lets the file go.
    ~Container() { library_->heif_context_free(held_); }

    // The photo the file names as its own.
    [[nodiscard]] Handle photo() const {
        heif_image_handle* made = nullptr;

        check(library_->heif_context_get_primary_image_handle(held_, &made));

        return Handle{*library_, made};
    }

    // The smallest thumbnail of `photo` that covers `most` and has the photo's proportions; none
    // when there is no such one or no `most`.
    [[nodiscard]] std::optional<Handle> thumbnail(const Handle& photo, media::Size most) const {
        if (most.width == 0 || most.height == 0) return std::nullopt;

        std::vector<heif_item_id> all(static_cast<std::size_t>(std::max(0, library_->heif_image_handle_get_number_of_thumbnails(photo.get()))));

        all.resize(static_cast<std::size_t>(std::max(0, library_->heif_image_handle_get_list_of_thumbnail_IDs(photo.get(), all.data(), static_cast<int>(all.size())))));

        const media::Size whole = photo.size();
        std::optional<Handle> made;

        for (const heif_item_id one : all) {
            heif_image_handle* found = nullptr;

            if (library_->heif_image_handle_get_thumbnail(photo.get(), one, &found).code != heif_error_Ok) continue;

            Handle held{*library_, found};
            const media::Size size = held.size();

            if (size.width < most.width || size.height < most.height || !alike(size, whole)) continue;

            if (!made || size.width < made->size().width) made = std::move(held);
        }

        return made;
    }

private:
    const Library* library_;
    heif_context* held_;
};

// The decoder of HEIF as an adapter of the port.
class Decoder final : public media::Decoding {
public:
    // Of the formats `library` reads; of none without a library.
    explicit Decoder(std::shared_ptr<const Library> library) : library_(std::move(library)), reads_(library_ == nullptr ? Reads{} : library_->reads()) {}

    // "libheif".
    [[nodiscard]] std::string_view name() const override { return "libheif"; }

    // Whether `head` starts a file of HEIF the library has a decoder for.
    [[nodiscard]] bool takes(std::span<const std::byte> head) const override {
        const Reads need = needed(head);

        return (need.heic && reads_.heic) || (need.avif && reads_.avif);
    }

    // The size of the photo in the file, before any turn; none when `head` does not tell it.
    [[nodiscard]] std::optional<media::Size> sized(std::span<const std::byte> head) const override {
        if (!takes(head)) return std::nullopt;

        try {
            return Container{*library_, head}.photo().size();
        } catch (const Trouble&) {
            return std::nullopt;
        }
    }

    // Hands the photo of `given`, whole or as far reduced as the ceiling of a frame asks, to
    // `each`.
    void decode(std::span<const std::byte> given, const media::Taking& each) override { decode(given, each, media::Size{}); }

    // Hands to `each` the photo of `given`, or its thumbnail where that covers `most` and is not
    // damaged, reduced as far as it still does (`reduction`). Throws `Trouble`: unsupported for a
    // file it does not take and what `check` says.
    void decode(std::span<const std::byte> given, const media::Taking& each, media::Size most) override {
        if (!takes(given)) throw Trouble{Kind::unsupported, "Not a photo libheif reads here."};

        const Container file{*library_, given};
        const Handle photo = file.photo();

        (void)photo.size();

        std::optional<Image> image;

        try {
            if (const std::optional<Handle> thumbnail = file.thumbnail(photo, most)) image.emplace(*library_, *thumbnail);
        } catch (const Trouble&) {
        }

        if (!image) image.emplace(*library_, photo);

        const Frame frame = image->frame();
        const std::uint32_t by = reduction(frame.luma.size, most);

        (void)each(rgba_reduced(frame, by), reduced(frame.luma.size, by), std::chrono::milliseconds{0});
    }

private:
    std::shared_ptr<const Library> library_;
    Reads reads_;
};

}

// The formats of HEIF this system reads: none without libheif, and only those it has a decoder for.
Reads reads() {
    static const Reads made = Library::shared() == nullptr ? Reads{} : Library::shared()->reads();

    return made;
}

// The decoder of HEIC and AVIF, of those of them this system reads (`reads`).
std::shared_ptr<media::Decoding> decoding() {
    static const std::shared_ptr<media::Decoding> made = std::make_shared<Decoder>(Library::shared());

    return made;
}

}
