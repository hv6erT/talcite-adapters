#pragma once

#include <memory>
#include <string>

#include <libheif/heif.h>

#include "libheif.hpp"

namespace tal::adapters::libheif {

#define TAL_LIBHEIF_FUNCTIONS(one)                                                                                                                                 \
    one(heif_init) one(heif_have_decoder_for_format) one(heif_context_alloc) one(heif_context_free) one(heif_context_set_maximum_image_size_limit)                 \
        one(heif_context_set_max_decoding_threads) one(heif_context_read_from_memory_without_copy) one(heif_context_get_primary_image_handle)                      \
            one(heif_image_handle_release) one(heif_image_handle_get_ispe_width) one(heif_image_handle_get_ispe_height)                                            \
                one(heif_image_handle_get_number_of_thumbnails) one(heif_image_handle_get_list_of_thumbnail_IDs) one(heif_image_handle_get_thumbnail)              \
                    one(heif_decoding_options_alloc) one(heif_decoding_options_free) one(heif_decode_image) one(heif_image_release)                                \
                        one(heif_image_get_colorspace) one(heif_image_get_width) one(heif_image_get_height) one(heif_image_get_bits_per_pixel_range)               \
                            one(heif_image_get_plane_readonly) one(heif_image_get_nclx_color_profile) one(heif_nclx_color_profile_free)

class Library {
public:
    [[nodiscard]] static std::shared_ptr<const Library> loaded(const std::string& name);

    [[nodiscard]] static const std::shared_ptr<const Library>& shared();

    [[nodiscard]] Reads reads() const;

#define TAL_LIBHEIF_HELD(name) decltype(&::name) name = nullptr;
    TAL_LIBHEIF_FUNCTIONS(TAL_LIBHEIF_HELD)
#undef TAL_LIBHEIF_HELD
};

}
