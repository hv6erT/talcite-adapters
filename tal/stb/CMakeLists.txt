# The adapter of stb_image for tal: PNG, JPEG and BMP into the frames of tal-media, from the same
# vendored header as talcite's adapter (../../stb/third_party). GIF stays with tal-media's own
# decoder and is not built into stb here.
add_library(tal-stb STATIC image.cpp)
target_include_directories(tal-stb PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(tal-stb PUBLIC tal-media)
