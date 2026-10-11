# Our own GIF decoder, with no third-party code; the talcite core has no image decoder.
add_library(talcite-gif STATIC gif.cpp gif.hpp)

target_include_directories(talcite-gif PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")

target_link_libraries(talcite-gif PUBLIC talcite)
