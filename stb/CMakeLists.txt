# stb_image 2.30 vendored in third_party/: a single header, public domain (license at its end).
add_library(talcite-stb STATIC image.cpp image.hpp)

target_include_directories(talcite-stb PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")

target_link_libraries(talcite-stb PUBLIC talcite)

add_executable(talcite-stb-check ${ADAPTERS_CHECK_SCOPE} checking.cpp)

target_link_libraries(talcite-stb-check PRIVATE talcite-stb)
