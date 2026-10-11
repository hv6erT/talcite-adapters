# miniz 3.0.2 vendored in third_party/: one C source, one header and the license. Only inflate is
# built (MINIZ_NO_DEFLATE_APIS and the rest), and as C, which is how miniz is written; the adapter
# around it is C++.
enable_language(C)

add_library(talcite-miniz-core STATIC third_party/miniz.c)

target_compile_definitions(talcite-miniz-core PUBLIC MINIZ_NO_STDIO MINIZ_NO_TIME MINIZ_NO_ARCHIVE_APIS
                                                     MINIZ_NO_DEFLATE_APIS MINIZ_NO_ZLIB_COMPATIBLE_NAMES)

set_target_properties(talcite-miniz-core PROPERTIES POSITION_INDEPENDENT_CODE ON)

add_library(talcite-miniz STATIC unpack.cpp unpack.hpp)

target_include_directories(talcite-miniz PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")

target_link_libraries(talcite-miniz PUBLIC talcite PRIVATE talcite-miniz-core)

add_executable(talcite-miniz-check ${ADAPTERS_CHECK_SCOPE} checking.cpp)

target_link_libraries(talcite-miniz-check PRIVATE talcite-miniz)
