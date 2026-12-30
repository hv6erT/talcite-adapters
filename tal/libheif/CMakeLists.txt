# The adapter of libheif for tal: photos in HEIF (HEIC, and AVIF where there is a decoder of AV1)
# decoded behind tal's port of pictures. On Windows libheif is built into the program with its
# decoders (vcpkg, the features libde265 and dav1d, no encoder). Elsewhere only its headers are
# needed to build: the system's library is opened when it is first asked for, so a program starts
# without it too. 1.17 is the oldest version tried.
add_library(tal-heif STATIC decoding.cpp library.cpp planes.cpp)
target_include_directories(tal-heif PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(tal-heif PUBLIC tal-image)

if(WIN32)
  find_package(libheif 1.17 CONFIG REQUIRED)

  target_compile_definitions(tal-heif PRIVATE TAL_LIBHEIF_STATIC)
  target_link_libraries(tal-heif PRIVATE heif)
else()
  find_path(TAL_LIBHEIF_HEADERS libheif/heif.h DOC "The folder of the headers of libheif (libheif/heif.h)")

  if(NOT TAL_LIBHEIF_HEADERS)
    message(FATAL_ERROR "No headers of libheif: install libheif-dev (Debian, Ubuntu) or libheif-devel (Fedora), or build without its adapter (-DADAPTERS_LIBHEIF=OFF).")
  endif()

  target_include_directories(tal-heif SYSTEM PRIVATE "${TAL_LIBHEIF_HEADERS}")
  target_link_libraries(tal-heif PRIVATE ${CMAKE_DL_LIBS})
endif()
