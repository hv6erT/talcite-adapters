# Our own parser of embedded metadata: ID3, APE, Vorbis comments (FLAC, Ogg), MP4 atoms, the
# running time of Matroska and AVI, and the structure of PDF documents.
# No third-party code; it sits behind the `MetaProvider` seam, because the talcite core parses no
# formats. Compressed PDF streams are unpacked through the `UnpackProvider` seam the program gives,
# so this library depends on no unpacker.
add_library(talcite-tags STATIC
  tags.cpp tags.hpp
  parsing.hpp walk.cpp
  id3.cpp ape.cpp mpeg.cpp flac.cpp ogg.cpp mp4.cpp wavpack.cpp matroska.cpp avi.cpp
  pdf.hpp pdfsyntax.cpp pdf.cpp)

target_include_directories(talcite-tags PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")

target_link_libraries(talcite-tags PUBLIC talcite)
