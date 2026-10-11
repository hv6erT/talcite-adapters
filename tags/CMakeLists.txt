# Our own parser of embedded metadata: ID3, APE, Vorbis comments (FLAC, Ogg), MP4 atoms, and the
# running time of Matroska and AVI.
# No third-party code; it sits behind the `MetaProvider` seam, because the talcite core parses no
# formats.
add_library(talcite-tags STATIC
  tags.cpp tags.hpp
  parsing.hpp walk.cpp
  id3.cpp ape.cpp mpeg.cpp flac.cpp ogg.cpp mp4.cpp wavpack.cpp matroska.cpp avi.cpp)

target_include_directories(talcite-tags PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")

target_link_libraries(talcite-tags PUBLIC talcite)
