# The adapter of libarchive for tal: the archives of tal's formats (zip, 7z, RAR, tar plain or
# through gzip, xz, bzip2 or zstd) read behind tal's port of archives, and zip, 7z, tar, tar.gz and
# tar.xz written, zip and 7z encrypted too (7z by the code beside it here). libarchive comes from
# the system (its development files on Linux; on Windows vcpkg, whose static triplet builds it into
# the program with its compressors, its wrapper of `find_package` bringing them in). 3.4 brought RAR
# 5.
find_package(LibArchive 3.4 REQUIRED)

add_library(tal-libarchive STATIC archiving.cpp sevenzip.cpp aes.cpp lzma.cpp)
target_include_directories(tal-libarchive PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(tal-libarchive PUBLIC tal-core PRIVATE LibArchive::LibArchive)
