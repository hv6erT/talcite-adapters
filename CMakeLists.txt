# 3.21: `PROJECT_IS_TOP_LEVEL` and the policies up to this version, including CMP0091, without which
# CMAKE_MSVC_RUNTIME_LIBRARY below means nothing when the adapters build on their own.
cmake_minimum_required(VERSION 3.21)

# A Debug build puts its debug information into the object files (/Z7) instead of a program
# database written through the mspdbsrv server (/ZI): the server outlives a build in Visual Studio,
# and its heap grows from build to build until the compiler runs out of heap space (C1060), however
# much memory is free. The price is Edit and Continue; the linker still writes the .pdb.
if(POLICY CMP0141)
  cmake_policy(SET CMP0141 NEW)

  set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT
      "$<$<CONFIG:Debug>:Embedded>$<$<CONFIG:RelWithDebInfo>:ProgramDatabase>")
endif()

project(talcite-adapters CXX)

# A single-config generator (Make, Ninja) without a given build type builds with neither
# optimization nor symbols, good for neither a release nor testing. The default is Release, but only
# when the project builds on its own, because as a subdirectory it takes the type from whoever
# includes it.
get_property(multi GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)

if(PROJECT_IS_TOP_LEVEL AND NOT multi AND NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# A compiler working on a large source takes gigabytes of memory, and Ninja starts as many compilers
# as there are cores: with many cores and not as much memory they run out of it together (MSVC stops
# with C1060, out of heap space, however much memory the system shows free). So compiling goes
# through a pool sized by the memory: one compiler per ADAPTERS_COMPILE_MEMORY_MIB of physical memory,
# at least one. Only the project built on its own sets the pool, for its subdirectories too; only
# Ninja has pools, and other generators ignore them.
if(PROJECT_IS_TOP_LEVEL)
  set(ADAPTERS_COMPILE_MEMORY_MIB 2048 CACHE STRING "Memory one compiler may take, in MiB; sizes the pool of compiling jobs")

  if(NOT ADAPTERS_COMPILE_MEMORY_MIB MATCHES "^[1-9][0-9]*$")
    message(FATAL_ERROR "ADAPTERS_COMPILE_MEMORY_MIB must be a whole number of MiB greater than zero, not \"${ADAPTERS_COMPILE_MEMORY_MIB}\".")
  endif()

  cmake_host_system_information(RESULT memory QUERY TOTAL_PHYSICAL_MEMORY)
  math(EXPR compilers "${memory} / ${ADAPTERS_COMPILE_MEMORY_MIB}")

  if(compilers LESS 1)
    set(compilers 1)
  endif()

  set_property(GLOBAL APPEND PROPERTY JOB_POOLS compiling=${compilers})
  set(CMAKE_JOB_POOL_COMPILE compiling)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(WIN32)
  add_compile_definitions(NOMINMAX)
endif()

# A COFF object file holds at most 65,279 sections, and a large translation unit full of templates
# (a test file with many trials, the matching code) goes past that in a Debug build: MSVC stops with
# C1128, MinGW's assembler with "too many sections". /bigobj and -mbig-obj lift the limit; the
# object files only grow a little.
if(MSVC)
  add_compile_options(/utf-8 /bigobj)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
elseif(WIN32 AND CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
  add_compile_options(-Wa,-mbig-obj)
endif()

# Adapters to third-party libraries, each with its own target and its own option. talcite contains
# no third-party code, not even next to itself: it provides the seam (`Provider`, `Seam`, `Codec`,
# `TlsProvider`), and what lies behind the seam lives here. A program includes this project the
# same way as talcite, through a sibling directory (`TALCITE_ADAPTERS_DIR`), and takes the targets
# it uses.
#
# talcite comes in as a subdirectory, unless someone has already added it (twa adds it first); then
# the `talcite` target already exists and is taken as it is.
set(TALCITE_DIR "${PROJECT_SOURCE_DIR}/../talcite" CACHE PATH "Directory of the talcite library")

if(NOT EXISTS "${TALCITE_DIR}/CMakeLists.txt")
  message(FATAL_ERROR "Cannot find the talcite library in \"${TALCITE_DIR}\". "
                      "Give its directory with -DTALCITE_DIR=...")
endif()

# Fuzz targets for the parsers of foreign files, for whoever works on them: libFuzzer drives them,
# AddressSanitizer and UBSan watch them. Everything in the build is instrumented, talcite too, so
# that the fuzzer sees the coverage of all the code a file reaches. Clang only, and a build
# directory of its own: the instrumented libraries are for nothing else.
option(ADAPTERS_FUZZ "Build the fuzz targets (Clang only; instruments the whole build)" OFF)

if(ADAPTERS_FUZZ)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "ADAPTERS_FUZZ needs Clang, for libFuzzer.")
  endif()

  add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer -g)
  add_link_options(-fsanitize=address,undefined)
endif()

if(NOT TARGET talcite)
  set(TALCITE_DEMOS OFF CACHE BOOL "" FORCE)
  set(TALCITE_TESTS OFF CACHE BOOL "" FORCE)

  add_subdirectory("${TALCITE_DIR}" talcite)
endif()

option(ADAPTERS_OPENSSL "Build the TLS adapter for OpenSSL" OFF)
option(ADAPTERS_SCHANNEL "Build the TLS adapter for Schannel (Windows only)" OFF)
option(ADAPTERS_CNG "Build the cipher adapter for CNG (Windows only)" OFF)
option(ADAPTERS_PUGIXML "Build the XML adapter for pugixml" OFF)
option(ADAPTERS_NLOHMANN "Build the JSON adapter for nlohmann/json" OFF)
option(ADAPTERS_GIF "Build our own GIF decoder as an image adapter" OFF)
option(ADAPTERS_STB "Build the image adapter for stb_image" OFF)
option(ADAPTERS_TAGS "Build our own parser of embedded metadata (ID3, APE, Vorbis, MP4, PDF)" OFF)
option(ADAPTERS_MINIZ "Build the unpacking adapter (gzip, zlib, DEFLATE) for miniz" OFF)
option(ADAPTERS_LIBARCHIVE "Build the archive adapter for libarchive (zip, 7z, rar, tar and its filters)" OFF)
option(ADAPTERS_TESTS "Build the adapter tests" OFF)

# The check programs (`talcite-*-check`) are for whoever works on the adapters themselves. A
# program that includes this project gets only the libraries; the check programs build only when
# explicitly asked for (`make talcite-stb-check`).
option(ADAPTERS_CHECKS "Build the adapter check programs" ${PROJECT_IS_TOP_LEVEL})

if(ADAPTERS_CHECKS)
  set(ADAPTERS_CHECK_SCOPE "")
else()
  set(ADAPTERS_CHECK_SCOPE EXCLUDE_FROM_ALL)
endif()

if(ADAPTERS_OPENSSL)
  add_subdirectory(openssl)
  add_subdirectory(tal/openssl)
endif()

if(ADAPTERS_SCHANNEL)
  add_subdirectory(schannel)
endif()

if(ADAPTERS_CNG)
  add_subdirectory(cng)
endif()

if(ADAPTERS_PUGIXML)
  add_subdirectory(pugixml)
endif()

if(ADAPTERS_NLOHMANN)
  add_subdirectory(nlohmann)
endif()

if(ADAPTERS_GIF)
  add_subdirectory(gif)
endif()

if(ADAPTERS_STB)
  add_subdirectory(stb)
  add_subdirectory(tal/stb)
endif()

if(ADAPTERS_TAGS)
  add_subdirectory(tags)
endif()

if(ADAPTERS_MINIZ)
  add_subdirectory(miniz)
endif()

if(ADAPTERS_LIBARCHIVE)
  add_subdirectory(tal/libarchive)
endif()

if(ADAPTERS_FUZZ)
  if(NOT ADAPTERS_TAGS OR NOT ADAPTERS_MINIZ)
    message(FATAL_ERROR "ADAPTERS_FUZZ needs ADAPTERS_TAGS and ADAPTERS_MINIZ.")
  endif()

  add_subdirectory(fuzz)
endif()

if(ADAPTERS_TESTS)
  enable_testing()
  add_subdirectory(test)
endif()
