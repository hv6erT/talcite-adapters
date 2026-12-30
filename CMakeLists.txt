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

# Adapters of tal's ports to third-party libraries, each with its own target and its own option:
# talcite itself holds no third-party code. A program includes this project the same way as talcite,
# as a subdirectory, and takes the targets it uses.
#
# talcite comes in as a subdirectory, unless someone has already added it (twa adds it first); then
# its targets already exist and are taken as they are.
set(TALCITE_DIR "${PROJECT_SOURCE_DIR}/../talcite" CACHE PATH "Directory of the talcite library")

if(NOT EXISTS "${TALCITE_DIR}/CMakeLists.txt")
  message(FATAL_ERROR "Cannot find the talcite library in \"${TALCITE_DIR}\". "
                      "Give its directory with -DTALCITE_DIR=...")
endif()

if(NOT TARGET tal-core)
  set(TALCITE_DEMOS OFF CACHE BOOL "" FORCE)
  set(TALCITE_TESTS OFF CACHE BOOL "" FORCE)

  add_subdirectory("${TALCITE_DIR}" talcite)
endif()

option(ADAPTERS_LIBARCHIVE "Build the archive adapter for libarchive (zip, 7z, rar, tar and its filters)" OFF)
option(ADAPTERS_LIBHEIF "Build the picture adapter for libheif (HEIC, AVIF)" OFF)
option(ADAPTERS_TESTS "Build the adapter tests" OFF)

if(ADAPTERS_LIBARCHIVE)
  add_subdirectory(tal/libarchive)
endif()

if(ADAPTERS_LIBHEIF)
  add_subdirectory(tal/libheif)
endif()

if(ADAPTERS_TESTS)
  enable_testing()
  add_subdirectory(test)
endif()
