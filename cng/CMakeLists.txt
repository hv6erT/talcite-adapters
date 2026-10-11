# CNG (Cryptography API: Next Generation) is part of Windows; there is nothing to build elsewhere.
if(NOT WIN32)
  message(FATAL_ERROR "CNG is the cryptography built into Windows; the ADAPTERS_CNG option works only there.")
endif()

add_library(talcite-cng STATIC cipher.cpp cipher.hpp)

target_include_directories(talcite-cng PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")

target_link_libraries(talcite-cng PUBLIC talcite bcrypt)
