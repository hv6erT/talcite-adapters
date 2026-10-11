# Schannel is part of Windows and there is nothing to build elsewhere, so we say so right away at
# configure time instead of through a compiler error about a missing header.
if(NOT WIN32)
  message(FATAL_ERROR "Schannel is the TLS built into Windows; the ADAPTERS_SCHANNEL option works only there.")
endif()

add_library(talcite-schannel STATIC tls.cpp tls.hpp)

target_include_directories(talcite-schannel PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")

target_link_libraries(talcite-schannel PUBLIC talcite secur32 crypt32 ncrypt)

add_executable(talcite-schannel-check ${ADAPTERS_CHECK_SCOPE} checking.cpp)

target_include_directories(talcite-schannel-check PRIVATE "${TALCITE_DIR}/demo")

target_link_libraries(talcite-schannel-check PRIVATE talcite-schannel)
