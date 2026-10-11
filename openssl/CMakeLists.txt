find_package(OpenSSL REQUIRED)

add_library(talcite-openssl STATIC tls.cpp tls.hpp cipher.cpp cipher.hpp digest.cpp digest.hpp)

target_include_directories(talcite-openssl PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")

target_link_libraries(talcite-openssl PUBLIC talcite OpenSSL::SSL OpenSSL::Crypto)

add_executable(talcite-openssl-check ${ADAPTERS_CHECK_SCOPE} checking.cpp)

# The code page guard lives in talcite's demo/, because windows.h must not reach a library
# header, and it is shared from there so that a second copy of the class cannot drift apart.
target_include_directories(talcite-openssl-check PRIVATE "${TALCITE_DIR}/demo")

target_link_libraries(talcite-openssl-check PRIVATE talcite-openssl)
