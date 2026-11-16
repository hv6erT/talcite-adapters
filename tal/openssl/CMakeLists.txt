# The adapter of OpenSSL for tal: the cipher and TLS of libcrypto and libssl from the system, where
# the system has no other (Linux, the BSDs).
find_package(OpenSSL REQUIRED)

add_library(tal-openssl STATIC cipher.cpp tls.cpp)
target_include_directories(tal-openssl PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(tal-openssl PUBLIC tal-net OpenSSL::SSL OpenSSL::Crypto)
