# The adapter tests run on the runner of tal::testing with talcite's `main` and the programs every
# suite pretends to be. Only what is enabled is collected: the GIF tests come in with ADAPTERS_GIF,
# and so on for every other adapter that has tests.
# The check that names quoted in comments exist, and that headers carry no comments, runs always.
# One of the pretended programs draws a window of tal, hence tal-ui among the libraries.
set(ADAPTERS_TEST_SOURCES "${TALCITE_DIR}/test/main.cpp" "${TALCITE_DIR}/tal/test/pretending.cpp" naming.cpp)

if(ADAPTERS_GIF)
  list(APPEND ADAPTERS_TEST_SOURCES gifting.cpp)
endif()

if(ADAPTERS_SCHANNEL)
  list(APPEND ADAPTERS_TEST_SOURCES channeling.cpp)
endif()

# Embedded metadata: our own tag parser.
if(ADAPTERS_TAGS)
  list(APPEND ADAPTERS_TEST_SOURCES tagging.cpp)
endif()

# Unpacking gzip and DEFLATE: the miniz adapter, alone and under talcite's archives.
if(ADAPTERS_MINIZ)
  list(APPEND ADAPTERS_TEST_SOURCES unpacking.cpp archiving.cpp)
endif()

# PDF documents through the tag parser, with miniz unpacking their streams, as twa binds them.
if(ADAPTERS_TAGS AND ADAPTERS_MINIZ)
  list(APPEND ADAPTERS_TEST_SOURCES documenting.cpp)
endif()

# JSON against foreign text: the nlohmann adapter.
if(ADAPTERS_NLOHMANN)
  list(APPEND ADAPTERS_TEST_SOURCES jsoning.cpp)
endif()

# Opening a port on the router: UPnP on real XML from pugixml.
if(ADAPTERS_PUGIXML)
  list(APPEND ADAPTERS_TEST_SOURCES mapping.cpp)
endif()

# Ciphers: from CNG on Windows, from libcrypto elsewhere, with the same tests for both. CPace too,
# because its vectors need a real X25519.
if((WIN32 AND ADAPTERS_CNG) OR (NOT WIN32 AND ADAPTERS_OPENSSL))
  list(APPEND ADAPTERS_TEST_SOURCES ciphering.cpp pacing.cpp)
endif()

# Digests from libcrypto (talcite's fallback where the kernel provides no digests) and the reasons
# libcrypto gives for refusing a TLS handshake.
if(NOT WIN32 AND ADAPTERS_OPENSSL)
  list(APPEND ADAPTERS_TEST_SOURCES summing.cpp handshaking.cpp)
endif()

# The adapter of OpenSSL for tal, against the trials its ports share with Windows's built-in
# cipher and TLS in tal's own trials.
if(NOT WIN32 AND ADAPTERS_OPENSSL)
  list(APPEND ADAPTERS_TEST_SOURCES ../tal/test/opening.cpp "${TALCITE_DIR}/tal/test/ciphering.cpp" "${TALCITE_DIR}/tal/test/certificates.cpp"
       "${TALCITE_DIR}/tal/test/handshaking.cpp" "${TALCITE_DIR}/tal/test/agreeing.cpp")
endif()

# Images: the adapter of stb_image for tal-media, on files of other encoders.
if(ADAPTERS_STB)
  list(APPEND ADAPTERS_TEST_SOURCES ../tal/test/decoding.cpp)
endif()

# Archives: the adapter of libarchive for tal, every format it writes written and read back, and
# hostile archives.
if(ADAPTERS_LIBARCHIVE)
  list(APPEND ADAPTERS_TEST_SOURCES ../tal/test/packing.cpp ../tal/test/sealing.cpp)
endif()

add_executable(talcite-adapters-test ${ADAPTERS_TEST_SOURCES})

# The private CPace header from talcite, so that the vectors can check the intermediate steps on a
# real X25519.
target_include_directories(talcite-adapters-test PRIVATE "${TALCITE_DIR}/test" "${TALCITE_DIR}/talcite/src")

target_link_libraries(talcite-adapters-test PRIVATE talcite tal-testing tal-ui)

target_compile_definitions(talcite-adapters-test PRIVATE ADAPTERS_TALCITE_DIR="${TALCITE_DIR}")

if(ADAPTERS_GIF)
  target_link_libraries(talcite-adapters-test PRIVATE talcite-gif)
endif()

if(ADAPTERS_SCHANNEL)
  target_link_libraries(talcite-adapters-test PRIVATE talcite-schannel)
endif()

if(ADAPTERS_STB)
  target_link_libraries(talcite-adapters-test PRIVATE tal-stb)
endif()

if(ADAPTERS_LIBARCHIVE)
  target_link_libraries(talcite-adapters-test PRIVATE tal-libarchive)
endif()

if(ADAPTERS_TAGS)
  target_link_libraries(talcite-adapters-test PRIVATE talcite-tags)
endif()

if(ADAPTERS_PUGIXML)
  target_link_libraries(talcite-adapters-test PRIVATE talcite-pugixml)
endif()

if(ADAPTERS_MINIZ)
  target_link_libraries(talcite-adapters-test PRIVATE talcite-miniz)
endif()

if(ADAPTERS_NLOHMANN)
  target_link_libraries(talcite-adapters-test PRIVATE talcite-nlohmann)
endif()

if(WIN32 AND ADAPTERS_CNG)
  target_link_libraries(talcite-adapters-test PRIVATE talcite-cng)
elseif(NOT WIN32 AND ADAPTERS_OPENSSL)
  target_link_libraries(talcite-adapters-test PRIVATE talcite-openssl tal-openssl)
  target_include_directories(talcite-adapters-test PRIVATE "${TALCITE_DIR}/tal/test")
endif()

if(WIN32)
  target_link_libraries(talcite-adapters-test PRIVATE shell32)
endif()

add_test(NAME talcite-adapters COMMAND talcite-adapters-test)
