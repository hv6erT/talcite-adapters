# The adapter tests run on the runner of tal::testing, with the `main` of tal's trials and the
# programs every suite pretends to be; one of those draws a window of tal, hence tal-ui among the
# libraries. Only the trials of the enabled adapters are collected. The check that names quoted in
# comments exist, and that headers carry no comments, runs always.
set(ADAPTERS_TEST_SOURCES "${TALCITE_DIR}/tal/test/main.cpp" "${TALCITE_DIR}/tal/test/pretending.cpp" naming.cpp)

# Archives: the adapter of libarchive for tal, every format it writes written and read back, and
# hostile archives.
if(ADAPTERS_LIBARCHIVE)
  list(APPEND ADAPTERS_TEST_SOURCES ../tal/test/packing.cpp ../tal/test/sealing.cpp)
endif()

add_executable(talcite-adapters-test ${ADAPTERS_TEST_SOURCES})
target_link_libraries(talcite-adapters-test PRIVATE tal-testing tal-ui)
target_compile_definitions(talcite-adapters-test PRIVATE ADAPTERS_TALCITE_DIR="${TALCITE_DIR}")

if(ADAPTERS_LIBARCHIVE)
  target_link_libraries(talcite-adapters-test PRIVATE tal-libarchive)
endif()

if(WIN32)
  target_link_libraries(talcite-adapters-test PRIVATE shell32)
endif()

add_test(NAME talcite-adapters COMMAND talcite-adapters-test)
